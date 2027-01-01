//! Agent 自升级：下载 → 验签 → 落盘 → 看门狗 → 重启。
//!
//! 顺序不可调换：三个文件都先读进内存，**先验清单签名、再核对产物 sha256**，
//! 校验通过前不碰线上二进制。替换用同目录 `.new` + `rename`，保证任何时刻
//! 线上文件要么是旧版本、要么是完整的新版本，不会出现写了一半的二进制。
//!
//! 看门狗是这套流程的安全网：升级前用 `systemd-run --on-active=<secs>` 注册一个
//! 独立 timer，超时后执行 `<exe>.rollback-helper` 脚本；新版本启动后只有在
//! **连上主控并收到 Ack** 时才写 `upgrade-ok`，没有标记就把 `.bak` 换回去。
//!
//! helper 是**当场生成的 POSIX sh 脚本**，由 `/bin/sh` 执行，而不是「新二进制的副本」。
//! 这一点很关键：新二进制可能因为架构不对、缺动态 loader、被 SELinux/noexec 拒绝而
//! 根本执行不了，那时它的副本同样跑不起来，回滚就彻底失效。`/bin/sh` 一定在，
//! 脚本只做 `cp`+`mv`+`systemctl` 三件最朴素的事。
//!
//! （`pierwave-agent --rollback-check <ok> <backup>` 仍保留，供人工救援与测试使用。）

use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use pierwave_common::release::{is_newer, is_valid_version, verify_asset, verify_manifest};
use pierwave_proto::AgentUpgradePlan;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;

/// 升级成功标记：新版本收到主控 Ack 后写入。
pub const OK_MARKER_FILE: &str = "upgrade-ok";
/// 升级进行中标记：替换前写入，用来告诉重启后的新进程「这次启动需要确认」。
pub const PENDING_MARKER_FILE: &str = "upgrade-pending";
/// 失败目标版本标记：同版本在冷却窗口内不再自动下载 / 重装。
pub const FAILED_MARKER_FILE: &str = "upgrade-failed";
/// 失败目标版本的冷却时间（秒）。
///
/// 必须大于主控等待升级回执的默认 900 秒：目标还在的这段时间里，Agent 不能
/// 反复下载安装同一个已经被看门狗回滚的坏版本。冷却到期后允许再试一次；
/// 主控清空目标或换成新版本则立即清除记录。
pub const FAILED_TARGET_COOLDOWN_SECS: u64 = 1800;
/// 升级确认前的默认稳定运行窗口（秒）。
///
/// 主控侧同样在首次看到新版本心跳后等待 60 秒稳定窗口才标记成功；Agent 侧
/// 等待同样时长后再写 `upgrade-ok` 并停掉回滚看门狗，避免「能连上但几秒后
/// 崩溃」的新版本被提前确认。
pub const DEFAULT_UPGRADE_CONFIRM_STABLE_SECS: u64 = 60;
/// 稳定窗口与看门狗延迟之间至少保留的余量（秒）。
pub const UPGRADE_CONFIRM_WATCHDOG_MARGIN_SECS: u64 = 10;
/// 看门狗 helper 后缀：放在二进制同目录，避免 /var/lib 被挂 noexec 时无法执行。
const HELPER_SUFFIX: &str = ".rollback-helper";
/// 旧二进制备份后缀；helper 靠它反推线上路径。
const BACKUP_SUFFIX: &str = ".bak";
/// 新二进制临时文件后缀；与线上文件同目录，保证 rename 原子。
const NEW_SUFFIX: &str = ".new";

pub const DEFAULT_RESTART_COMMAND: &str = "systemctl restart pierwave-agent";
pub const DEFAULT_WATCHDOG_UNIT: &str = "pierwave-agent-rollback";
/// 回滚 helper 执行 restart 命令的硬超时（它没有 UpgradeContext 的配置）。
const ROLLBACK_RESTART_TIMEOUT: Duration = Duration::from_secs(60);
/// 停止回滚 timer 的 systemctl 超时。
const WATCHDOG_CONTROL_TIMEOUT: Duration = Duration::from_secs(10);
/// 注册回滚 timer（systemd-run）的硬超时。
const WATCHDOG_REGISTER_TIMEOUT: Duration = Duration::from_secs(10);

/// 下载抽象：测试用假实现，生产用系统 `curl`（安装脚本本来就依赖它）。
///
/// 不用 reqwest 是为了不把 TLS 栈塞进 musl 静态二进制；Agent 只需要 GET 三个
/// 主控给的 URL，curl 已经能满足，且失败信息对运维更直观。
pub type DownloadFuture<'a> = Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + 'a>>;

pub trait Downloader {
    fn download<'a>(&'a self, url: &'a str) -> DownloadFuture<'a>;
}

#[derive(Debug, Clone)]
pub struct HttpDownloader {
    program: String,
    token: String,
}

impl HttpDownloader {
    /// server token 走 curl 的 `--config -`（stdin），不进 argv：`ps` / `/proc/*/cmdline`
    /// 对同机其它用户可见，token 不能出现在命令行里，更不能拼进 URL。
    pub fn bearer(token: impl Into<String>) -> Self {
        Self {
            program: "curl".into(),
            token: token.into(),
        }
    }

    /// 测试用：替换成本地假 curl。
    #[cfg(test)]
    pub fn new(program: impl Into<String>, token: impl Into<String>) -> Self {
        Self {
            program: program.into(),
            token: token.into(),
        }
    }
}

impl Downloader for HttpDownloader {
    fn download<'a>(&'a self, url: &'a str) -> DownloadFuture<'a> {
        Box::pin(async move {
            // 下载抽象也可能被直接调用（测试 / 未来的其它入口），这里再校验一次
            // scheme，不能只依赖上层 `run` 里的计划校验。
            split_https_url(url)?;
            let token = self.token.trim();
            if token.is_empty() {
                bail!("server token 为空，无法下载升级文件");
            }
            if token.contains(['\r', '\n']) {
                bail!("server token 含有非法换行");
            }
            let mut child = tokio::process::Command::new(&self.program)
                .args([
                    "--fail",
                    "--silent",
                    "--show-error",
                    "--location",
                    "--proto",
                    "=https",
                    "--proto-redir",
                    "=https",
                    "--connect-timeout",
                    "10",
                    "--max-time",
                    "300",
                    "--config",
                    "-",
                    url,
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .with_context(|| format!("无法执行 `{}` 下载升级文件", self.program))?;

            let config = format!(
                "header = \"Authorization: Bearer {}\"\n",
                escape_curl_config(token)
            );
            let write_result = match child.stdin.take() {
                Some(mut stdin) => {
                    let written = stdin.write_all(config.as_bytes()).await;
                    drop(stdin);
                    written
                }
                None => Ok(()),
            };
            if let Err(e) = write_result {
                let _ = child.kill().await;
                return Err(anyhow!("向 curl 写入鉴权头失败：{e}"));
            }

            let out = child
                .wait_with_output()
                .await
                .with_context(|| format!("等待 `{}` 下载完成失败", self.program))?;
            if !out.status.success() {
                let detail = crate::command_output(&out);
                if detail.is_empty() {
                    bail!("下载 {url} 失败（{}）", out.status);
                }
                bail!("下载 {url} 失败（{}）：{detail}", out.status);
            }
            Ok(out.stdout)
        })
    }
}

/// curl 配置文件里的双引号字符串需要转义反斜杠与双引号。
fn escape_curl_config(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpgradeOutcome {
    /// 目标版本不新于当前版本；重复下发是幂等的。
    Noop,
    /// 二进制已替换、重启命令已执行；调用方应退出当前进程。
    Upgraded { version: String },
}

#[derive(Debug, Clone)]
pub struct WatchdogConfig {
    pub program: String,
    pub unit: String,
    pub delay_secs: u64,
}

#[derive(Debug, Clone)]
pub struct UpgradeContext {
    pub current_version: String,
    pub current_exe: PathBuf,
    pub state_dir: PathBuf,
    pub restart_command: String,
    /// 升级重启命令的硬超时；超时/停止都会杀掉子进程，避免 worker 卡在
    /// `systemctl restart` 上、撤销后仍继续触发重启。
    pub restart_timeout: Duration,
    pub public_key: String,
    /// `None` = 显式关闭（容器/测试）；`Some` 但系统没有 systemd 时也会跳过。
    pub watchdog: Option<WatchdogConfig>,
    /// 撤销 / 停服的共享停止标志。下载 await 点由外层取消；验证通过后的
    /// 同步落盘、注册看门狗、替换与重启阶段也在检查点读取它，尽量在写盘前
    /// 或替换前退出。替换（rename）成功即视为已提交：之后 stop 标志不能再
    /// 取消这次替换，也不能把旧二进制换回来。`None` = 测试/无外部停止控制。
    pub stop: Option<Arc<AtomicBool>>,
    /// 已提交标记：rename 成功后由 `run` 置 true，并跨升级 worker 共享。
    /// 自升级的 `systemctl restart` 会向当前进程发 SIGTERM，信号处理路径
    /// 同样会置 stop；worker 用此标记区分「尚未提交，可以撤销」与
    /// 「已经提交，停止信号只是重启的一部分」。`None` = 测试不需要。
    pub committed: Option<Arc<AtomicBool>>,
}

/// 纯逻辑：目标版本比当前新才升级。
///
/// 比较走 [`pierwave_common::release::is_newer`]：先去掉可选的 `v` 前缀，再按
/// `.`/`-`/`+` 切段逐段比较数字（`0.10.0` 比 `0.9.9` 新，缺的段按 0 补）。
/// 因此同一目标版本重复下发是幂等 Noop，不会触发下载；只有严格更新的版本
/// 才会真正升级。非数字段按 0 处理，所以正式版与预发布后缀不会被当成新版本。
pub fn should_upgrade(plan_version: &str, current_version: &str) -> bool {
    is_newer(plan_version, current_version)
}

/// 升级失败后的首次重试间隔。
pub const FIRST_RETRY_DELAY_SECS: u64 = 30;
/// 升级连续失败后的重试间隔上限（直到成功或目标版本变化）。
pub const RETRY_DELAY_SECS: u64 = 300;

/// 持久化的失败目标版本记录（`<upgrade_state_dir>/upgrade-failed`）。
///
/// 时间用 Unix 秒而不是 `Instant`：进程 / 主机重启后仍能算出冷却截止点。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailedTarget {
    pub version: String,
    pub failed_at: u64,
}

impl FailedTarget {
    /// 该失败记录针对 `version` 还要冷却多久；`None` = 不阻止（版本不同或已过期）。
    pub fn remaining(&self, version: &str, now_unix: u64) -> Option<Duration> {
        if !same_version(&self.version, version) {
            return None;
        }
        let until = self.failed_at.saturating_add(FAILED_TARGET_COOLDOWN_SECS);
        (now_unix < until).then(|| Duration::from_secs(until - now_unix))
    }
}

/// 版本按 `is_newer` 的规则比较：忽略可选 `v` 前缀与数字段等价写法。
pub fn same_version(a: &str, b: &str) -> bool {
    !is_newer(a, b) && !is_newer(b, a)
}

pub fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

/// 读取持久化的失败目标版本；文件缺失 / 损坏都按「没有记录」处理并只 warn。
pub fn read_failed_target(state_dir: &Path) -> Option<FailedTarget> {
    let path = state_dir.join(FAILED_MARKER_FILE);
    let raw = match std::fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => {
            tracing::warn!(
                path = %path.display(),
                %error,
                "读取升级失败标记失败，按无记录处理 / failed to read the upgrade failure marker; treating it as absent"
            );
            return None;
        }
    };
    match serde_json::from_str::<FailedTarget>(&raw) {
        Ok(record) if !record.version.trim().is_empty() => Some(record),
        Ok(_) => {
            tracing::warn!(
                path = %path.display(),
                "升级失败标记缺少版本，按无记录处理 / upgrade failure marker has no version; treating it as absent"
            );
            None
        }
        Err(error) => {
            tracing::warn!(
                path = %path.display(),
                %error,
                "升级失败标记损坏，按无记录处理 / upgrade failure marker is corrupt; treating it as absent"
            );
            None
        }
    }
}

/// 原子写入失败目标版本（目录 0700、文件 0600，fsync + rename）。
pub fn write_failed_target(state_dir: &Path, version: &str) -> Result<()> {
    if version.trim().is_empty() {
        bail!("升级失败标记的版本不能为空");
    }
    let record = FailedTarget {
        version: version.trim().to_string(),
        failed_at: unix_now_secs(),
    };
    let bytes = serde_json::to_vec(&record).context("序列化升级失败标记失败")?;
    crate::state::write_atomic(&state_dir.join(FAILED_MARKER_FILE), &bytes)
}

/// 清除失败目标版本标记；不存在时是幂等的。
pub fn clear_failed_target(state_dir: &Path) -> Result<()> {
    let path = state_dir.join(FAILED_MARKER_FILE);
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(anyhow!(
            "删除升级失败标记失败（{}）：{error}",
            path.display()
        )),
    }
}

/// 同一目标版本的升级重试状态。
///
/// 失败一次后先等 30 秒再试，之后每次失败等 5 分钟；目标版本变化（或升级
/// 成功）会清掉旧状态。这里只做时间决策，不发起任何 IO，便于单测。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpgradeRetry {
    target: Option<String>,
    failures: u32,
    next_attempt_at: Option<Instant>,
    succeeded_target: Option<String>,
}

impl UpgradeRetry {
    pub fn new() -> Self {
        Self::default()
    }

    /// 记住当前目标版本；目标变了就重置退避与成功标记。
    fn observe(&mut self, target: &str) {
        if self.target.as_deref() != Some(target) {
            self.target = Some(target.to_string());
            self.failures = 0;
            self.next_attempt_at = None;
            self.succeeded_target = None;
        }
    }

    /// 当前时间是否应该对 `target` 发起（或重试）一次升级。
    pub fn is_due(&mut self, target: &str, now: Instant) -> bool {
        self.observe(target);
        if self.succeeded_target.as_deref() == Some(target) {
            return false;
        }
        self.next_attempt_at.is_none_or(|at| now >= at)
    }

    /// 该目标的成功标记是否已经存在（同一版本成功过就绝不再下载）。
    pub fn is_succeeded(&self, target: &str) -> bool {
        self.succeeded_target.as_deref() == Some(target)
    }

    /// 记录一次失败，返回下一次允许尝试的最早时间。
    pub fn on_failure(&mut self, target: &str, now: Instant) -> Instant {
        self.observe(target);
        self.failures = self.failures.saturating_add(1);
        let delay = if self.failures <= 1 {
            FIRST_RETRY_DELAY_SECS
        } else {
            RETRY_DELAY_SECS
        };
        let next = now + Duration::from_secs(delay);
        self.next_attempt_at = Some(next);
        next
    }

    /// 记录升级成功（或目标不新于当前版本的 Noop）：同一版本不再重试。
    pub fn on_success(&mut self, target: &str) {
        self.observe(target);
        self.succeeded_target = Some(target.to_string());
        self.next_attempt_at = None;
    }

    /// 下一次允许尝试的时间；`None` = 没有等待窗口（立即可试）。
    pub fn next_attempt_at(&self) -> Option<Instant> {
        self.next_attempt_at
    }

    /// 目标版本变化 / 计划被撤销时清空全部状态。
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

/// 纯逻辑：ok 标记不存在时才回滚。
pub fn should_rollback(ok_marker_exists: bool) -> bool {
    !ok_marker_exists
}

/// 从下载 URL 的最后一段取产物名，供 `SHA256SUMS` 查表。
pub fn asset_name_from_url(url: &str) -> Result<String> {
    let path = url.split(['?', '#']).next().unwrap_or(url);
    let name = path.rsplit('/').next().unwrap_or("");
    if name.is_empty() || name == "." || name == ".." || name.contains('\\') {
        bail!("无法从升级地址解析产物名：{url}");
    }
    Ok(name.to_string())
}

/// 把 https URL 拆成 `(authority, path)`；其它 scheme、带凭据的 URL 一律拒绝。
///
/// 不引入 url crate：升级下载地址由主控固定拼成
/// `https://<host>/api/agent/release/<version>/<file>`，这里只需要够用的
/// 严格校验（scheme、host、path），并且在任何 curl 进程启动之前完成。
fn split_https_url(url: &str) -> Result<(&str, &str)> {
    let Some(rest) = url.strip_prefix("https://") else {
        bail!("升级下载地址只允许 https：{url}");
    };
    if rest.is_empty() || rest.chars().any(|c| c.is_whitespace() || c.is_control()) {
        bail!("升级下载地址非法：{url}");
    }
    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, path),
        None => (rest, ""),
    };
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('?')
        || authority.contains('#')
    {
        bail!("升级下载地址缺少合法主机（不能带凭据）：{url}");
    }
    let path = path.split(['?', '#']).next().unwrap_or("");
    if path.is_empty() {
        bail!("升级下载地址缺少路径：{url}");
    }
    Ok((authority, path))
}

fn url_path_segments(path: &str) -> Vec<&str> {
    path.split('/')
        .filter(|segment| !segment.is_empty())
        .collect()
}

/// 校验升级计划：只允许 https，且清单 / 签名 / 产物必须同源、同目标版本目录。
///
/// 发布清单（`SHA256SUMS-*`）是 `sha256sum` 格式，历史产物里没有版本字段；
/// 为兼容旧 manifest，版本绑定落在**地址与目标版本的绑定**上：
/// * 三条 URL 必须同源（同一主控）；
/// * 清单的父目录最后一段必须等于 `plan.version`；
/// * 签名 URL 必须正好是清单 URL 加 `.sig`，且清单文件名以 `SHA256SUMS` 开头；
/// * 产物 URL 必须与清单在同一个版本目录下。
///
/// 主控把不同版本的产物放在各自的版本目录里，因此旧版本的清单/签名（或
/// 混合版本的 URL）无法被复用来给另一个目标版本升级。
fn validate_upgrade_plan(plan: &AgentUpgradePlan) -> Result<()> {
    if !is_valid_version(&plan.version) {
        bail!("升级目标版本非法：{}", plan.version);
    }
    let (sums_origin, sums_path) = split_https_url(&plan.sums_url)?;
    let (sig_origin, sig_path) = split_https_url(&plan.sig_url)?;
    let (asset_origin, asset_path) = split_https_url(&plan.asset_url)?;
    if sums_origin != sig_origin || sums_origin != asset_origin {
        bail!("升级清单、签名与产物必须来自同一主控（URL 源不一致）");
    }

    let sums = url_path_segments(sums_path);
    let asset = url_path_segments(asset_path);
    let Some(sums_file) = sums.last() else {
        bail!("升级清单地址缺少文件名：{}", plan.sums_url);
    };
    if sums.len() < 2 {
        bail!("升级清单地址缺少版本目录：{}", plan.sums_url);
    }
    let release_dir = &sums[..sums.len() - 1];
    if release_dir.last().copied() != Some(plan.version.as_str()) {
        bail!(
            "升级清单 URL 的版本目录与目标版本 {} 不一致（拒绝跨版本复用清单）：{}",
            plan.version,
            plan.sums_url
        );
    }
    if !sums_file.starts_with("SHA256SUMS") {
        bail!("升级清单文件名不合法：{}", plan.sums_url);
    }
    let expected_sig = format!("{}.sig", sums_path.trim_end_matches('/'));
    if sig_path != expected_sig {
        bail!(
            "升级签名地址必须与清单同目录且以 .sig 结尾：{}",
            plan.sig_url
        );
    }
    if asset.len() < 2 || asset[..asset.len() - 1] != *release_dir {
        bail!(
            "升级产物 URL 与目标版本 {} 的清单不在同一目录（拒绝跨版本复用清单）：{}",
            plan.version,
            plan.asset_url
        );
    }
    if asset.last() == Some(sums_file) {
        bail!("升级产物 URL 不能指向清单文件：{}", plan.asset_url);
    }
    Ok(())
}

/// 主流程：只有校验全部通过才会写磁盘。
pub async fn run<D: Downloader + ?Sized>(
    plan: &AgentUpgradePlan,
    ctx: &UpgradeContext,
    downloader: &D,
) -> Result<UpgradeOutcome> {
    if !should_upgrade(&plan.version, &ctx.current_version) {
        tracing::info!(
            target_version = %plan.version,
            current = %ctx.current_version,
            "agent upgrade skipped: target is not newer"
        );
        return Ok(UpgradeOutcome::Noop);
    }

    // 下载任何内容（包括清单）之前先做地址与目标版本绑定校验：http 地址、
    // 混合版本目录或跨版本复用的清单都直接拒绝，不启动 curl、不写磁盘。
    validate_upgrade_plan(plan)?;

    std::fs::create_dir_all(&ctx.state_dir)
        .with_context(|| format!("创建升级状态目录失败: {}", ctx.state_dir.display()))?;
    let ok_marker = ok_marker(&ctx.state_dir);
    let pending_marker = pending_marker(&ctx.state_dir);
    let helper_path = rollback_helper(&ctx.current_exe);

    // 上一个进程留下的 pending 说明「替换可能已经发生、但还没确认」。
    // 当前进程如果已经是目标版本，前面已经 Noop，不会走到这里；能走到这里
    // 说明当前还是旧版本，不能贸然重来（会覆盖 .bak / 和旧看门狗打架）。
    if pending_marker.exists() {
        let target = std::fs::read_to_string(&pending_marker).unwrap_or_default();
        bail!(
            "已有未完成的升级（目标 {}），等待回滚/重启处理后再试",
            target.trim()
        );
    }
    // 上一次成功留下的 ok 标记会压制**本次**的看门狗，必须清掉；
    // 但如果上一轮的看门狗 timer 还在窗口内，先别动：
    // 清掉 ok 会让旧 timer 把刚升级好的版本误判为「未确认」而回滚。
    let watchdog_window = watchdog_window_secs(ctx);
    if let Some(age) = marker_age_secs(&ok_marker) {
        if age < watchdog_window {
            bail!(
                "上一次升级的看门狗窗口还剩 {} 秒，暂不开始新的升级",
                watchdog_window - age
            );
        }
    }
    match std::fs::remove_file(&ok_marker) {
        Ok(()) => tracing::warn!("清理上一轮遗留的 upgrade-ok 标记"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(anyhow!(
                "清理旧的 upgrade-ok 失败（{}）：{e}",
                ok_marker.display()
            ))
        }
    }

    tracing::info!(
        from = %ctx.current_version,
        to = %plan.version,
        "agent upgrade starting"
    );

    let sums = download_utf8(downloader, &plan.sums_url, "SHA256SUMS").await?;
    let sig = download_utf8(downloader, &plan.sig_url, "SHA256SUMS.sig").await?;

    // 清单签名先验：清单本身不可信时，连产物都不用下。
    verify_manifest(&sums, &sig, &ctx.public_key)
        .context("升级清单验签失败，拒绝升级（线上二进制未被修改）")?;

    let asset_name = asset_name_from_url(&plan.asset_url)?;
    let asset = downloader
        .download(&plan.asset_url)
        .await
        .with_context(|| format!("下载升级产物失败: {}", plan.asset_url))?;
    verify_asset(&sums, &asset_name, &asset)
        .context("升级包 sha256 校验失败，拒绝升级（线上二进制未被修改）")?;
    if asset.is_empty() {
        bail!("升级产物为空，拒绝落盘");
    }
    tracing::info!(
        asset = %asset_name,
        bytes = asset.len(),
        "agent upgrade package verified"
    );

    // 下载 await 点被 stop 取消之外，校验通过后的同步落盘阶段也要在检查点
    // 看停止标志：stop 可能在两次 await 之间、或下载刚结束时置位。
    if stop_requested(ctx) {
        tracing::warn!(
            "升级在落盘前被撤销/停服停止，放弃本次升级 / upgrade stopped before writing to disk"
        );
        return Err(anyhow!(
            "升级已停止（撤销/停服），尚未落盘 / upgrade stopped before writing to disk"
        ));
    }

    // —— 从这里开始才落盘。先写 pending，重启后的新进程才知道要确认。——
    std::fs::write(&pending_marker, plan.version.as_bytes())
        .with_context(|| format!("写入升级进行中标记失败: {}", pending_marker.display()))?;

    let new_path = with_suffix(&ctx.current_exe, NEW_SUFFIX);
    if let Err(e) = stage_binary(&new_path, &asset) {
        cleanup_staging(&new_path, &pending_marker, &helper_path);
        return Err(e);
    }
    if stop_requested(ctx) {
        cleanup_staging(&new_path, &pending_marker, &helper_path);
        tracing::warn!("升级在暂存阶段被撤销/停服停止，已清理暂存文件 / upgrade stopped after staging; staging cleaned up");
        return Err(anyhow!(
            "升级已停止（撤销/停服），已清理暂存文件 / upgrade stopped after staging; staging cleaned up"
        ));
    }

    // 暂存的必须是计划版本本身：下载清单 / 路径绑定只能证明「文件来自
    // 目标版本的目录」，不能证明二进制自报的版本一致（旧产物、误打包都
    // 可能署名正确却版本不符）。在备份 / rename 之前直接执行新二进制
    // `--version`；失败、超时、无版本输出或不等于 plan.version 一律拒绝，
    // 清掉 staging / pending，线上文件与备份保持原样。
    if let Err(error) = verify_staged_binary_version(&new_path, &plan.version).await {
        cleanup_staging(&new_path, &pending_marker, &helper_path);
        return Err(error);
    }
    if stop_requested(ctx) {
        cleanup_staging(&new_path, &pending_marker, &helper_path);
        tracing::warn!("升级在版本校验后被撤销/停服停止，已清理暂存文件 / upgrade stopped after version check; staging cleaned up");
        return Err(anyhow!(
            "升级已停止（撤销/停服），已清理暂存文件 / upgrade stopped after version check; staging cleaned up"
        ));
    }

    let backup_path = with_suffix(&ctx.current_exe, BACKUP_SUFFIX);
    if let Err(e) = publish_backup(&ctx.current_exe, &backup_path) {
        cleanup_staging(&new_path, &pending_marker, &helper_path);
        return Err(e);
    }
    if stop_requested(ctx) {
        cleanup_staging(&new_path, &pending_marker, &helper_path);
        tracing::warn!("升级在备份后、替换前被撤销/停服停止，未替换 Agent 二进制 / upgrade stopped before replacing the agent binary");
        return Err(anyhow!(
            "升级已停止（撤销/停服），未替换 Agent 二进制 / upgrade stopped before replacing the agent binary"
        ));
    }

    // 看门狗：没有 systemd 就跳过并 warn；systemd 在但注册失败则**拒绝升级**
    // （例如同名 timer 还活着），避免在没有回滚保护的情况下替换二进制。
    let mut registered_watchdog: Option<String> = None;
    match &ctx.watchdog {
        Some(wd) if systemd_is_available() => {
            let watchdog = (|| -> Result<()> {
                write_helper(&helper_path)?;
                register_watchdog(
                    wd,
                    &helper_path,
                    &ok_marker,
                    &backup_path,
                    &ctx.current_exe,
                    &ctx.restart_command,
                )?;
                Ok(())
            })();
            if let Err(e) = watchdog {
                cleanup_staging(&new_path, &pending_marker, &helper_path);
                return Err(
                    e.context("回滚看门狗注册失败，拒绝在没有回滚保护的情况下替换 Agent 二进制")
                );
            }
            tracing::info!(
                secs = wd.delay_secs,
                unit = %wd.unit,
                "rollback watchdog registered"
            );
            registered_watchdog = Some(wd.unit.clone());
        }
        Some(wd) => {
            tracing::warn!(
                program = %wd.program,
                "未检测到 systemd（容器/测试环境？），跳过回滚看门狗；本次升级失败不会自动回滚"
            );
        }
        None => {
            tracing::warn!("回滚看门狗已关闭；本次升级失败不会自动回滚");
        }
    }

    // 注册看门狗后、rename 前再检查一次：停止时要先取消刚注册的 timer，
    // 否则它会在稍后把还没升级成功/已取消的旧版本当成升级失败来「回滚」。
    if stop_requested(ctx) {
        if let Some(unit) = &registered_watchdog {
            stop_watchdog(unit);
        }
        cleanup_staging(&new_path, &pending_marker, &helper_path);
        tracing::warn!("升级在替换前被撤销/停服停止，已取消看门狗 / upgrade stopped before replace; rollback watchdog cancelled");
        return Err(anyhow!(
            "升级已停止（撤销/停服），已取消看门狗 / upgrade stopped before replace; rollback watchdog cancelled"
        ));
    }

    if let Err(e) = std::fs::rename(&new_path, &ctx.current_exe) {
        // 备份是当前旧版本；立刻换回去，比等 120 秒看门狗更快。
        let rollback = rollback_installed(&ctx.current_exe, &backup_path, &ctx.state_dir);
        cleanup_staging(&new_path, &pending_marker, &helper_path);
        return match rollback {
            Ok(()) => Err(anyhow!(
                "替换 Agent 二进制失败，已还原旧版本（{}）：{e}",
                ctx.current_exe.display()
            )),
            Err(re) => Err(anyhow!(
                "替换 Agent 二进制失败（{}），且还原失败（{re}）：{e}",
                ctx.current_exe.display()
            )),
        };
    }

    // rename 后、重启命令前还要检查：同步阶段若这时收到停止，先把旧二进制
    // 换回去并取消看门狗，不能继续触发重启、让新版本覆盖撤销后的安全态。
    if stop_requested(ctx) {
        if let Some(unit) = &registered_watchdog {
            stop_watchdog(unit);
        }
        let rollback = rollback_installed(&ctx.current_exe, &backup_path, &ctx.state_dir);
        cleanup_staging(&new_path, &pending_marker, &helper_path);
        tracing::warn!("升级在重启前被撤销/停服停止，已还原旧二进制 / upgrade stopped before restart; previous binary restored");
        return match rollback {
            Ok(()) => Err(anyhow!(
                "升级已停止（撤销/停服），未重启且已还原旧二进制 / upgrade stopped before restart; previous binary restored"
            )),
            Err(re) => Err(anyhow!(
                "升级已停止（撤销/停服），未重启，且还原旧二进制失败（{re}）/ upgrade stopped before restart and restoring the previous binary failed ({re})"
            )),
        };
    }

    // rename 成功 = 替换已提交。从这里开始，任何停止信号（包括自升级
    // `systemctl restart` 向当前进程发出的 SIGTERM）都不能再取消这次替换或
    // 把旧二进制换回去；否则重启后的服务又会运行旧版本，甚至循环升级。
    mark_committed(ctx);
    if stop_requested(ctx) {
        tracing::warn!(
            "升级已提交（二进制已替换）：忽略停止信号，不回滚旧二进制 / upgrade already committed (binary replaced); ignoring the stop signal instead of rolling back"
        );
    }

    tracing::info!(version = %plan.version, "agent binary replaced, restarting");
    // 注意：这里**不能**根据重启命令的非 0 退出码回滚。
    // `systemctl restart` 会停掉当前 service 的 cgroup，命令自己也可能被一起杀掉，
    // 于是「重启成功」也会返回非 0；此时把 .bak 换回去等于把刚升级好的版本又降级。
    // 重启是否真的成功交给看门狗判断：新进程 120 秒内没有 Ack 写 upgrade-ok
    // 才会回滚。命令失败只记日志，进程照常退出，systemd 的 Restart=always 会拉起。
    //
    // 替换已经提交，restart 命令本身只受 `restart_timeout` 约束，不再因为
    // stop 标志被杀：自升级的 `systemctl restart` 会停掉当前 service 并给
    // 本进程发 SIGTERM，那个信号不是撤销。若这里把 stop 当撤销而回滚，就会
    // 把刚升级好的版本又换回旧二进制。是否成功仍交给看门狗与新进程 Ack。
    let restart = run_restart_controlled(ctx);
    match restart {
        Ok(()) => tracing::info!(
            version = %plan.version,
            "agent upgrade installed successfully"
        ),
        Err(e) => tracing::warn!(
            version = %plan.version,
            error = %e,
            "重启命令返回失败或超时（可能只是 systemctl 被自身 cgroup 终止）；交给看门狗与 systemd Restart=always"
        ),
    }
    Ok(UpgradeOutcome::Upgraded {
        version: plan.version.clone(),
    })
}

async fn download_utf8<D: Downloader + ?Sized>(
    downloader: &D,
    url: &str,
    what: &str,
) -> Result<String> {
    let bytes = downloader
        .download(url)
        .await
        .with_context(|| format!("下载 {what} 失败: {url}"))?;
    String::from_utf8(bytes).with_context(|| format!("{what} 不是合法的 UTF-8"))
}

/// 写 `<exe>.new`：写完 fsync 再 chmod，保证 rename 出去的是完整可执行文件。
fn stage_binary(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("创建 Agent 目录失败: {}", parent.display()))?;
    }
    let result = (|| -> Result<()> {
        let mut file = std::fs::File::create(path)
            .with_context(|| format!("写入新二进制失败: {}", path.display()))?;
        file.write_all(bytes)
            .with_context(|| format!("写入新二进制失败: {}", path.display()))?;
        file.sync_all()
            .with_context(|| format!("同步新二进制失败: {}", path.display()))?;
        drop(file);
        make_executable(path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(path);
    }
    result
}

/// 新二进制 `--version` 探测的超时；正常 agent 只打印一行版本立刻退出，
/// 10s 足够覆盖慢机器 / 首次 exec 的磁盘读取，也避免卡死的二进制无限阻塞。
const STAGED_VERSION_TIMEOUT: Duration = Duration::from_secs(10);

/// 去掉可选的 `v` / `V` 前缀，便于比较计划版本与二进制自报版本。
fn normalize_cli_version(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed)
}

/// 在执行 rename 之前核对暂存二进制自报的版本：`--version` 必须成功退出，
/// 输出一行版本号，且语义上等于升级计划的目标版本。任何异常都拒绝升级。
async fn verify_staged_binary_version(path: &Path, expected: &str) -> Result<()> {
    let mut command = tokio::process::Command::new(path);
    command
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let output = match tokio::time::timeout(STAGED_VERSION_TIMEOUT, command.output()).await {
        Ok(Ok(output)) => output,
        Ok(Err(error)) => {
            bail!(
                "无法执行新二进制 `--version`（{}）：{error}；拒绝替换 / failed to run the staged binary --version; refusing to replace",
                path.display()
            )
        }
        Err(_) => bail!(
            "新二进制 `--version` 超时（{}s），拒绝替换 / staged binary --version timed out after {}s; refusing to replace",
            STAGED_VERSION_TIMEOUT.as_secs(),
            STAGED_VERSION_TIMEOUT.as_secs()
        ),
    };
    if !output.status.success() {
        let detail = crate::command_output(&output);
        bail!(
            "新二进制 `--version` 失败（{}）：{detail}；拒绝替换 / staged binary --version failed; refusing to replace",
            output.status
        );
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let Some(line) = stdout.lines().map(str::trim).find(|line| !line.is_empty()) else {
        bail!("新二进制 `--version` 没有输出版本号，拒绝替换 / staged binary --version printed no version; refusing to replace");
    };
    if normalize_cli_version(line) != normalize_cli_version(expected) {
        bail!(
            "新二进制版本与升级计划不一致：期望 {expected}，实际 {line}，拒绝替换 / staged binary version mismatch: expected {expected}, got {line}; refusing to replace"
        );
    }
    Ok(())
}

/// 原子备份：先写 `.bak.tmp` 并核对长度，再 rename 成 `.bak`。
///
/// 直接 `copy` 到 `.bak` 在磁盘写满时会留下半截文件，看门狗把它换回去
/// 等于把 Agent 弄砖；这个中间步骤就是为了让 `.bak` 永远完整。
fn publish_backup(live: &Path, backup: &Path) -> Result<()> {
    let tmp = with_suffix(backup, ".tmp");
    let _ = std::fs::remove_file(&tmp);
    let result = (|| -> Result<()> {
        std::fs::copy(live, &tmp).with_context(|| {
            format!(
                "备份当前 Agent 失败（{} -> {}）",
                live.display(),
                tmp.display()
            )
        })?;
        let src_len = std::fs::metadata(live)
            .with_context(|| format!("读取当前 Agent 元数据失败: {}", live.display()))?
            .len();
        let dst_len = std::fs::metadata(&tmp)
            .with_context(|| format!("读取备份元数据失败: {}", tmp.display()))?
            .len();
        if src_len != dst_len {
            bail!("备份长度不一致（{} != {}），拒绝继续", dst_len, src_len);
        }
        make_executable(&tmp)?;
        std::fs::rename(&tmp, backup)
            .with_context(|| format!("发布备份失败: {}", backup.display()))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// 看门狗脚本。刻意用 POSIX sh 而不是「新二进制的副本」：
/// 新二进制可能因为架构不对/缺 loader/被 SELinux 拒绝而根本执行不了，
/// 那时复制出来的 helper 同样跑不起来，回滚就彻底失效。`/bin/sh` 一定在。
const ROLLBACK_SCRIPT: &str = r#"#!/bin/sh
# 参数：<ok 标记> <备份二进制> <线上二进制> <重启命令>
set -eu
ok="$1"; bak="$2"; live="$3"; restart="${4:-}"
[ -f "$ok" ] && exit 0
[ -f "$bak" ] || exit 2
tmp="$live.restoring.$$"
cp -f "$bak" "$tmp"
chmod 0755 "$tmp"
mv -f "$tmp" "$live"
if [ -n "$restart" ]; then
  sh -c "$restart" || true
fi
exit 0
"#;

/// 写入并发布 helper 脚本（临时文件 + rename，避免看门狗拿到半截脚本）。
fn write_helper(helper: &Path) -> Result<()> {
    let tmp = with_suffix(helper, ".tmp");
    let _ = std::fs::remove_file(&tmp);
    let result = (|| -> Result<()> {
        std::fs::write(&tmp, ROLLBACK_SCRIPT)
            .with_context(|| format!("写入回滚脚本失败: {}", tmp.display()))?;
        make_executable(&tmp)?;
        std::fs::rename(&tmp, helper)
            .with_context(|| format!("发布回滚脚本失败: {}", helper.display()))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn systemd_is_available() -> bool {
    Path::new("/run/systemd/system").is_dir()
}

/// 注册 120 秒后的回滚 timer。返回 true 表示命令成功；没有 systemd 的情况
/// 由调用方先判断，这里只处理「尝试了但失败」。
fn register_watchdog(
    wd: &WatchdogConfig,
    helper: &Path,
    ok_marker: &Path,
    backup: &Path,
    live: &Path,
    restart_command: &str,
) -> Result<bool> {
    if wd.program.trim().is_empty() {
        bail!("systemd-run 程序名为空");
    }
    // systemd-run 也可能卡住（dbus / systemd 无响应）；带硬超时并整组终止，
    // 不能让升级 worker 在注册看门狗时永久挂住。
    let mut command = std::process::Command::new(&wd.program);
    command
        .arg(format!("--on-active={}", wd.delay_secs))
        .arg(format!("--unit={}", wd.unit))
        .arg("--collect")
        .arg("/bin/sh")
        .arg(helper)
        .arg(ok_marker)
        .arg(backup)
        .arg(live)
        .arg(restart_command)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: pre_exec 只调用异步信号安全的 setpgid，不分配内存、不持锁。
        unsafe {
            command.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    let mut child = command
        .spawn()
        .with_context(|| format!("无法执行 `{}`", wd.program))?;
    let deadline = Instant::now() + WATCHDOG_REGISTER_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {}
            Err(error) => {
                crate::kill_child_tree(&mut child);
                return Err(anyhow::Error::new(error)
                    .context(format!("等待 `{}` 注册回滚任务失败", wd.program)));
            }
        }
        if Instant::now() >= deadline {
            crate::kill_child_tree(&mut child);
            bail!(
                "`{}` 注册回滚任务超时（{}ms），已终止子进程 / registering the rollback watchdog timed out after {}ms and the child was killed",
                wd.program,
                WATCHDOG_REGISTER_TIMEOUT.as_millis(),
                WATCHDOG_REGISTER_TIMEOUT.as_millis()
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let out = child
        .wait_with_output()
        .with_context(|| format!("无法读取 `{}` 的输出", wd.program))?;
    if out.status.success() {
        return Ok(true);
    }
    let detail = crate::command_output(&out);
    if detail.is_empty() {
        bail!("`{}` 注册回滚任务失败（{}）", wd.program, out.status);
    }
    bail!(
        "`{}` 注册回滚任务失败（{}）：{detail}",
        wd.program,
        out.status
    )
}

/// 进程启动自检：
/// - `upgrade-ok` 存在 → 上次升级已确认成功；看门狗窗口外删标记并记录，
///   窗口内先保留（避免还没到点的旧 timer 把好版本回滚）；
/// - pending 的目标仍比当前新 → 二进制还是旧的（替换没成功），清掉等待重试；
/// - pending 的目标不新于当前 → 当前就是新版本，保留 pending 等 Ack。
pub fn startup_check(
    state_dir: &Path,
    current_version: &str,
    current_exe: Option<&Path>,
    watchdog_window_secs: u64,
) -> Result<()> {
    if !state_dir.exists() {
        return Ok(());
    }
    let ok = ok_marker(state_dir);
    let pending = pending_marker(state_dir);
    if ok.exists() {
        // ok 已确认上次升级成功：匹配当前版本的遗留 pending 必须一并清掉，
        // 否则下次 `run()` 会一直把它当成「上一次升级未完成」而拒绝新升级。
        if pending.exists() {
            let target = std::fs::read_to_string(&pending).unwrap_or_default();
            let target = target.trim();
            if !target.is_empty() && same_version(target, current_version) {
                match std::fs::remove_file(&pending) {
                    Ok(()) => tracing::info!(
                        target,
                        current = current_version,
                        "检测到 upgrade-ok：清理同版本的遗留 pending 标记 / upgrade-ok present; removed the matching stale pending marker"
                    ),
                    Err(error) => tracing::warn!(
                        target,
                        %error,
                        "清理同版本的遗留 pending 标记失败（继续启动）/ failed to remove the matching stale pending marker; continuing"
                    ),
                }
            }
        }
        // 这是上一次升级已成功确认的标记；即使之前同一版本失败过（冷却后重试
        // 成功），失败记录也结束了。
        if let Err(error) = clear_failed_target(state_dir) {
            tracing::warn!(%error, "清除升级失败标记失败（继续启动）/ failed to clear the upgrade failure marker");
        }
        // 升级确认后如果很快又重启，旧的看门狗 timer 可能还没到点。
        // 这时删掉 ok 会让它把好版本回滚，所以窗口内只记录、不删除。
        if let Some(age) = marker_age_secs(&ok) {
            if age < watchdog_window_secs {
                tracing::info!(
                    version = current_version,
                    remaining = watchdog_window_secs - age,
                    "检测到 upgrade-ok：上次 Agent 升级已成功；保留到看门狗窗口结束"
                );
                return Ok(());
            }
        }
        std::fs::remove_file(&ok)
            .with_context(|| format!("删除 upgrade-ok 失败: {}", ok.display()))?;
        let _ = std::fs::remove_file(&pending);
        if let Some(exe) = current_exe {
            let _ = std::fs::remove_file(rollback_helper(exe));
        }
        tracing::info!(
            version = current_version,
            "检测到 upgrade-ok：上次 Agent 升级已成功"
        );
        return Ok(());
    }
    if !pending.exists() {
        return Ok(());
    }
    let target = std::fs::read_to_string(&pending).unwrap_or_default();
    let target = target.trim();
    if target.is_empty() || is_newer(target, current_version) {
        std::fs::remove_file(&pending)
            .with_context(|| format!("删除遗留的升级标记失败: {}", pending.display()))?;
        // 有 pending 但当前版本仍是旧版本：说明替换后没来得及确认（看门狗已
        // 回滚 / 新二进制没起来）。记下这个失败目标，重启后的 UpgradeControl
        // 读取它，在主控目标未变时不再自动下载同一个坏版本。
        if !target.is_empty() {
            if let Err(error) = write_failed_target(state_dir, target) {
                tracing::warn!(
                    target,
                    %error,
                    "写入升级失败标记失败（继续启动）/ failed to record the upgrade failure marker"
                );
            }
        }
        tracing::warn!(
            target,
            current = current_version,
            "发现未完成的升级标记，但当前仍是旧版本；已记录失败目标并清理，等待主控变更目标或清除目标"
        );
    } else {
        tracing::info!(
            target,
            current = current_version,
            "检测到升级中标记：等待主控 Ack 后确认升级"
        );
    }
    Ok(())
}

/// 新版本连上主控并收到 Ack 后调用：写入 `upgrade-ok`。
///
/// 只有存在 pending 时才写，避免正常启动也留下标记。**必须**校验 pending 里
/// 记录的目标版本与当前运行版本一致：旧版本进程收到 Ack 绝不能替新目标写
/// `upgrade-ok`（否则看门狗会保留一个从未真正启动成功的新版本）。返回 true
/// 表示本次确实确认了一次升级。
pub fn confirm_upgrade(
    state_dir: &Path,
    watchdog_unit: Option<&str>,
    current_version: &str,
) -> Result<bool> {
    let pending = pending_marker(state_dir);
    if !pending.exists() {
        return Ok(false);
    }
    let target = std::fs::read_to_string(&pending).unwrap_or_default();
    let target = target.trim();
    if target.is_empty() || !same_version(target, current_version) {
        tracing::warn!(
            target,
            current = current_version,
            "pending 升级目标与当前运行版本不一致，拒绝写 upgrade-ok / pending upgrade target does not match the running version; refusing to write upgrade-ok"
        );
        return Ok(false);
    }
    write_ok_marker(state_dir)?;
    if let Err(error) = std::fs::remove_file(&pending) {
        tracing::warn!(
            path = %pending.display(),
            %error,
            "删除 pending 标记失败（upgrade-ok 已写入，继续）/ failed to remove the pending marker after writing upgrade-ok; continuing"
        );
    }
    if let Err(error) = clear_failed_target(state_dir) {
        tracing::warn!(%error, "确认升级成功后清除失败标记失败 / failed to clear the upgrade failure marker after confirmation");
    }
    if let Some(unit) = watchdog_unit {
        stop_watchdog(unit);
    }
    tracing::info!("主控已 Ack：写入 upgrade-ok，升级确认成功");
    Ok(true)
}

/// 升级确认前实际等待的稳定窗口（秒）。
///
/// `configured = 0` 使用默认值；启用回滚看门狗时窗口必须留出
/// [`UPGRADE_CONFIRM_WATCHDOG_MARGIN_SECS`] 的余量，否则新版本还没来得及写
/// `upgrade-ok` 就会被看门狗回滚。没有看门狗时按配置/默认值等待。
pub fn effective_confirm_stable_secs(
    configured: u64,
    watchdog_secs: u64,
    watchdog_enabled: bool,
) -> u64 {
    let configured = if configured == 0 {
        DEFAULT_UPGRADE_CONFIRM_STABLE_SECS
    } else {
        configured
    };
    if watchdog_enabled && watchdog_secs > 0 {
        let max = watchdog_secs
            .saturating_sub(UPGRADE_CONFIRM_WATCHDOG_MARGIN_SECS)
            .max(1);
        configured.min(max)
    } else {
        configured
    }
}

/// 待确认升级的目标版本是否就是当前进程版本。
///
/// 只有新版本进程才应该为这次升级启动稳定窗口；旧版本进程收到 Ack 时
/// pending 里记录的是更新目标，绝不能靠它确认并停掉看门狗。
pub fn pending_target_matches_current(state_dir: &Path, current_version: &str) -> bool {
    let target = std::fs::read_to_string(pending_marker(state_dir)).unwrap_or_default();
    let target = target.trim();
    !target.is_empty() && same_version(target, current_version)
}

/// 原子写入 `upgrade-ok`：同目录临时文件 `fsync` 后 rename，避免掉电 / 崩溃
/// 留下半写标记让看门狗误判。
fn write_ok_marker(state_dir: &Path) -> Result<()> {
    let ok = ok_marker(state_dir);
    let tmp = with_suffix(&ok, ".tmp");
    pierwave_common::fs_security::write_private_file(&tmp, b"ok\n")
        .with_context(|| format!("写入 upgrade-ok 临时文件失败: {}", tmp.display()))?;
    if let Err(error) = std::fs::rename(&tmp, &ok) {
        let _ = std::fs::remove_file(&tmp);
        return Err(anyhow!("替换 upgrade-ok 失败（{}）: {error}", ok.display()));
    }
    if let Err(error) = pierwave_common::fs_security::sync_dir(state_dir) {
        tracing::warn!(
            path = %state_dir.display(),
            %error,
            "fsync 状态目录失败（upgrade-ok 已替换）/ failed to fsync the state directory after replacing upgrade-ok"
        );
    }
    Ok(())
}

/// 确认成功后主动停掉还没到点的 timer：既避免它白跑一趟，
/// 也避免「确认后很快重启，启动自检删了 ok，旧 timer 又回滚好版本」的竞态。
fn stop_watchdog(unit: &str) {
    if !systemd_is_available() {
        return;
    }
    let command = format!("systemctl --no-block stop {unit}.timer {unit}.service");
    let out = crate::run_program_bounded(&command, None, WATCHDOG_CONTROL_TIMEOUT);
    match out {
        Ok(out) if out.status.success() => {
            tracing::info!(%unit, "rollback watchdog cancelled after confirmation")
        }
        Ok(out) => tracing::warn!(
            %unit,
            detail = %crate::command_output(&out),
            "停止回滚 timer 失败（ok 标记仍会阻止回滚）"
        ),
        Err(e) => tracing::warn!(%unit, error = %e, "停止回滚 timer 失败（ok 标记仍会阻止回滚）"),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollbackOutcome {
    /// 有 ok 标记：升级已确认，什么都不用做。
    Confirmed,
    /// 没有 ok 标记，但有备份：已还原并重启。
    RolledBack,
    /// 没有 ok 标记，也没有备份：替换大概率还没发生，保持现状。
    NoBackup,
}

/// `pierwave-agent --rollback-check <ok-marker> <backup-path>` 的入口。
pub fn rollback_check(ok_marker: &Path, backup: &Path) -> Result<RollbackOutcome> {
    rollback_check_with(ok_marker, backup, DEFAULT_RESTART_COMMAND)
}

pub fn rollback_check_with(
    ok_marker: &Path,
    backup: &Path,
    restart_command: &str,
) -> Result<RollbackOutcome> {
    if !should_rollback(ok_marker.exists()) {
        tracing::info!("看门狗：检测到 upgrade-ok，升级已确认，无需回滚");
        remove_self_helper();
        return Ok(RollbackOutcome::Confirmed);
    }
    if !backup.exists() {
        tracing::warn!(
            backup = %backup.display(),
            "看门狗：没有备份可回滚（升级可能尚未替换二进制）"
        );
        return Ok(RollbackOutcome::NoBackup);
    }
    let live = live_from_backup(backup)?;
    std::fs::rename(backup, &live).with_context(|| {
        format!(
            "看门狗还原失败（{} -> {}）",
            backup.display(),
            live.display()
        )
    })?;
    make_executable(&live)?;
    if let Some(dir) = ok_marker.parent() {
        let pending = dir.join(PENDING_MARKER_FILE);
        let target = std::fs::read_to_string(&pending).unwrap_or_default();
        let target = target.trim();
        let _ = std::fs::remove_file(&pending);
        // 这是看门狗真正执行回滚的路径：趁还活着先把失败目标写盘，
        // 这样即使下面的重启命令失败，下一次启动也不会重装同一版本。
        if !target.is_empty() {
            if let Err(error) = write_failed_target(dir, target) {
                tracing::warn!(
                    target,
                    %error,
                    "看门狗回滚后写入升级失败标记失败 / failed to record the upgrade failure marker after rollback"
                );
            }
        }
    }
    tracing::warn!(
        binary = %live.display(),
        "看门狗：升级超时未确认，已还原上一版二进制"
    );
    run_restart(restart_command)
        .with_context(|| format!("看门狗还原后重启失败: {restart_command}"))?;
    tracing::warn!("看门狗：已重启上一版 Agent");
    remove_self_helper();
    Ok(RollbackOutcome::RolledBack)
}

/// 只有当前进程自己就是 `*.rollback-helper` 时才自删，避免误删线上二进制。
fn remove_self_helper() {
    if let Ok(exe) = std::env::current_exe() {
        if exe
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.ends_with(HELPER_SUFFIX))
        {
            let _ = std::fs::remove_file(&exe);
        }
    }
}

fn live_from_backup(backup: &Path) -> Result<PathBuf> {
    let name = backup
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("备份路径没有文件名: {}", backup.display()))?;
    let live = name
        .strip_suffix(BACKUP_SUFFIX)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow!(
                "备份文件名必须以 {BACKUP_SUFFIX} 结尾: {}",
                backup.display()
            )
        })?;
    Ok(backup.with_file_name(live))
}

/// 把 `.bak` 换回线上路径并清掉 pending；不负责重启。
fn rollback_installed(live: &Path, backup: &Path, state_dir: &Path) -> Result<()> {
    if !backup.exists() {
        bail!("备份 {} 不存在，无法还原", backup.display());
    }
    std::fs::rename(backup, live).with_context(|| {
        format!(
            "还原 Agent 失败: {} -> {}",
            backup.display(),
            live.display()
        )
    })?;
    make_executable(live)?;
    let _ = std::fs::remove_file(pending_marker(state_dir));
    Ok(())
}

fn run_restart(command: &str) -> Result<()> {
    run_restart_with_timeout(command, ROLLBACK_RESTART_TIMEOUT)
}

/// 回滚 helper 的 restart；超时可注入以便单测验证「卡死的 restart 不会
/// 把回滚 / 启动自检永久挂住」。
fn run_restart_with_timeout(command: &str, timeout: Duration) -> Result<()> {
    if command.trim().is_empty() {
        bail!("升级重启命令为空");
    }
    let out = crate::run_program_bounded(command, None, timeout)?;
    if out.status.success() {
        return Ok(());
    }
    let detail = crate::command_output(&out);
    if detail.is_empty() {
        bail!("`{command}` 执行失败（{}）", out.status);
    }
    bail!("`{command}` 执行失败（{}）：{detail}", out.status)
}

/// 升级 worker 的 restart：只受 `restart_timeout` 约束。
///
/// 此函数只会在替换已提交后调用，所以不能再用共享 stop 杀它（自升级的
/// SIGTERM 不能取消已提交的替换）。与看门狗回滚路径的 [`run_restart`] 一样
/// 用 bounded 版本，但保留 timeout 留给测试 / 运维作为硬上限。
fn run_restart_controlled(ctx: &UpgradeContext) -> Result<()> {
    let command = &ctx.restart_command;
    if command.trim().is_empty() {
        bail!("升级重启命令为空");
    }
    let out = crate::run_program_bounded(command, None, ctx.restart_timeout)?;
    if out.status.success() {
        return Ok(());
    }
    let detail = crate::command_output(&out);
    if detail.is_empty() {
        bail!("`{command}` 执行失败（{}）", out.status);
    }
    bail!("`{command}` 执行失败（{}）：{detail}", out.status)
}

fn cleanup_staging(new_path: &Path, pending: &Path, helper: &Path) {
    let _ = std::fs::remove_file(new_path);
    let _ = std::fs::remove_file(pending);
    let _ = std::fs::remove_file(helper);
}

fn make_executable(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(path)
            .with_context(|| format!("读取文件权限失败: {}", path.display()))?
            .permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(path, perms)
            .with_context(|| format!("设置可执行权限失败: {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn ok_marker(state_dir: &Path) -> PathBuf {
    state_dir.join(OK_MARKER_FILE)
}

fn pending_marker(state_dir: &Path) -> PathBuf {
    state_dir.join(PENDING_MARKER_FILE)
}

/// 看门狗窗口：从注册 timer 到 ok 标记写入之间的保守时长。
///
/// 窗口内不能清掉 ok 标记，否则还没到点的旧 timer 会误判升级失败并回滚。
fn watchdog_window_secs(ctx: &UpgradeContext) -> u64 {
    ctx.watchdog.as_ref().map_or(0, |wd| wd.delay_secs)
}

/// 撤销/停服的停止标志是否已置位。`None` = 没有外部停止控制。
fn stop_requested(ctx: &UpgradeContext) -> bool {
    ctx.stop
        .as_ref()
        .is_some_and(|stop| stop.load(Ordering::SeqCst))
}

/// 标记「二进制替换已提交」。之后 stop 只是停服 / 重启信号，不再回滚。
fn mark_committed(ctx: &UpgradeContext) {
    if let Some(committed) = &ctx.committed {
        committed.store(true, Ordering::SeqCst);
    }
}

fn marker_age_secs(marker: &Path) -> Option<u64> {
    std::fs::metadata(marker)
        .ok()?
        .modified()
        .ok()?
        .elapsed()
        .ok()
        .map(|age| age.as_secs())
}

/// helper 与线上二进制同目录：那里一定允许执行，不会踩到 `/var` noexec 的坑。
fn rollback_helper(live: &Path) -> PathBuf {
    with_suffix(live, HELPER_SUFFIX)
}

/// 在完整文件名后追加后缀（`pierwave-agent` → `pierwave-agent.new`）。
fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::HashMap;
    use std::sync::Mutex;

    use anyhow::anyhow;
    use base64::Engine;
    use ed25519_dalek::SigningKey;
    use sha2::{Digest, Sha256};

    /// 每个用例独立临时目录，Drop 时清理；不引入 tempfile 依赖。
    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let dir = std::env::temp_dir()
                .join(format!("pierwave-upgrade-test-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn read(path: &Path) -> Vec<u8> {
        std::fs::read(path).unwrap()
    }

    #[cfg(unix)]
    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode()
    }

    fn keypair() -> (String, String) {
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        (
            base64::engine::general_purpose::STANDARD.encode(signing.to_bytes()),
            base64::engine::general_purpose::STANDARD.encode(signing.verifying_key().to_bytes()),
        )
    }

    fn signed_manifest(secret: &str, asset: &str, bytes: &[u8]) -> (String, String) {
        let hash = hex::encode(Sha256::digest(bytes));
        let manifest = format!("{hash}  {asset}\n");
        let sig = pierwave_common::release::sign_manifest(secret, &manifest).unwrap();
        (manifest, sig)
    }

    struct FakeDownloader {
        responses: HashMap<String, Vec<u8>>,
        calls: Mutex<Vec<String>>,
        stop_on_download: Option<Arc<AtomicBool>>,
    }

    impl FakeDownloader {
        fn new() -> Self {
            Self {
                responses: HashMap::new(),
                calls: Mutex::new(Vec::new()),
                stop_on_download: None,
            }
        }

        fn with(mut self, url: &str, body: impl Into<Vec<u8>>) -> Self {
            self.responses.insert(url.to_string(), body.into());
            self
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }

        /// 模拟下载期间收到撤销/停服：只要开始下载就把共享停止标志置位。
        fn stop_after_starting(mut self, stop: Arc<AtomicBool>) -> Self {
            self.stop_on_download = Some(stop);
            self
        }
    }

    impl Downloader for FakeDownloader {
        fn download<'a>(&'a self, url: &'a str) -> DownloadFuture<'a> {
            self.calls.lock().unwrap().push(url.to_string());
            if let Some(stop) = &self.stop_on_download {
                stop.store(true, Ordering::SeqCst);
            }
            let body = self.responses.get(url).cloned();
            Box::pin(
                async move { body.ok_or_else(|| anyhow!("fake downloader: unexpected url {url}")) },
            )
        }
    }

    const ASSET: &str = "pierwave-agent-x86_64-unknown-linux-musl";

    fn plan(version: &str) -> AgentUpgradePlan {
        AgentUpgradePlan {
            version: version.into(),
            asset_url: format!("https://panel.example/api/agent/release/{version}/{ASSET}"),
            sums_url: format!(
                "https://panel.example/api/agent/release/{version}/SHA256SUMS-x86_64"
            ),
            sig_url: format!(
                "https://panel.example/api/agent/release/{version}/SHA256SUMS-x86_64.sig"
            ),
        }
    }

    fn context(live: &Path, state: &Path, current: &str, public: &str) -> UpgradeContext {
        UpgradeContext {
            current_version: current.into(),
            current_exe: live.to_path_buf(),
            state_dir: state.to_path_buf(),
            restart_command: "true".into(),
            restart_timeout: Duration::from_secs(5),
            public_key: public.into(),
            watchdog: None,
            stop: None,
            committed: None,
        }
    }

    fn live_binary(dir: &TempDir) -> PathBuf {
        let live = dir.path().join("pierwave-agent");
        std::fs::write(&live, b"old-agent").unwrap();
        make_executable(&live).unwrap();
        live
    }

    /// 伪装成一个可执行的 agent：`--version` 打印给定版本，其余参数直接退出 0。
    fn versioned_asset(version: &str) -> Vec<u8> {
        format!(
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  echo {version}\n  exit 0\nfi\nexit 0\n"
        )
        .into_bytes()
    }

    #[tokio::test]
    async fn same_or_older_version_is_noop() {
        let dir = TempDir::new();
        let live = live_binary(&dir);
        let (_secret, public) = keypair();

        for target in ["0.5.1", "0.5.0", "v0.5.1"] {
            let downloader = FakeDownloader::new();
            let ctx = context(&live, &dir.path().join("state"), "0.5.1", &public);
            let outcome = run(&plan(target), &ctx, &downloader).await.unwrap();
            assert_eq!(outcome, UpgradeOutcome::Noop, "target={target}");
            assert!(
                downloader.calls().is_empty(),
                "Noop 不应发起任何下载: {:?}",
                downloader.calls()
            );
        }
        assert_eq!(read(&live), b"old-agent");
    }

    #[test]
    fn upgrade_plan_requires_https_and_target_version_urls() {
        assert!(validate_upgrade_plan(&plan("0.6.0")).is_ok());

        let mut http = plan("0.6.0");
        http.asset_url = http.asset_url.replacen("https://", "http://", 1);
        let error = validate_upgrade_plan(&http).unwrap_err();
        assert!(error.to_string().contains("https"), "{error}");

        let mut other_scheme = plan("0.6.0");
        other_scheme.sums_url = other_scheme.sums_url.replacen("https://", "ftp://", 1);
        assert!(validate_upgrade_plan(&other_scheme).is_err());

        // 清单/签名来自旧版本目录：目标版本与 URL 不一致，必须拒绝。
        let mut old_manifest = plan("0.6.0");
        old_manifest.sums_url = old_manifest.sums_url.replace("/0.6.0/", "/0.5.0/");
        old_manifest.sig_url = old_manifest.sig_url.replace("/0.6.0/", "/0.5.0/");
        let error = validate_upgrade_plan(&old_manifest).unwrap_err();
        assert!(error.to_string().contains("版本"), "{error}");

        // 产物指向另一个版本（与清单混用）同样拒绝。
        let mut mixed_version = plan("0.6.0");
        mixed_version.asset_url = mixed_version.asset_url.replace("/0.6.0/", "/0.5.0/");
        assert!(validate_upgrade_plan(&mixed_version).is_err());

        // 签名必须与清单同名 + .sig。
        let mut bad_sig = plan("0.6.0");
        bad_sig.sig_url = bad_sig.sig_url.replacen(".sig", ".not-sig", 1);
        assert!(validate_upgrade_plan(&bad_sig).is_err());

        // 清单文件名与版本目录必须配套。
        let mut bad_manifest_name = plan("0.6.0");
        bad_manifest_name.sums_url = bad_manifest_name
            .sums_url
            .replace("SHA256SUMS", "OTHERSUMS");
        bad_manifest_name.sig_url = format!("{}.sig", bad_manifest_name.sums_url);
        assert!(validate_upgrade_plan(&bad_manifest_name).is_err());
    }

    #[tokio::test]
    async fn http_upgrade_plan_is_rejected_before_any_download() {
        let dir = TempDir::new();
        let live = live_binary(&dir);
        let state = dir.path().join("state");
        let (_secret, public) = keypair();
        let mut target = plan("0.6.0");
        target.asset_url = target.asset_url.replacen("https://", "http://", 1);
        let downloader = FakeDownloader::new();
        let ctx = context(&live, &state, "0.5.0", &public);

        let error = run(&target, &ctx, &downloader).await.unwrap_err();
        assert!(error.to_string().contains("https"), "{error}");
        assert!(
            downloader.calls().is_empty(),
            "http 升级地址必须在任何下载之前拒绝：{:?}",
            downloader.calls()
        );
        assert_eq!(read(&live), b"old-agent");
        assert!(!state.join(PENDING_MARKER_FILE).exists());
    }

    #[tokio::test]
    async fn manifest_from_another_version_is_rejected_before_download() {
        let dir = TempDir::new();
        let live = live_binary(&dir);
        let state = dir.path().join("state");
        let (secret, public) = keypair();
        // 旧版本的合法签名清单（内容本身没有版本字段）。
        let (manifest, sig) = signed_manifest(&secret, ASSET, b"old-agent");
        let old = plan("0.5.0");
        let mut target = plan("0.6.0");
        target.sums_url = old.sums_url.clone();
        target.sig_url = old.sig_url.clone();
        let downloader = FakeDownloader::new()
            .with(&target.sums_url, manifest)
            .with(&target.sig_url, sig);
        let ctx = context(&live, &state, "0.5.0", &public);

        let error = run(&target, &ctx, &downloader).await.unwrap_err();
        assert!(error.to_string().contains("版本"), "{error}");
        assert!(
            downloader.calls().is_empty(),
            "旧版本清单必须在下载清单之前按版本不一致拒绝：{:?}",
            downloader.calls()
        );
        assert_eq!(read(&live), b"old-agent");
    }

    #[tokio::test]
    async fn signature_failure_leaves_live_binary_untouched() {
        let dir = TempDir::new();
        let live = live_binary(&dir);
        let state = dir.path().join("state");
        let (secret, public) = keypair();
        let asset = b"new-agent";
        let (manifest, _sig) = signed_manifest(&secret, ASSET, asset);
        let target = plan("0.6.0");

        // 故意只给 sums 和坏签名：验签失败时不应该再去下载产物。
        let downloader = FakeDownloader::new()
            .with(&target.sums_url, manifest)
            .with(&target.sig_url, "AAAA");
        let ctx = context(&live, &state, "0.5.0", &public);
        let err = run(&target, &ctx, &downloader).await.unwrap_err();

        assert!(format!("{err:#}").contains("验签"), "{err:#}");
        assert_eq!(read(&live), b"old-agent", "验签失败绝不能碰线上二进制");
        assert!(!with_suffix(&live, NEW_SUFFIX).exists(), "不能留下 .new");
        assert!(!with_suffix(&live, BACKUP_SUFFIX).exists(), "不能留下 .bak");
        assert!(
            !state.join(PENDING_MARKER_FILE).exists(),
            "不能留下升级中标记"
        );
        assert_eq!(downloader.calls().len(), 2, "签名失败后不应下载产物");
    }

    #[tokio::test]
    async fn checksum_mismatch_leaves_live_binary_untouched() {
        let dir = TempDir::new();
        let live = live_binary(&dir);
        let state = dir.path().join("state");
        let (secret, public) = keypair();
        let (manifest, sig) = signed_manifest(&secret, ASSET, b"different-content");
        let target = plan("0.6.0");

        let downloader = FakeDownloader::new()
            .with(&target.sums_url, manifest)
            .with(&target.sig_url, sig)
            .with(&target.asset_url, b"new-agent");
        let ctx = context(&live, &state, "0.5.0", &public);
        let err = run(&target, &ctx, &downloader).await.unwrap_err();

        assert!(format!("{err:#}").contains("sha256"), "{err:#}");
        assert_eq!(read(&live), b"old-agent", "sha256 不符绝不能落盘");
        assert!(!with_suffix(&live, NEW_SUFFIX).exists());
        assert!(!with_suffix(&live, BACKUP_SUFFIX).exists());
        assert!(!state.join(PENDING_MARKER_FILE).exists());
    }

    /// 校验通过后、落盘前收到撤销/停服的 stop：必须停在检查点，不写 pending，
    /// 不碰线上二进制与备份。覆盖「stop 只响应下载 await」的同步窗口。
    #[tokio::test]
    async fn stop_during_download_is_checked_before_disk_write() {
        let dir = TempDir::new();
        let live = live_binary(&dir);
        let state = dir.path().join("state");
        let (secret, public) = keypair();
        let asset = b"new-agent";
        let (manifest, sig) = signed_manifest(&secret, ASSET, asset);
        let target = plan("0.6.0");
        let stop = Arc::new(AtomicBool::new(false));
        let downloader = FakeDownloader::new()
            .with(&target.sums_url, manifest)
            .with(&target.sig_url, sig)
            .with(&target.asset_url, asset)
            .stop_after_starting(stop.clone());
        let mut ctx = context(&live, &state, "0.5.0", &public);
        ctx.stop = Some(stop);

        let err = run(&target, &ctx, &downloader).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("停止"),
            "应返回明确的停止原因：{err:#}"
        );
        assert_eq!(read(&live), b"old-agent", "stop 后不能落盘替换二进制");
        assert!(
            !with_suffix(&live, NEW_SUFFIX).exists(),
            "不能留下升级暂存 .new"
        );
        assert!(
            !with_suffix(&live, BACKUP_SUFFIX).exists(),
            "落盘前停止不应创建备份"
        );
        assert!(
            !state.join(PENDING_MARKER_FILE).exists(),
            "落盘前停止不能写升级中标记"
        );
    }

    /// 升级 worker 的 restart 命令受超时约束：卡住的 `systemctl restart`
    /// 会被杀掉并返回超时错误，不能无限阻塞 worker。
    #[cfg(unix)]
    #[tokio::test]
    async fn restart_command_times_out_and_is_killed() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new();
        let script = dir.path().join("hang-restart.sh");
        std::fs::write(&script, "#!/bin/sh\nexec sleep 30\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut ctx = context(
            &dir.path().join("agent"),
            &dir.path().join("state"),
            "0.5.0",
            "public-key",
        );
        ctx.restart_command = script.display().to_string();
        ctx.restart_timeout = Duration::from_millis(300);

        let started = Instant::now();
        let err = run_restart_controlled(&ctx).unwrap_err();
        assert!(err.to_string().contains("超时"), "{err}");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "restart 超时后必须尽快返回，实际 {:?}",
            started.elapsed()
        );
    }

    /// 第 4 轮 P2：回滚 helper 的同步 `run_restart` 也必须有硬超时，
    /// 不能因为 restart 命令挂住而让 `--rollback-check` / 启动自检永久等待。
    #[cfg(unix)]
    #[test]
    fn rollback_restart_helper_times_out_and_is_killed() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new();
        let script = dir.path().join("hang-rollback-restart.sh");
        std::fs::write(&script, "#!/bin/sh\nsleep 30\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let started = Instant::now();
        let error =
            run_restart_with_timeout(&script.display().to_string(), Duration::from_millis(150))
                .unwrap_err();
        assert!(error.to_string().contains("超时"), "{error}");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "回滚 restart 超时后必须尽快返回，实际 {:?}",
            started.elapsed()
        );
    }

    /// 重启命令执行中收到 stop（等价于自升级 `systemctl restart` 向当前进程
    /// 发出的 SIGTERM）：替换已经提交，不能杀掉重启命令、不能清 pending /
    /// 删除备份，更不能把旧二进制换回来（否则重启后又是旧版本、可能循环升级）。
    #[cfg(unix)]
    #[tokio::test]
    async fn stop_during_committed_restart_is_ignored_and_keeps_new_binary() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new();
        let live = live_binary(&dir);
        let state = dir.path().join("state");
        let (secret, public) = keypair();
        let asset = versioned_asset("0.6.0");
        let (manifest, sig) = signed_manifest(&secret, ASSET, &asset);
        let target = plan("0.6.0");
        let downloader = FakeDownloader::new()
            .with(&target.sums_url, manifest)
            .with(&target.sig_url, sig)
            .with(&target.asset_url, asset.clone());

        let marker = dir.path().join("restart-started");
        let script = dir.path().join("restart.sh");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\necho started > {}\nsleep 0.4\nexit 0\n",
                marker.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let committed = Arc::new(AtomicBool::new(false));
        let mut ctx = context(&live, &state, "0.5.0", &public);
        ctx.stop = Some(stop.clone());
        ctx.committed = Some(committed.clone());
        ctx.restart_command = script.display().to_string();
        ctx.restart_timeout = Duration::from_secs(5);

        let marker_seen = Arc::new(Mutex::new(None::<Instant>));
        let stopper = {
            let stop = Arc::clone(&stop);
            let committed = Arc::clone(&committed);
            let marker = marker.clone();
            let marker_seen = Arc::clone(&marker_seen);
            std::thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(15);
                while !marker.exists() {
                    assert!(Instant::now() < deadline, "restart 命令从未启动");
                    std::thread::sleep(Duration::from_millis(10));
                }
                *marker_seen.lock().unwrap() = Some(Instant::now());
                assert!(
                    committed.load(Ordering::SeqCst),
                    "重启命令启动前必须先标记替换已提交"
                );
                stop.store(true, Ordering::SeqCst);
            })
        };

        let started = Instant::now();
        let outcome = run(&target, &ctx, &downloader).await.unwrap();
        stopper.join().unwrap();

        assert_eq!(
            outcome,
            UpgradeOutcome::Upgraded {
                version: "0.6.0".into()
            },
            "已提交的升级不能因为 stop 变成取消"
        );
        let marker_time = marker_seen.lock().unwrap().expect("restart 命令已启动");
        assert!(
            marker_time.elapsed() >= Duration::from_millis(300),
            "stop 不能杀掉已提交替换后的 restart 命令，实际 {:?}（总耗时 {:?}）",
            marker_time.elapsed(),
            started.elapsed()
        );
        assert_eq!(read(&live), asset, "已提交的替换不能被 stop 回滚成旧二进制");
        assert_eq!(
            read(&with_suffix(&live, BACKUP_SUFFIX)),
            b"old-agent",
            "备份必须留给看门狗 / 新进程确认使用"
        );
        assert!(
            state.join(PENDING_MARKER_FILE).exists(),
            "pending 必须保留给新进程启动 / Ack 确认"
        );
        assert!(committed.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn empty_asset_is_rejected() {
        let dir = TempDir::new();
        let live = live_binary(&dir);
        let state = dir.path().join("state");
        let (secret, public) = keypair();
        let (manifest, sig) = signed_manifest(&secret, ASSET, b"");
        let target = plan("0.6.0");
        let downloader = FakeDownloader::new()
            .with(&target.sums_url, manifest)
            .with(&target.sig_url, sig)
            .with(&target.asset_url, Vec::new());
        let ctx = context(&live, &state, "0.5.0", &public);

        let err = run(&target, &ctx, &downloader).await.unwrap_err();

        assert!(err.to_string().contains("为空"), "{err}");
        assert_eq!(read(&live), b"old-agent");
        assert!(!with_suffix(&live, NEW_SUFFIX).exists());
    }

    /// 发布 workflow 用 `sha256sum ./*` 生成清单，条目带 `./` 前缀；必须能按产物名
    /// 查到并完成整条升级（0.21.0 及更早发布因 common-v0.2.1 不归一化 `./` 而失败）。
    #[tokio::test]
    async fn successful_upgrade_accepts_dot_prefixed_release_manifest() {
        let dir = TempDir::new();
        let live = live_binary(&dir);
        let state = dir.path().join("state");
        let (secret, public) = keypair();
        let asset = versioned_asset("0.6.0");
        let (manifest, sig) = signed_manifest(&secret, &format!("./{ASSET}"), &asset);
        assert!(
            manifest.contains("./pierwave-agent-"),
            "清单应保留发布流程的 ./ 前缀：{manifest}"
        );
        let target = plan("0.6.0");

        let downloader = FakeDownloader::new()
            .with(&target.sums_url, manifest)
            .with(&target.sig_url, sig)
            .with(&target.asset_url, asset.clone());
        let ctx = context(&live, &state, "0.5.0", &public);
        let outcome = run(&target, &ctx, &downloader).await.unwrap();

        assert_eq!(
            outcome,
            UpgradeOutcome::Upgraded {
                version: "0.6.0".into()
            }
        );
        assert_eq!(read(&live), asset, "线上二进制应换成新版本");
    }

    #[tokio::test]
    async fn successful_upgrade_replaces_binary_and_keeps_backup() {
        let dir = TempDir::new();
        let live = live_binary(&dir);
        let state = dir.path().join("state");
        let (secret, public) = keypair();
        let asset = versioned_asset("0.6.0");
        let (manifest, sig) = signed_manifest(&secret, ASSET, &asset);
        let target = plan("0.6.0");

        let downloader = FakeDownloader::new()
            .with(&target.sums_url, manifest)
            .with(&target.sig_url, sig)
            .with(&target.asset_url, asset.clone());
        let ctx = context(&live, &state, "0.5.0", &public);
        let outcome = run(&target, &ctx, &downloader).await.unwrap();

        assert_eq!(
            outcome,
            UpgradeOutcome::Upgraded {
                version: "0.6.0".into()
            }
        );
        assert_eq!(read(&live), asset, "线上二进制应换成新版本");
        assert_eq!(
            read(&with_suffix(&live, BACKUP_SUFFIX)),
            b"old-agent",
            ".bak 必须保留旧版本"
        );
        assert!(!with_suffix(&live, NEW_SUFFIX).exists());
        #[cfg(unix)]
        assert_eq!(mode(&live) & 0o777, 0o755);
        assert_eq!(
            std::fs::read_to_string(state.join(PENDING_MARKER_FILE)).unwrap(),
            "0.6.0"
        );
        assert!(!state.join(OK_MARKER_FILE).exists(), "Ack 之前不能写 ok");
    }

    /// 清单 / URL 都指向 0.6.0，但二进制自报 0.5.9：必须在 rename 前拒绝，
    /// 线上文件不动、staging 与 pending 清干净、不写持久失败冷却。
    #[cfg(unix)]
    #[tokio::test]
    async fn staged_binary_with_wrong_version_is_rejected_without_replacing_live() {
        let dir = TempDir::new();
        let live = live_binary(&dir);
        let state = dir.path().join("state");
        let (secret, public) = keypair();
        let asset = versioned_asset("0.5.9");
        let (manifest, sig) = signed_manifest(&secret, ASSET, &asset);
        let target = plan("0.6.0");
        let downloader = FakeDownloader::new()
            .with(&target.sums_url, manifest)
            .with(&target.sig_url, sig)
            .with(&target.asset_url, asset);
        let ctx = context(&live, &state, "0.5.0", &public);

        let error = run(&target, &ctx, &downloader).await.unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("版本") || message.contains("version"),
            "错误必须说明版本不匹配：{message}"
        );
        assert_eq!(read(&live), b"old-agent", "错版本二进制绝不能替换线上文件");
        assert!(
            !with_suffix(&live, NEW_SUFFIX).exists(),
            "拒绝后必须清掉暂存 .new"
        );
        assert!(
            !state.join(PENDING_MARKER_FILE).exists(),
            "拒绝后必须清掉 pending"
        );
        assert!(
            !state.join(FAILED_MARKER_FILE).exists(),
            "版本不符只走内存退避，不能写持久失败冷却"
        );
        assert!(
            !with_suffix(&live, BACKUP_SUFFIX).exists(),
            "版本校验应在备份前失败，不能留下无用的 .bak"
        );
    }

    /// 旧二进制没有 `--version`（执行失败 / 无版本输出）同样拒绝替换。
    #[cfg(unix)]
    #[tokio::test]
    async fn staged_binary_without_version_support_is_rejected() {
        let dir = TempDir::new();
        let live = live_binary(&dir);
        let state = dir.path().join("state");
        let (secret, public) = keypair();
        let asset = b"#!/bin/sh\nexit 1\n";
        let (manifest, sig) = signed_manifest(&secret, ASSET, asset);
        let target = plan("0.6.0");
        let downloader = FakeDownloader::new()
            .with(&target.sums_url, manifest)
            .with(&target.sig_url, sig)
            .with(&target.asset_url, asset.to_vec());
        let ctx = context(&live, &state, "0.5.0", &public);

        let error = run(&target, &ctx, &downloader).await.unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("--version"), "{message}");
        assert_eq!(read(&live), b"old-agent");
        assert!(!with_suffix(&live, NEW_SUFFIX).exists());
        assert!(!state.join(PENDING_MARKER_FILE).exists());
        assert!(!state.join(FAILED_MARKER_FILE).exists());

        // 退出码 0 但输出没有版本号同样拒绝。
        let empty_output = b"#!/bin/sh\nexit 0\n";
        let (manifest, sig) = signed_manifest(&secret, ASSET, empty_output);
        let downloader = FakeDownloader::new()
            .with(&target.sums_url, manifest)
            .with(&target.sig_url, sig)
            .with(&target.asset_url, empty_output.to_vec());
        let error = run(&target, &ctx, &downloader).await.unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("没有输出版本号") || message.contains("no version"),
            "空输出必须明确按无版本号拒绝：{message}"
        );
        assert_eq!(read(&live), b"old-agent");
        assert!(!with_suffix(&live, NEW_SUFFIX).exists());
        assert!(!state.join(PENDING_MARKER_FILE).exists());
        assert!(!state.join(FAILED_MARKER_FILE).exists());
    }

    #[tokio::test]
    async fn restart_command_failure_does_not_roll_back_verified_binary() {
        // systemctl restart 可能把自己所在的 cgroup 一起停掉，于是返回非 0。
        // 此时绝不能立刻回滚：升级是否成功由看门狗在 120 秒后判断。
        let dir = TempDir::new();
        let live = live_binary(&dir);
        let state = dir.path().join("state");
        let (secret, public) = keypair();
        let asset = versioned_asset("0.6.0");
        let (manifest, sig) = signed_manifest(&secret, ASSET, &asset);
        let target = plan("0.6.0");
        let downloader = FakeDownloader::new()
            .with(&target.sums_url, manifest)
            .with(&target.sig_url, sig)
            .with(&target.asset_url, asset.clone());
        let mut ctx = context(&live, &state, "0.5.0", &public);
        ctx.restart_command = "false".into();

        let outcome = run(&target, &ctx, &downloader).await.unwrap();

        assert_eq!(
            outcome,
            UpgradeOutcome::Upgraded {
                version: "0.6.0".into()
            }
        );
        assert_eq!(read(&live), asset, "已验签的新二进制不能被立即回滚");
        assert_eq!(read(&with_suffix(&live, BACKUP_SUFFIX)), b"old-agent");
        assert!(
            state.join(PENDING_MARKER_FILE).exists(),
            "pending 要留给看门狗判断"
        );
    }

    #[test]
    fn marker_lifecycle_confirms_then_cleans_up_on_start() {
        let dir = TempDir::new();
        let state = dir.path().join("state");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(state.join(PENDING_MARKER_FILE), "0.6.0").unwrap();

        // 没有 pending 时重复确认是幂等的，不写 ok。
        let empty = dir.path().join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        assert!(!confirm_upgrade(&empty, None, "0.6.0").unwrap());
        assert!(!empty.join(OK_MARKER_FILE).exists());

        assert!(confirm_upgrade(&state, None, "0.6.0").unwrap());
        assert!(state.join(OK_MARKER_FILE).exists());
        assert!(!state.join(PENDING_MARKER_FILE).exists());

        startup_check(&state, "0.6.0", None, 0).unwrap();
        assert!(!state.join(OK_MARKER_FILE).exists(), "启动自检应删除 ok");
    }

    /// 旧版本进程收到 Ack 时，pending 记录的是新目标：绝不能写 upgrade-ok，
    /// 也不能删 pending / 停看门狗；否则看门狗会把从未启动成功的新版本当成成功。
    #[test]
    fn old_version_must_not_confirm_a_newer_pending_target() {
        let dir = TempDir::new();
        let state = dir.path().join("state");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(state.join(PENDING_MARKER_FILE), "0.6.0").unwrap();

        assert!(
            !confirm_upgrade(&state, Some("pierwave-agent-rollback"), "0.5.0").unwrap(),
            "旧版本不能确认新目标"
        );
        assert!(
            !state.join(OK_MARKER_FILE).exists(),
            "旧版本确认不得写 upgrade-ok"
        );
        assert!(
            state.join(PENDING_MARKER_FILE).exists(),
            "pending 必须保留给真正的新版本确认"
        );
    }

    #[test]
    fn effective_confirm_window_uses_default_and_respects_watchdog_margin() {
        // 默认：60s 稳定窗口；0 也回落默认，不允许无意中关闭。
        assert_eq!(effective_confirm_stable_secs(0, 120, true), 60);
        assert_eq!(effective_confirm_stable_secs(60, 120, true), 60);
        assert_eq!(effective_confirm_stable_secs(90, 120, true), 90);
        // 窗口必须给看门狗留出余量，否则还没确认就会被回滚。
        assert_eq!(effective_confirm_stable_secs(120, 120, true), 110);
        assert_eq!(effective_confirm_stable_secs(200, 60, true), 50);
        assert_eq!(effective_confirm_stable_secs(200, 30, true), 20);
        // 看门狗关闭（容器/测试）时按配置等待，不再收窄。
        assert_eq!(effective_confirm_stable_secs(90, 0, false), 90);
        assert_eq!(effective_confirm_stable_secs(0, 120, false), 60);
    }

    #[test]
    fn pending_target_matching_requires_current_version_marker() {
        let dir = TempDir::new();
        let state = dir.path().join("state");
        std::fs::create_dir_all(&state).unwrap();

        // 没有 pending（普通启动）时永远不启动确认窗口。
        assert!(!pending_target_matches_current(&state, "0.6.0"));

        std::fs::write(state.join(PENDING_MARKER_FILE), "v0.6.0").unwrap();
        assert!(pending_target_matches_current(&state, "0.6.0"));
        assert!(
            !pending_target_matches_current(&state, "0.5.0"),
            "旧版本进程不能把新目标当成自己的升级确认"
        );
        assert!(!pending_target_matches_current(&state, "0.7.0"));
    }

    /// ok 与 pending 共存（旧版本启动自检提前返回留下的状态）：启动自检必须
    /// 清理匹配当前版本的 pending，否则后续升级会一直报「上一次升级未完成」。
    #[test]
    fn startup_clears_matching_pending_even_when_ok_exists() {
        let dir = TempDir::new();
        let state = dir.path().join("state");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(state.join(OK_MARKER_FILE), b"ok\n").unwrap();
        std::fs::write(state.join(PENDING_MARKER_FILE), "0.6.0").unwrap();

        // 看门狗窗口内（120s）也要清掉同版本 pending，不能永久阻塞下一次升级。
        startup_check(&state, "0.6.0", None, 120).unwrap();
        assert!(state.join(OK_MARKER_FILE).exists(), "窗口内 ok 仍要保留");
        assert!(
            !state.join(PENDING_MARKER_FILE).exists(),
            "同版本遗留 pending 必须被清理"
        );
    }

    #[test]
    fn startup_keeps_recent_ok_until_watchdog_window_ends() {
        let dir = TempDir::new();
        let state = dir.path().join("state");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(state.join(OK_MARKER_FILE), b"ok\n").unwrap();

        startup_check(&state, "0.6.0", None, 120).unwrap();
        assert!(
            state.join(OK_MARKER_FILE).exists(),
            "窗口内的 ok 不能删，否则旧 timer 会误回滚"
        );

        startup_check(&state, "0.6.0", None, 0).unwrap();
        assert!(!state.join(OK_MARKER_FILE).exists());
    }

    #[tokio::test]
    async fn refuses_new_upgrade_while_previous_watchdog_window_is_open() {
        let dir = TempDir::new();
        let live = live_binary(&dir);
        let state = dir.path().join("state");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(state.join(OK_MARKER_FILE), b"ok\n").unwrap();
        let (_secret, public) = keypair();
        let mut ctx = context(&live, &state, "0.5.0", &public);
        ctx.watchdog = Some(WatchdogConfig {
            program: "systemd-run".into(),
            unit: DEFAULT_WATCHDOG_UNIT.into(),
            delay_secs: 120,
        });
        let downloader = FakeDownloader::new();

        let err = run(&plan("0.6.0"), &ctx, &downloader).await.unwrap_err();

        assert!(err.to_string().contains("看门狗窗口"), "{err}");
        assert!(downloader.calls().is_empty());
        assert_eq!(read(&live), b"old-agent");
    }

    #[test]
    fn should_rollback_only_when_ok_marker_is_missing() {
        assert!(should_rollback(false));
        assert!(!should_rollback(true));
    }

    #[test]
    fn should_upgrade_compares_versions_numerically_and_is_idempotent() {
        assert!(should_upgrade("v0.6.0", "0.5.0"));
        assert!(
            should_upgrade("0.10.0", "0.9.9"),
            "必须按数字段比较，不是字符串比较"
        );
        assert!(!should_upgrade("0.6.0", "0.6.0"), "同版本必须 Noop");
        assert!(
            !should_upgrade("v0.6.0", "0.6.0"),
            "带 v 前缀的同一版本也必须 Noop"
        );
        assert!(!should_upgrade("0.5.9", "0.6.0"), "降级永远不是升级");
        assert!(
            !should_upgrade("0.6.0-rc1", "0.6.0"),
            "非数字后缀按 0 处理，不算更新"
        );
        assert!(should_upgrade("1.0.0", "0.99.99"));
    }

    #[test]
    fn upgrade_retry_backs_off_until_success_or_target_change() {
        let t0 = Instant::now();
        let mut retry = UpgradeRetry::new();

        assert!(retry.is_due("0.6.0", t0), "首次应立即尝试");
        let next = retry.on_failure("0.6.0", t0);
        assert_eq!(next, t0 + Duration::from_secs(FIRST_RETRY_DELAY_SECS));
        assert!(
            !retry.is_due("0.6.0", t0 + Duration::from_secs(29)),
            "同版本失败后 30 秒内不能重试"
        );
        assert!(
            retry.is_due("0.6.0", t0 + Duration::from_secs(30)),
            "到 30 秒必须允许重试"
        );

        let second = retry.on_failure("0.6.0", t0 + Duration::from_secs(30));
        assert_eq!(
            second,
            t0 + Duration::from_secs(30) + Duration::from_secs(RETRY_DELAY_SECS),
            "连续失败后改为 5 分钟重试"
        );
        assert!(!retry.is_due("0.6.0", t0 + Duration::from_secs(329)));
        assert!(retry.is_due("0.6.0", t0 + Duration::from_secs(330)));

        // 目标版本变化：重置退避，新版本立即可试。
        assert!(retry.is_due("0.6.1", t0 + Duration::from_secs(330)));
        assert!(!retry.is_succeeded("0.6.1"));

        // 成功之后同一目标版本不再重复尝试。
        retry.on_success("0.6.1");
        assert!(!retry.is_due("0.6.1", t0 + Duration::from_secs(10_000)));
        assert!(retry.is_succeeded("0.6.1"));

        // 再换到更新版本仍然会重新尝试。
        assert!(retry.is_due("0.6.2", t0 + Duration::from_secs(10_000)));
        retry.reset();
        assert!(retry.is_due("0.6.1", t0));
    }

    #[test]
    fn failed_target_cooldown_blocks_only_the_same_version_until_expiry() {
        let record = FailedTarget {
            version: "0.6.0".into(),
            failed_at: 1_000,
        };
        assert_eq!(
            record.remaining("0.6.0", 1_000),
            Some(Duration::from_secs(FAILED_TARGET_COOLDOWN_SECS))
        );
        assert_eq!(
            record.remaining("v0.6.0", 1_000),
            Some(Duration::from_secs(FAILED_TARGET_COOLDOWN_SECS)),
            "同一版本的可选 v 前缀不能绕过冷却"
        );
        assert_eq!(
            record.remaining("0.6.0", 1_000 + FAILED_TARGET_COOLDOWN_SECS - 1),
            Some(Duration::from_secs(1))
        );
        assert_eq!(
            record.remaining("0.6.0", 1_000 + FAILED_TARGET_COOLDOWN_SECS),
            None,
            "冷却到期后必须允许再试，不能永久拒绝"
        );
        assert_eq!(
            record.remaining("0.6.1", 1_000),
            None,
            "目标版本变化必须恢复升级"
        );
    }

    #[test]
    fn failed_target_marker_round_trips_privately_and_clears() {
        let dir = TempDir::new();
        let state = dir.path().join("state");
        assert!(read_failed_target(&state).is_none());

        write_failed_target(&state, "0.6.0").unwrap();
        let path = state.join(FAILED_MARKER_FILE);
        assert_eq!(read_failed_target(&state).unwrap().version, "0.6.0");
        #[cfg(unix)]
        assert_eq!(mode(&path) & 0o777, 0o600, "失败标记必须只属主可读写");

        // 损坏文件按「无记录」处理，不阻断启动。
        std::fs::write(&path, b"not-json").unwrap();
        assert!(read_failed_target(&state).is_none());

        clear_failed_target(&state).unwrap();
        assert!(!path.exists());
        clear_failed_target(&state).unwrap();
    }

    #[test]
    fn startup_check_records_failed_target_after_rollback() {
        let dir = TempDir::new();
        let state = dir.path().join("state");
        std::fs::create_dir_all(&state).unwrap();
        // 看门狗 helper 回滚后会留下 pending；旧版本启动看到目标仍比当前新，
        // 就是「上次安装失败并被回滚」。
        std::fs::write(state.join(PENDING_MARKER_FILE), "0.6.0").unwrap();

        startup_check(&state, "0.5.0", None, 0).unwrap();

        assert!(!state.join(PENDING_MARKER_FILE).exists());
        assert_eq!(
            read_failed_target(&state).unwrap().version,
            "0.6.0",
            "启动自检必须持久化失败目标，防止重启后又重装同一个坏版本"
        );
        #[cfg(unix)]
        assert_eq!(mode(&state.join(FAILED_MARKER_FILE)) & 0o777, 0o600);
    }

    #[test]
    fn watchdog_rolls_back_when_ok_marker_is_missing() {
        let dir = TempDir::new();
        let live = dir.path().join("pierwave-agent");
        let backup = with_suffix(&live, BACKUP_SUFFIX);
        let ok = dir.path().join(OK_MARKER_FILE);
        let state = dir.path();
        std::fs::write(&live, b"new-agent").unwrap();
        std::fs::write(&backup, b"old-agent").unwrap();
        std::fs::write(state.join(PENDING_MARKER_FILE), "0.6.0").unwrap();

        let outcome = rollback_check_with(&ok, &backup, "true").unwrap();

        assert_eq!(outcome, RollbackOutcome::RolledBack);
        assert_eq!(read(&live), b"old-agent");
        assert!(!backup.exists(), "回滚后备份被换回线上路径");
        assert!(
            !state.join(PENDING_MARKER_FILE).exists(),
            "回滚后不能留下 pending"
        );
        assert_eq!(
            read_failed_target(state).unwrap().version,
            "0.6.0",
            "看门狗回滚必须记录失败目标，重启后阻止重装同一版本"
        );
    }

    #[test]
    fn watchdog_keeps_binary_when_ok_marker_exists() {
        let dir = TempDir::new();
        let live = dir.path().join("pierwave-agent");
        let backup = with_suffix(&live, BACKUP_SUFFIX);
        let ok = dir.path().join(OK_MARKER_FILE);
        std::fs::write(&live, b"new-agent").unwrap();
        std::fs::write(&backup, b"old-agent").unwrap();
        std::fs::write(&ok, b"ok\n").unwrap();

        // restart 命令给 false：如果被误调用会返回错误。
        let outcome = rollback_check_with(&ok, &backup, "false").unwrap();

        assert_eq!(outcome, RollbackOutcome::Confirmed);
        assert_eq!(read(&live), b"new-agent");
        assert_eq!(read(&backup), b"old-agent");
    }

    #[test]
    fn watchdog_without_backup_keeps_current_binary() {
        let dir = TempDir::new();
        let live = dir.path().join("pierwave-agent");
        let backup = with_suffix(&live, BACKUP_SUFFIX);
        let ok = dir.path().join(OK_MARKER_FILE);
        std::fs::write(&live, b"new-agent").unwrap();

        let outcome = rollback_check_with(&ok, &backup, "false").unwrap();

        assert_eq!(outcome, RollbackOutcome::NoBackup);
        assert_eq!(read(&live), b"new-agent");
    }

    #[test]
    fn startup_clears_stale_pending_for_old_binary() {
        let dir = TempDir::new();
        let state = dir.path().join("state");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(state.join(PENDING_MARKER_FILE), "0.6.0").unwrap();

        startup_check(&state, "0.5.0", None, 0).unwrap();

        assert!(!state.join(PENDING_MARKER_FILE).exists());
    }

    #[test]
    fn startup_keeps_pending_for_new_binary() {
        let dir = TempDir::new();
        let state = dir.path().join("state");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(state.join(PENDING_MARKER_FILE), "0.6.0").unwrap();

        startup_check(&state, "0.6.0", None, 0).unwrap();

        assert!(
            state.join(PENDING_MARKER_FILE).exists(),
            "新版本启动后要保留 pending，等 Ack 再确认"
        );
    }

    #[test]
    fn parses_asset_name_from_release_url() {
        assert_eq!(
            asset_name_from_url(
                "https://panel.example/api/agent/release/v0.6.0/pierwave-agent-x86_64"
            )
            .unwrap(),
            "pierwave-agent-x86_64"
        );
        assert_eq!(
            asset_name_from_url("https://panel/api/agent/release/v0.6.0/agent?token=abc#x")
                .unwrap(),
            "agent"
        );
        assert!(asset_name_from_url("https://panel/api/agent/release/v0.6.0/").is_err());
        assert!(asset_name_from_url("https://panel/..").is_err());
    }

    #[tokio::test]
    async fn refuses_to_restart_when_previous_upgrade_is_pending() {
        let dir = TempDir::new();
        let live = live_binary(&dir);
        let state = dir.path().join("state");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(state.join(PENDING_MARKER_FILE), "0.6.0").unwrap();
        let (_secret, public) = keypair();
        let downloader = FakeDownloader::new();
        let ctx = context(&live, &state, "0.5.0", &public);

        let err = run(&plan("0.6.0"), &ctx, &downloader).await.unwrap_err();

        assert!(err.to_string().contains("未完成"), "{err}");
        assert_eq!(read(&live), b"old-agent");
        assert!(downloader.calls().is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn http_downloader_sends_bearer_token_via_stdin_not_argv() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new();
        let config_file = dir.path().join("stdin-config.txt");
        let args_file = dir.path().join("args.txt");
        let script = dir.path().join("fake-curl");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\ncat > '{}'\nprintf '%s\\n' \"$@\" > '{}'\nprintf 'payload'\n",
                config_file.display(),
                args_file.display()
            ),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();

        let downloader = HttpDownloader::new(script.display().to_string(), "secret-token");
        let body = downloader
            .download("https://panel.example/api/agent/release/v0.6.0/agent")
            .await
            .unwrap();

        assert_eq!(body, b"payload");
        let config = std::fs::read_to_string(&config_file).unwrap();
        assert!(
            config.contains("Authorization: Bearer secret-token"),
            "curl 配置里必须有鉴权头: {config}"
        );
        let args = std::fs::read_to_string(&args_file).unwrap();
        assert!(
            !args.contains("secret-token"),
            "token 不能出现在 argv（ps 可见）: {args}"
        );
        assert!(args.contains("--config"), "{args}");
        assert!(
            args.contains("--proto\n=https"),
            "curl 只允许 https：{args}"
        );
        assert!(
            args.contains("--proto-redir\n=https"),
            "curl 重定向也必须限制在 https：{args}"
        );
        assert!(
            !args.contains("=http,https"),
            "不能允许明文 http 下载：{args}"
        );
    }

    #[tokio::test]
    async fn http_download_is_rejected_before_spawning_curl() {
        let downloader = HttpDownloader::new("/nonexistent/curl", "secret-token");
        let error = downloader
            .download("http://127.0.0.1:8787/api/agent/release/0.6.0/agent")
            .await
            .unwrap_err();
        assert!(error.to_string().contains("https"), "{error}");
    }

    #[tokio::test]
    async fn empty_token_is_rejected_before_spawning_curl() {
        let downloader = HttpDownloader::new("/nonexistent/curl", "");
        let err = downloader
            .download("https://panel.example/api/agent/release/x")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("token"), "{err}");
    }

    #[test]
    fn escapes_curl_config_strings() {
        assert_eq!(escape_curl_config("abc"), "abc");
        assert_eq!(escape_curl_config(r#"a"b\c"#), r#"a\"b\\c"#);
    }

    #[cfg(unix)]
    #[test]
    fn watchdog_command_has_expected_shape() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new();
        let args_file = dir.path().join("args.txt");
        let script = dir.path().join("fake-systemd-run");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\n",
                args_file.display()
            ),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();

        let wd = WatchdogConfig {
            program: script.display().to_string(),
            unit: DEFAULT_WATCHDOG_UNIT.into(),
            delay_secs: 120,
        };
        let live = dir.path().join("pierwave-agent");
        let helper = rollback_helper(&live);
        let ok = dir.path().join(OK_MARKER_FILE);
        let backup = dir.path().join("pierwave-agent.bak");

        let restart = "systemctl restart pierwave-agent";
        assert!(register_watchdog(&wd, &helper, &ok, &backup, &live, restart).unwrap());
        let args = std::fs::read_to_string(&args_file).unwrap();
        assert!(args.contains("--on-active=120"), "{args}");
        assert!(args.contains("--unit=pierwave-agent-rollback"), "{args}");
        assert!(
            args.contains("/bin/sh"),
            "看门狗脚本必须用 sh 执行，不能用新二进制：{args}"
        );
        assert!(!args.contains("--rollback-check"), "{args}");
        assert!(args.contains(helper.to_str().unwrap()), "{args}");
        assert!(args.contains(ok.to_str().unwrap()), "{args}");
        assert!(args.contains(backup.to_str().unwrap()), "{args}");
        assert!(args.contains(live.to_str().unwrap()), "{args}");
        assert!(args.contains(restart), "{args}");
        // helper 必须按固定顺序收到 4 个参数：ok 标记、备份、线上二进制、重启命令。
        let lines: Vec<&str> = args.lines().collect();
        let expected = [
            "/bin/sh",
            helper.to_str().unwrap(),
            ok.to_str().unwrap(),
            backup.to_str().unwrap(),
            live.to_str().unwrap(),
            restart,
        ];
        assert_eq!(&lines[lines.len() - 6..], expected.as_slice());
    }

    /// 看门狗注册后真正执行 helper：缺少线上二进制参数时，坏二进制不会被换回，
    /// 还会在当前目录生成名为 `systemctl restart pierwave-agent` 的文件。
    #[cfg(unix)]
    #[test]
    fn watchdog_helper_restores_live_binary_and_never_creates_restart_command_file() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new();
        let live = dir.path().join("pierwave-agent");
        let backup = with_suffix(&live, BACKUP_SUFFIX);
        let helper = rollback_helper(&live);
        let ok = dir.path().join(OK_MARKER_FILE);
        std::fs::write(&live, b"new-agent").unwrap();
        std::fs::write(&backup, b"old-agent").unwrap();
        write_helper(&helper).unwrap();

        let fake_bin = dir.path().join("bin");
        std::fs::create_dir_all(&fake_bin).unwrap();
        let restart_marker = dir.path().join("restart-called.txt");
        let fake_systemctl = fake_bin.join("systemctl");
        std::fs::write(
            &fake_systemctl,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n",
                restart_marker.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_systemctl, std::fs::Permissions::from_mode(0o755)).unwrap();

        let script = dir.path().join("fake-systemd-run");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\ncd '{}' || exit 1\nexport PATH='{}':\"$PATH\"\nwhile [ \"$#\" -gt 0 ] && [ \"$1\" != /bin/sh ]; do shift; done\n[ \"$#\" -gt 0 ] || exit 2\nshift\nexec /bin/sh \"$@\"\n",
                dir.path().display(),
                fake_bin.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let wd = WatchdogConfig {
            program: script.display().to_string(),
            unit: DEFAULT_WATCHDOG_UNIT.into(),
            delay_secs: 120,
        };
        let restart = "systemctl restart pierwave-agent";
        assert!(register_watchdog(&wd, &helper, &ok, &backup, &live, restart).unwrap());

        assert_eq!(
            read(&live),
            b"old-agent",
            "看门狗必须按第 3 个参数（线上二进制）还原，而不是把旧二进制写到别处"
        );
        assert!(
            !dir.path().join("systemctl restart pierwave-agent").exists(),
            "不能把重启命令当成线上路径，生成名为 `systemctl restart pierwave-agent` 的文件"
        );
        let called = std::fs::read_to_string(&restart_marker).unwrap_or_default();
        assert!(
            called.contains("restart pierwave-agent"),
            "还原后应执行重启命令：{called:?}"
        );
    }

    /// 看门狗脚本必须真的能把备份换回去，且不会误伤已确认的版本。
    #[test]
    fn rollback_script_restores_backup_only_without_ok_marker() {
        let dir = TempDir::new();
        let live = dir.path().join("pierwave-agent");
        let backup = dir.path().join("pierwave-agent.bak");
        let ok = dir.path().join("upgrade-ok");
        std::fs::write(&live, b"new").unwrap();
        std::fs::write(&backup, b"old").unwrap();

        let script = dir.path().join("rollback.sh");
        std::fs::write(&script, ROLLBACK_SCRIPT).unwrap();

        let run = |ok_exists: bool| {
            if ok_exists {
                std::fs::write(&ok, b"").unwrap();
            } else {
                let _ = std::fs::remove_file(&ok);
            }
            std::process::Command::new("/bin/sh")
                .arg(&script)
                .arg(&ok)
                .arg(&backup)
                .arg(&live)
                .arg("true")
                .status()
                .unwrap()
        };

        // 没有 ok 标记 → 回滚
        std::fs::write(&live, b"new").unwrap();
        assert!(run(false).success());
        assert_eq!(std::fs::read(&live).unwrap(), b"old");

        // 有 ok 标记 → 不动
        std::fs::write(&live, b"new").unwrap();
        assert!(run(true).success());
        assert_eq!(std::fs::read(&live).unwrap(), b"new");

        // 备份不存在 → 退出码 2，不动
        let _ = std::fs::remove_file(&ok);
        std::fs::remove_file(&backup).unwrap();
        let status = run(false);
        assert_eq!(status.code(), Some(2));
        assert_eq!(std::fs::read(&live).unwrap(), b"new");
    }
}
