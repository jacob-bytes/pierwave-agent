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
use pierwave_common::release::{is_newer, verify_asset, verify_manifest};
use pierwave_proto::AgentUpgradePlan;
use tokio::io::AsyncWriteExt;

/// 升级成功标记：新版本收到主控 Ack 后写入。
pub const OK_MARKER_FILE: &str = "upgrade-ok";
/// 升级进行中标记：替换前写入，用来告诉重启后的新进程「这次启动需要确认」。
pub const PENDING_MARKER_FILE: &str = "upgrade-pending";
/// 看门狗 helper 后缀：放在二进制同目录，避免 /var/lib 被挂 noexec 时无法执行。
const HELPER_SUFFIX: &str = ".rollback-helper";
/// 旧二进制备份后缀；helper 靠它反推线上路径。
const BACKUP_SUFFIX: &str = ".bak";
/// 新二进制临时文件后缀；与线上文件同目录，保证 rename 原子。
const NEW_SUFFIX: &str = ".new";

pub const DEFAULT_RESTART_COMMAND: &str = "systemctl restart pierwave-agent";
pub const DEFAULT_WATCHDOG_UNIT: &str = "pierwave-agent-rollback";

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
            if !(url.starts_with("http://") || url.starts_with("https://")) {
                bail!("升级下载地址必须是 http(s)：{url}");
            }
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
                    "=http,https",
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
    /// 或重启前退出。`None` = 测试/无外部停止控制。
    pub stop: Option<Arc<AtomicBool>>,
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

    tracing::info!(version = %plan.version, "agent binary replaced, restarting");
    // 注意：这里**不能**根据重启命令的非 0 退出码回滚。
    // `systemctl restart` 会停掉当前 service 的 cgroup，命令自己也可能被一起杀掉，
    // 于是「重启成功」也会返回非 0；此时把 .bak 换回去等于把刚升级好的版本又降级。
    // 重启是否真的成功交给看门狗判断：新进程 120 秒内没有 Ack 写 upgrade-ok
    // 才会回滚。命令失败只记日志，进程照常退出，systemd 的 Restart=always 会拉起。
    //
    // 但**共享 stop 置位**（撤销/停服）不是普通的命令失败：worker 必须杀掉
    // 命令、取消看门狗并把旧二进制换回去，不能让撤销后的进程继续触发重启。
    // 重启命令本身现在受 `restart_timeout` 约束，并由 `run_program_until_stopped`
    // 每 10ms 检查 stop；不再和旧实现一样阻塞到 systemctl 自己退出。
    let restart = run_restart_controlled(ctx);
    if stop_requested(ctx) {
        return rollback_stopped_restart(
            ctx,
            &new_path,
            &pending_marker,
            &helper_path,
            &backup_path,
            registered_watchdog.as_deref(),
        );
    }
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

/// 重启命令执行期间 / 之后发现 stop：取消看门狗、还原旧二进制并清理暂存。
///
/// 只能尽力恢复：若 systemd 已经把重启任务派发出去，杀掉 `systemctl` 客户端
/// 不能撤回 PID1 上已入队的 job；但把旧二进制换回去后，即便服务被拉起也
/// 不会运行刚替换的新版本（详见 docs/AGENT-STATE.md 的剩余窗口）。
fn rollback_stopped_restart(
    ctx: &UpgradeContext,
    new_path: &Path,
    pending_marker: &Path,
    helper_path: &Path,
    backup_path: &Path,
    registered_watchdog: Option<&str>,
) -> Result<UpgradeOutcome> {
    if let Some(unit) = registered_watchdog {
        stop_watchdog(unit);
    }
    let rollback = rollback_installed(&ctx.current_exe, backup_path, &ctx.state_dir);
    cleanup_staging(new_path, pending_marker, helper_path);
    tracing::warn!(
        "升级在重启命令执行中被撤销/停服停止，已终止重启并还原旧二进制 / upgrade stopped while the restart command was running; restart killed and previous binary restored"
    );
    match rollback {
        Ok(()) => Err(anyhow!(
            "升级已停止（撤销/停服），已终止重启并还原旧二进制 / upgrade stopped (revoked/shutdown); restart killed and previous binary restored"
        )),
        Err(re) => Err(anyhow!(
            "升级已停止（撤销/停服），已终止重启，但还原旧二进制失败（{re}）/ upgrade stopped (revoked/shutdown); restart killed but restoring the previous binary failed ({re})"
        )),
    }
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
    let out = std::process::Command::new(&wd.program)
        .arg(format!("--on-active={}", wd.delay_secs))
        .arg(format!("--unit={}", wd.unit))
        .arg("--collect")
        .arg("/bin/sh")
        .arg(helper)
        .arg(ok_marker)
        .arg(backup)
        .arg(live)
        .arg(restart_command)
        .output()
        .with_context(|| format!("无法执行 `{}`", wd.program))?;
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
        tracing::warn!(
            target,
            current = current_version,
            "发现未完成的升级标记，但当前仍是旧版本；已清理，等待主控重新下发"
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
/// 只有存在 pending 时才写，避免正常启动也留下标记。返回 true 表示本次确实
/// 确认了一次升级。
pub fn confirm_upgrade(state_dir: &Path, watchdog_unit: Option<&str>) -> Result<bool> {
    let pending = pending_marker(state_dir);
    if !pending.exists() {
        return Ok(false);
    }
    let ok = ok_marker(state_dir);
    std::fs::write(&ok, b"ok\n")
        .with_context(|| format!("写入 upgrade-ok 失败: {}", ok.display()))?;
    let _ = std::fs::remove_file(&pending);
    if let Some(unit) = watchdog_unit {
        stop_watchdog(unit);
    }
    tracing::info!("主控已 Ack：写入 upgrade-ok，升级确认成功");
    Ok(true)
}

/// 确认成功后主动停掉还没到点的 timer：既避免它白跑一趟，
/// 也避免「确认后很快重启，启动自检删了 ok，旧 timer 又回滚好版本」的竞态。
fn stop_watchdog(unit: &str) {
    if !systemd_is_available() {
        return;
    }
    let out = std::process::Command::new("systemctl")
        .args(["--no-block", "stop"])
        .arg(format!("{unit}.timer"))
        .arg(format!("{unit}.service"))
        .output();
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
        let _ = std::fs::remove_file(dir.join(PENDING_MARKER_FILE));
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
    if command.trim().is_empty() {
        bail!("升级重启命令为空");
    }
    let out = crate::run_program(command, None)?;
    if out.status.success() {
        return Ok(());
    }
    let detail = crate::command_output(&out);
    if detail.is_empty() {
        bail!("`{command}` 执行失败（{}）", out.status);
    }
    bail!("`{command}` 执行失败（{}）：{detail}", out.status)
}

/// 升级 worker 的 restart：受 stop 与 `restart_timeout` 双重约束。
///
/// 与看门狗回滚路径的 [`run_restart`] 不同，这里命令可以被 stop 立即杀掉
/// （`run_program_until_stopped` 轮询共享标志并 kill 子进程）。
fn run_restart_controlled(ctx: &UpgradeContext) -> Result<()> {
    let command = &ctx.restart_command;
    if command.trim().is_empty() {
        bail!("升级重启命令为空");
    }
    let out = match ctx.stop.as_deref() {
        Some(stop) => crate::run_program_until_stopped(command, stop, ctx.restart_timeout)?,
        None => crate::run_program_bounded(command, None, ctx.restart_timeout)?,
    };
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
        }
    }

    fn live_binary(dir: &TempDir) -> PathBuf {
        let live = dir.path().join("pierwave-agent");
        std::fs::write(&live, b"old-agent").unwrap();
        make_executable(&live).unwrap();
        live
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

    /// 重启命令执行中收到撤销/停服 stop：必须杀掉命令、取消看门狗并还原
    /// 旧二进制，不能把新版本留在磁盘上让撤销后重启继续生效。
    #[cfg(unix)]
    #[tokio::test]
    async fn stop_during_restart_kills_command_and_restores_previous_binary() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new();
        let live = live_binary(&dir);
        let state = dir.path().join("state");
        let (secret, public) = keypair();
        let asset = b"new-agent";
        let (manifest, sig) = signed_manifest(&secret, ASSET, asset);
        let target = plan("0.6.0");
        let downloader = FakeDownloader::new()
            .with(&target.sums_url, manifest)
            .with(&target.sig_url, sig)
            .with(&target.asset_url, asset);

        let marker = dir.path().join("restart-started");
        let script = dir.path().join("hang-restart.sh");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\necho started > {}\nexec sleep 30\n",
                marker.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let mut ctx = context(&live, &state, "0.5.0", &public);
        ctx.stop = Some(stop.clone());
        ctx.restart_command = script.display().to_string();
        ctx.restart_timeout = Duration::from_secs(10);

        let marker_seen = Arc::new(Mutex::new(None::<Instant>));
        let stopper = {
            let stop = Arc::clone(&stop);
            let marker = marker.clone();
            let marker_seen = Arc::clone(&marker_seen);
            std::thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(15);
                while !marker.exists() {
                    assert!(Instant::now() < deadline, "restart 命令从未启动");
                    std::thread::sleep(Duration::from_millis(10));
                }
                *marker_seen.lock().unwrap() = Some(Instant::now());
                stop.store(true, Ordering::SeqCst);
            })
        };

        let started = Instant::now();
        let err = run(&target, &ctx, &downloader).await.unwrap_err();
        stopper.join().unwrap();

        assert!(
            format!("{err:#}").contains("停止"),
            "应返回明确的停止原因：{err:#}"
        );
        let marker_time = marker_seen.lock().unwrap().expect("restart 命令已启动");
        assert!(
            marker_time.elapsed() < Duration::from_secs(5),
            "stop 后必须终止卡住的 restart 命令，实际 {:?}（总耗时 {:?}）",
            marker_time.elapsed(),
            started.elapsed()
        );
        assert_eq!(
            read(&live),
            b"old-agent",
            "撤销后必须把新二进制还原成旧版本"
        );
        assert!(
            !with_suffix(&live, BACKUP_SUFFIX).exists(),
            "回滚后备份应已消费"
        );
        assert!(
            !state.join(PENDING_MARKER_FILE).exists(),
            "回滚后不能残留升级进行中标记"
        );
        assert!(
            !with_suffix(&live, NEW_SUFFIX).exists(),
            "回滚后不能残留 .new"
        );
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

    #[tokio::test]
    async fn successful_upgrade_replaces_binary_and_keeps_backup() {
        let dir = TempDir::new();
        let live = live_binary(&dir);
        let state = dir.path().join("state");
        let (secret, public) = keypair();
        let asset = b"new-agent";
        let (manifest, sig) = signed_manifest(&secret, ASSET, asset);
        let target = plan("0.6.0");

        let downloader = FakeDownloader::new()
            .with(&target.sums_url, manifest)
            .with(&target.sig_url, sig)
            .with(&target.asset_url, asset);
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

    #[tokio::test]
    async fn restart_command_failure_does_not_roll_back_verified_binary() {
        // systemctl restart 可能把自己所在的 cgroup 一起停掉，于是返回非 0。
        // 此时绝不能立刻回滚：升级是否成功由看门狗在 120 秒后判断。
        let dir = TempDir::new();
        let live = live_binary(&dir);
        let state = dir.path().join("state");
        let (secret, public) = keypair();
        let asset = b"new-agent";
        let (manifest, sig) = signed_manifest(&secret, ASSET, asset);
        let target = plan("0.6.0");
        let downloader = FakeDownloader::new()
            .with(&target.sums_url, manifest)
            .with(&target.sig_url, sig)
            .with(&target.asset_url, asset);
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
        assert!(!confirm_upgrade(&empty, None).unwrap());
        assert!(!empty.join(OK_MARKER_FILE).exists());

        assert!(confirm_upgrade(&state, None).unwrap());
        assert!(state.join(OK_MARKER_FILE).exists());
        assert!(!state.join(PENDING_MARKER_FILE).exists());

        startup_check(&state, "0.6.0", None, 0).unwrap();
        assert!(!state.join(OK_MARKER_FILE).exists(), "启动自检应删除 ok");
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
