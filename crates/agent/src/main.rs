mod config;
mod cpu;
mod dns_pin;
mod forward;
mod install_migrate;
mod metrics;
mod net_sample;
mod network;
mod nftables;
mod probe;
mod proxy_protocol;
mod realm;
mod selector;
mod state;
mod system_info;
mod tc;
mod tcp_opts;
mod tls_probe;
mod traffic;
mod tunnel;
mod udp;
mod upgrade;
mod xray_ports;

use std::future::Future;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Output;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use futures_util::{SinkExt, StreamExt};
use pierwave_common::fs_security;
use pierwave_proto::{
    AgentHello, AgentMessage, AgentUpgradeFailure, AgentUpgradePlan, ApplyResult, DesiredForward,
    DesiredState, ForwardEngine, ForwardStatus, Heartbeat, MasterMessage, NetSample,
    NetworkInterface, RuntimeReport, TrafficReport, PROTOCOL_VERSION, TRAFFIC_ACK_PROTOCOL_VERSION,
};
use tokio_tungstenite::tungstenite::Message;

use crate::config::{allow_insecure_from_env, Config};
use crate::traffic::TrafficSampler;

const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// 跨连接共享的流量采样器：WebSocket 连接循环与独立采样任务都通过它访问。
type SharedTrafficSampler = Arc<tokio::sync::Mutex<TrafficSampler>>;

/// 校验失败时回传主控的输出上限
const ERROR_OUTPUT_LIMIT: usize = 2048;
/// 整条 `ApplyResult.error` 的上限：多个命令输出 + 回滚步骤拼起来也不能无限增长。
const APPLY_ERROR_LIMIT: usize = 4096;
/// 失败时附带的「最近 xray 日志」只取末尾这么多行（最新错误在最后）。
const XRAY_LOG_TAIL_LINES: usize = 30;
/// 失败时附带的「最近 xray 日志」的字节上限。
const XRAY_LOG_OUTPUT_LIMIT: usize = 1024;
/// 采集 xray 日志只是给失败信息补上下文，必须有独立超时，不能把收敛卡住。
const XRAY_LOG_CAPTURE_TIMEOUT: Duration = Duration::from_secs(10);
/// 默认备份后缀；配置里留空也退回这个值
const DEFAULT_BACKUP_SUFFIX: &str = ".bak";

/// 进程级不变的身份与系统信息，跨重连保留。
///
/// 打包成一个结构体送给 `run_once`，避免参数列表继续膨胀（clippy 上限 7 个）。
struct AgentContext {
    /// 持久化的**流量幂等身份**（`TrafficSampler::boot_id()`），跨进程重启
    /// 不变，用于 `TrafficReport.boot_id` 和主控 `(server_id, boot_id, seq)`
    /// 去重。与 Hello 的进程级 `boot_id` 不是同一个语义，绝不能混用。
    traffic_boot_id: String,
    /// 持久化的 Agent 实例 UUID（`state_dir/instance-id`，协议 38）。
    instance_id: String,
    /// 当前进程启动生成的随机 UUID，放进 `AgentHello.boot_id`（协议 38），
    /// 每次进程启动变化。
    process_boot_id: String,
    system_info: system_info::SystemInfo,
    /// CPU 使用率采样器跨重连常驻：重连后第一次心跳也能给出相对上一次的值，
    /// 不必每次都从「没有基线」重新开始。
    cpu_sampler: Mutex<cpu::CpuSampler>,
    /// 落盘缓存的已应用指纹与本地规则；跨重连、跨进程重启保留。
    /// 用 `Arc` 共享给独立的期望态 worker，主循环与 worker 都通过内部
    /// `Mutex` 读写同一份状态（不复制缓存）。
    local: Arc<LocalState>,
    /// xray 配置应用 / 看门狗重启的串行化与停用开关。
    xray: Arc<XrayControl>,
    /// 自升级计划的退避重试状态；跨重连保留，避免同一版本反复下载。
    upgrade: Arc<UpgradeControl>,
    /// Agent 进程启动时间；连接断开重连不重置在线时间。
    started: std::time::Instant,
}

/// xray 生命周期控制。
///
/// `lock` 让配置应用与周期看门狗不会同时执行 restart；`active` 在首次成功
/// 应用配置前为 false，避免刚纳管、还没建节点时看门狗去拉起不存在的 xray；
/// 主控撤销服务器时置 false，避免看门狗在停服之后又把 xray 拉起来。
struct XrayControl {
    lock: tokio::sync::Mutex<()>,
    active: AtomicBool,
    /// 唤醒正在退避/等待的看门狗：启用或撤销时立即生效，不必等下一个周期。
    active_tx: tokio::sync::watch::Sender<bool>,
}

impl XrayControl {
    fn new() -> Self {
        let (active_tx, _) = tokio::sync::watch::channel(false);
        Self {
            lock: tokio::sync::Mutex::new(()),
            active: AtomicBool::new(false),
            active_tx,
        }
    }

    /// 首次成功应用配置后才启用看门狗；之后保持启用，直到被撤销/停用。
    fn enable(&self) {
        self.active.store(true, Ordering::SeqCst);
        self.active_tx.send_replace(true);
    }

    fn disable(&self) {
        self.active.store(false, Ordering::SeqCst);
        self.active_tx.send_replace(false);
    }

    fn is_active(&self) -> bool {
        self.active.load(Ordering::SeqCst)
    }

    fn subscribe(&self) -> tokio::sync::watch::Receiver<bool> {
        self.active_tx.subscribe()
    }
}

/// `state_dir` 里的两份缓存 + 它们的进程内副本。
///
/// 写盘失败只 `warn`：缓存是「少重启一次 / 离线也能服务」的优化，不能因为
/// state_dir 只读就让整轮收敛失败（此时节点仍在工作，只是重启后会退化）。
struct LocalState {
    state_dir: PathBuf,
    applied: Mutex<Option<state::AppliedConfig>>,
    desired: Mutex<Option<state::DesiredLocalState>>,
    /// 受管文件历史清单（路径 + 哈希）。只用于安全清理已从期望态移除的
    /// 旧证书/私钥；缺失时从旧 `AppliedConfig.files` 迁移。
    managed: Mutex<Option<state::ManagedFilesManifest>>,
    /// 本进程配置里的 token 指纹；缓存身份不匹配时整份丢弃。
    token_fingerprint: String,
    /// 主控注册 Ack 里拿到的服务器 id；写缓存时一并落盘。
    ///
    /// Ack 之前是 `None`（离线启动恢复阶段还不知道服务器是谁），此时只用
    /// token 指纹判断缓存是否可能属于当前部署。
    server_id: Mutex<Option<String>>,
    /// 当前 WebSocket 连接是否收到过主控 Ack（用于稳定连接后重置重连退避）。
    ///
    /// 每次 `run_once` 开始清空；Ack 分支写入时间点。只有「收到 Ack 且本次
    /// 会话持续稳定时长」才算稳定，立即断开的热循环不会误重置退避。
    connection_acked_at: Mutex<Option<Instant>>,
    /// 本次进程首次收到主控 Ack（且当前 pending 升级目标就是本进程）的时间。
    ///
    /// 进程级保留、不随重连清空：稳定窗口从第一次 Ack 起算，重连不应把
    /// 等待时间清零；进程重启会重新创建 LocalState，从而重新计满窗口。
    upgrade_ack_at: Mutex<Option<Instant>>,
}

impl LocalState {
    /// 从状态目录加载缓存；已应用缓存还要通过「磁盘上的文件确实没变」校验，
    /// 否则手工编辑过的 xray 配置会被误判成已应用而永远修不回来。
    fn load(cfg: &Config) -> Self {
        let state_dir = PathBuf::from(&cfg.state_dir);
        let xray_config = Path::new(&cfg.xray_config_path);
        let token_fingerprint = state::token_fingerprint(&cfg.token);
        let raw_applied = state::load_applied(&state_dir);
        let applied = raw_applied.clone().filter(|applied| {
            if applied.token_fingerprint.is_empty()
                || applied.token_fingerprint != token_fingerprint
            {
                tracing::warn!(
                    version = applied.version,
                    "已应用配置缓存不属于当前 token，丢弃缓存 / applied-config cache belongs to another token; discarding it"
                );
                return false;
            }
            if applied.is_intact(xray_config) {
                true
            } else {
                tracing::warn!(
                    version = applied.version,
                    xray = %xray_config.display(),
                    "已应用配置缓存与磁盘内容不一致，丢弃缓存 / applied-config cache no longer matches disk; discarding it"
                );
                false
            }
        });
        if let Some(applied) = &applied {
            tracing::info!(
                version = applied.version,
                "已恢复上次成功应用的 xray 配置指纹 / restored the last applied xray fingerprint"
            );
        }
        let desired = state::load_desired(&state_dir).filter(|desired| {
            if desired.token_fingerprint.is_empty()
                || desired.token_fingerprint != token_fingerprint
            {
                tracing::warn!(
                    version = desired.version,
                    "本地规则缓存不属于当前 token，丢弃缓存 / local-rules cache belongs to another token; discarding it"
                );
                return false;
            }
            true
        });
        if let Some(desired) = &desired {
            tracing::info!(
                version = desired.version,
                forwards = desired.forwards.len(),
                nodes = desired.nodes.len(),
                "已恢复本地规则缓存 / restored the cached local rules"
            );
        }
        // 受管文件历史清单：新版本直接读取；没有清单的旧状态目录从
        // `AppliedConfig.files` 迁移（那正是上次成功下发的受管文件集合）。
        // 只信任当前 token 的清单；别的 token 的旧路径绝不拿来删文件。
        let managed = match state::load_managed_files(&state_dir) {
            Some(manifest) if manifest.token_fingerprint == token_fingerprint => Some(manifest),
            Some(_) => {
                tracing::warn!(
                    "受管文件历史清单不属于当前 token，丢弃 / managed-files manifest belongs to another token; discarding it"
                );
                None
            }
            None => raw_applied
                .filter(|applied| applied.token_fingerprint == token_fingerprint)
                .map(|applied| state::ManagedFilesManifest {
                    files: applied.files,
                    token_fingerprint: token_fingerprint.clone(),
                    server_id: applied.server_id,
                }),
        };
        Self {
            state_dir,
            applied: Mutex::new(applied),
            desired: Mutex::new(desired),
            managed: Mutex::new(managed),
            token_fingerprint,
            server_id: Mutex::new(None),
            connection_acked_at: Mutex::new(None),
            upgrade_ack_at: Mutex::new(None),
        }
    }

    /// 本次连接收到了主控 Ack（只在当前连接有效，下一次 `run_once` 开始清空）。
    fn mark_connection_acked(&self) {
        *self
            .connection_acked_at
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Instant::now());
    }

    fn clear_connection_acked(&self) {
        *self
            .connection_acked_at
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }

    fn connection_acked(&self) -> bool {
        self.connection_acked_at
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some()
    }

    /// 从收到 Ack 到现在持续了多久；未收到 Ack 返回 `None`。
    fn connection_acked_elapsed(&self) -> Option<Duration> {
        self.connection_acked_at
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .map(|at| at.elapsed())
    }

    /// 记录本进程首次收到主控 Ack 的时间；只记第一次，重连不重置稳定窗口。
    fn mark_upgrade_ack(&self) {
        let mut guard = self
            .upgrade_ack_at
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.is_none() {
            *guard = Some(Instant::now());
        }
    }

    /// 本进程启动升级稳定窗口的起点；没有收到过 Ack 时为 `None`。
    fn upgrade_ack_at(&self) -> Option<Instant> {
        *self
            .upgrade_ack_at
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn applied_version(&self) -> i64 {
        self.applied
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .map(|applied| applied.version)
            .unwrap_or(0)
    }

    fn applied_fingerprint(&self) -> Option<String> {
        self.applied
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .map(|applied| applied.fingerprint.clone())
    }

    /// 缓存是否仍与磁盘上的 xray 配置 + 受管文件一致。
    ///
    /// 启动时用它过滤缓存；运行期也用它发现「配置被手工改过 / 文件被删」，
    /// 否则下一次同一版本的期望态会被误判成已收敛。
    fn applied_is_intact(&self, xray_config: &Path) -> bool {
        self.applied
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .is_some_and(|applied| applied.is_intact(xray_config))
    }

    /// 期望态里的受管文件在磁盘上的权限是否都等于期望 mode。
    ///
    /// 不只依赖缓存里的 `AppliedFile.mode`：旧缓存没有该字段（= 0）时，只要
    /// 磁盘权限与当前期望不一致，也要触发重新 apply 把权限修回来。
    fn applied_files_match_desired_modes(&self, files: &[pierwave_proto::ManagedFile]) -> bool {
        files.iter().all(|file| {
            let expected = state::managed_file_mode(file.mode);
            state::file_mode(Path::new(&file.path)) == Some(expected)
        })
    }

    /// 是否有一份**本 Agent 自己写的**已应用清单，且磁盘仍与它一致。
    ///
    /// 看门狗只能信任这份清单：要求 token 指纹匹配、记录了服务器 id 与
    /// 非零版本号，并且 xray 配置 / 受管文件哈希都还一致。只看
    /// `xray_config_path` 上是否存在非空文件会把主机原有的官方 Xray 配置
    /// 误当成受管配置，看门狗随后会反复重启用户的 Xray。
    fn applied_manifest_is_valid(&self, xray_config: &Path) -> bool {
        self.applied
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .is_some_and(|applied| {
                applied.version > 0
                    && !applied.server_id.is_empty()
                    && applied.token_fingerprint == self.token_fingerprint
                    && applied.is_intact(xray_config)
            })
    }

    /// 上次配置写盘时没有重启 xray（`restart_command` 为空）。
    ///
    /// 有这条标记时不能把「指纹一致」当成已收敛：必须再走一轮，等重启命令
    /// 可用后真正拉起进程。
    fn applied_needs_restart(&self) -> bool {
        self.applied
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .is_some_and(|applied| applied.restart_pending)
    }

    /// 注册 Ack 已拿到服务器 id：把缓存身份补齐，并丢弃属于其它服务器的缓存。
    ///
    /// 返回 `true` 表示发现了不属于当前服务器的旧缓存；调用方必须停掉已经
    /// 离线恢复起来的旧规则，等新期望态重新收敛。
    fn confirm_server(&self, server_id: &str) -> bool {
        *self
            .server_id
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(server_id.to_string());

        let desired_mismatch = self
            .desired
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .is_some_and(|desired| !desired.server_id.is_empty() && desired.server_id != server_id);
        let applied_mismatch = self
            .applied
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .is_some_and(|applied| !applied.server_id.is_empty() && applied.server_id != server_id);
        let managed_mismatch = self
            .managed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .is_some_and(|managed| !managed.server_id.is_empty() && managed.server_id != server_id);
        let mismatch = desired_mismatch || applied_mismatch || managed_mismatch;
        if !mismatch {
            // 旧缓存可能只记录了 token 指纹：现在 Ack 已知身份，内存里补齐。
            if let Some(desired) = self
                .desired
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .as_mut()
            {
                if desired.server_id.is_empty() {
                    desired.server_id = server_id.to_string();
                }
            }
            if let Some(applied) = self
                .applied
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .as_mut()
            {
                if applied.server_id.is_empty() {
                    applied.server_id = server_id.to_string();
                }
            }
            if let Some(managed) = self
                .managed
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .as_mut()
            {
                if managed.server_id.is_empty() {
                    managed.server_id = server_id.to_string();
                }
            }
            return false;
        }

        tracing::warn!(
            server_id,
            "本地缓存属于其它服务器，丢弃并清空旧转发 / cached state belongs to another server; discarding it and clearing stale forwards"
        );
        *self
            .desired
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        *self
            .applied
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        // 别的服务器的受管文件清单同样不能沿用：否则旧清单会拿当前
        // 服务器的期望态做差集，误删不属于这份配置的文件。
        *self
            .managed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        for path in [
            state::desired_path(&self.state_dir),
            state::applied_path(&self.state_dir),
            state::managed_files_path(&self.state_dir),
            traffic::state_path(&self.state_dir),
        ] {
            if let Err(error) = std::fs::remove_file(&path) {
                if error.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!(
                        path = %path.display(),
                        %error,
                        "删除其它服务器的缓存失败 / failed to remove another server's cache"
                    );
                }
            }
        }
        true
    }

    /// 成功应用后更新内存副本并写盘；写盘失败只 warn。
    fn remember_applied(&self, mut applied: state::AppliedConfig) {
        // 版本单调：任何路径都不能用更旧的期望态覆盖已经应用的更高版本。
        {
            let current = self
                .applied
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if current
                .as_ref()
                .is_some_and(|existing| existing.version > applied.version)
            {
                tracing::warn!(
                    incoming = applied.version,
                    applied = current.as_ref().map(|existing| existing.version).unwrap_or(0),
                    "拒绝用更旧的期望态覆盖已应用缓存 / refusing to overwrite the applied cache with an older desired-state version"
                );
                return;
            }
        }
        applied.token_fingerprint = self.token_fingerprint.clone();
        applied.server_id = self
            .server_id
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
            .unwrap_or_default();
        *self
            .applied
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(applied.clone());
        if let Err(error) = state::save_applied(&self.state_dir, &applied) {
            tracing::warn!(
                %error,
                state_dir = %self.state_dir.display(),
                "写入已应用配置缓存失败（xray 已生效，继续运行）/ failed to persist the applied-config cache; continuing"
            );
        }
    }

    /// 本地规则收敛后更新缓存；内容没变就不重复写盘。
    fn remember_desired(&self, mut desired: state::DesiredLocalState) {
        {
            let current = self
                .desired
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if current
                .as_ref()
                .is_some_and(|existing| existing.version > desired.version)
            {
                tracing::warn!(
                    incoming = desired.version,
                    cached = current.as_ref().map(|existing| existing.version).unwrap_or(0),
                    "拒绝用更旧的期望态覆盖本地规则缓存 / refusing to overwrite the local-rules cache with an older desired-state version"
                );
                return;
            }
        }
        desired.token_fingerprint = self.token_fingerprint.clone();
        desired.server_id = self
            .server_id
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
            .unwrap_or_default();
        {
            let current = self
                .desired
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if current.as_ref() == Some(&desired) {
                return;
            }
        }
        if let Err(error) = state::save_desired(&self.state_dir, &desired) {
            tracing::warn!(
                %error,
                state_dir = %self.state_dir.display(),
                "写入本地规则缓存失败（规则已生效，继续运行）/ failed to persist the local-rules cache; continuing"
            );
        }
        *self
            .desired
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(desired);
    }

    /// 当前受管文件历史清单的副本。
    ///
    /// 新版本读独立清单；旧状态目录没有清单时退回 `AppliedConfig.files`
    /// （上次成功下发并仍期望存在的受管文件）。这只是迁移起点，第一次
    /// 写入清单后即以独立清单为准。
    fn managed_files_snapshot(&self) -> Vec<state::AppliedFile> {
        if let Some(managed) = self
            .managed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
        {
            return managed.files.clone();
        }
        self.applied
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .map(|applied| applied.files.clone())
            .unwrap_or_default()
    }

    /// 更新受管文件历史清单并原子写盘；写盘失败只 warn。
    fn remember_managed_files(&self, files: Vec<state::AppliedFile>) {
        let manifest = state::ManagedFilesManifest {
            files,
            token_fingerprint: self.token_fingerprint.clone(),
            server_id: self
                .server_id
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone()
                .unwrap_or_default(),
        };
        {
            let current = self
                .managed
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if current.as_ref() == Some(&manifest) {
                return;
            }
        }
        if let Err(error) = state::save_managed_files(&self.state_dir, &manifest) {
            tracing::warn!(
                %error,
                state_dir = %self.state_dir.display(),
                "写入受管文件历史清单失败（继续运行）/ failed to persist the managed-files manifest; continuing"
            );
        }
        // 写盘失败也更新内存副本：本轮已成功写入的文件仍应被后续清理
        // 流程视为「Agent 受管写入」，不能因为一次缓存写失败就失去追踪。
        *self
            .managed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(manifest);
    }

    fn desired_snapshot(&self) -> Option<state::DesiredLocalState> {
        self.desired
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// 主控撤销本服务器后清空两份本地缓存。
    ///
    /// 必须同时删磁盘文件：否则 Agent 被 systemd 重新拉起时会先按旧缓存
    /// 恢复转发/隧道（离线恢复），再被主控拒绝，期间仍会对外服务。
    fn clear_caches(&self) {
        *self
            .applied
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        *self
            .desired
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        *self
            .managed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        for path in [
            state::desired_path(&self.state_dir),
            state::applied_path(&self.state_dir),
            state::managed_files_path(&self.state_dir),
            traffic::state_path(&self.state_dir),
        ] {
            if let Err(error) = std::fs::remove_file(&path) {
                if error.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!(
                        path = %path.display(),
                        %error,
                        "删除撤销后的本地缓存失败 / failed to remove local cache after revocation"
                    );
                }
            }
        }
    }
}

/// 一次收敛的结果。
struct ApplyOutcome {
    result: ApplyResult,
}

/// 升级执行器：生产走真实下载/替换，测试可注入假实现而不碰网络与磁盘。
type UpgradeFuture<'a> = Pin<Box<dyn Future<Output = Result<upgrade::UpgradeOutcome>> + Send + 'a>>;

trait UpgradeExecutor {
    fn attempt<'a>(&'a self, plan: &'a AgentUpgradePlan, cfg: &'a Config) -> UpgradeFuture<'a>;
}

struct RealUpgradeExecutor {
    stop: Arc<AtomicBool>,
    committed: Arc<AtomicBool>,
}

impl UpgradeExecutor for RealUpgradeExecutor {
    fn attempt<'a>(&'a self, plan: &'a AgentUpgradePlan, cfg: &'a Config) -> UpgradeFuture<'a> {
        let stop = self.stop.clone();
        let committed = self.committed.clone();
        Box::pin(async move { run_agent_upgrade(plan, cfg, stop, committed).await })
    }
}

/// 最近一次**替换前**升级失败的进程内记录（目标版本 + 可读错误）。
///
/// `retry_after_secs` 不存这里：读取上报快照时按 [`UpgradeRetry`] 现有的
/// 下一次尝试时间实时计算，避免沿用已经过期的秒数。
#[derive(Debug, Clone, PartialEq, Eq)]
struct UpgradeFailureRecord {
    version: String,
    error: String,
}

/// 自升级的退避状态与串行化锁。
///
/// 期望态路径只登记目标版本并唤醒后台任务；下载 / 校验 / 替换全部在
/// [`run_upgrade_worker`] 里执行。主循环不再等待任何一次升级尝试，所以慢下载
/// 不会阻塞心跳、流量上报与其它主控消息。`attempt_lock` 保证同一时刻只有一次
/// 下载/替换，`UpgradeRetry` 保证失败后按 30s/5min 重试、成功或目标版本变化后
/// 不再重复。只有**已替换后的回滚/未确认**（`startup_check` / 看门狗）才把
/// 目标版本持久化到 `upgrade_state_dir/upgrade-failed`，同一版本在冷却窗口内
/// 不再自动重装（进程重启后仍然有效）；下载 / 签名 / 校验 / 暂存等尚未替换
/// 的瞬时失败只走内存 `UpgradeRetry` 的 30s → 300s 退避，不写持久标记。
struct UpgradeControl {
    plan: Mutex<Option<AgentUpgradePlan>>,
    retry: Mutex<upgrade::UpgradeRetry>,
    /// 最近一次**替换前**失败（下载 / 校验 / 暂存）的目标版本与错误文本。
    /// 仅用于向主控上报 `RuntimeReport`，不参与重试或持久化 failed-target 判定；
    /// 升级成功、目标版本变化或计划清除时清空。
    last_failure: Mutex<Option<UpgradeFailureRecord>>,
    /// 升级失败状态变化（失败 / 成功 / 目标变化 / 计划清除）时唤醒主连接循环，
    /// 让 `RuntimeReport` 不必等下一次 15 秒心跳才发出。
    failure_notify: tokio::sync::Notify,
    /// 最近一次**回滚/未确认**的失败目标版本（进程内 + 从 `upgrade-failed` 加载）。
    failed_target: Mutex<Option<upgrade::FailedTarget>>,
    /// 持久化失败目标的目录；测试 / 无持久化场景为 `None`。
    state_dir: Option<PathBuf>,
    attempt_lock: tokio::sync::Mutex<()>,
    /// 唤醒后台任务重新计算「当前计划 + 退避窗口」。
    wake: tokio::sync::Notify,
    /// 撤销 / 停服 / 退出后置 true：后台任务不再发起新尝试，并取消正在等待
    /// 下载的尝试（此时尚未落盘）。
    stopped: Arc<AtomicBool>,
    /// 二进制替换（rename）已提交。提交后 stop 只代表停服 / 自升级重启的
    /// SIGTERM，不能再取消正在进行的尝试或回滚已换上的二进制。
    committed: Arc<AtomicBool>,
    /// 只由 [`UpgradeControl::stop`] 触发，和 `wake` 分开，避免新期望态误唤醒
    /// 等待停止的 select。
    stop_notify: tokio::sync::Notify,
    /// 升级成功通知：后台任务写入新版本号，主循环据此走原有退出流程。
    done: tokio::sync::watch::Sender<Option<String>>,
}

impl UpgradeControl {
    #[cfg(test)]
    fn new() -> Self {
        Self::build(None)
    }

    /// 生产 / 重启持久化场景：加载 `upgrade_state_dir/upgrade-failed`。
    fn with_state_dir(state_dir: PathBuf) -> Self {
        Self::build(Some(state_dir))
    }

    fn build(state_dir: Option<PathBuf>) -> Self {
        let (done, _) = tokio::sync::watch::channel(None);
        let failed_target = state_dir.as_deref().and_then(upgrade::read_failed_target);
        if let Some(record) = &failed_target {
            tracing::info!(
                version = %record.version,
                "检测到升级失败标记：同一目标版本在冷却窗口内不再自动重装 / loaded the upgrade failure marker; the same target is suppressed for its cooldown"
            );
        }
        Self {
            plan: Mutex::new(None),
            retry: Mutex::new(upgrade::UpgradeRetry::new()),
            last_failure: Mutex::new(None),
            failure_notify: tokio::sync::Notify::new(),
            failed_target: Mutex::new(failed_target),
            state_dir,
            attempt_lock: tokio::sync::Mutex::new(()),
            wake: tokio::sync::Notify::new(),
            stopped: Arc::new(AtomicBool::new(false)),
            committed: Arc::new(AtomicBool::new(false)),
            stop_notify: tokio::sync::Notify::new(),
            done,
        }
    }

    /// 该失败目标版本还要等多久才能再尝试；`None` = 不阻止。
    fn failed_target_wait(&self, version: &str) -> Option<Duration> {
        let failed = self
            .failed_target
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        failed
            .as_ref()
            .and_then(|record| record.remaining(version, upgrade::unix_now_secs()))
    }

    fn clear_failed_target(&self) {
        let had_record = self
            .failed_target
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
            .is_some();
        if !had_record {
            return;
        }
        if let Some(dir) = &self.state_dir {
            if let Err(error) = upgrade::clear_failed_target(dir) {
                tracing::warn!(
                    path = %dir.display(),
                    %error,
                    "清除升级失败标记失败 / failed to clear the upgrade failure marker"
                );
            }
        }
    }

    /// 当前应上报给主控的替换前升级失败（若有）。
    ///
    /// `retry_after_secs` 按现有 [`upgrade::UpgradeRetry`] 的下一次尝试时间实时
    /// 计算（30s / 300s 退避），不改变重试语义。
    fn upgrade_failure_report(&self) -> Option<AgentUpgradeFailure> {
        let retry_after_secs = self
            .retry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .next_attempt_at()
            .map(|at| at.saturating_duration_since(Instant::now()).as_secs())
            .unwrap_or(0);
        let failure = self
            .last_failure
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()?;
        Some(AgentUpgradeFailure {
            version: failure.version,
            error: failure.error,
            retry_after_secs,
        })
    }

    /// 清空上一次替换前失败；此前有记录时唤醒主连接循环重新计算上报内容。
    fn clear_upgrade_failure(&self) {
        let had_failure = self
            .last_failure
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
            .is_some();
        if had_failure {
            self.failure_notify.notify_one();
        }
    }

    /// 主连接循环用：等待一次升级失败状态变化（`Notify` 会保存 permit，不会丢）。
    async fn wait_upgrade_failure_change(&self) {
        self.failure_notify.notified().await;
    }

    fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// 共享给升级执行器的停止标志；同步落盘/替换阶段也在检查点读取它。
    fn stop_flag(&self) -> Arc<AtomicBool> {
        self.stopped.clone()
    }

    /// 共享给升级执行器的「替换已提交」标记。
    fn committed_flag(&self) -> Arc<AtomicBool> {
        self.committed.clone()
    }

    fn is_committed(&self) -> bool {
        self.committed.load(Ordering::SeqCst)
    }

    /// 撤销 / 停服 / 退出：不再开始新升级，并唤醒/取消正在等待下载的尝试。
    fn stop(&self) {
        if !self.stopped.swap(true, Ordering::SeqCst) {
            self.stop_notify.notify_one();
        }
    }

    async fn wait_for_stop(&self) {
        if self.is_stopped() {
            return;
        }
        // stop() 在检查与等待之间触发时，Notify 会保存 permit，不会丢失。
        self.stop_notify.notified().await;
    }

    /// 记录最新期望态里的升级计划。
    ///
    /// 目标版本变化时重置退避，并清除**其它版本**的失败记录（同一版本的
    /// 持久失败记录保留，重启后仍要阻止重装）。计划消失或目标不新于当前
    /// Agent 版本时停止重试并清除失败记录：主控 900 秒超时清 target 后会
    /// 下发空计划，之后再次设置同一目标版本必须允许重试。
    fn observe_desired(&self, plan: Option<&AgentUpgradePlan>) {
        let mut stored = self
            .plan
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut retry = self
            .retry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let previous_version = stored.as_ref().map(|plan| plan.version.clone());
        match plan {
            Some(plan) if upgrade::should_upgrade(&plan.version, AGENT_VERSION) => {
                let target_changed = previous_version.as_deref() != Some(plan.version.as_str());
                if target_changed {
                    retry.reset();
                }
                *stored = Some(plan.clone());
                let clear_failed = {
                    let failed = self
                        .failed_target
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    target_changed
                        && failed.as_ref().is_some_and(|record| {
                            !upgrade::same_version(&record.version, &plan.version)
                        })
                };
                drop(stored);
                drop(retry);
                if clear_failed {
                    self.clear_failed_target();
                }
                if target_changed {
                    // 旧目标的替换前失败不再上报；同一目标的重试/失败状态保留。
                    self.clear_upgrade_failure();
                    // 只唤醒后台任务，不在这里发起下载。
                    self.wake.notify_one();
                }
            }
            _ => {
                *stored = None;
                retry.reset();
                drop(stored);
                drop(retry);
                // 目标被清除（升级超时 / 管理员清空 / 已不新于当前版本）：
                // 失败记录必须一起清掉，否则以后同一目标版本会被永久压制。
                self.clear_failed_target();
                self.clear_upgrade_failure();
            }
        }
    }

    fn next_step(&self) -> UpgradeStep {
        let stored = self
            .plan
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(plan) = stored.as_ref() else {
            return UpgradeStep::Idle;
        };
        let mut retry = self
            .retry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if retry.is_succeeded(&plan.version) {
            return UpgradeStep::Idle;
        }
        let now = Instant::now();
        // 持久失败冷却优先于 30s / 5min 退避：同一坏版本在冷却窗口内绝不重装。
        if let Some(remaining) = self.failed_target_wait(&plan.version) {
            return UpgradeStep::Wait(now + remaining);
        }
        if retry.is_due(&plan.version, now) {
            UpgradeStep::Due(plan.clone())
        } else {
            UpgradeStep::Wait(retry.next_attempt_at().unwrap_or(now))
        }
    }

    /// 拿到 attempt_lock 后重新确认：计划未变、未成功、退避已到期。
    fn is_due_target(&self, version: &str) -> bool {
        let stored = self
            .plan
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if stored.as_ref().is_none_or(|plan| plan.version != version) {
            return false;
        }
        let retry = self
            .retry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.failed_target_wait(version).is_some() {
            return false;
        }
        !retry.is_succeeded(version)
            && retry
                .next_attempt_at()
                .is_none_or(|at| Instant::now() >= at)
    }

    #[cfg(test)]
    fn pending_retry_deadline(&self) -> Option<Instant> {
        let stored = self
            .plan
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let plan = stored.as_ref()?;
        let retry = self
            .retry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if retry.is_succeeded(&plan.version) {
            return None;
        }
        if let Some(remaining) = self.failed_target_wait(&plan.version) {
            return Some(Instant::now() + remaining);
        }
        retry.next_attempt_at()
    }

    #[cfg(test)]
    fn is_target_succeeded(&self, version: &str) -> bool {
        self.retry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_succeeded(version)
    }

    fn subscribe_upgraded(&self) -> tokio::sync::watch::Receiver<Option<String>> {
        self.done.subscribe()
    }

    fn upgraded_version(&self) -> Option<String> {
        self.done.borrow().clone()
    }

    /// 记录一次尝试结果；返回 true 表示升级成功、后台任务可以结束。
    fn finish_attempt(
        &self,
        plan: &AgentUpgradePlan,
        result: Result<upgrade::UpgradeOutcome>,
    ) -> bool {
        match result {
            Ok(upgrade::UpgradeOutcome::Upgraded { version }) => {
                let matched = {
                    let stored = self
                        .plan
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    let matched = stored
                        .as_ref()
                        .is_some_and(|current| current.version == plan.version);
                    if matched {
                        self.retry
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .on_success(&plan.version);
                    }
                    matched
                };
                if matched {
                    self.clear_failed_target();
                    self.clear_upgrade_failure();
                }
                // 即使目标已在下载期间被替换，二进制也已经被这次尝试换掉了，
                // 主循环必须按升级成功退场。
                self.done.send_replace(Some(version.clone()));
                tracing::info!(%version, "agent upgrade applied; main loop will exit");
                true
            }
            Ok(upgrade::UpgradeOutcome::Noop) => {
                let matched = {
                    let stored = self
                        .plan
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    stored
                        .as_ref()
                        .is_some_and(|current| current.version == plan.version)
                };
                if matched {
                    self.retry
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .on_success(&plan.version);
                    self.clear_failed_target();
                    self.clear_upgrade_failure();
                }
                false
            }
            Err(error) => {
                let stored = self
                    .plan
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if stored
                    .as_ref()
                    .is_some_and(|current| current.version == plan.version)
                {
                    let retry_at = self
                        .retry
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .on_failure(&plan.version, Instant::now());
                    let error_text = format!("{error:#}");
                    // 记录最近一次**替换前**失败，供主连接循环在心跳 / 状态变化
                    // 时通过 RuntimeReport 回传主控；不改退避与持久失败目标语义。
                    *self
                        .last_failure
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                        Some(UpgradeFailureRecord {
                            version: plan.version.clone(),
                            error: error_text.clone(),
                        });
                    self.failure_notify.notify_one();
                    tracing::warn!(
                        version = %plan.version,
                        error = %error,
                        retry_after_secs = retry_at
                            .saturating_duration_since(Instant::now())
                            .as_secs(),
                        "agent upgrade attempt failed before replacement; retrying with in-memory backoff (no persistent failed-target marker)"
                    );
                } else {
                    tracing::debug!(
                        version = %plan.version,
                        error = %error,
                        "agent upgrade failed for a superseded target"
                    );
                }
                false
            }
        }
    }
}

/// 后台升级任务看到的下一步动作。
enum UpgradeStep {
    /// 没有待升级计划，或该目标已成功：等下一次期望态唤醒。
    Idle,
    /// 计划存在但还在退避窗口内：睡到该时间（或被新计划/停止唤醒）。
    Wait(Instant),
    /// 退避已到期，可以发起一次尝试。
    Due(AgentUpgradePlan),
}

/// 升级后台任务：串行执行下载 / 校验 / 替换，失败按退避重试。
///
/// 成功时把版本号写进 `control` 的通知，主循环收到后补发流量、清理 qdisc 并
/// 退出，让 systemd 拉起新二进制；失败只记录日志并进入退避。`stop()` 之后不再
/// 开始新尝试；正在进行的尝试会在下一个网络 await 点被取消（此时仍在下载 /
/// 校验阶段，尚未落盘），不会留下写了一半的二进制。
async fn run_upgrade_worker<U>(control: Arc<UpgradeControl>, cfg: Config, executor: Arc<U>)
where
    U: UpgradeExecutor + Send + Sync + 'static,
{
    loop {
        if control.is_stopped() {
            return;
        }
        match control.next_step() {
            UpgradeStep::Idle => {
                tokio::select! {
                    _ = control.wake.notified() => {}
                    _ = control.wait_for_stop() => return,
                }
            }
            UpgradeStep::Wait(deadline) => {
                tokio::select! {
                    _ = tokio::time::sleep_until(deadline.into()) => {}
                    _ = control.wake.notified() => {}
                    _ = control.wait_for_stop() => return,
                }
            }
            UpgradeStep::Due(plan) => {
                // 与既有实现一致：同一时刻只有一次升级尝试。
                let _guard = control.attempt_lock.lock().await;
                if control.is_stopped() {
                    return;
                }
                if !control.is_due_target(&plan.version) {
                    continue;
                }
                // stop 在替换提交前取消尝试；提交之后（例如自升级的
                // `systemctl restart` 停掉当前 service 并发出 SIGTERM）不能
                // 再取消，否则会把已替换的新二进制当作撤销处理。
                let mut attempt = executor.attempt(&plan, &cfg);
                let result = tokio::select! {
                    result = attempt.as_mut() => result,
                    _ = control.wait_for_stop(), if !control.is_committed() => return,
                };
                if control.is_stopped() && !control.is_committed() {
                    return;
                }
                if control.finish_attempt(&plan, result) {
                    return;
                }
            }
        }
    }
}

/// 启动后台升级任务；进程退出时由运行时终止，不需要主循环 join。
fn spawn_upgrade_worker<U>(
    control: Arc<UpgradeControl>,
    cfg: Config,
    executor: Arc<U>,
) -> tokio::task::JoinHandle<()>
where
    U: UpgradeExecutor + Send + Sync + 'static,
{
    tokio::spawn(run_upgrade_worker(control, cfg, executor))
}

/// 升级稳定确认任务：收到首次 Ack 后等待稳定窗口，再写 `upgrade-ok` 并停看门狗。
///
/// 独立后台任务而不是在 Ack 分支里 sleep：等待期间 WS 读循环、心跳和流量上报
/// 照常运行；即使期间断线重连，`LocalState` 里首次 Ack 的时间也不会重置。
/// 如果新版本在窗口内崩溃退出，该任务随进程消失，看门狗仍会按原计划回滚。
fn spawn_upgrade_confirm_worker(
    cfg: Config,
    local: Arc<LocalState>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let configured = cfg.upgrade_confirm_stable_secs;
        let watchdog_enabled =
            cfg.upgrade_watchdog_secs > 0 && !cfg.upgrade_systemd_run.trim().is_empty();
        let window = upgrade::effective_confirm_stable_secs(
            configured,
            cfg.upgrade_watchdog_secs,
            watchdog_enabled,
        );
        let requested = if configured == 0 {
            upgrade::DEFAULT_UPGRADE_CONFIRM_STABLE_SECS
        } else {
            configured
        };
        if window < requested {
            tracing::warn!(
                requested_secs = requested,
                effective_secs = window,
                watchdog_secs = cfg.upgrade_watchdog_secs,
                "升级确认稳定窗口超过看门狗可等待范围，已自动收窄 / upgrade confirm window exceeds the rollback watchdog window; clamped"
            );
        }
        let watchdog_unit = watchdog_enabled.then_some(upgrade::DEFAULT_WATCHDOG_UNIT);
        let window = Duration::from_secs(window);

        loop {
            let Some(acked_at) = local.upgrade_ack_at() else {
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            };
            let elapsed = acked_at.elapsed();
            if elapsed < window {
                let remaining = window - elapsed;
                tokio::time::sleep(remaining.min(Duration::from_millis(500))).await;
                continue;
            }

            let state_dir = std::path::PathBuf::from(&cfg.upgrade_state_dir);
            let result = tokio::task::spawn_blocking(move || {
                upgrade::confirm_upgrade(&state_dir, watchdog_unit, AGENT_VERSION)
            })
            .await;
            match result {
                Ok(Ok(true)) => {
                    tracing::info!(
                        stable_secs = window.as_secs(),
                        "升级稳定窗口已满，写入 upgrade-ok 并停止回滚看门狗"
                    );
                    break;
                }
                Ok(Ok(false)) => {
                    // pending 已被清理或目标版本不再是当前进程：不要替别的
                    // 升级确认，也不要停看门狗。
                    tracing::info!("待确认的升级目标已不匹配或已完成，停止稳定确认任务");
                    break;
                }
                Ok(Err(error)) => {
                    tracing::error!(
                        %error,
                        "稳定窗口已满但写入 upgrade-ok 失败；稍后重试，看门狗仍会在窗口到期时回滚"
                    );
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                Err(join_error) => {
                    tracing::error!(
                        error = %join_error,
                        "升级确认阻塞任务失败；稍后重试"
                    );
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
    })
}

/// 两个转发引擎的收敛集合。
///
/// 期望态里每条规则自带 `engine`，这里按引擎分流：`native` 交给原有的
/// [`forward::ForwardSupervisor`]（监听行为一字未改），`realm` 交给
/// [`realm::RealmSupervisor`]（一份配置 + 一个受管子进程），`nftables` 交给
/// [`nftables::NftablesSupervisor`]（内核 DNAT，不开用户态 socket）。
///
/// 三者共享同一份端口冲突校验（主控侧保证同一个端口只会有一条规则），
/// 所以这里可以放心让它们各自处理自己的端口。
struct ForwardEngines {
    native: forward::ForwardSupervisor,
    realm: realm::RealmSupervisor,
    nftables: nftables::NftablesSupervisor,
    tunnel: tunnel::TunnelSupervisor,
}

impl ForwardEngines {
    fn new(cfg: &Config) -> Self {
        let mut realm = realm::RealmSupervisor::new(
            cfg.realm_bin.clone(),
            cfg.state_dir.clone(),
            cfg.forward_bind.clone(),
        );
        realm.set_log_level(&cfg.realm_log_level);
        realm.set_process_mode(cfg.realm_process_mode);
        realm.set_max_workers(cfg.realm_max_workers);
        // realm 自身没有流量 API；启用可选的 nftables 端口计数（无 nft/权限时
        // 自动退回 null，不影响 realm 数据面）。
        realm.set_nft_bin(cfg.nft_bin.clone());
        Self {
            native: forward::ForwardSupervisor::new(cfg.forward_bind.clone())
                .with_tcp_limits(tcp_forward_limits(cfg)),
            realm,
            nftables: nftables::NftablesSupervisor::new(
                cfg.nft_bin.clone(),
                cfg.state_dir.clone(),
                cfg.forward_bind.clone(),
            )
            .with_conntrack_bin(cfg.conntrack_bin.clone()),
            tunnel: tunnel::TunnelSupervisor::new(),
        }
    }

    /// 先撤/建 nftables 表，再对齐 native、realm，最后给 native 一次重试机会。
    ///
    /// 引擎切换（同一条规则 native ↔ realm）时端口会短暂被另一边占着：
    /// native 的 apply 是幂等的，只重试绑定失败的规则，再跑一次就能在
    /// realm 释放端口后立刻恢复，不必等下一轮期望态。
    /// nftables 不占用端口；先处理它能保证 native 重新绑定时旧 DNAT 已撤掉。
    async fn apply(&mut self, desired: &[DesiredForward]) {
        let by_engine = |engine: ForwardEngine| -> Vec<DesiredForward> {
            desired
                .iter()
                .filter(|spec| spec.engine == engine)
                .cloned()
                .collect()
        };
        let nftables = by_engine(ForwardEngine::Nftables);
        let native = by_engine(ForwardEngine::Native);
        let realm = by_engine(ForwardEngine::Realm);
        let tunnel = by_engine(ForwardEngine::Tunnel);
        self.nftables.apply(&nftables).await;
        self.native.apply(&native).await;
        self.realm.apply(&realm).await;
        self.tunnel.apply(&tunnel).await;
        // 引擎切换时旧引擎可能还占着端口；native 的 apply 幂等，
        // 再跑一次就能在端口释放后立刻恢复。
        self.native.apply(&native).await;
    }

    /// 心跳周期对账：realm 子进程 / tunnel 端点退出、native 绑定失败退避到期、
    /// nftables 表被外部改动后不必等主控重新下发期望态。
    ///
    /// 各引擎互不阻塞：任一引擎本轮失败只会写日志和自己的状态，不会让另一个
    /// 引擎跳过对账。native 只重试退避到期的绑定失败规则（不影响正在监听的
    /// 其它规则），nftables 解析失败的规则也由自己的 reconcile 独立重试。
    async fn reconcile(&mut self) {
        self.nftables.reconcile().await;
        self.native.reconcile().await;
        self.realm.ensure_running().await;
        self.tunnel.reconcile().await;
    }

    /// 5 秒一次的轻量 realm worker 重试 tick：legacy 为空操作，per_rule 只按
    /// 各 worker 自己的退避（5s → 30s → 300s）拉起已退出/启动失败的 worker。
    async fn realm_retry_due(&mut self) {
        self.realm.retry_due().await;
    }

    /// 注册 Agent 主配置文件路径：realm 的热加载只读取这个文件的
    /// `realm_process_mode` 与 `realm_max_workers`。
    fn watch_config_file(&mut self, path: &Path) {
        self.realm.watch_config_file(path);
    }

    /// 轮询配置文件并热应用 realm 运行参数（不触碰 native / nftables / tunnel）。
    async fn reload_realm_config(&mut self) {
        self.realm.poll_config_file().await;
    }

    /// 本机 nftables 是否可用（心跳上报；旧 Agent 没有这个字段）。
    ///
    /// 探测本身是异步 + 2s 超时 + 60s 缓存：`reconcile()` 刚测过就命中缓存，
    /// 不会在心跳任务里 spawn 子进程。
    async fn nftables_available(&mut self) -> bool {
        self.nftables.available().await
    }

    /// 退出信号清理 nftables 表用；nft 规则不会随进程退出自动消失。
    fn nftables_cleanup(&self) -> nftables::NftablesCleanup {
        self.nftables.cleanup_handle()
    }

    /// 退出信号清理 per_rule worker 子进程与配置文件的同步句柄。
    fn realm_cleanup(&self) -> realm::RealmCleanup {
        self.realm.cleanup_handle()
    }

    /// 本机 realm 是否支持 transport（心跳上报；按二进制缓存，换二进制会重测）。
    ///
    /// 探测失败（超时 / 起不来 / 非零退出）是**未知**，上报 `null`：不能折叠成
    /// `false`，否则主控会把「暂时探测不到」当成「realm 不支持 transport」，
    /// 高负载时误伤整条加密链。
    async fn realm_transport(&mut self) -> Option<bool> {
        self.realm.transport_capability().await.as_known()
    }

    /// 测试用的状态快照：四个引擎各读自己的句柄，不会互相覆盖。
    ///
    /// 生产心跳改走 [`ForwardHeartbeatView`]（引擎已交给独立 worker）。
    #[cfg(test)]
    fn status_snapshot(&self) -> Vec<ForwardStatus> {
        let mut statuses = self.native.status_handle().snapshot();
        statuses.extend(self.realm.status_handle().snapshot());
        statuses.extend(self.nftables.status_handle().snapshot());
        statuses.extend(self.tunnel.status_handle().snapshot());
        statuses
    }
}

/// 心跳需要的转发引擎能力快照（realm transport / nftables 可用性）。
///
/// 这两项原先由 `sample_current_heartbeat` 直接调用 `&mut ForwardEngines`
/// 探测并缓存；`ForwardEngines` 移交给串行 worker 后，主循环改读 worker
/// 刷新的共享缓存，避免慢 apply 期间 Ping 为了拿能力值去等 worker。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ForwardCaps {
    realm_transport: Option<bool>,
    nftables_available: bool,
}

impl ForwardEngines {
    /// 探测并返回一份心跳能力快照（底层按二进制指纹 / TTL 缓存）。
    async fn probe_caps(&mut self) -> ForwardCaps {
        ForwardCaps {
            realm_transport: self.realm_transport().await,
            nftables_available: self.nftables_available().await,
        }
    }
}

/// 心跳只读的转发状态视图：状态句柄是 Arc，可脱离 supervisor 借用。
///
/// worker 独占 `ForwardEngines` 执行 apply / reconcile；主循环的 Ping 与
/// 周期心跳只读这个视图（状态句柄 + 能力缓存），不会为了采样状态去等
/// worker 的锁，也不会和 apply 争用 `ForwardEngines`。
#[derive(Clone)]
struct ForwardHeartbeatView {
    native: forward::ForwardStatusHandle,
    realm: realm::RealmStatusHandle,
    nftables: nftables::NftablesStatusHandle,
    tunnel: forward::ForwardStatusHandle,
    caps: Arc<Mutex<ForwardCaps>>,
}

impl ForwardHeartbeatView {
    /// 从当前引擎克隆状态句柄，并做一次能力探测作为初始缓存。
    async fn from_engines(engines: &mut ForwardEngines) -> Self {
        let caps = engines.probe_caps().await;
        Self {
            native: engines.native.status_handle(),
            realm: engines.realm.status_handle(),
            nftables: engines.nftables.status_handle(),
            tunnel: engines.tunnel.status_handle(),
            caps: Arc::new(Mutex::new(caps)),
        }
    }

    fn status_snapshot(&self) -> Vec<ForwardStatus> {
        let mut statuses = self.native.snapshot();
        statuses.extend(self.realm.snapshot());
        statuses.extend(self.nftables.snapshot());
        statuses.extend(self.tunnel.snapshot());
        statuses
    }

    fn caps(&self) -> ForwardCaps {
        *self
            .caps
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

fn should_apply(incoming: i64, applied: i64) -> bool {
    incoming > applied
}

/// 期望态里 xray 配置 + 受管文件的联合指纹；序列化失败时返回 `None`
/// （调用方按「配置变了」处理，宁可多收敛一次也不要把坏配置当成已应用）。
fn xray_fingerprint(state: &DesiredState) -> Option<String> {
    serde_json::to_vec_pretty(&state.xray)
        .ok()
        .map(|content| state::fingerprint(&content, &state.files))
}

/// 收到期望态后要不要跑整轮 `apply_state`。
///
/// 版本号只是快路径：主控可能用同一版本重发、运维也可能手工改过线上文件，
/// 因此「配置哈希变了」或「磁盘内容与缓存不一致」同样要收敛。只跳过
/// 「版本不更新 + 配置/文件都没变 + 磁盘未漂移」这种情况，避免每次重连都
/// 重启一次 xray（审计 A4）。
fn desired_needs_apply(state: &DesiredState, local: &LocalState, xray_config: &Path) -> bool {
    let applied = local.applied_version();
    // 旧版本期望态不能因为指纹不同就绕过版本单调性（见 run_desired_job 的
    // stale 拒绝）；这里同样按「不需要应用」返回，绝不覆盖更高版本。
    if applied > 0 && state.version < applied {
        return false;
    }
    let applied_fingerprint = local.applied_fingerprint();
    let desired_fingerprint = xray_fingerprint(state);
    let fingerprint_changed = match (&desired_fingerprint, &applied_fingerprint) {
        (Some(desired), Some(applied)) => desired != applied,
        // 没有缓存 / 序列化失败：都按「变了」处理，宁可多一次收敛。
        _ => true,
    };
    should_apply(state.version, applied)
        || fingerprint_changed
        || !local.applied_is_intact(xray_config)
        // 受管文件权限漂移（chmod 0644 等）：即使内容哈希和指纹一致也要重放。
        || !local.applied_files_match_desired_modes(&state.files)
        // 上次因 restart_command 为空只写了配置：必须再走一轮真正重启。
        || local.applied_needs_restart()
}

/// A6：连主控之前，先用上次收敛成功的本地规则恢复监听 / 隧道 / DNAT。
///
/// 只恢复 Agent 自己能重建的东西；xray 配置本来就在受管路径上，进程也还
/// 在跑，不需要（也不应该）为了「离线可用」重启它。
async fn restore_cached_local_rules(
    local: &LocalState,
    forwards: &mut ForwardEngines,
    tc_manager: &Arc<Mutex<tc::TcManager>>,
) {
    let Some(cached) = local.desired_snapshot() else {
        return;
    };
    tracing::info!(
        version = cached.version,
        forwards = cached.forwards.len(),
        nodes = cached.nodes.len(),
        "按本地缓存恢复转发规则，随后再连主控 / restoring local forwards from cache before contacting the master"
    );
    forwards.apply(&cached.forwards).await;
    let manager = tc_manager.clone();
    let nodes = cached.nodes.clone();
    // tc 是同步外部命令：放到 blocking 线程，别在启动阶段占住 tokio worker。
    if let Err(error) = tokio::task::spawn_blocking(move || {
        manager
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .apply(&nodes, Instant::now())
    })
    .await
    .unwrap_or_else(|join| {
        Err(anyhow::anyhow!(
            "按缓存恢复节点限速阻塞任务失败 / blocking cached tc restore task failed: {join}"
        ))
    }) {
        tracing::warn!(
            %error,
            "按缓存恢复节点限速失败（不影响转发监听）/ failed to restore node limits from cache"
        );
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    if std::env::args().any(|arg| arg == "--version" || arg == "-V") {
        println!("{}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    // 看门狗 helper 入口：必须在读配置之前处理。新版本如果连配置都读不了，
    // `--rollback-check` 仍然要能把旧二进制换回去。
    if let Some((ok_marker, backup, restart_command)) = rollback_args() {
        init_tracing();
        let outcome = match restart_command.as_deref() {
            Some(command) => upgrade::rollback_check_with(&ok_marker, &backup, command),
            None => upgrade::rollback_check(&ok_marker, &backup),
        };
        match outcome {
            Ok(outcome) => {
                tracing::info!(?outcome, "rollback check finished");
                return Ok(());
            }
            Err(e) => {
                tracing::error!(error = %e, "rollback check failed");
                return Err(e);
            }
        }
    }

    init_tracing();

    let path = std::env::args()
        .skip_while(|a| a != "-c")
        .nth(1)
        .or_else(|| std::env::var("PIERWAVE_CONFIG").ok())
        .unwrap_or_else(|| "/etc/pierwave-agent/config.toml".into());
    let cfg = Config::load(std::path::Path::new(&path))?;
    // 启动前拒绝「明文 ws:// 连非回环主控」，除非运维显式设置
    // PIERWAVE_AGENT_ALLOW_INSECURE=1 承担风险。
    cfg.check_transport_security(allow_insecure_from_env())
        .with_context(|| format!("配置安全校验未通过：{path}"))?;
    tracing::info!(%path, master = %cfg.master_url, "agent starting");

    // 启动自检：升级前落下的秘密文件可能是 0644（旧版本按 umask 写），
    // 这里统一 warn + 收紧，避免同机其它用户读到 token / 私钥 / 配置。
    harden_existing_secret_files(&cfg, Path::new(&path));
    // 自升级只换二进制：旧节点上的默认 unit / 缺少的新配置字段在这里补齐，
    // 手改的 unit 与已有配置值一律保留。
    install_migrate::run_startup_migration(Path::new(&path), Path::new(&cfg.unit_path));

    // 发行版 / 虚拟化在进程生命周期内不会变：只在这里采集一次，心跳只读缓存。
    // 这样每 15 秒的心跳不会 fork `systemd-detect-virt`。
    let system_info = system_info::collect();
    tracing::info!(
        os_name = system_info.os_name.as_deref().unwrap_or("-"),
        os_version = system_info.os_version.as_deref().unwrap_or("-"),
        virt = system_info.virt.as_deref().unwrap_or("-"),
        "collected system info"
    );

    // 上次升级是否已经确认成功：成功就清标记；遗留的旧版本 pending 也在这里清理。
    let current_exe = std::env::current_exe().ok();
    if let Err(e) = upgrade::startup_check(
        Path::new(&cfg.upgrade_state_dir),
        AGENT_VERSION,
        current_exe.as_deref(),
        cfg.upgrade_watchdog_secs,
    ) {
        tracing::warn!(error = %e, "启动自检失败（继续运行）");
    }

    // 断线重连：指数退避，上限 60s。
    // 流量幂等身份 / seq / 采样基线都放在重连循环外：同一进程内不变，
    // 重连后既不会换 id，也不会把已经上报过的累计流量再报一遍。
    let local = LocalState::load(&cfg);
    // 流量待确认状态（pending / 冻结队列 / 已确认基线 / boot_id）跨进程恢复。
    // 文件绑定 token 指纹，换 token 时丢弃；换服务器时在注册 Ack 处
    // `bind_server` / `reset` 再丢弃，绝不把旧服务器的增量报给新服务器。
    let stats_query_timeout_ms = if cfg.stats_query_timeout_ms == 0 {
        traffic::DEFAULT_STATS_QUERY_TIMEOUT_MS
    } else {
        cfg.stats_query_timeout_ms
    };
    // 每次采样在读取 stats 前后各读一次 xray 主进程的 generation（systemd
    // MainPID + 启动时间）：两次相同才接受快照，防止恰在两步之间重启时把
    // 旧计数配上新 generation。只有平台支持 systemd 时才装配探针；不支持
    // （macOS / 无 systemd 容器）时不装配，保持旧的「计数器回退 = 重启」判断。
    let mut traffic_sampler = TrafficSampler::load(
        Path::new(&cfg.state_dir),
        &state::token_fingerprint(&cfg.token),
    )
    .with_query_timeout(Duration::from_millis(stats_query_timeout_ms));
    if traffic::generation_probe_available() {
        let xray_unit_for_traffic = cfg.xray_unit_name().to_string();
        traffic_sampler = traffic_sampler.with_generation_probe(move || {
            traffic::probe_systemd_generation(&xray_unit_for_traffic)
        });
    }
    let sampler = Arc::new(tokio::sync::Mutex::new(traffic_sampler));
    // 流量幂等身份（持久化在 traffic-state.json，跨进程重启沿用）。
    // 注意：它与 Hello.boot_id（协议 38 的进程级身份）语义不同，不能混用。
    let traffic_boot_id = sampler.lock().await.boot_id().to_string();
    // 协议 38：持久化实例身份（state_dir/instance-id）。首次启动生成，
    // 后续启动沿用；I/O 失败时记 error 并回退到进程级随机值，不阻断启动。
    let instance_id = match state::load_or_create_instance_id(Path::new(&cfg.state_dir)) {
        Ok(instance_id) => instance_id,
        Err(error) => {
            tracing::error!(
                path = %state::instance_id_path(Path::new(&cfg.state_dir)).display(),
                %error,
                "读取或生成 Agent 实例身份失败，回退为进程级随机身份 / failed to load or create the agent instance id; falling back to an ephemeral id"
            );
            uuid::Uuid::new_v4().to_string()
        }
    };
    let process_boot_id = new_process_boot_id();
    let xray = Arc::new(XrayControl::new());
    // 进程重启（尤其主控不可达）时不能等首份期望态才启用看门狗：只有本 Agent
    // 写的已应用清单仍与磁盘一致，才说明这台主机上的 xray 配置是受管的。
    if xray_watchdog_should_restore_on_startup(&cfg, &local) {
        xray.enable();
        tracing::info!(
            "检测到本 Agent 写下的已应用清单且磁盘一致，启动时直接启用看门狗 / found an Agent-written applied manifest matching disk; watchdog enabled at startup"
        );
    }
    let context = AgentContext {
        traffic_boot_id,
        instance_id,
        process_boot_id,
        system_info,
        cpu_sampler: Mutex::new(cpu::CpuSampler::new()),
        local: Arc::new(local),
        xray,
        upgrade: Arc::new(UpgradeControl::with_state_dir(PathBuf::from(
            &cfg.upgrade_state_dir,
        ))),
        started: std::time::Instant::now(),
    };
    // 自升级放独立后台任务：下载 / 校验 / 替换的耗时不再阻塞心跳、流量上报
    // 与主控消息。进程退出时运行时直接终止该任务，不需要主循环 join。
    let _upgrade_worker = spawn_upgrade_worker(
        context.upgrade.clone(),
        cfg.clone(),
        Arc::new(RealUpgradeExecutor {
            stop: context.upgrade.stop_flag(),
            committed: context.upgrade.committed_flag(),
        }),
    );
    // 升级后的稳定等待与确认独立于连接循环：Ack 只负责记录起点，满窗后
    // 再写 upgrade-ok / 停看门狗，避免坏版本被过早确认。
    let _upgrade_confirm_worker = spawn_upgrade_confirm_worker(cfg.clone(), context.local.clone());
    // xray 周期看门狗：不依赖配置变更或 WebSocket 心跳，进程被外部杀掉后
    // 下一个周期就会执行 restart_command 拉起。
    {
        let watchdog_cfg = cfg.clone();
        let control = context.xray.clone();
        let watchdog_sampler = sampler.clone();
        tokio::spawn(async move {
            run_xray_watchdog(watchdog_cfg, control, watchdog_sampler).await;
        });
    }
    let mut backoff = ReconnectBackoff::default();
    // 探测任务跨重连常驻：每轮结果写进缓存，心跳只读缓存，不阻塞发送。
    let probe_cache = probe::spawn(
        cfg.probe_target.clone(),
        cfg.probe_timeout_ms,
        cfg.probe_interval_secs,
    );
    // 流量采样循环独立于 WebSocket 连接循环：断线 / 重连退避期间仍按
    // stats_interval_secs 采样，把计数器增长写入 pending / 冻结队列，重连后
    // 由 Ack 分支按同一 seq 补报（不会因为连接循环退出而漏计）。
    {
        let sampler = sampler.clone();
        let command = cfg.stats_query_command.clone();
        let interval = Duration::from_secs(cfg.stats_interval_secs.max(1));
        tokio::spawn(run_traffic_sampler_loop(sampler, command, interval));
    }
    // 端口转发监听跨重连常驻：断线时继续服务，重连后主控重放期望态只做空 diff。
    let mut forward_engines = ForwardEngines::new(&cfg);
    // realm 的 realm_process_mode / realm_max_workers 支持运行时热加载；
    // 其余字段的变化只提示需要重启 Agent，不在这里重新加载整份配置。
    forward_engines.watch_config_file(Path::new(&path));
    // nft 表不会随进程退出自动消失：信号处理任务持有清理句柄，优雅退出时删除。
    let nft_cleanup = forward_engines.nftables_cleanup();
    let nft_cleanup_for_revocation = nft_cleanup.clone();
    // SIGTERM 路径原来直接 process::exit，不会走 RealmSupervisor 的 Drop；
    // per_rule 的 worker 子进程与配置由这个句柄同步清理（legacy 为空操作）。
    let realm_cleanup = forward_engines.realm_cleanup();
    // tc 状态跨重连保留：断线期间安全阀仍要能删掉自己的 qdisc，所以单独起一个
    // 每秒检查一次的看门狗，而不是只在 websocket 的 select 循环里检查。
    let tc_manager = Arc::new(Mutex::new(tc::TcManager::new(
        cfg.tc_interface.clone(),
        PathBuf::from(&cfg.tc_state_path),
    )));
    {
        // 上次进程可能被杀，先收敛残留的 1f00: 并恢复原始根队列。
        // tc 是同步外部命令：放到 blocking 线程执行，不占住 tokio worker。
        let manager = tc_manager.clone();
        let _ = tokio::task::spawn_blocking(move || {
            manager
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .recover_startup();
        })
        .await;
    }
    {
        let manager = tc_manager.clone();
        let upgrade = context.upgrade.clone();
        tokio::spawn(async move {
            wait_for_shutdown_signal().await;
            // 退出前停止升级调度，避免关机过程中又开始新的下载 / 替换。
            upgrade.stop();
            // 清理会同步执行 tc / nft 等外部命令（有超时上限），放到 blocking
            // 线程里，避免退出路径卡住 tokio 调度。
            let _ = tokio::task::spawn_blocking(move || {
                let mut guard = manager
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard.cleanup();
                nft_cleanup.cleanup();
                realm_cleanup.cleanup();
            })
            .await;
            tracing::info!("收到退出信号，已清理节点限速、nftables 表与 realm worker");
            std::process::exit(0);
        });
    }
    {
        let manager = tc_manager.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            loop {
                tick.tick().await;
                // safety_check 会同步执行 tc 外部命令（已带超时）：放到 blocking
                // 线程，慢 tc 不能拖住 WS 主循环。
                let current = manager.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    let mut guard = current
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    guard.safety_check(Instant::now());
                })
                .await;
            }
        });
    }
    // A6：主控不可达时也要继续服务。把上次收敛成功的本地规则先恢复，再连主控；
    // 连上之后照常按新期望态收敛（多退少补，不需要额外的「离线模式」分支）。
    restore_cached_local_rules(&context.local, &mut forward_engines, &tc_manager).await;
    let mut replacement_backoff = ReplacementBackoff::default();
    loop {
        // 升级可能在断线期间完成：不再等下一次连接，直接清理并退出。
        if let Some(version) = context.upgrade.upgraded_version() {
            exit_after_upgrade(&tc_manager, &version);
        }
        let attempt_started = Instant::now();
        // 期望态 worker 在 `run_once` 结束时把 `ForwardEngines` 交还；下一轮
        // 重连 / 撤销清理继续复用同一份引擎（监听与子进程不丢）。
        let (outcome, returned_engines) = run_once(
            &cfg,
            &context,
            &sampler,
            &probe_cache,
            &tc_manager,
            forward_engines,
        )
        .await;
        forward_engines = returned_engines;
        match outcome {
            Ok(()) => {
                replacement_backoff.reset();
                // 没有 Close 帧的干净 EOF 也要退避：立即重连等于空转。
                tracing::warn!(
                    delay_secs = CLEAN_CLOSE_BACKOFF_SECS,
                    "connection ended without a close frame; reconnecting with backoff"
                );
                backoff.reset();
                wait_reconnect_backoff_reloading_realm(
                    &context.upgrade,
                    &mut forward_engines,
                    Duration::from_secs(CLEAN_CLOSE_BACKOFF_SECS),
                )
                .await;
            }
            Err(e) => {
                // 只有「收到过 Ack 且本次会话持续足够久」的稳定连接才重置退避；
                // 立即断开的热循环继续沿用当前退避档位。
                // 稳定性从收到 Ack 起算（不是从 TCP 建连起算）：连接慢但刚
                // 注册就断开的会话不算稳定。
                let acked_elapsed = context.local.connection_acked_elapsed().unwrap_or_default();
                let stable = connection_is_stable(acked_elapsed, context.local.connection_acked());
                let base_delay = backoff.delay_for(stable);
                if stable {
                    tracing::info!(
                        "connection was stable after ack; resetting reconnect backoff / 稳定连接断线后退避重置"
                    );
                }
                match reconnect_decision(&e, base_delay) {
                    ReconnectDecision::Stop => {
                        // 撤销后停止调度：不再开始新升级，正在等待下载的尝试被取消。
                        context.upgrade.stop();
                        tracing::error!(
                            error = %e,
                            "master revoked this server; entering safe state / 主控已撤销本服务器，进入安全态"
                        );
                        enter_revoked_safe_state(
                            &cfg,
                            &mut forward_engines,
                            &tc_manager,
                            &nft_cleanup_for_revocation,
                            &context.local,
                            &context.xray,
                        )
                        .await;
                        return Ok(());
                    }
                    ReconnectDecision::Retry { delay } => {
                        let delay = if connection_replaced(&e) {
                            if attempt_started.elapsed() >= ReplacementBackoff::STABLE_RESET {
                                replacement_backoff.reset();
                            }
                            let replacement_delay = replacement_backoff.next_delay_secs();
                            let delay = delay.max(replacement_delay);
                            if replacement_backoff.is_repeated() {
                                tracing::error!(
                                    error = %e,
                                    delay_secs = delay,
                                    replacements = replacement_backoff.consecutive,
                                    "connection was replaced again by another agent using the same token; \
                                     stop the duplicate agent instances (two agents with one token keep kicking each other) \
                                     / 连接再次被同 token 的另一个 Agent 顶替；请停掉重复实例（两个同 token 的 Agent 会循环互踢）"
                                );
                            } else {
                                tracing::warn!(
                                    error = %e,
                                    delay_secs = delay,
                                    "another agent using the same token replaced this connection; \
                                     if this is not a planned switch, stop the duplicate agent instance \
                                     / 本连接被同 token 的另一个 Agent 实例顶替；若非计划内切换请停止重复实例"
                                );
                            }
                            delay
                        } else {
                            replacement_backoff.reset();
                            delay
                        };
                        tracing::warn!(error = %e, backoff = base_delay, delay_secs = delay, "connection dropped");
                        wait_reconnect_backoff_reloading_realm(
                            &context.upgrade,
                            &mut forward_engines,
                            Duration::from_secs(delay),
                        )
                        .await;
                        backoff.advance();
                    }
                }
            }
        }
    }
}

/// 等 SIGINT / SIGTERM；收到后由调用方清理 tc 再退出。
async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        let mut terminate =
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(signal) => Some(signal),
                Err(error) => {
                    tracing::warn!(%error, "注册 SIGTERM 失败，只监听 Ctrl-C");
                    None
                }
            };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                match &mut terminate {
                    Some(signal) => { signal.recv().await; }
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn init_tracing() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,pierwave_agent=debug".into()),
        )
        .init();
}

/// 解析 `pierwave-agent --rollback-check <ok-marker> <backup-path> [restart-command]`。
///
/// 第三个参数是可选的：升级时的重启命令可能被配置成非默认值，回滚必须用同一条。
/// 参数不全时直接退 2：这是看门狗调用的内部入口，不能悄悄当成正常启动。
fn rollback_args() -> Option<(PathBuf, PathBuf, Option<String>)> {
    let args: Vec<String> = std::env::args().collect();
    let idx = args.iter().position(|arg| arg == "--rollback-check")?;
    if idx + 2 >= args.len() {
        eprintln!(
            "用法: pierwave-agent --rollback-check <ok-marker> <backup-path> [restart-command]"
        );
        std::process::exit(2);
    }
    Some((
        PathBuf::from(&args[idx + 1]),
        PathBuf::from(&args[idx + 2]),
        args.get(idx + 3).cloned(),
    ))
}

/// 干净关闭（EOF / 普通 Close）后的最小重连退避。
///
/// 之前 `Ok(())` 分支直接重连、不 sleep：主控用 Close 关闭连接时 Agent 会立刻
/// 重新握手，两个共享同一 token 的实例会互相顶替成热循环。
const CLEAN_CLOSE_BACKOFF_SECS: u64 = 1;

/// 连接持续这么久且收到过 Ack，才视为「稳定」，断线后重置指数退避。
///
/// 立即断开的热循环（握手后马上被 Close / 网络抖动）一定达不到这个时长，
/// 不会被误重置成 1s 反复重连。
const STABLE_CONNECTION_SECS: u64 = 30;

/// 外层重连指数退避状态（1 → 2 → 4 → … → 60s）。
///
/// 抽成独立状态机便于单测：只有稳定连接（收到 Ack 且会话持续
/// [`STABLE_CONNECTION_SECS`]）后的断线才把下一档重置回 1s；短连接不重置，
/// 继续按当前退避档位翻倍。干净 EOF（`Ok(())`）仍按原有语义重置。
#[derive(Debug, Clone, Copy)]
struct ReconnectBackoff {
    next: u64,
}

impl Default for ReconnectBackoff {
    fn default() -> Self {
        Self { next: 1 }
    }
}

impl ReconnectBackoff {
    fn reset(&mut self) {
        self.next = 1;
    }

    /// 本次断线要等的秒数；`stable = true` 时先重置回 1s。
    fn delay_for(&mut self, stable: bool) -> u64 {
        if stable {
            self.reset();
        }
        self.next
    }

    /// 一次重连等待结束后把档位翻倍（封顶 60s）。
    fn advance(&mut self) {
        self.next = (self.next * 2).min(60);
    }
}

/// 本次连接是否算「稳定」：必须收到过 Ack 且会话持续满
/// [`STABLE_CONNECTION_SECS`]。两个条件缺一不可，防止握手后立即断开的热循环
/// 被误重置退避。
fn connection_is_stable(elapsed: Duration, acked: bool) -> bool {
    acked && elapsed >= Duration::from_secs(STABLE_CONNECTION_SECS)
}

/// 主控 Close(AWAY, 1001)：通常表示「这条连接被同 token 的新连接顶替」，
/// 用更长的最小退避避免两个实例互相顶替。
const AWAY_CLOSE_BACKOFF_SECS: u64 = 5;
const AWAY_CLOSE_CODE: u16 = 1001;

/// 主控主动 Close 时返回的错误；外层重连循环据此选择最小退避。
#[derive(Debug)]
struct MasterClosed {
    code: Option<u16>,
    reason: String,
}

impl std::fmt::Display for MasterClosed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let code = self
            .code
            .map(|code| code.to_string())
            .unwrap_or_else(|| "none".into());
        if self.reason.is_empty() {
            write!(f, "master closed the connection (code {code})")
        } else {
            write!(
                f,
                "master closed the connection (code {code}): {}",
                self.reason
            )
        }
    }
}

impl std::error::Error for MasterClosed {}

/// 主控通知「服务器已删除」的私有 Close code（与 crates/master 同步）。
const SERVER_DELETED_CLOSE_CODE: u16 = 4004;
/// 主控通知「token 已重置」的私有 Close code（与 crates/master 同步）。
const TOKEN_RESET_CLOSE_CODE: u16 = 4005;

/// 主控明确撤销本服务器（token 无效 / 服务器已删除 / token 已重置）时返回的错误。
///
/// 外层重连循环看到它就不再退避重连，而是停止自己管理的 xray / 转发 / 隧道
/// 并清空本地缓存，进入安全态。普通网络错误、主控临时故障不会构造它。
#[derive(Debug)]
struct AuthRejected {
    reason: String,
}

impl std::fmt::Display for AuthRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "master rejected this agent permanently: {}", self.reason)
    }
}

impl std::error::Error for AuthRejected {}

fn auth_rejected_error(reason: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(AuthRejected {
        reason: reason.into(),
    })
}

/// 主控 `Error` 消息里哪些是「永久拒绝」而不是临时故障。
///
/// `temporary auth error`（主控查库失败）必须继续重试；`invalid token` 与
/// `too many auth failures`（token 不存在且该 IP 已被锁定）继续重连只会循环。
fn master_auth_rejection(message: &str) -> Option<&'static str> {
    match message.trim().to_ascii_lowercase().as_str() {
        "invalid token" => Some("invalid token"),
        "too many auth failures" => Some("too many auth failures"),
        _ => None,
    }
}

/// Close 帧是否是主控明确的撤销/鉴权拒绝。
///
/// 优先按 4004/4005 私有 code；reason 仅作兜底（例如未来主控换 code 但
/// 保留可读原因）。标准 AWAY(1001)（连接顶替）和普通网络断线不算撤销。
fn close_revocation(code: Option<u16>, reason: &str) -> Option<&'static str> {
    match code {
        Some(SERVER_DELETED_CLOSE_CODE) => return Some("server deleted"),
        Some(TOKEN_RESET_CLOSE_CODE) => return Some("token reset"),
        _ => {}
    }
    let reason = reason.trim().to_ascii_lowercase();
    if reason.contains("server deleted") {
        Some("server deleted")
    } else if reason.contains("token reset") || reason.contains("token rotated") {
        Some("token reset")
    } else if reason.contains("invalid token") || reason.contains("too many auth failures") {
        Some("invalid token")
    } else {
        None
    }
}

fn master_closed_error(code: Option<u16>, reason: String) -> anyhow::Error {
    anyhow::Error::new(MasterClosed { code, reason })
}

/// 重连前至少等多久（秒）。Close 帧有下限，其它错误沿用指数退避。
fn reconnect_delay(error: &anyhow::Error, backoff: u64) -> u64 {
    let floor = match error.downcast_ref::<MasterClosed>() {
        Some(closed) if closed.code == Some(AWAY_CLOSE_CODE) => AWAY_CLOSE_BACKOFF_SECS,
        Some(_) => CLEAN_CLOSE_BACKOFF_SECS,
        None => 0,
    };
    backoff.max(floor)
}

/// 外层循环对一次断线/失败的处理：继续退避重试，还是永久停服进入安全态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReconnectDecision {
    Stop,
    Retry { delay: u64 },
}

fn reconnect_decision(error: &anyhow::Error, backoff: u64) -> ReconnectDecision {
    if error.downcast_ref::<AuthRejected>().is_some() {
        ReconnectDecision::Stop
    } else {
        ReconnectDecision::Retry {
            delay: reconnect_delay(error, backoff),
        }
    }
}

/// 这次 Close 是否是「同 token 的另一个 Agent 实例顶替了本连接」。
///
/// 主控对重复 token 目前只做顶替（AWAY 1001 + reason "agent connection
/// replaced"），既不拒绝第二条连接也不提示运维。Agent 不能因此停服（顶替也
/// 可能来自正常升级/迁移），只能退避重连并输出可定位的诊断日志。
fn connection_replaced(error: &anyhow::Error) -> bool {
    error.downcast_ref::<MasterClosed>().is_some_and(|closed| {
        closed.code == Some(AWAY_CLOSE_CODE)
            && closed.reason.to_ascii_lowercase().contains("replaced")
    })
}

/// 连续被同 token 新连接顶替后的退避：5s → 10s → … → 300s 封顶。
///
/// 两个共享同一 token 的实例会无限互相顶替；不改协议、不新增「赢家选举」的
/// 情况下 Agent 无法安全停掉其中一方（另一个实例可能确实在别的机器上），
/// 所以这里只把轮换周期指数拉长，并持续打「疑似重复部署」诊断。连接稳定超过
/// [`ReplacementBackoff::STABLE_RESET`] 后再被顶替视为正常切换，重新计数。
#[derive(Debug, Default)]
struct ReplacementBackoff {
    consecutive: u32,
}

impl ReplacementBackoff {
    const MAX_DELAY_SECS: u64 = 300;
    const STABLE_RESET: Duration = Duration::from_secs(600);

    fn next_delay_secs(&mut self) -> u64 {
        let shift = self.consecutive.min(6);
        self.consecutive = self.consecutive.saturating_add(1);
        AWAY_CLOSE_BACKOFF_SECS
            .saturating_mul(1u64 << shift)
            .min(Self::MAX_DELAY_SECS)
    }

    fn reset(&mut self) {
        self.consecutive = 0;
    }

    /// `next_delay_secs` 之后是否已经进入「重复顶替」区间。
    fn is_repeated(&self) -> bool {
        self.consecutive >= 2
    }
}

/// 删除 Agent 自己管理的 xray 配置及派生副本：配置本体、备份、校验暂存文件。
///
/// 只按配置路径与现有命名规则识别，避免误删同目录的运维自建文件：
/// `<xray_config_path>`、`<xray_config_path><backup_suffix>`、
/// `config.new.json`（当前校验暂存）以及旧版本可能留下的 `config.json.new`。
/// 受管证书/私钥、realm 与 nftables 配置不在这里处理。
///
/// 删除失败只 `warn`：配置清理是进入安全态的加固步骤，不能因为只读挂载或
/// 权限问题让撤销流程卡住，其它服务的停止与缓存清理必须照常完成。
fn remove_managed_xray_files(cfg: &Config) {
    let path = Path::new(&cfg.xray_config_path);
    if path.as_os_str().is_empty() {
        tracing::warn!(
            "xray_config_path 为空，跳过删除受管 xray 配置 / xray_config_path is empty; skipping managed xray config cleanup"
        );
        return;
    }
    let backup_suffix = match cfg.backup_suffix.as_deref() {
        Some(suffix) if !suffix.is_empty() => suffix,
        _ => DEFAULT_BACKUP_SUFFIX,
    };
    let candidates = [
        path.to_path_buf(),
        with_suffix(path, backup_suffix),
        xray_staging_path(path),
        // 旧版本曾把校验暂存写成 `config.json.new`；升级后可能仍残留在磁盘上。
        with_suffix(path, ".new"),
    ];
    let mut seen: Vec<PathBuf> = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        if seen.contains(&candidate) {
            continue;
        }
        seen.push(candidate.clone());
        match std::fs::remove_file(&candidate) {
            Ok(()) => tracing::info!(
                path = %candidate.display(),
                "已删除 Agent 管理的 xray 配置派生文件 / removed agent-managed xray config file"
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => tracing::warn!(
                path = %candidate.display(),
                %error,
                "删除 Agent 管理的 xray 配置派生文件失败（继续进入安全态）/ failed to remove agent-managed xray config file; continuing into the safe state"
            ),
        }
    }
}

/// 停止 Agent 自己管理的全部服务并清空本地缓存。
///
/// 主控删除服务器 / 重置 token 后调用：先停 xray（命令受 `restart_timeout_secs`
/// 约束），再停 native/realm/nftables/隧道转发、节点限速与 nftables 表，删除
/// Agent 管理的 xray 配置/备份/临时文件，最后清两份缓存，避免 Agent 被重新
/// 拉起时按旧缓存恢复监听、也避免主机重启后 systemd 用残留配置拉起 xray。
/// 单步失败只记日志，不能因为某个外部命令失败而漏停其它服务。
async fn stop_managed_services_for_revocation(
    cfg: &Config,
    forwards: &mut ForwardEngines,
    tc_manager: &Arc<Mutex<tc::TcManager>>,
    nft_cleanup: &nftables::NftablesCleanup,
    local: &LocalState,
    xray: &XrayControl,
) {
    // 先关闭看门狗，再拿锁停服：看门狗若正在重启，会被这份锁挡住；
    // 停服完成后它看到 active=false 就不会再把 xray 拉起来。
    xray.disable();
    let _guard = xray.lock.lock().await;
    if cfg.xray_stop_command.trim().is_empty() {
        tracing::warn!(
            "xray_stop_command 为空，跳过停止 xray / xray_stop_command is empty; skipping the xray stop"
        );
    } else {
        let timeout = Duration::from_secs(cfg.restart_timeout_secs.max(1));
        let command = cfg.xray_stop_command.clone();
        match tokio::task::spawn_blocking(move || run_program_bounded(&command, None, timeout))
            .await
        {
            Ok(Ok(out)) if out.status.success() => {
                tracing::info!("已停止 xray / stopped xray after master revocation");
            }
            Ok(Ok(out)) => {
                let detail = command_output(&out);
                tracing::warn!(
                    command = %cfg.xray_stop_command,
                    %detail,
                    "停止 xray 失败（继续停其它服务）/ stopping xray failed; continuing with the other services"
                );
            }
            Ok(Err(error)) => tracing::warn!(
                command = %cfg.xray_stop_command,
                %error,
                "停止 xray 命令执行失败（继续停其它服务）/ failed to run the xray stop command; continuing with the other services"
            ),
            Err(error) => tracing::warn!(
                command = %cfg.xray_stop_command,
                %error,
                "停止 xray 阻塞任务失败（继续停其它服务）/ blocking xray stop task failed; continuing with the other services"
            ),
        }
    }
    forwards.apply(&[]).await;
    // nft / tc 清理会同步执行外部命令（已带超时）：放到 blocking 线程。
    let nft = nft_cleanup.clone();
    let tc = tc_manager.clone();
    let _ = tokio::task::spawn_blocking(move || {
        nft.cleanup();
        tc.lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .cleanup();
    })
    .await;
    remove_managed_xray_files(cfg);
    local.clear_caches();
    tracing::warn!(
        "已停止 xray / 转发 / 隧道，删除受管 xray 配置并清空本地缓存 / stopped xray, forwards and tunnels, removed managed xray config and cleared local caches"
    );
}

/// 被主控撤销后进入安全态：服务已停、缓存已清，进程保持休眠直到运维重新
/// 安装/更新 token 后重启。保持进程存活而不是退出，是为了避免 systemd
/// `Restart=always` 让 Agent 反复重连并被拒绝。
async fn enter_revoked_safe_state(
    cfg: &Config,
    forwards: &mut ForwardEngines,
    tc_manager: &Arc<Mutex<tc::TcManager>>,
    nft_cleanup: &nftables::NftablesCleanup,
    local: &LocalState,
    xray: &XrayControl,
) {
    stop_managed_services_for_revocation(cfg, forwards, tc_manager, nft_cleanup, local, xray).await;
    tracing::error!(
        "主控已删除服务器或重置 token，Agent 进入安全态并停止对外服务；请在面板重新获取安装命令或更新 token 后重启 Agent / \
         the master deleted this server or reset its token; the agent is parked in a safe state with all managed services stopped. \
         Reinstall from the panel or update the token and restart the agent"
    );
    std::future::pending::<()>().await;
}

/// 与主控的 WebSocket 连接类型（`connect_async` 的返回值）。
type AgentSocket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// 主控协议 35 起才回 `TrafficAck`；更旧的版本继续「发送成功即 ack」。
///
/// 旧主控完全不认识确认消息，若 Agent 也等确认就会永远停在 pending、再也不
/// 采样。升级期必须按注册 Ack 里的版本选择行为。
fn requires_traffic_ack(master_protocol_version: u32) -> bool {
    master_protocol_version >= TRAFFIC_ACK_PROTOCOL_VERSION
}

/// 当前 pending 批已发出、尚未**全部**确认的流量分块。
///
/// `seq` 是最早仍未确认分块的序号（日志与超时用）；`sent_at` 是整批最近
/// 一次发送的时间。分块可能乱序/重复确认：只要还有未确认分块就保持该状态，
/// 全部确认（`TrafficSampler::confirm` 返回 true 且 `has_pending()` 为 false）
/// 后清空。`sent_at` 超时不会推进基线、不会丢 pending，只会重发未确认分块。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AwaitingTrafficAck {
    seq: u64,
    sent_at: Instant,
}

impl AwaitingTrafficAck {
    fn new(seq: u64) -> Self {
        Self {
            seq,
            sent_at: Instant::now(),
        }
    }
}

/// 主控 `TrafficAck` 的默认等待超时（毫秒）。主控落库失败时不会 Ack，
/// Agent 超时后用同一个 seq 重发；主控按 `(server_id, boot_id, seq)` 幂等去重。
const DEFAULT_TRAFFIC_ACK_TIMEOUT_MS: u64 = 10_000;

fn traffic_ack_timeout(cfg: &Config) -> Duration {
    let ms = if cfg.traffic_ack_timeout_ms == 0 {
        DEFAULT_TRAFFIC_ACK_TIMEOUT_MS
    } else {
        cfg.traffic_ack_timeout_ms
    };
    Duration::from_millis(ms)
}

/// WebSocket 应用层保活参数：(Ping 间隔, 读空闲超时)。
///
/// 默认 30s 发一次空 payload 的标准 Ping，90s 收不到任何入站帧（含 Pong）
/// 判死重连；读超时至少是 Ping 间隔的 2 倍，避免刚发完 Ping 就误判。
fn ws_keepalive_intervals(cfg: &Config) -> (Duration, Duration) {
    let ping_ms = if cfg.ws_ping_interval_ms == 0 {
        config::DEFAULT_WS_PING_INTERVAL_MS
    } else {
        cfg.ws_ping_interval_ms
    };
    let idle_ms = if cfg.ws_idle_timeout_ms == 0 {
        config::DEFAULT_WS_IDLE_TIMEOUT_MS
    } else {
        cfg.ws_idle_timeout_ms
    };
    let ping = Duration::from_millis(ping_ms.max(1));
    let idle = Duration::from_millis(idle_ms.max(1)).max(ping.saturating_mul(2));
    (ping, idle)
}

/// WebSocket 建连（TCP + TLS + HTTP upgrade）与 Hello 发送的超时预算。
///
/// `ws_connect_timeout_ms = 0` 按默认 12s 处理；建连阶段同样受这个预算约束，
/// 对端吸收连接但不完成握手（半开 / 黑洞链路）时不会永远卡住。
fn ws_connect_timeout(cfg: &Config) -> Duration {
    let ms = if cfg.ws_connect_timeout_ms == 0 {
        config::DEFAULT_WS_CONNECT_TIMEOUT_MS
    } else {
        cfg.ws_connect_timeout_ms
    };
    Duration::from_millis(ms.max(1))
}

/// native TCP 转发的连接限额 / 空闲 / 生命周期配置（0 归一成默认值）。
fn tcp_forward_limits(cfg: &Config) -> forward::TcpForwardLimits {
    let max_connections = if cfg.forward_tcp_max_connections == 0 {
        config::DEFAULT_FORWARD_TCP_MAX_CONNECTIONS
    } else {
        cfg.forward_tcp_max_connections
    };
    let max_connections_per_rule = if cfg.forward_tcp_max_connections_per_rule == 0 {
        config::DEFAULT_FORWARD_TCP_MAX_CONNECTIONS_PER_RULE
    } else {
        cfg.forward_tcp_max_connections_per_rule
    };
    let idle_secs = if cfg.forward_tcp_idle_timeout_secs == 0 {
        config::DEFAULT_FORWARD_TCP_IDLE_TIMEOUT_SECS
    } else {
        cfg.forward_tcp_idle_timeout_secs
    };
    forward::TcpForwardLimits {
        max_connections,
        max_connections_per_rule,
        idle_timeout: Duration::from_secs(idle_secs),
        max_lifetime: (cfg.forward_tcp_max_lifetime_secs > 0)
            .then(|| Duration::from_secs(cfg.forward_tcp_max_lifetime_secs)),
    }
}

/// 统一的 WebSocket 写入超时预算：与读空闲同一值（默认 90s，测试可调小）。
fn ws_write_timeout(cfg: &Config) -> Duration {
    ws_keepalive_intervals(cfg).1
}

/// 带超时的 WebSocket 发送。超时后直接丢弃本次发送 future 并返回错误，
/// 不留下后台发送任务；调用方按连接已坏处理（外层重连）。
async fn ws_send_bounded<S>(
    ws: &mut S,
    message: Message,
    timeout: Duration,
    what: &str,
) -> Result<()>
where
    S: futures_util::Sink<Message> + Unpin,
    S::Error: std::error::Error + Send + Sync + 'static,
{
    match tokio::time::timeout(timeout, ws.send(message)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(anyhow::Error::new(error)
            .context(format!("发送 WebSocket {what} 失败 / failed to send WebSocket {what}"))),
        Err(_) => Err(anyhow::anyhow!(
            "发送 WebSocket {what} 超时（{}ms），判定连接已断开并重连 / timed out sending WebSocket {what} after {}ms; treating the connection as dead and reconnecting",
            timeout.as_millis(),
            timeout.as_millis()
        )),
    }
}

/// 带超时的 WebSocket flush；与 [`ws_send_bounded`] 同一预算与语义。
async fn ws_flush_bounded<S>(ws: &mut S, timeout: Duration, what: &str) -> Result<()>
where
    S: futures_util::Sink<Message> + Unpin,
    S::Error: std::error::Error + Send + Sync + 'static,
{
    match tokio::time::timeout(timeout, ws.flush()).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(anyhow::Error::new(error)
            .context(format!("flush WebSocket {what} 失败 / failed to flush WebSocket {what}"))),
        Err(_) => Err(anyhow::anyhow!(
            "flush WebSocket {what} 超时（{}ms），判定连接已断开并重连 / timed out flushing WebSocket {what} after {}ms; treating the connection as dead and reconnecting",
            timeout.as_millis(),
            timeout.as_millis()
        )),
    }
}

/// 在采样状态锁之外执行一次流量统计 / generation 子进程采样。
async fn capture_traffic_blocking(
    probe: traffic::TrafficProbe,
    command: String,
) -> Result<traffic::Captured> {
    tokio::task::spawn_blocking(move || probe.capture(&command))
        .await
        .map_err(|error| {
            anyhow::anyhow!("流量采样阻塞任务失败 / blocking traffic capture task failed: {error}")
        })?
}

/// 采样 + 应用必须在同一个 capture gate 临界区里完成：这样快照顺序不会
/// 因为并发采样乱序，而 capture gate 之外的采样状态锁在子进程执行期间保持空闲。
async fn freeze_traffic_sampler(sampler: &SharedTrafficSampler, command: &str) -> Result<()> {
    let (gate, probe) = {
        let guard = sampler.lock().await;
        (guard.capture_gate(), guard.capture_probe())
    };
    let _gate = gate.lock().await;
    let captured = capture_traffic_blocking(probe, command.to_string()).await?;
    sampler.lock().await.freeze_from_captured(captured)
}

async fn sample_periodic_traffic(sampler: &SharedTrafficSampler, command: &str) -> Result<()> {
    let (gate, probe) = {
        let guard = sampler.lock().await;
        (guard.capture_gate(), guard.capture_probe())
    };
    let _gate = gate.lock().await;
    let captured = capture_traffic_blocking(probe, command.to_string()).await?;
    sampler.lock().await.sample_periodic_from_captured(captured)
}

/// 取当前 pending 批中所有未确认的分块（大报告会拆成多个 `TrafficReport`）。
/// 已有 pending / 冻结快照时不再启动子进程；否则锁外采样一次。
async fn next_traffic_reports(
    sampler: &SharedTrafficSampler,
    command: &str,
) -> Result<Vec<traffic::PendingReport>> {
    // 快路径：已有 pending / 冻结快照时直接用，不启动子进程（与原来的
    // next_report 语义一致，也避免 ack 后解冻时多跑一次 statsquery）。
    let ready = sampler.lock().await.take_ready_reports()?;
    if !ready.is_empty() {
        return Ok(ready);
    }
    let (gate, probe) = {
        let guard = sampler.lock().await;
        (guard.capture_gate(), guard.capture_probe())
    };
    let _gate = gate.lock().await;
    // 等 gate 期间可能有别的采样完成了：再看一眼，有报告就丢掉本次采集。
    let ready = sampler.lock().await.take_ready_reports()?;
    if !ready.is_empty() {
        return Ok(ready);
    }
    let captured = capture_traffic_blocking(probe, command.to_string()).await?;
    sampler.lock().await.next_reports_from_captured(captured)
}

/// 独立于 WebSocket 连接循环的流量采样循环。
///
/// `sample_periodic` 在没有 pending 时暂存下一份报告；已有 pending 等 ack
/// 时把当前累计计数排进冻结队列（不覆盖 pending，也不复用已发出的 seq；
/// 单调增长时合并队尾避免队列无限增长）。因此断线、重连退避、xray 重启期间
/// 计数器仍被持续采样，重连后先补发旧 seq，再按顺序把冻结快照转成后续 seq；
/// 同一 seq 重试不会重复计费。
async fn run_traffic_sampler_loop(
    sampler: SharedTrafficSampler,
    command: String,
    interval: Duration,
) {
    let mut tick = tokio::time::interval(interval.max(Duration::from_millis(1)));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // interval 的第一个 tick 立即就绪；原来连接内的定时器是先等一个周期，
    // 这里保持一致，避免启动瞬间与 Desired 前的基线冻结抢跑。
    tick.tick().await;
    loop {
        tick.tick().await;
        let freeze = sample_periodic_traffic(&sampler, &command).await;
        if let Err(error) = freeze {
            tracing::warn!(
                %error,
                "独立流量采样失败，跳过本轮（基线保持不变）/ background traffic sample failed; keeping baseline"
            );
        }
    }
}

/// 发送当前 pending 批：大报告会被 sampler 拆成多个独立 `TrafficReport`
/// 分块（每块新 `seq`、相同 `boot_id`、完整 JSON ≤ 512 KiB），这里把**全部
/// 未确认分块**依次写上线并 flush。
///
/// * 协议 35+ 的主控：发送成功后保留整批 pending，把最早未确认的 `seq`
///   记到 `awaiting_ack`；收到该批所有分块的 `TrafficAck` 才 ack 并继续采样。
///   等待期间不重复采样；超过 `ack_timeout` 仍未收齐时 warn 并只重发未确认
///   分块（同一 `seq`，不丢 pending、不重复计）；
/// * 旧主控：没有确认消息，整批发送成功即 ack（见 [`TrafficSampler::sent`]
///   与 [`TrafficSampler::ack`]）。
///
/// 发送失败时直接返回 `Err`（连接层已经坏了，外层会重连），未确认报告留在
/// sampler 里，重连后重试同一批 `seq`。采集失败 / 分块失败只 warn：不能把
/// 「读不到计数器」或「单条 delta 超限」当成「没有流量」去推进基线。
#[allow(clippy::too_many_arguments)]
async fn send_pending_traffic<S>(
    sampler: &SharedTrafficSampler,
    ws: &mut S,
    boot_id: &str,
    command: &str,
    requires_ack: bool,
    ack_timeout: Duration,
    awaiting_ack: &mut Option<AwaitingTrafficAck>,
    write_timeout: Duration,
) -> Result<()>
where
    S: futures_util::Sink<Message> + Unpin,
    S::Error: std::error::Error + Send + Sync + 'static,
{
    // 已经发出去、正在等主控确认：未超时时不重复发送，也不采样（新快照不能
    // 混进同一批 seq）。超时（主控落库失败不回 Ack）时保留 pending，只重发
    // 尚未确认的分块（同一个 seq 的同一份增量）；不能在这里永久停报。
    if let Some(awaiting) = *awaiting_ack {
        if awaiting.sent_at.elapsed() < ack_timeout {
            tracing::debug!(seq = awaiting.seq, "traffic report awaiting master ack");
            return Ok(());
        }
        tracing::warn!(
            seq = awaiting.seq,
            timeout_ms = ack_timeout.as_millis(),
            "等待主控流量确认超时，保留 pending 并重发未确认分块 / traffic ack timed out; keeping pending and resending unacknowledged chunks"
        );
        *awaiting_ack = None;
    }
    let reports = match next_traffic_reports(sampler, command).await {
        Ok(reports) => reports,
        Err(error) => {
            tracing::warn!(%error, "采集 Xray 流量失败，跳过本轮（基线保持不变）");
            return Ok(());
        }
    };
    if reports.is_empty() {
        return Ok(());
    }
    if reports.iter().any(|report| report.reset) {
        tracing::warn!("Xray 计数器归零（可能已重启），本轮按当前计数全量上报");
    }
    let chunk_count = reports.len();
    let users: usize = reports.iter().map(|report| report.deltas.len()).sum();
    let uplink: u64 = reports
        .iter()
        .flat_map(|report| report.deltas.iter())
        .map(|delta| delta.uplink)
        .sum();
    let downlink: u64 = reports
        .iter()
        .flat_map(|report| report.deltas.iter())
        .map(|delta| delta.downlink)
        .sum();
    tracing::debug!(
        chunks = chunk_count,
        first_seq = reports.first().map(|report| report.seq),
        users,
        uplink,
        downlink,
        "上报流量增量"
    );
    // 先序列化并校验全部帧，确保不会发到一半才发现某块超限（那会把
    // 连接置为失败，却留下一个永远发不出去的 pending 批）。
    let mut frames = Vec::with_capacity(reports.len());
    for report in reports {
        let seq = report.seq;
        let message = AgentMessage::Traffic(TrafficReport {
            seq,
            boot_id: boot_id.to_string(),
            deltas: report.deltas,
        });
        let text = serde_json::to_string(&message)?;
        // 分块在 sampler 内已按同一预算校验；这里再兜底一次，绝不把超过主控
        // 1 MiB 限制的帧写上线（否则会被断连并永久重发）。
        if text.len() > traffic::TRAFFIC_REPORT_MAX_FRAME_BYTES {
            anyhow::bail!(
                "流量分块 seq={seq} 序列化后 {} 字节超过单帧预算 {} / traffic chunk seq={seq} serializes to {} bytes, exceeding the per-frame budget {}",
                text.len(),
                traffic::TRAFFIC_REPORT_MAX_FRAME_BYTES,
                text.len(),
                traffic::TRAFFIC_REPORT_MAX_FRAME_BYTES
            );
        }
        frames.push(text);
    }
    for text in frames {
        ws_send_bounded(
            ws,
            Message::Text(text),
            write_timeout,
            "流量报告 / traffic report",
        )
        .await?;
    }
    // `SinkExt::send` 已经包含 flush；这里再显式 flush 一次，确保帧在紧接着的
    // apply / restart 之前离开发送缓冲（尤其是自升级/重启会结束进程的场景）。
    ws_flush_bounded(ws, write_timeout, "流量报告 / traffic report").await?;
    // 写进连接只代表「发出去了」。协议 35+ 要等主控确认落库；旧主控没有确认
    // 消息，整批发送成功即提交基线（与原来的发送成功即 ack 一致）。
    let mut guard = sampler.lock().await;
    if requires_ack {
        *awaiting_ack = guard.sent(true).map(AwaitingTrafficAck::new);
    } else {
        guard.ack();
        *awaiting_ack = None;
    }
    Ok(())
}

/// 自升级会结束当前进程（pending 只在内存里）：退出前尽量把未确认流量报告
/// 发出去并等主控 Ack，避免这一段增量随进程退出丢失。调用方先 `freeze`
/// 当前计数；这里会把 pending（含全部分块）以及等 ack 后解冻的后续快照都
/// 按顺序发送。
///
/// 只处理 `TrafficAck`，其余帧直接忽略；等待有上限，主控不确认时宁可带着
/// pending 退出也不阻塞升级。总等待窗口 2 秒；超时后仍可能丢掉等确认的
/// 报告或尚未送出的冻结队列。分块未全部确认前不会提交基线，未确认块在
/// 新进程里用同一 `boot_id` / `seq` 重发。
#[allow(clippy::too_many_arguments)]
async fn settle_traffic_before_upgrade(
    ws: &mut AgentSocket,
    sampler: &SharedTrafficSampler,
    boot_id: &str,
    command: &str,
    requires_ack: bool,
    ack_timeout: Duration,
    awaiting_ack: &mut Option<AwaitingTrafficAck>,
    write_timeout: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        let (has_pending, has_frozen) = {
            let guard = sampler.lock().await;
            (guard.has_pending(), guard.has_frozen())
        };
        if !has_pending && !has_frozen {
            return true;
        }
        // 防御异常残留：pending 已清空就不该再等确认。
        if awaiting_ack.is_some() && !has_pending {
            *awaiting_ack = None;
        }
        if awaiting_ack.is_none() {
            // 还没发出去（例如刚冻结）或有冻结队列：先发整批未确认分块，
            // 失败就放弃；旧主控发送成功即提交，继续循环排空冻结快照。
            if send_pending_traffic(
                sampler,
                ws,
                boot_id,
                command,
                requires_ack,
                ack_timeout,
                awaiting_ack,
                write_timeout,
            )
            .await
            .is_err()
            {
                return false;
            }
            if awaiting_ack.is_none() {
                let (still_pending, still_frozen) = {
                    let guard = sampler.lock().await;
                    (guard.has_pending(), guard.has_frozen())
                };
                // requires_ack=true 时成功发送必会设置 awaiting；旧主控成功
                // 发送必会提交整批 pending。仍有 pending（或确认模式下仍有
                // 冻结快照）说明本轮没有进展（采集 / 分块失败被内部 warn 吞
                // 掉），直接放弃，避免在升级退场时空转。
                if still_pending || (requires_ack && still_frozen) {
                    return false;
                }
                if still_frozen {
                    // 旧主控：继续排空剩余的冻结快照。
                    continue;
                }
                return true;
            }
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return false;
        }
        match tokio::time::timeout(remaining, ws.next()).await {
            Err(_) | Ok(None) | Ok(Some(Err(_))) => return false,
            Ok(Some(Ok(Message::Text(text)))) => {
                if let Ok(MasterMessage::TrafficAck {
                    boot_id: ack_boot_id,
                    seq: ack_seq,
                }) = serde_json::from_str(&text)
                {
                    if ack_boot_id == boot_id && sampler.lock().await.confirm(ack_seq) {
                        let (still_pending, next_seq) = {
                            let guard = sampler.lock().await;
                            (guard.has_pending(), guard.pending_seq())
                        };
                        if still_pending {
                            // 只确认了部分分块：继续等其余分块的 Ack，不重发。
                            if let (Some(awaiting), Some(next_seq)) =
                                (awaiting_ack.as_mut(), next_seq)
                            {
                                awaiting.seq = next_seq;
                            }
                        } else {
                            // 全部确认并提交基线；循环回去发送下一份冻结快照。
                            *awaiting_ack = None;
                        }
                    }
                }
            }
            Ok(Some(Ok(Message::Close(_)))) => return false,
            Ok(Some(Ok(_))) => {}
        }
    }
}

/// 等后台升级任务写入成功通知；没有通知时永不就绪。发送端消失时也永久等待，
/// 避免 select 热循环（正常情况下 `UpgradeControl` 与进程同生命周期）。
async fn wait_for_upgrade_done(rx: &mut tokio::sync::watch::Receiver<Option<String>>) {
    loop {
        let done = rx.borrow_and_update().is_some();
        if done {
            return;
        }
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// 重连退避期间也等升级成功通知：后台任务换好二进制后立即结束等待，
/// 不必睡满退避时间才知道要退出。
async fn wait_reconnect_backoff(upgrade: &UpgradeControl, duration: Duration) {
    let mut done = upgrade.subscribe_upgraded();
    tokio::select! {
        _ = tokio::time::sleep(duration) => {}
        _ = wait_for_upgrade_done(&mut done) => {}
    }
}

/// 断线退避期间每 [`realm::WORKER_RETRY_TICK`] 轮询一次 Agent 配置，让
/// realm 的热切换不必等 WebSocket 重连；升级成功时与原等待逻辑一样立即返回。
async fn wait_reconnect_backoff_reloading_realm(
    upgrade: &UpgradeControl,
    forwards: &mut ForwardEngines,
    duration: Duration,
) {
    let deadline = tokio::time::Instant::now() + duration;
    loop {
        if upgrade.upgraded_version().is_some() {
            return;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return;
        }
        let slice = remaining.min(realm::WORKER_RETRY_TICK);
        wait_reconnect_backoff(upgrade, slice).await;
        forwards.reload_realm_config().await;
        if upgrade.upgraded_version().is_some() {
            return;
        }
    }
}

/// 升级成功后的退场收尾：退出前拆掉自己的 qdisc，避免新进程拉起前失败时
/// 限速规则永久残留（没有 Agent 的安全阀兜底）。
fn exit_after_upgrade(tc_manager: &Arc<Mutex<tc::TcManager>>, version: &str) -> ! {
    tc_manager
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .cleanup();
    tracing::info!(%version, "agent upgraded; exiting current process");
    std::process::exit(0);
}

/// 协议 38：每次 Agent 进程启动生成一个新随机 UUID，作为 `AgentHello.boot_id`。
///
/// 必须与 `TrafficSampler::boot_id()`（持久化流量幂等身份）区分：后者跨进程
/// 重启不变，用来重放未确认流量报告；这个值每次启动都变。
fn new_process_boot_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// 构造握手 Hello：协议 38 带上持久 `instance_id` 与进程级 `boot_id`。
fn agent_hello(cfg: &Config, context: &AgentContext) -> AgentHello {
    AgentHello {
        token: cfg.token.clone(),
        hostname: hostname(),
        agent_version: AGENT_VERSION.into(),
        xray_mode: cfg.xray_mode.clone(),
        capabilities: vec!["xray".into(), "nginx".into()],
        instance_id: Some(context.instance_id.clone()),
        boot_id: Some(context.process_boot_id.clone()),
    }
}

/// 串行执行期望态收敛的 worker 控制消息（非 Desired）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ForwardWorkerControl {
    /// 服务器身份变化 / 撤销：停掉全部转发监听。
    ClearForwards,
    /// 心跳周期对账（realm / tunnel / native / nftables）。
    Reconcile,
    /// 轮询 Agent 配置并热应用 realm 运行参数。
    ReloadRealmConfig,
    /// 5 秒一次的 realm worker 重试。
    RealmRetryDue,
    /// 重新探测心跳能力字段（realm transport / nftables 可用性）。
    RefreshCaps,
}

/// worker 回传给 WS 主循环的事件。
enum ForwardWorkerEvent {
    /// 回滚前的早期失败：主循环先把它写到 WebSocket，再 ack 让 worker 继续回滚。
    /// 保留了改造前「先 await 早期上报完成、再执行回滚」的顺序。
    EarlyResult {
        result: ApplyResult,
        ack: tokio::sync::oneshot::Sender<()>,
    },
    /// 一条 Desired 的最终结果（xray 启用 / 升级登记 / tc 已按既有顺序完成）。
    Applied(ApplyResult),
}

/// 主循环提交给 worker 的句柄。
struct ForwardWorkerClient {
    job_tx: Option<tokio::sync::mpsc::Sender<DesiredState>>,
    control_tx: tokio::sync::mpsc::UnboundedSender<ForwardWorkerControl>,
}

impl ForwardWorkerClient {
    /// 提交一条 Desired。调用方（`DesiredApplyQueue`）保证同一时刻只有一条
    /// in-flight，所以容量 1 的 job 通道不会成为背压点；满/关闭说明 worker
    /// 异常，直接报错让连接重连。
    fn submit_desired(&mut self, state: DesiredState) -> Result<()> {
        let Some(job_tx) = self.job_tx.as_ref() else {
            bail!("期望态 worker 已停止 / desired apply worker already shut down");
        };
        match job_tx.try_send(state) {
            Ok(()) => Ok(()),
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => bail!(
                "期望态 worker 仍在执行上一条期望态，拒绝重复提交 / desired apply worker is still busy; refusing overlapping submit"
            ),
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                bail!("期望态 worker 已退出 / desired apply worker exited")
            }
        }
    }

    fn send_control(&self, control: ForwardWorkerControl) {
        // 控制消息只用于对账 / 热加载 / 清空；周期性消息即使丢失也会在下一个
        // tick 重发，不能让主循环在这里等待 worker。
        let _ = self.control_tx.send(control);
    }

    fn clear_forwards(&self) {
        self.send_control(ForwardWorkerControl::ClearForwards);
    }

    fn reconcile(&self) {
        self.send_control(ForwardWorkerControl::Reconcile);
    }

    fn reload_realm_config(&self) {
        self.send_control(ForwardWorkerControl::ReloadRealmConfig);
    }

    fn realm_retry_due(&self) {
        self.send_control(ForwardWorkerControl::RealmRetryDue);
    }

    fn refresh_caps(&self) {
        self.send_control(ForwardWorkerControl::RefreshCaps);
    }
}

/// 持有连接级 worker 的收尾句柄（停止并取回 `ForwardEngines`）。
struct ForwardWorkerHandle {
    client: ForwardWorkerClient,
    events_rx: tokio::sync::mpsc::UnboundedReceiver<ForwardWorkerEvent>,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    engines_rx: Option<tokio::sync::oneshot::Receiver<ForwardEngines>>,
}

impl ForwardWorkerHandle {
    /// 停止 worker 并取回 `ForwardEngines`。
    ///
    /// 若仍有 Desired 正在执行，会等它结束（与改造前「apply 在连接循环里
    /// 同步执行、连接断开也要等它跑完」一致）；期间的早期上报直接 ack 丢弃
    /// （连接已不可用），不会让 worker 卡在等 ack 上。
    async fn shutdown(mut self, cfg: &Config) -> ForwardEngines {
        self.client.job_tx.take();
        if let Some(shutdown_tx) = self.shutdown_tx.take() {
            let _ = shutdown_tx.send(());
        }
        while let Some(event) = self.events_rx.recv().await {
            if let ForwardWorkerEvent::EarlyResult { ack, .. } = event {
                let _ = ack.send(());
            }
        }
        match self.engines_rx.take() {
            Some(engines_rx) => match engines_rx.await {
                Ok(engines) => engines,
                Err(_) => {
                    tracing::error!(
                        "期望态 worker 异常退出，重建空转发引擎 / desired apply worker exited unexpectedly; rebuilding empty forward engines"
                    );
                    ForwardEngines::new(cfg)
                }
            },
            None => ForwardEngines::new(cfg),
        }
    }
}

/// worker 需要的连接级依赖（全部是 Arc / Clone，脱离主循环也能 'static）。
struct ForwardWorkerContext {
    cfg: Config,
    local: Arc<LocalState>,
    xray: Arc<XrayControl>,
    upgrade: Arc<UpgradeControl>,
    tc_manager: Arc<Mutex<tc::TcManager>>,
    caps: Arc<Mutex<ForwardCaps>>,
}

/// 一次 apply 期间积压的控制消息合并成各一次，避免队列随 apply 时长增长。
#[derive(Default)]
struct PendingControls {
    clear_forwards: bool,
    reconcile: bool,
    reload_realm_config: bool,
    realm_retry_due: bool,
    refresh_caps: bool,
}

impl PendingControls {
    fn record(&mut self, control: ForwardWorkerControl) {
        match control {
            ForwardWorkerControl::ClearForwards => self.clear_forwards = true,
            ForwardWorkerControl::Reconcile => self.reconcile = true,
            ForwardWorkerControl::ReloadRealmConfig => self.reload_realm_config = true,
            ForwardWorkerControl::RealmRetryDue => self.realm_retry_due = true,
            ForwardWorkerControl::RefreshCaps => self.refresh_caps = true,
        }
    }

    fn is_empty(&self) -> bool {
        !(self.clear_forwards
            || self.reconcile
            || self.reload_realm_config
            || self.realm_retry_due
            || self.refresh_caps)
    }
}

/// 执行一批合并后的转发控制操作（按固定顺序；ClearForwards 必须最先）。
async fn execute_forward_controls(
    forwards: &mut ForwardEngines,
    ctx: &ForwardWorkerContext,
    pending: PendingControls,
) {
    if pending.clear_forwards {
        forwards.apply(&[]).await;
    }
    if pending.reconcile {
        forwards.reconcile().await;
    }
    if pending.reload_realm_config {
        forwards.reload_realm_config().await;
    }
    if pending.realm_retry_due {
        forwards.realm_retry_due().await;
    }
    if pending.refresh_caps || pending.reconcile {
        let caps = forwards.probe_caps().await;
        *ctx.caps
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = caps;
    }
}

/// 串行执行一条 Desired 收敛：xray apply / 健康检查 / 升级登记 / tc。
///
/// 与改造前连接循环里的 Desired 分支逐条对应（只把 WebSocket 写入换成事件
/// 回传）：成功或失败都要登记升级计划，首次成功才启用 xray 看门狗。
async fn run_desired_job(
    forwards: &mut ForwardEngines,
    ctx: &ForwardWorkerContext,
    state: DesiredState,
    events: &tokio::sync::mpsc::UnboundedSender<ForwardWorkerEvent>,
) {
    let applied = ctx.local.applied_version();
    // 旧版本 Desired 绝不能覆盖已经应用的更高版本：即使配置指纹不同（主控
    // 用旧版本重发别的配置、消息乱序到达），也只回一条明确的失败结果并忽略。
    if applied > 0 && state.version < applied {
        tracing::warn!(
            version = state.version,
            applied,
            "收到比已应用版本更旧的期望态，拒绝覆盖 / received a stale desired state older than the applied version; refusing to overwrite"
        );
        let _ = events.send(ForwardWorkerEvent::Applied(ApplyResult {
            version: state.version,
            ok: false,
            error: Some(STALE_DESIRED_ERROR.to_string()),
        }));
        return;
    }
    let mut early = EarlyApplyReporter::Worker(events);
    let outcome = {
        // 与周期看门狗串行化，避免配置 apply 和看门狗 restart 同时操作 xray。
        let _xray_guard = ctx.xray.lock.lock().await;
        if desired_needs_apply(&state, &ctx.local, Path::new(&ctx.cfg.xray_config_path)) {
            apply_state_with_reporter(&state, &ctx.cfg, forwards, &ctx.local, false, &mut early)
                .await
        } else {
            // 配置指纹一致只说明「不需要换配置」，不说明「进程还活着」。
            // 跳过 restart 前先做一次轻量健康检查；不健康就按现有
            // 重启 + 回滚逻辑重新应用，但**不改指纹/版本判断**。
            match check_xray_health_recovery_blocking(
                health_command(&ctx.cfg.stats_query_command),
                HealthPolicy::from_config(&ctx.cfg),
            )
            .await
            {
                Ok(()) => {
                    tracing::info!(
                        version = state.version,
                        applied,
                        "desired state already applied and xray is healthy, skipping restart"
                    );
                    // 转发与 xray 版本无关：版本重放时也重新对齐一次。
                    // supervisor 内部做 diff，同一份列表不会重建监听，
                    // 但绑定失败的规则会借机重试（端口可能刚被释放）。
                    forwards.apply(&state.forwards).await;
                    ctx.local
                        .remember_desired(state::DesiredLocalState::from_desired(&state));
                    ApplyOutcome {
                        result: ApplyResult {
                            version: state.version,
                            ok: true,
                            error: None,
                        },
                    }
                }
                Err(error) => {
                    tracing::warn!(
                        version = state.version,
                        error = %error,
                        "xray 配置未变但健康检查失败，重新应用并重启（不视为配置变更）/ xray config unchanged but unhealthy; reapplying and restarting (not a config change)"
                    );
                    apply_state_with_reporter(
                        &state, &ctx.cfg, forwards, &ctx.local, true, &mut early,
                    )
                    .await
                }
            }
        }
    };
    // 首次成功应用配置之后才允许周期看门狗接管重启；
    // apply 失败（含回滚）时保持未启用，避免刚纳管就误重启。
    if outcome.result.ok {
        ctx.xray.enable();
    }
    // 只登记升级计划：下载 / 校验 / 替换由升级任务执行。配置成功或失败都要
    // 登记——旧 Agent 可能一直无法应用新配置，只有升级能解开死结。
    ctx.upgrade.observe_desired(state.agent_upgrade.as_ref());
    // tc 是独立于 xray 的收敛项：即使版本没变（重连补发同一版），
    // 也要重新对齐——安全阀可能刚在断线期间拆过规则。
    // 失败只 warn，绝不影响上面的 xray 配置应用。
    let tc_manager = ctx.tc_manager.clone();
    let nodes = state.nodes.clone();
    // tc 会同步执行多条外部命令；放到 blocking 线程，避免占住 tokio worker。
    if let Err(error) = tokio::task::spawn_blocking(move || {
        tc_manager
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .apply(&nodes, Instant::now())
    })
    .await
    .unwrap_or_else(|join| {
        Err(anyhow::anyhow!(
            "tc 应用阻塞任务失败 / blocking tc apply task failed: {join}"
        ))
    }) {
        tracing::warn!(
            error = %error,
            "应用节点限速失败（不影响 xray 配置）"
        );
    }
    // 最终结果交给 WS 主循环按顺序写回主控。
    let _ = events.send(ForwardWorkerEvent::Applied(outcome.result));
}

/// 独立的串行期望态 worker：独占 `ForwardEngines`，一次只执行一条 Desired，
/// 顺带处理主循环转来的转发对账 / 热加载请求。
///
/// 注意：apply 路径里的校验 / 重启 / 健康检查 / 回滚是**同步阻塞**子进程
/// 调用；这里用独立 tokio task（生产 runtime 是多线程）把它们挪出 WS 读
/// 循环，主循环才能在 apply 进行时继续读帧、回 Ping。不要把 apply 改回在
/// 连接循环里直接 await。
async fn run_forward_worker(
    mut forwards: ForwardEngines,
    ctx: ForwardWorkerContext,
    mut jobs: tokio::sync::mpsc::Receiver<DesiredState>,
    mut controls: tokio::sync::mpsc::UnboundedReceiver<ForwardWorkerControl>,
    events: tokio::sync::mpsc::UnboundedSender<ForwardWorkerEvent>,
    mut shutdown: tokio::sync::oneshot::Receiver<()>,
    engines: tokio::sync::oneshot::Sender<ForwardEngines>,
) {
    let mut controls_open = true;
    loop {
        // 先把此刻已排队的控制消息合并执行完：Ack 后的 ClearForwards 要先于
        // 后续 Desired；apply 期间积压的周期对账 / 热加载在这里合并成各一次，
        // 不会随 apply 时长无限堆积。
        let mut pending = PendingControls::default();
        while let Ok(control) = controls.try_recv() {
            pending.record(control);
        }
        if !pending.is_empty() {
            execute_forward_controls(&mut forwards, &ctx, pending).await;
            continue;
        }
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            control = controls.recv(), if controls_open => {
                match control {
                    Some(control) => {
                        let mut pending = PendingControls::default();
                        pending.record(control);
                        while let Ok(more) = controls.try_recv() {
                            pending.record(more);
                        }
                        execute_forward_controls(&mut forwards, &ctx, pending).await;
                    }
                    None => controls_open = false,
                }
            }
            job = jobs.recv() => {
                match job {
                    Some(state) => run_desired_job(&mut forwards, &ctx, state, &events).await,
                    None => break,
                }
            }
        }
    }
    // 收尾：把引擎交还给主循环（下一轮重连 / 撤销清理继续用同一份实例）。
    let _ = engines.send(forwards);
}

/// 启动连接级期望态 worker；`caps` 与心跳视图共享，worker 探测后主循环立即可读。
fn spawn_forward_worker(
    cfg: &Config,
    context: &AgentContext,
    tc_manager: &Arc<Mutex<tc::TcManager>>,
    forwards: ForwardEngines,
    caps: Arc<Mutex<ForwardCaps>>,
) -> ForwardWorkerHandle {
    let (job_tx, job_rx) = tokio::sync::mpsc::channel::<DesiredState>(1);
    let (control_tx, control_rx) = tokio::sync::mpsc::unbounded_channel::<ForwardWorkerControl>();
    let (event_tx, events_rx) = tokio::sync::mpsc::unbounded_channel::<ForwardWorkerEvent>();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let (engines_tx, engines_rx) = tokio::sync::oneshot::channel::<ForwardEngines>();
    let ctx = ForwardWorkerContext {
        cfg: cfg.clone(),
        local: context.local.clone(),
        xray: context.xray.clone(),
        upgrade: context.upgrade.clone(),
        tc_manager: tc_manager.clone(),
        caps,
    };
    tokio::spawn(run_forward_worker(
        forwards,
        ctx,
        job_rx,
        control_rx,
        event_tx,
        shutdown_rx,
        engines_tx,
    ));
    ForwardWorkerHandle {
        client: ForwardWorkerClient {
            job_tx: Some(job_tx),
            control_tx,
        },
        events_rx,
        shutdown_tx: Some(shutdown_tx),
        engines_rx: Some(engines_rx),
    }
}

/// 尚未开始的期望态最多排队这么多条（正在执行的那条不计）。主控连续快速
/// 下发时，超过容量的最旧待执行版本会被合并成 `superseded`：轮到它时按
/// 顺序回一条失败 `ApplyResult`，既不丢版本（每个版本都有结果）、也不让
/// 队列随 apply 时长无限增长。入队永远是 O(1) 非阻塞操作，不会卡住读帧。
const DESIRED_PENDING_CAPACITY: usize = 8;

/// 被队列溢出合并掉的版本回传的错误文本。
const SUPERSEDED_APPLY_ERROR: &str = "[agent.apply.superseded] 期望态在排队期间已被更新的版本取代，未执行 / desired state was superseded by a newer version while queued; not applied";

/// 比已应用版本更旧的期望态被丢弃时回传的错误文本。
const STALE_DESIRED_ERROR: &str = "[agent.apply.stale] 期望态版本低于已应用版本，已拒绝覆盖 / desired state version is older than the applied version; refused to overwrite";

/// 主循环侧的串行调度队列：同一时刻只允许一条 Desired 在 worker 里执行。
///
/// * `pending` 按到达顺序排队，容量固定（`capacity`），大对象有界；
/// * 超过容量时把最旧的待执行版本移到 `superseded`（只留 8 字节版本号），
///   它在已执行版本之后、后续待执行版本之前按顺序回一条失败结果；
/// * in-flight 的版本不会被合并 / 取消，它的实际 `ApplyResult` 一定先回；
/// * tombstone 只记录版本号：极长的持续突发下它会随「被合并的版本数」线性
///   增长（每个版本都必须按序有结果），但 DesiredState payload 始终有界。
#[derive(Debug)]
struct DesiredApplyQueue {
    in_flight: Option<i64>,
    pending: std::collections::VecDeque<DesiredState>,
    superseded: std::collections::VecDeque<i64>,
    /// 比已应用版本更旧、被直接丢弃的版本（按到达顺序回一条 stale 失败）。
    stale: std::collections::VecDeque<i64>,
    /// 当前已知的已应用版本（来自启动缓存与 worker 回传的最终结果）。
    applied_version: i64,
    capacity: usize,
}

impl DesiredApplyQueue {
    fn new(capacity: usize) -> Self {
        Self {
            in_flight: None,
            pending: std::collections::VecDeque::new(),
            superseded: std::collections::VecDeque::new(),
            stale: std::collections::VecDeque::new(),
            applied_version: 0,
            capacity: capacity.max(1),
        }
    }

    /// 带上启动时已加载的已应用版本：重连后主控若先重放旧版本，入队即丢弃。
    fn with_applied_version(capacity: usize, applied_version: i64) -> Self {
        let mut queue = Self::new(capacity);
        queue.applied_version = applied_version.max(0);
        queue
    }

    fn has_in_flight(&self) -> bool {
        self.in_flight.is_some()
    }

    fn in_flight_version(&self) -> Option<i64> {
        self.in_flight
    }

    /// 收到一条新的 Desired：入队；队列满时把最旧的待执行版本记为 superseded。
    /// 同一版本重发不去重：主控可能用同一版本重发不同内容，必须重新收敛。
    fn enqueue(&mut self, state: DesiredState) {
        // 版本单调：比已应用版本更旧的期望态不入队，记一条 stale 结果，
        // 绝不覆盖更高版本（即使指纹不同）。
        if self.applied_version > 0 && state.version < self.applied_version {
            self.stale.push_back(state.version);
            return;
        }
        if self.pending.len() >= self.capacity {
            if let Some(dropped) = self.pending.pop_front() {
                self.superseded.push_back(dropped.version);
            }
        }
        self.pending.push_back(state);
    }

    fn pop_superseded(&mut self) -> Option<i64> {
        self.superseded.pop_front()
    }

    fn pop_stale(&mut self) -> Option<i64> {
        self.stale.pop_front()
    }

    /// 把待执行队列里已经低于已应用版本的条目移入 stale，保持原到达顺序。
    fn drop_stale_pending(&mut self) {
        if self.applied_version <= 0 {
            return;
        }
        let mut kept = std::collections::VecDeque::with_capacity(self.pending.len());
        while let Some(state) = self.pending.pop_front() {
            if state.version < self.applied_version {
                self.stale.push_back(state.version);
            } else {
                kept.push_back(state);
            }
        }
        self.pending = kept;
    }

    /// 取下一条待执行 Desired（只在没有 in-flight 时调用）。
    fn take_next(&mut self) -> Option<DesiredState> {
        debug_assert!(
            self.in_flight.is_none(),
            "只有一个 in-flight 结束时才能取下一条期望态"
        );
        self.pending.pop_front()
    }

    fn mark_in_flight(&mut self, version: i64) {
        debug_assert!(self.in_flight.is_none());
        self.in_flight = Some(version);
    }

    fn finish_in_flight(&mut self, version: i64) {
        debug_assert_eq!(
            self.in_flight,
            Some(version),
            "worker 回传的版本必须与 in-flight 一致，不能乱序"
        );
        if self.in_flight == Some(version) {
            self.in_flight = None;
        }
        if version > self.applied_version {
            self.applied_version = version;
            // 已应用更高版本：仍排在待执行队列里的旧版本不再执行。
            self.drop_stale_pending();
        }
    }
}

/// 连接循环里供 `dispatch_pending_desired` 使用的流量状态借用。
struct ApplyDispatch<'a> {
    cfg: &'a Config,
    sampler: &'a SharedTrafficSampler,
    boot_id: &'a str,
    traffic_registered: bool,
    traffic_ack_required: bool,
    traffic_ack_timeout: Duration,
    write_timeout: Duration,
    awaiting_ack: &'a mut Option<AwaitingTrafficAck>,
}

async fn send_apply_result(
    ws: &mut AgentSocket,
    result: ApplyResult,
    write_timeout: Duration,
) -> Result<()> {
    let msg = AgentMessage::ApplyResult(result);
    ws_send_bounded(
        ws,
        Message::Text(serde_json::to_string(&msg)?),
        write_timeout,
        "ApplyResult",
    )
    .await?;
    Ok(())
}

/// 把队列里排队的期望态按顺序推进：先回传溢出合并的 superseded 结果，
/// 再取下一条 Desired（保持「先冻结 / 发送流量，再交给 worker apply」的原有
/// 顺序），同一时刻只提交一条给 worker。
async fn dispatch_pending_desired(
    ws: &mut AgentSocket,
    dispatch: &mut ApplyDispatch<'_>,
    queue: &mut DesiredApplyQueue,
    worker: &mut ForwardWorkerClient,
) -> Result<()> {
    loop {
        if queue.has_in_flight() {
            return Ok(());
        }
        if let Some(version) = queue.pop_stale() {
            send_apply_result(
                ws,
                ApplyResult {
                    version,
                    ok: false,
                    error: Some(STALE_DESIRED_ERROR.to_string()),
                },
                dispatch.write_timeout,
            )
            .await?;
            continue;
        }
        if let Some(version) = queue.pop_superseded() {
            send_apply_result(
                ws,
                ApplyResult {
                    version,
                    ok: false,
                    error: Some(SUPERSEDED_APPLY_ERROR.to_string()),
                },
                dispatch.write_timeout,
            )
            .await?;
            continue;
        }
        let Some(state) = queue.take_next() else {
            return Ok(());
        };
        // 应用配置可能重启 Xray：先把当前累计计数冻结，重启后计数归零；
        // 若不在重启前采样，这段增量会永久丢失。冻结后立刻发送并 flush，
        // 再进入 apply/restart，不能等下一个 60s 采样周期；已有 awaiting_ack
        // 时这里只确认 pending 不重复发送。
        let freeze =
            freeze_traffic_sampler(dispatch.sampler, &dispatch.cfg.stats_query_command).await;
        if let Err(error) = freeze {
            tracing::warn!(
                %error,
                "应用配置前冻结流量失败（重启后这段计数可能丢失）"
            );
        }
        if dispatch.traffic_registered {
            send_pending_traffic(
                dispatch.sampler,
                ws,
                dispatch.boot_id,
                &dispatch.cfg.stats_query_command,
                dispatch.traffic_ack_required,
                dispatch.traffic_ack_timeout,
                dispatch.awaiting_ack,
                dispatch.write_timeout,
            )
            .await?;
        }
        queue.mark_in_flight(state.version);
        worker.submit_desired(state)?;
        return Ok(());
    }
}

/// 连接结束 / 升级退场前把 in-flight 的期望态等完，结果照常尽量写回当前
/// 连接（与改造前「apply 完成才回到读循环」一致，不会把 apply 拦腰取消）。
async fn drain_in_flight_apply(
    ws: &mut AgentSocket,
    queue: &mut DesiredApplyQueue,
    events_rx: &mut tokio::sync::mpsc::UnboundedReceiver<ForwardWorkerEvent>,
    write_timeout: Duration,
) -> Result<()> {
    while queue.has_in_flight() {
        let Some(event) = events_rx.recv().await else {
            return Err(anyhow::anyhow!(
                "等待 in-flight 期望态收尾时 worker 事件通道关闭 / desired apply worker event channel closed while draining"
            ));
        };
        match event {
            ForwardWorkerEvent::EarlyResult { result, ack } => {
                match serde_json::to_string(&AgentMessage::ApplyResult(result)) {
                    Ok(text) => {
                        if let Err(error) =
                            ws_send_bounded(ws, Message::Text(text), write_timeout, "ApplyResult")
                                .await
                        {
                            tracing::warn!(
                                %error,
                                "回滚前提前上报 ApplyResult 失败（继续回滚）/ failed to report the early ApplyResult before rollback; continuing with rollback"
                            );
                        }
                    }
                    Err(error) => tracing::warn!(
                        %error,
                        "回滚前提前上报 ApplyResult 序列化失败（继续回滚）/ failed to serialize the early ApplyResult before rollback; continuing with rollback"
                    ),
                }
                let _ = ack.send(());
            }
            ForwardWorkerEvent::Applied(result) => {
                let version = result.version;
                send_apply_result(ws, result, write_timeout).await?;
                queue.finish_in_flight(version);
            }
        }
    }
    Ok(())
}

/// 连接循环只读依赖（打包避免参数列表膨胀）。
struct ConnectionEnv<'a> {
    cfg: &'a Config,
    context: &'a AgentContext,
    sampler: &'a SharedTrafficSampler,
    probe_cache: &'a probe::ProbeCache,
    tc_manager: &'a Arc<Mutex<tc::TcManager>>,
}

/// 根据当前升级失败与 tc 状态组装运行期上报；没有任何错误时返回 `None`。
///
/// `tc_manager` 的锁只在构造字符串时短暂持有，不跨 await；升级失败读取同样
/// 只拿短锁。主连接循环在心跳 tick 与状态变化时调用，不阻塞读帧。
fn runtime_report_from(
    upgrade: &UpgradeControl,
    tc_manager: &Mutex<tc::TcManager>,
) -> Option<RuntimeReport> {
    let upgrade_failure = upgrade.upgrade_failure_report();
    let tc_error = {
        let tc = tc_manager
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        tc.last_error()
            .map(str::trim)
            .filter(|error| !error.is_empty())
            .map(str::to_string)
    };
    if upgrade_failure.is_none() && tc_error.is_none() {
        return None;
    }
    Some(RuntimeReport {
        upgrade_failure,
        tc_error,
    })
}

/// 心跳 tick / 状态变化时按需发送 `RuntimeReport`。
///
/// 只在当前确实有升级失败或 tc 错误时发送，同一连接内只在内容变化时重发；
/// 没有错误时清空去重状态（之后同样的错误再次出现仍会发送）。调用方每个
/// 连接都以 `last_sent = None` 开始，所以重连后会重新上报当前错误。旧主控
/// 不认识该 variant 只会忽略，不影响连接。
async fn maybe_send_runtime_report(
    ws: &mut AgentSocket,
    upgrade: &UpgradeControl,
    tc_manager: &Mutex<tc::TcManager>,
    last_sent: &mut Option<RuntimeReport>,
    write_timeout: Duration,
) -> Result<()> {
    let Some(report) = runtime_report_from(upgrade, tc_manager) else {
        *last_sent = None;
        return Ok(());
    };
    if last_sent.as_ref() == Some(&report) {
        return Ok(());
    }
    let message = AgentMessage::RuntimeReport(report.clone());
    ws_send_bounded(
        ws,
        Message::Text(serde_json::to_string(&message)?),
        write_timeout,
        "RuntimeReport",
    )
    .await?;
    *last_sent = Some(report);
    Ok(())
}

async fn run_once(
    cfg: &Config,
    context: &AgentContext,
    sampler: &SharedTrafficSampler,
    probe_cache: &probe::ProbeCache,
    tc_manager: &Arc<Mutex<tc::TcManager>>,
    mut forwards: ForwardEngines,
) -> (Result<()>, ForwardEngines) {
    // 新连接从「未收到 Ack」开始：稳定性只看本次会话。
    context.local.clear_connection_acked();
    // 断线期间配置文件可能已经改动；连上之前先热应用 realm 参数。
    forwards.reload_realm_config().await;
    let url = cfg.ws_url();
    let connect_timeout = ws_connect_timeout(cfg);
    let mut ws = match tokio::time::timeout(connect_timeout, tokio_tungstenite::connect_async(&url))
        .await
    {
        Ok(Ok((ws, _))) => ws,
        Ok(Err(error)) => {
            return (
                Err(anyhow::Error::new(error).context(format!("连接主控失败: {url}"))),
                forwards,
            )
        }
        Err(_) => {
            return (
                Err(anyhow::anyhow!(
                    "连接主控超时（{}ms）：握手未完成，判定链路不可用 / timed out connecting to master after {}ms; the WebSocket handshake did not complete: {url}",
                    connect_timeout.as_millis(),
                    connect_timeout.as_millis()
                )),
                forwards,
            )
        }
    };

    let hello = AgentMessage::Hello(agent_hello(cfg, context));
    match serde_json::to_string(&hello) {
        Ok(text) => {
            if let Err(error) =
                ws_send_bounded(&mut ws, Message::Text(text), connect_timeout, "Hello").await
            {
                return (Err(error), forwards);
            }
        }
        Err(error) => return (Err(error.into()), forwards),
    }

    // 心跳视图必须在把引擎交给 worker 之前建好：它会克隆状态句柄并做一次
    // 能力探测；此后主循环只读这个视图，不再直接碰 `ForwardEngines`。
    let forward_view = ForwardHeartbeatView::from_engines(&mut forwards).await;
    let mut worker = spawn_forward_worker(
        cfg,
        context,
        tc_manager,
        forwards,
        forward_view.caps.clone(),
    );
    let env = ConnectionEnv {
        cfg,
        context,
        sampler,
        probe_cache,
        tc_manager,
    };
    let result = run_connected(
        &env,
        &mut ws,
        &forward_view,
        &mut worker.client,
        &mut worker.events_rx,
    )
    .await;
    // 连接结束也等 in-flight 的 apply 收尾，再取回 `ForwardEngines` 给下一轮
    // 重连 / 撤销清理复用（不能把已启动的 restart / 回滚拦腰取消）。
    let forwards = worker.shutdown(cfg).await;
    (result, forwards)
}

/// 已连接的 WS 主循环：只负责读帧、Ping/Pong、流量与升级退出；期望态收敛
/// （xray 重启 / 健康检查 / tc / forward）由独立 worker 串行执行，结果经
/// `worker_events` 回来后再按顺序写回主控。
async fn run_connected(
    env: &ConnectionEnv<'_>,
    mut ws: &mut AgentSocket,
    forward_view: &ForwardHeartbeatView,
    worker: &mut ForwardWorkerClient,
    worker_events: &mut tokio::sync::mpsc::UnboundedReceiver<ForwardWorkerEvent>,
) -> Result<()> {
    let ConnectionEnv {
        cfg,
        context,
        sampler,
        probe_cache,
        tc_manager,
    } = *env;
    let boot_id = &context.traffic_boot_id;
    // 断线前可能有一份没来得及确认的流量报告。要等注册 Ack 拿到主控协议版本
    // 之后才知道该不该等确认，所以补发放在 Ack 分支里，不能在这里凭旧行为
    // 发送成功后立刻 ack（协议 35+ 那样会在落库失败时丢字节）。
    let mut traffic_registered = false;
    let mut traffic_ack_required = false;
    // 已发送、正在等主控确认的流量报告。连接级状态：重连后从 None 开始，
    // 有 pending 就在 Ack 分支重发同一个 seq。
    let mut awaiting_ack: Option<AwaitingTrafficAck> = None;
    let traffic_ack_timeout = traffic_ack_timeout(cfg);

    // 应用层 WebSocket 保活：标准 Ping/Pong 控制帧 + 读空闲超时。主控
    // （axum/tungstenite）会自动回 Pong；任何入站帧都证明链路仍活着。
    let (ws_ping_interval, ws_idle_timeout) = ws_keepalive_intervals(cfg);
    // 所有 ws.send / flush 都用同一预算包围；超时直接返回错误走重连。
    let write_timeout = ws_write_timeout(cfg);
    let mut ws_ping = tokio::time::interval_at(
        tokio::time::Instant::now() + ws_ping_interval,
        ws_ping_interval,
    );
    ws_ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let idle_sleep = tokio::time::sleep(ws_idle_timeout);
    tokio::pin!(idle_sleep);
    let mut heartbeat = tokio::time::interval(Duration::from_secs(15));
    // per_rule worker 的独立退避第一档是 5 秒，不能只靠 15 秒心跳触发。
    // legacy 模式下 `retry_due` 是空操作，不影响原有行为。
    let mut realm_retry = tokio::time::interval(realm::WORKER_RETRY_TICK);
    realm_retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let traffic_interval = cfg.stats_interval_secs.max(1);
    let mut traffic = tokio::time::interval(Duration::from_secs(traffic_interval));
    // ACK 超时重发：即使主控不回 TrafficAck（例如一次落库失败），也要在
    // 超时后用同一 seq 重试，而不是等下一次 60s 采样或有流量时才动。
    let ack_retry_period = (traffic_ack_timeout / 2)
        .max(Duration::from_millis(10))
        .min(Duration::from_secs(1));
    let mut traffic_ack_retry = tokio::time::interval(ack_retry_period);
    traffic_ack_retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // 每秒网卡帧独立于 15 秒心跳；首次立即发一帧建立主控的差分基线。
    // 断线时整个 `select` 退出，计时器随之停止；重连后从新一次读取重新开始。
    let mut net_schedule = net_sample::NetSampleSchedule::new(Instant::now());
    // 心跳可复用最近 2 秒内的每秒帧，避免同一时刻重复读 `/proc/net/dev`。
    let mut last_net_sample: Option<NetSample> = None;
    let mut heartbeat_seq = HeartbeatSeq::default();
    // 升级成功由后台任务写入 watch；主循环在 select 里等待，收到后走原有
    // 「补发流量 → 清 qdisc → 退出」流程。订阅时若已经成功会立刻就绪。
    let mut upgrade_done = context.upgrade.subscribe_upgraded();
    // 期望态调度队列：同一时刻只有一条在 worker 里执行，其余有序排队。
    let mut desired_queue = DesiredApplyQueue::with_applied_version(
        DESIRED_PENDING_CAPACITY,
        context.local.applied_version(),
    );
    // RuntimeReport 去重：同一连接内只在内容变化时重发；重连后从 None 开始，
    // 保证新连接能重新上报当前错误。
    let mut last_runtime_report: Option<RuntimeReport> = None;

    loop {
        let mut frame_received = false;
        tokio::select! {
            event = worker_events.recv() => {
                let Some(event) = event else {
                    return Err(anyhow::anyhow!(
                        "期望态 worker 意外退出（事件通道关闭）/ desired apply worker exited unexpectedly"
                    ));
                };
                match event {
                    ForwardWorkerEvent::EarlyResult { result, ack } => {
                        // 回滚前早期失败：先写当前连接（await 完成）再 ack，
                        // worker 收到 ack 才继续执行回滚，保持原有顺序。
                        match serde_json::to_string(&AgentMessage::ApplyResult(result)) {
                            Ok(text) => {
                                if let Err(error) = ws_send_bounded(
                                    ws,
                                    Message::Text(text),
                                    write_timeout,
                                    "ApplyResult",
                                )
                                .await
                                {
                                    tracing::warn!(
                                        %error,
                                        "回滚前提前上报 ApplyResult 失败（继续回滚）/ failed to report the early ApplyResult before rollback; continuing with rollback"
                                    );
                                }
                            }
                            Err(error) => tracing::warn!(
                                %error,
                                "回滚前提前上报 ApplyResult 序列化失败（继续回滚）/ failed to serialize the early ApplyResult before rollback; continuing with rollback"
                            ),
                        }
                        let _ = ack.send(());
                    }
                    ForwardWorkerEvent::Applied(result) => {
                        let version = result.version;
                        if desired_queue.in_flight_version() != Some(version) {
                            return Err(anyhow::anyhow!(
                                "worker 回传的 ApplyResult 版本 {version} 与 in-flight 不一致 / worker reported ApplyResult version {version} that does not match the in-flight desired state"
                            ));
                        }
                        send_apply_result(ws, result, write_timeout).await?;
                        desired_queue.finish_in_flight(version);
                        // 前一条结果已经写回主控，按顺序推进下一条排队期望态
                        // （可能顺带回传被合并版本的 superseded 结果）。
                        let mut dispatch = ApplyDispatch {
                            cfg,
                            sampler,
                            boot_id,
                            traffic_registered,
                            traffic_ack_required,
                            traffic_ack_timeout,
                            write_timeout,
                            awaiting_ack: &mut awaiting_ack,
                        };
                        dispatch_pending_desired(
                            ws,
                            &mut dispatch,
                            &mut desired_queue,
                            worker,
                        )
                        .await?;
                        // tc 失败 / 恢复就发生在这轮收敛里：立刻回传，不等下一次
                        // 15 秒心跳（状态变化路径）。
                        maybe_send_runtime_report(
                            ws,
                            &context.upgrade,
                            tc_manager,
                            &mut last_runtime_report,
                            write_timeout,
                        )
                        .await?;
                    }
                }
            }
            incoming = ws.next() => {
                let Some(frame) = incoming else { return Ok(()) };
                let frame = frame?;
                // 任何合法入站帧（Text/Binary/Ping/Pong）都说明链路活着；
                // 先刷新超时，再处理具体消息。处理耗时较长时在 select 之后还会
                // 再刷新一次，避免「处理配置应用期间没空读帧」被误判为断线。
                frame_received = true;
                idle_sleep
                    .as_mut()
                    .reset(tokio::time::Instant::now() + ws_idle_timeout);
                // 主控主动 Close：删除服务器 / 重置 token 使用可区分的私有
                // code，必须停止本机托管服务；顶替 / 补发失败等其它关闭走
                // 带下限的重连退避，不能像 Ping/Pong 一样 continue。
                if let Message::Close(frame) = &frame {
                    let code = frame.as_ref().map(|frame| u16::from(frame.code));
                    let reason = frame
                        .as_ref()
                        .map(|frame| frame.reason.to_string())
                        .unwrap_or_default();
                    if let Some(revocation) = close_revocation(code, &reason) {
                        tracing::error!(
                            ?code,
                            %reason,
                            revocation,
                            "master closed the connection after revoking this server"
                        );
                        return Err(auth_rejected_error(revocation));
                    }
                    tracing::warn!(?code, %reason, "master closed the connection");
                    return Err(master_closed_error(code, reason));
                }
                let Message::Text(text) = frame else { continue };
                // 任何主控消息都证明链路还活着，刷新 tc 安全阀。
                tc_manager
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .mark_contact(Instant::now());
                match serde_json::from_str::<MasterMessage>(&text) {
                    Ok(MasterMessage::Ack(ack)) => {
                        tracing::info!(server_id = %ack.server_id, config_version = ack.config_version,
                            protocol = ack.protocol_version, "registered");
                        // 离线恢复阶段可能已经按旧缓存起了监听；Ack 里的服务器身份
                        // 与缓存不一致时必须立刻停掉，等新期望态重新收敛。
                        if context.local.confirm_server(&ack.server_id) {
                            // 流量待确认状态同样绑定服务器身份：旧服务器的
                            // pending 绝不能发给新服务器（否则会按新服务器的
                            // 用户重复/错账）。文件与内存一起清掉。
                            sampler.lock().await.reset();
                            // 清空转发监听交给 worker（Ack 分支不 await 它；
                            // worker 控制消息优先于后续 Desired，顺序不变）。
                            worker.clear_forwards();
                            if let Err(error) = tc_manager
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner())
                                .apply(&[], Instant::now())
                            {
                                tracing::warn!(
                                    %error,
                                    "清空旧服务器限速失败 / failed to clear the previous server's limits"
                                );
                            }
                        }
                        // 新版本收到 Ack 只代表「已连上主控」；后台稳定确认任务
                        // 会从第一次 Ack 起等待稳定窗口，满窗后再写 upgrade-ok
                        // 并停掉看门狗。能连上但运行几秒就崩溃的坏版本仍会被
                        // 看门狗回滚。旧版本进程不启动这个窗口。
                        if upgrade::pending_target_matches_current(
                            Path::new(&cfg.upgrade_state_dir),
                            AGENT_VERSION,
                        ) {
                            context.local.mark_upgrade_ack();
                        }
                        // 持久化的流量状态只有在服务器身份一致时才能重发。
                        let bound = sampler.lock().await.bind_server(&ack.server_id);
                        if !bound {
                            tracing::warn!(
                                server_id = %ack.server_id,
                                "已丢弃其它服务器留下的流量待确认状态 / discarded pending traffic state left by another server"
                            );
                        }
                        // 注册 Ack 带来主控协议版本：>=35 才启用流量确认模式。
                        traffic_ack_required = requires_traffic_ack(ack.protocol_version);
                        traffic_registered = true;
                        context.local.mark_connection_acked();
                        awaiting_ack = None;
                        if !traffic_ack_required {
                            tracing::warn!(
                                protocol = ack.protocol_version,
                                required = TRAFFIC_ACK_PROTOCOL_VERSION,
                                "主控协议低于 35，流量上报按发送成功即 ack 的旧语义（不会等待确认）"
                            );
                        }
                        // 断线前未确认的报告：现在知道主控版本了，立刻用同一个
                        // seq 补发；协议 35+ 继续等确认，旧主控发送成功即 ack。
                        if sampler.lock().await.has_pending() {
                            send_pending_traffic(
                                sampler,
                                &mut ws,
                                boot_id,
                                &cfg.stats_query_command,
                                traffic_ack_required,
                                traffic_ack_timeout,
                                &mut awaiting_ack,
                                write_timeout,
                            )
                            .await?;
                        }
                        // Ack 可能清掉了旧服务器的 tc 规则 / 错误（状态变化）。
                        maybe_send_runtime_report(
                            ws,
                            &context.upgrade,
                            tc_manager,
                            &mut last_runtime_report,
                            write_timeout,
                        )
                        .await?;
                    }
                    Ok(MasterMessage::TrafficAck { boot_id: ack_boot_id, seq }) => {
                        if ack_boot_id != *boot_id {
                            tracing::warn!(
                                ack_boot_id = %ack_boot_id,
                                local_boot_id = %boot_id,
                                seq,
                                "忽略其它 boot 的流量确认"
                            );
                        } else if !traffic_ack_required {
                            // 旧主控不会发这个；真收到也说明本地已按发送成功推进过。
                            tracing::debug!(seq, "忽略非确认模式下的流量确认");
                        } else if sampler.lock().await.confirm(seq) {
                            let (has_pending, next_seq) = {
                                let guard = sampler.lock().await;
                                (guard.has_pending(), guard.pending_seq())
                            };
                            if has_pending {
                                // 只确认了当前快照的一个分块：全部确认前不推进
                                // 基线，也不重发已经发出的其余分块，继续等 Ack。
                                if let (Some(awaiting), Some(next_seq)) =
                                    (awaiting_ack.as_mut(), next_seq)
                                {
                                    awaiting.seq = next_seq;
                                } else {
                                    // 没有连接级等待状态（例如刚重连/收尾边界）：
                                    // 立刻补发尚未确认的分块（同 seq，幂等）。
                                    send_pending_traffic(
                                        sampler,
                                        &mut ws,
                                        boot_id,
                                        &cfg.stats_query_command,
                                        traffic_ack_required,
                                        traffic_ack_timeout,
                                        &mut awaiting_ack,
                                        write_timeout,
                                    )
                                    .await?;
                                }
                                tracing::debug!(
                                    seq,
                                    next = ?next_seq,
                                    "流量分块已确认，等待其余分块确认后再推进基线"
                                );
                            } else {
                                // 全部分块都已确认，`confirm` 已提交基线。
                                awaiting_ack = None;
                                tracing::debug!(seq, "流量上报全部分块已确认，推进采样基线");
                                // 确认后若还有重启前冻结的快照，立刻生成并发送下一份
                                // 报告，不等下一个 60s 采样周期；冻结快照可能来自
                                // xray 重启前，早发出去才能更早缩小退出丢失窗口。
                                if sampler.lock().await.has_frozen() {
                                    send_pending_traffic(
                                        sampler,
                                        &mut ws,
                                        boot_id,
                                        &cfg.stats_query_command,
                                        traffic_ack_required,
                                        traffic_ack_timeout,
                                        &mut awaiting_ack,
                                        write_timeout,
                                    )
                                    .await?;
                                }
                            }
                        } else {
                            // 错误/过期的 seq：不动 pending，等真正的确认或重连重发。
                            let pending = sampler.lock().await.pending_seq();
                            tracing::warn!(
                                seq,
                                pending = ?pending,
                                "忽略不匹配的流量确认"
                            );
                        }
                    }
                    Ok(MasterMessage::Desired(state)) => {
                        // 版本相同但配置哈希变了（手工改过、或主控用同一版本重发了
                        // 不同的配置）也必须收敛；只靠版本号会永远停在旧配置上。
                        // 这里只入队；冻结流量 + 提交 worker 由 dispatch 按顺序完成，
                        // 慢 apply 期间主循环继续读帧、回 Ping。
                        desired_queue.enqueue(state);
                        let mut dispatch = ApplyDispatch {
                            cfg,
                            sampler,
                            boot_id,
                            traffic_registered,
                            traffic_ack_required,
                            traffic_ack_timeout,
                            write_timeout,
                            awaiting_ack: &mut awaiting_ack,
                        };
                        dispatch_pending_desired(
                            ws,
                            &mut dispatch,
                            &mut desired_queue,
                            worker,
                        )
                        .await?;
                    }
                    Ok(MasterMessage::Error { message }) => {
                        tracing::error!(%message, "master rejected agent");
                        if let Some(revocation) = master_auth_rejection(&message) {
                            // token 不存在 / 已被重置 / 服务器已删除，或该 IP
                            // 因无效 token 被锁定：继续重连只会循环收到同一条
                            // 拒绝，必须在主循环停下并进入安全态。
                            return Err(auth_rejected_error(revocation));
                        }
                        // 例如 temporary auth error：主控查库临时失败，不能当删除。
                        anyhow::bail!("master rejected agent: {message}");
                    }
                    Ok(MasterMessage::Ping) => {
                        // 冲突探测 Ping：回一份当前真实健康采样。seq=0 只是
                        // 「探测回包」标记（新主控不落库），不能再用全零兜底：
                        // 旧主控（0.20.0）会把回包当健康快照覆盖 uptime /
                        // 内存 / 磁盘 / 能力字段。Ping 不推进正常心跳序列。
                        let hb = sample_current_heartbeat(
                            heartbeat_seq.probe(),
                            context,
                            cfg,
                            probe_cache,
                            forward_view,
                            last_net_sample,
                        )
                        .await;
                        if let Some(text) = heartbeat_frame(hb) {
                            let _ = ws_send_bounded(
                                ws,
                                Message::Text(text),
                                write_timeout,
                                "Ping 回包 / ping response heartbeat",
                            )
                            .await;
                        }
                    }
                    Err(e) => tracing::warn!(error = %e, "unknown master message"),
                }
            }
            _ = ws_ping.tick() => {
                // 标准 WebSocket Ping（空 payload）；对端必须回 Pong，Pong 会
                // 在 incoming 分支被计为链路活动。写 Ping 本身也可能卡住，
                // 与读空闲用同一预算包围，超时同样走重连。
                ws_send_bounded(ws, Message::Ping(Vec::new()), write_timeout, "Ping").await?;
            }
            _ = &mut idle_sleep => {
                return Err(anyhow::anyhow!(
                    "WebSocket 超过 {}ms 没有收到任何帧（包括 Ping/Pong），判定连接已断开并重连 / no WebSocket frame (including ping/pong) for {}ms; treating the connection as dead and reconnecting",
                    ws_idle_timeout.as_millis(),
                    ws_idle_timeout.as_millis()
                ));
            }
            _ = context.upgrade.wait_upgrade_failure_change() => {
                // 升级失败 / 成功 / 目标变化：尽快把最新状态告诉主控，不等
                // 下一次 15 秒心跳。只做短锁读取 + 单条 WS 写入，不阻塞读帧。
                maybe_send_runtime_report(
                    ws,
                    &context.upgrade,
                    tc_manager,
                    &mut last_runtime_report,
                    write_timeout,
                )
                .await?;
            }
            _ = wait_for_upgrade_done(&mut upgrade_done) => {
                // 后台任务已经替换好二进制并触发重启命令：当前进程必须退场，
                // 让 systemd 拉起新版本（也避免旧进程和新进程同时在线）。
                if let Some(version) = context.upgrade.upgraded_version() {
                    // 改造前 apply 在连接循环里同步执行，升级成功要等当前 apply
                    // 收尾后才会被处理；这里同样先等在执行的期望态结束（结果
                    // 仍尽量写回当前连接），避免把 restart / 回滚拦腰中断。
                    if desired_queue.has_in_flight() {
                        let _ = drain_in_flight_apply(
                            ws,
                            &mut desired_queue,
                            worker_events,
                            write_timeout,
                        )
                        .await;
                    }
                    // 升级退场前也冻结当前计数，不能只发上一份已暂存报告；
                    // 否则上一次采样之后的增量会随进程退出丢失。已有 pending
                    // 等 ack 时 freeze 只入队，不覆盖 pending。
                    if traffic_registered {
                        let freeze = freeze_traffic_sampler(sampler, &cfg.stats_query_command).await;
                        if let Err(error) = freeze {
                            tracing::warn!(
                                %error,
                                "升级退出前冻结流量失败（这段计数可能丢失）"
                            );
                        }
                    }
                    // 进程退出前尽量等未确认的流量报告被主控确认，
                    // 否则 pending 只在内存里、会随进程退出丢失。
                    if traffic_registered
                        && !settle_traffic_before_upgrade(
                            ws,
                            sampler,
                            boot_id,
                            &cfg.stats_query_command,
                            traffic_ack_required,
                            traffic_ack_timeout,
                            &mut awaiting_ack,
                            write_timeout,
                        )
                        .await
                    {
                        tracing::warn!(
                            "升级退出前未等到流量确认；未确认报告已持久化，新进程会用同一 boot_id/seq 重发 / traffic ack not received before upgrade exit; the unacknowledged report is persisted and the new process will replay the same boot_id/seq"
                        );
                    }
                    exit_after_upgrade(tc_manager, &version);
                }
            }
            _ = tokio::time::sleep_until(net_schedule.deadline().into()) => {
                // 与心跳同一个采集来源；读取失败时直接跳过，绝不发 0。
                let at = unix_now();
                if let Some(frame) = net_sample::frame(network::collect_net_counters(), at) {
                    if let AgentMessage::NetSample(sample) = &frame {
                        last_net_sample = Some(*sample);
                    }
                    ws_send_bounded(
                        ws,
                        Message::Text(serde_json::to_string(&frame)?),
                        write_timeout,
                        "NetSample",
                    )
                    .await?;
                }
                // 从**本次实际结束时刻**重新计时，慢一轮不会追帧连发。
                net_schedule.advance(Instant::now());
            }
            _ = heartbeat.tick() => {
                // 先请求一次轻量对账：realm 崩溃时最多一个心跳周期就恢复。
                // 转给 worker 执行，不等它完成——慢 apply 期间心跳也要照常回。
                worker.reconcile();
                worker.refresh_caps();
                let hb = sample_current_heartbeat(
                    heartbeat_seq.next(),
                    context,
                    cfg,
                    probe_cache,
                    forward_view,
                    last_net_sample,
                )
                .await;
                if let Some(text) = heartbeat_frame(hb) {
                    ws_send_bounded(ws, Message::Text(text), write_timeout, "Heartbeat").await?;
                }
                tc_manager
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .mark_contact(Instant::now());
                // 心跳 tick 顺带上报升级替换前失败 / tc 错误（有错误才发，
                // 内容未变不重复发）；只在心跳周期，绝不按帧或每秒刷。
                maybe_send_runtime_report(
                    ws,
                    &context.upgrade,
                    tc_manager,
                    &mut last_runtime_report,
                    write_timeout,
                )
                .await?;
            }
            _ = realm_retry.tick() => {
                // 每 5 秒轮询一次 Agent 主配置，只热应用 realm_process_mode /
                // realm_max_workers；内容未变化时不解析、不打印日志。
                worker.reload_realm_config();
                worker.realm_retry_due();
            }
            _ = traffic.tick() => {
                if traffic_registered {
                    send_pending_traffic(
                        sampler,
                        &mut ws,
                        boot_id,
                        &cfg.stats_query_command,
                        traffic_ack_required,
                        traffic_ack_timeout,
                        &mut awaiting_ack,
                        write_timeout,
                    )
                    .await?;
                }
            }
            _ = traffic_ack_retry.tick() => {
                if traffic_registered && awaiting_ack.is_some() {
                    send_pending_traffic(
                        sampler,
                        &mut ws,
                        boot_id,
                        &cfg.stats_query_command,
                        traffic_ack_required,
                        traffic_ack_timeout,
                        &mut awaiting_ack,
                        write_timeout,
                    )
                    .await?;
                }
            }
        }
        if frame_received {
            // 一条主控消息可能触发很长的同步处理（配置应用 / 回滚）。从处理
            // 结束的时刻重新计时，而不是拿消息到达时刻去判读空闲。
            idle_sleep
                .as_mut()
                .reset(tokio::time::Instant::now() + ws_idle_timeout);
        }
    }
}

/// 收敛到期望态：受管文件 → 转发监听 → xray 配置。
///
/// 顺序不能反：证书/私钥必须先落盘，realm（以及随后的 xray）重启时新路径
/// 才已经存在；反过来会让 realm 拿着不存在的文件路径进入崩溃循环。
/// `apply_files` 失败时整轮直接失败，**不碰任何正在跑的监听/子进程**：
/// 旧 realm 继续用旧证书服务，链路不中断。
/// xray 入站端口预检失败是另一种情况：转发监听独立于 xray，仍会先按新的
/// `forwards` 收敛（包括删除 / 更新），再返回失败的 `ApplyResult`。
/// 转发监听本身仍与 xray 成败无关，单条绑定失败只体现在 `ForwardStatus` 里。
#[cfg(test)]
async fn apply_state(
    state: &DesiredState,
    cfg: &Config,
    forwards: &mut ForwardEngines,
    local: &LocalState,
    force_restart: bool,
) -> ApplyOutcome {
    let mut discard = EarlyApplyReporter::Discard;
    apply_state_with_reporter(state, cfg, forwards, local, force_restart, &mut discard).await
}

/// 回滚前早期失败结果的去向。
///
/// 生产路径用 `Worker`：把早期结果交给 WS 主循环写入当前连接，并 `await`
/// 主循环的 ack 后才继续回滚，因此「早期失败」不会排在耗时回滚之后，
/// 也不会和主循环抢 `WebSocket` 的所有权；单测用 `Callback` 记录调用顺序。
enum EarlyApplyReporter<'a> {
    #[cfg(test)]
    Discard,
    #[cfg(test)]
    Callback(&'a mut (dyn FnMut(ApplyResult) + Send)),
    Worker(&'a tokio::sync::mpsc::UnboundedSender<ForwardWorkerEvent>),
}

impl EarlyApplyReporter<'_> {
    async fn report(&mut self, result: ApplyResult) {
        match self {
            #[cfg(test)]
            Self::Discard => {}
            #[cfg(test)]
            Self::Callback(callback) => callback(result),
            Self::Worker(events) => {
                let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
                if events
                    .send(ForwardWorkerEvent::EarlyResult {
                        result,
                        ack: ack_tx,
                    })
                    .is_ok()
                {
                    // 主循环写完（或连接已不可用）才 ack；主循环提前消失时
                    // 按「写失败」处理，照常继续回滚。与旧 Socket 分支一致。
                    let _ = ack_rx.await;
                } else {
                    tracing::warn!(
                        "回滚前提前上报 ApplyResult 失败（主循环已退出，继续回滚）/ failed to report the early ApplyResult before rollback (main loop gone); continuing with rollback"
                    );
                }
            }
        }
    }
}

/// 在开始回滚（或直接返回）之前把失败结果发给主控。
///
/// `ApplyResult` 只有字符串字段：阶段与原始失败原因都写进 `error`，并用
/// `[agent.apply.early]` 标记这是「还未回滚」的早期失败。主控收到后即可
/// 结束等待、把状态标为失败并按需重试；回滚完成后 Agent 仍会照常发送
/// 带「原始失败 / 文件回滚 / 回滚后重启 / 回滚后健康检查」的最终结果。
async fn report_early_apply_failure(
    reporter: &mut EarlyApplyReporter<'_>,
    version: i64,
    stage: XrayApplyStage,
    reason: &str,
) {
    let error = format!(
        "[agent.apply.early] xray 应用失败，回滚前提前上报 / xray apply failed (reported early before rollback)；阶段 / stage: {}；原因 / reason: {reason}",
        stage.label()
    );
    reporter
        .report(ApplyResult {
            version,
            ok: false,
            error: Some(truncate_apply_error(&error)),
        })
        .await;
}

async fn apply_state_with_reporter(
    state: &DesiredState,
    cfg: &Config,
    forwards: &mut ForwardEngines,
    local: &LocalState,
    force_restart: bool,
    early: &mut EarlyApplyReporter<'_>,
) -> ApplyOutcome {
    const FORWARDS_APPLIED: &str = "[agent.apply.forwards_applied]";
    // 第九轮：写配置 / 重启 xray 之前先预检新配置的入站监听端口。外部占用的
    // 新端口在这里直接失败：不写配置、不重启、不回滚（线上文件与运行中的
    // 旧节点都没被碰过），主控按 `port_preflight` 标记判定确定性失败不重试。
    // 放在 apply_files 之前，连受管文件也不会被这次失败改动。
    if let Err(message) = xray_ports::preflight_path(Path::new(&cfg.xray_config_path), &state.xray)
    {
        tracing::error!(
            version = state.version,
            error = %message,
            "xray 入站端口预检失败 / xray inbound port preflight failed"
        );
        // xray 失败不能阻止独立转发引擎（native/realm/nftables/tunnel）的
        // 删除 / 更新：原流程在这里直接返回，主控已把转发删掉但旧监听仍在。
        // 受管文件 / xray 配置 / 重启都不动，只收敛 forwards。
        forwards.apply(&state.forwards).await;
        local.remember_desired(state::DesiredLocalState::from_desired(state));
        let message = format!(
            "{message}；{FORWARDS_APPLIED} 转发变更已应用（与 xray 无关，xray 仍失败）/ forward changes were applied independently of xray (xray still failed)"
        );
        report_early_apply_failure(
            early,
            state.version,
            XrayApplyStage::PortPreflight,
            &message,
        )
        .await;
        return ApplyOutcome {
            result: ApplyResult {
                version: state.version,
                ok: false,
                error: Some(truncate_apply_error(&message)),
            },
        };
    }
    if let Err(e) = apply_files(state, cfg) {
        match e.downcast_ref::<ApplyFilesError>() {
            Some(failure) => {
                tracing::error!(
                    version = state.version,
                    stage = failure.stage.label(),
                    committed = failure.committed.len(),
                    total = failure.total,
                    partial = failure.partial(),
                    error = %e,
                    "apply files failed"
                );
                // 提交阶段可能已有文件真实生效；把它们记入受管历史，
                // 否则后续期望态移除这些路径时将失去清理依据。此时不清理
                // 任何旧文件（整轮 apply 失败，旧证书仍需保留）。
                if !failure.committed.is_empty() {
                    let roots = allowed_file_roots(cfg);
                    let committed: std::collections::HashSet<PathBuf> =
                        failure.committed.iter().cloned().collect();
                    let written: Vec<pierwave_proto::ManagedFile> = state
                        .files
                        .iter()
                        .filter(|file| {
                            validate_managed_path(&file.path, &roots)
                                .is_ok_and(|path| committed.contains(&path))
                        })
                        .cloned()
                        .collect();
                    record_managed_written_files(local, &written, &roots);
                }
            }
            None => tracing::error!(version = state.version, error = %e, "apply files failed"),
        }
        return ApplyOutcome {
            result: ApplyResult {
                version: state.version,
                ok: false,
                error: Some(e.to_string()),
            },
        };
    }
    // 文件已完整落盘：先把它们记入历史清单（后续若 xray 失败，旧文件仍
    // 保留不动；这份清单保证下次成功 apply 能清理不再期望的路径）。
    let roots = allowed_file_roots(cfg);
    record_managed_written_files(local, &state.files, &roots);
    forwards.apply(&state.forwards).await;
    // A6：本地规则已经生效，立刻落盘。此后即使主控不可达、进程重启，
    // `restore_cached_local_rules` 也能先把监听/隧道/DNAT 恢复起来。
    local.remember_desired(state::DesiredLocalState::from_desired(state));

    let content = match serde_json::to_vec_pretty(&state.xray) {
        Ok(content) => content,
        Err(e) => {
            let e = anyhow::Error::new(e).context("序列化 xray 配置失败");
            tracing::error!(version = state.version, error = %e, "apply failed");
            return ApplyOutcome {
                result: ApplyResult {
                    version: state.version,
                    ok: false,
                    error: Some(e.to_string()),
                },
            };
        }
    };
    let desired_applied = state::AppliedConfig::from_desired(state, &content);
    // A4：版本号相同也不代表配置相同（主控可能用同一版本重发，运维也可能
    // 手工改过线上文件/证书）；只有「缓存指纹一致 + 磁盘内容一致」才跳过重启。
    // `restart_pending` 表示上次只写了配置没重启，必须再走一轮。
    let xray_config = Path::new(&cfg.xray_config_path);
    let mut unchanged = !force_restart
        && !local.applied_needs_restart()
        && local.applied_fingerprint().as_deref() == Some(desired_applied.fingerprint.as_str())
        && local.applied_is_intact(xray_config)
        && state::file_sha256(xray_config).as_deref()
            == Some(desired_applied.config_sha256.as_str());

    // 配置没变时也不能直接相信「进程还在跑」：跳过 restart 前先做一次健康
    // 检查。失败只把本轮降级为「需要重新应用」，不改缓存指纹，也不据此判定
    // 配置发生了变化。
    if unchanged {
        match check_xray_health_recovery_blocking(
            health_command(&cfg.stats_query_command),
            HealthPolicy::from_config(cfg),
        )
        .await
        {
            Ok(()) => tracing::info!(
                version = state.version,
                "xray 配置未变化且健康检查通过，保留正在运行的进程 / xray config unchanged and healthy; keeping the running process"
            ),
            Err(error) => {
                tracing::warn!(
                    version = state.version,
                    error = %error,
                    "xray 配置未变化但健康检查失败，重新应用并重启 / xray config unchanged but unhealthy; reapplying and restarting"
                );
                unchanged = false;
            }
        }
    }

    let mut restarted = false;
    let result = if unchanged {
        Ok(())
    } else {
        let backup_suffix = match cfg.backup_suffix.as_deref() {
            Some(s) if !s.is_empty() => s,
            _ => DEFAULT_BACKUP_SUFFIX,
        };
        let policy = OwnedXrayApplyPolicy::from_config(cfg, backup_suffix);
        match apply_xray_attempt_blocking(xray_config.to_path_buf(), content.clone(), policy).await
        {
            XrayApplyAttempt::Applied(outcome) => {
                restarted = outcome.restarted;
                Ok(())
            }
            XrayApplyAttempt::Failed { stage, error } => {
                let message = error.to_string();
                // 直接失败没有回滚，但同样先发早期结果：校验/写盘失败也带阶段
                // 与命令输出详情，最终结果紧随其后。
                report_early_apply_failure(early, state.version, stage, &message).await;
                // ApplyResult.error 复用现有字符串字段；把整条 xray 失败详情限制在
                // 固定预算内，避免多个命令输出 + 回滚说明叠加后超长回传。
                Err(anyhow::anyhow!(truncate_apply_error(&message)))
            }
            XrayApplyAttempt::Rollback(pending) => {
                // 关键顺序：先 await 完早期失败上报，再执行可能耗时十几秒的回滚
                // （重启 + 回滚后健康检查）。日志采集也在 rollback() 里，避免它
                // 的 10s 超时拖慢早期上报。
                report_early_apply_failure(
                    early,
                    state.version,
                    pending.stage,
                    pending.early_reason(),
                )
                .await;
                let message = rollback_xray_blocking(*pending).await.to_string();
                Err(anyhow::anyhow!(truncate_apply_error(&message)))
            }
        }
    };
    if let Err(e) = result {
        tracing::error!(version = state.version, error = %e, "apply failed");
        return ApplyOutcome {
            result: ApplyResult {
                version: state.version,
                ok: false,
                error: Some(e.to_string()),
            },
        };
    }
    // 只有真正通过校验 + 重启 + 健康检查的配置才记为「已应用」；
    // 否则下一次收到同一版本时会被误判成已收敛，坏配置永远修不好。
    let mut applied = desired_applied;
    if !unchanged && !restarted {
        // restart_command 为空：配置已落盘，但运行中的旧进程没有加载它。
        // 记录「待重启」，下一次收敛必须重试，不能因指纹一致永久跳过。
        applied.restart_pending = true;
        tracing::warn!(
            version = state.version,
            "配置已写入但未重启 xray（restart_command 为空），已标记待重启 / config written but xray was not restarted (restart_command is empty); marked as restart-pending"
        );
    }
    let cleanup_old_files = !applied.restart_pending;
    local.remember_applied(applied);
    // 只有整轮 apply 成功（xray 校验 / 重启 / 健康检查全部通过）后才清理
    // 不再期望的历史受管文件。失败 / 回滚路径不会走到这里，旧证书与私钥
    // 必须保留，确保回滚后的旧配置仍能引用它们。清理自身失败只告警。
    // `restart_pending`（restart_command 为空）同样不清理：旧进程仍在使用
    // 旧配置与旧证书，等下一次真正重启成功后再清。
    if cleanup_old_files {
        let managed =
            cleanup_removed_managed_files(&local.managed_files_snapshot(), &state.files, &roots);
        local.remember_managed_files(managed);
    }
    tracing::info!(version = state.version, "desired state applied");

    ApplyOutcome {
        result: ApplyResult {
            version: state.version,
            ok: true,
            error: None,
        },
    }
}

async fn run_agent_upgrade(
    plan: &AgentUpgradePlan,
    cfg: &Config,
    stop: Arc<AtomicBool>,
    committed: Arc<AtomicBool>,
) -> Result<upgrade::UpgradeOutcome> {
    let current_exe = std::env::current_exe().context("无法确定 Agent 可执行文件路径")?;
    let watchdog = if cfg.upgrade_watchdog_secs == 0 || cfg.upgrade_systemd_run.trim().is_empty() {
        None
    } else {
        Some(upgrade::WatchdogConfig {
            program: cfg.upgrade_systemd_run.clone(),
            unit: upgrade::DEFAULT_WATCHDOG_UNIT.into(),
            delay_secs: cfg.upgrade_watchdog_secs,
        })
    };
    let ctx = upgrade::UpgradeContext {
        current_version: AGENT_VERSION.into(),
        current_exe,
        state_dir: PathBuf::from(&cfg.upgrade_state_dir),
        restart_command: cfg.upgrade_restart_command.clone(),
        restart_timeout: Duration::from_secs(cfg.restart_timeout_secs.max(1)),
        public_key: pierwave_common::release::embedded_public_key().to_string(),
        watchdog,
        stop: Some(stop),
        committed: Some(committed),
    };
    upgrade::run(
        plan,
        &ctx,
        &upgrade::HttpDownloader::bearer(cfg.token.clone()),
    )
    .await
}

/// 启动时收紧已存在的秘密文件：config.toml（含 token）、xray 配置及其备份、
/// realm.toml、nftables 脚本、本地状态缓存，以及 state_dir 本身。
///
/// 失败只 `warn`：文件可能不存在（首次启动）、或被只读挂载保护；收紧失败
/// 不应该让 Agent 起不来，但必须留下日志让管理员知道。
fn harden_existing_secret_files(cfg: &Config, config_path: &Path) {
    let backup_suffix = match cfg.backup_suffix.as_deref() {
        Some(suffix) if !suffix.is_empty() => suffix,
        _ => DEFAULT_BACKUP_SUFFIX,
    };
    let xray_config = Path::new(&cfg.xray_config_path);
    let state_dir = Path::new(&cfg.state_dir);
    let paths = [
        config_path.to_path_buf(),
        xray_config.to_path_buf(),
        with_suffix(xray_config, backup_suffix),
        state_dir.join(realm::CONFIG_FILE_NAME),
        state_dir.join(nftables::SCRIPT_FILE_NAME),
        // A4/A6 的状态缓存：前者只有哈希，后者含隧道 hop_secret 与转发目标。
        state::applied_path(state_dir),
        state::desired_path(state_dir),
        state::managed_files_path(state_dir),
        state::instance_id_path(state_dir),
        traffic::state_path(state_dir),
    ];
    for path in paths {
        if let Err(error) = fs_security::ensure_private_file(&path) {
            tracing::warn!(
                path = %path.display(),
                %error,
                "收紧文件权限失败（继续运行）"
            );
        }
    }
    if let Err(error) = fs_security::ensure_private_dir(state_dir) {
        tracing::warn!(
            path = %state_dir.display(),
            %error,
            "收紧状态目录权限失败（继续运行）"
        );
    }
    // 受管证书 / 私钥不一定在固定列表里：按历史清单识别并收紧。只处理
    // 「仍是 Agent 写入的内容」的文件，绝不按目录猜测或改用户自建文件。
    harden_managed_files(cfg);
}

/// 启动时按受管文件清单收紧已管理证书 / 私钥的权限。
///
/// 候选来自 `managed-files.json` 与 `xray-applied.json` 的 `files`（仅当前
/// token 的清单）。对每个候选：
/// * 路径必须位于允许根目录内、目标必须是普通文件且不是符号链接；
/// * 内容哈希必须仍与清单一致（被用户替换过的文件绝不改权限）；
/// * 只收紧不放宽：实际权限已经比期望更严（例如证书 0600）时保持原样；
/// * 旧清单没有 mode 字段时：私钥类按 0600、其它按 0644 作为期望上限。
///
/// 失败只 warn，不阻断启动。
fn harden_managed_files(cfg: &Config) {
    let state_dir = Path::new(&cfg.state_dir);
    let token_fingerprint = state::token_fingerprint(&cfg.token);
    let roots = allowed_file_roots(cfg);
    let mut entries: std::collections::BTreeMap<String, state::AppliedFile> =
        std::collections::BTreeMap::new();
    let mut consider = |files: Vec<state::AppliedFile>| {
        for file in files {
            let key = file.path.clone();
            match entries.get(&key) {
                Some(existing) if existing.mode != 0 && file.mode == 0 => {}
                _ => {
                    entries.insert(key, file);
                }
            }
        }
    };
    if let Some(manifest) = state::load_managed_files(state_dir) {
        if manifest.token_fingerprint == token_fingerprint {
            consider(manifest.files);
        }
    }
    if let Some(applied) = state::load_applied(state_dir) {
        if applied.token_fingerprint == token_fingerprint {
            consider(applied.files);
        }
    }
    for (path, entry) in entries {
        let Ok(normalized) = validate_managed_path(&path, &roots) else {
            continue;
        };
        let metadata = match std::fs::symlink_metadata(&normalized) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                tracing::warn!(
                    path = %normalized.display(),
                    %error,
                    "读取受管文件元数据失败，跳过权限收紧 / failed to stat a managed file; skipping permission tightening"
                );
                continue;
            }
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            continue;
        }
        if state::file_sha256(&normalized).as_deref() != Some(entry.sha256.as_str()) {
            // 内容已不是 Agent 写入的那一份：不碰用户文件。
            continue;
        }
        let expected = if entry.mode != 0 {
            entry.mode
        } else if looks_like_private_key(&normalized) {
            0o600
        } else {
            0o644
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let actual = metadata.permissions().mode() & 0o7777;
            // 只收紧：实际权限有任何超出期望上限的位才收紧到期望 mode。
            if actual & !expected == 0 {
                continue;
            }
            if let Err(error) =
                std::fs::set_permissions(&normalized, std::fs::Permissions::from_mode(expected))
            {
                tracing::warn!(
                    path = %normalized.display(),
                    actual = format!("{actual:04o}"),
                    expected = format!("{expected:04o}"),
                    %error,
                    "收紧受管文件权限失败（继续运行）/ failed to tighten managed-file permissions; continuing"
                );
            } else {
                tracing::info!(
                    path = %normalized.display(),
                    actual = format!("{actual:04o}"),
                    expected = format!("{expected:04o}"),
                    "已收紧受管文件权限 / tightened managed-file permissions"
                );
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (expected, metadata);
        }
    }
}

/// 受管文件允许落盘的固定根目录（主控下发的证书 / 隧道材料都在这两处）。
const XRAY_CONFIG_ROOT: &str = "/usr/local/etc/xray";
const PIERWAVE_CONFIG_ROOT: &str = "/usr/local/etc/pierwave";

/// 受管文件允许的根目录：两个固定目录 + Agent 的 state_dir。
///
/// `state_dir` 为空或不是绝对路径时回退到内置默认目录并写日志：白名单不能
/// 因为一条配置写成 `state_dir = ""` 就退化成「任意路径可写」。
fn allowed_file_roots(cfg: &Config) -> Vec<PathBuf> {
    let mut roots = vec![
        PathBuf::from(XRAY_CONFIG_ROOT),
        PathBuf::from(PIERWAVE_CONFIG_ROOT),
    ];
    let configured = cfg.state_dir.trim();
    let state_dir = if configured.is_empty() {
        tracing::warn!(
            default = config::DEFAULT_STATE_DIR,
            "state_dir 为空，受管文件白名单回退到默认目录 / state_dir is empty; falling back to the default directory"
        );
        PathBuf::from(config::DEFAULT_STATE_DIR)
    } else {
        match normalize_absolute_path(Path::new(configured)) {
            Some(path) => path,
            None => {
                tracing::warn!(
                    configured,
                    default = config::DEFAULT_STATE_DIR,
                    "state_dir 必须是绝对路径且不能包含 `..`，白名单回退到默认目录 / state_dir must be an absolute path without `..`; falling back to the default directory"
                );
                PathBuf::from(config::DEFAULT_STATE_DIR)
            }
        }
    };
    roots.push(state_dir);
    roots
}

/// 词法规范化：只保留根与普通组件，拒绝 `..`（不做 IO，不跟随符号链接）。
fn normalize_absolute_path(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::RootDir => normalized.push(Path::new("/")),
            std::path::Component::Normal(part) => normalized.push(part),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir | std::path::Component::Prefix(_) => return None,
        }
    }
    normalized.is_absolute().then_some(normalized)
}

/// `.key` / `privkey.pem` / 名字里带 private/secret 的一律按私钥处理。
fn looks_like_private_key(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let name = name.to_ascii_lowercase();
    // `*.key` / `privkey.pem` / `private-*`，以及 OpenSSH 的 `id_rsa` / `id_ed25519`。
    name.contains("key")
        || name.contains("private")
        || name.contains("secret")
        || name.starts_with("id_")
}

/// 校验单条受管文件路径，返回规范化后的落盘路径。
///
/// 规则：绝对路径、无 `..`、不以 `/` 结尾、规范化后位于某个允许根目录内；
/// 私钥类文件的 mode 必须不宽于 0600（无 group/other 位、无可执行位）。
fn validate_managed_file(file: &pierwave_proto::ManagedFile, roots: &[PathBuf]) -> Result<PathBuf> {
    let normalized = validate_managed_path(&file.path, roots)?;
    if looks_like_private_key(&normalized) {
        // mode == 0（旧主控没给）按 0600 处理，保持与 write_file_with_mode 一致。
        let mode = if file.mode == 0 { 0o600 } else { file.mode };
        if mode & 0o7777 & !0o600 != 0 {
            bail!(
                "私钥文件权限过宽，必须不宽于 0600 / private key mode is too permissive, must be 0600 or stricter: {}（mode {mode:04o}）",
                file.path
            );
        }
    }
    Ok(normalized)
}

/// 只校验受管文件路径本身（写入校验与旧清单清理共用，不做 mode 检查）。
fn validate_managed_path(raw: &str, roots: &[PathBuf]) -> Result<PathBuf> {
    if raw.is_empty() {
        bail!("受管文件路径为空 / managed file path is empty");
    }
    let path = Path::new(raw);
    if !path.is_absolute() {
        bail!("受管文件路径必须是绝对路径 / managed file path must be an absolute path: {raw}");
    }
    if raw.ends_with('/') {
        bail!("受管文件路径不能以 / 结尾 / managed file path must not end with /: {raw}");
    }
    if path
        .components()
        .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        bail!("受管文件路径不能包含 `..` / managed file path must not contain `..`: {raw}");
    }
    let Some(normalized) = normalize_absolute_path(path) else {
        bail!("受管文件路径不合法 / invalid managed file path: {raw}");
    };
    if !roots.iter().any(|root| normalized.starts_with(root)) {
        let allowed = roots
            .iter()
            .map(|root| root.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        bail!(
            "受管文件路径不在允许的目录内 / managed file path is outside the allowed roots: {raw}（允许 / allowed: {allowed}）"
        );
    }
    Ok(normalized)
}

/// 清理不再下发的受管文件的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
enum ManagedDeleteOutcome {
    /// 确认是 Agent 写入的文件且已删除，清单不再保留。
    Removed,
    /// 文件已不存在 / 已被替换 / 目标或父目录是符号链接 / 不在允许根目录内：
    /// 拒绝删除，并停止追踪（它已经不再是 Agent 写入的那份文件）。
    Dropped(String),
    /// 暂时性 I/O 失败：不删、不当作成功，清单保留待下一次成功 apply 重试。
    Retry(String),
}

/// 目标父目录经真实路径解析后必须仍在允许根目录内（防父目录符号链接逃逸）。
fn canonical_parent_within_roots(path: &Path, roots: &[PathBuf]) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    let Ok(parent) = parent.canonicalize() else {
        return false;
    };
    roots.iter().any(|root| {
        path.starts_with(root)
            && root
                .canonicalize()
                .is_ok_and(|canonical_root| parent.starts_with(canonical_root))
    })
}

/// 只删除「清单记录 + 哈希仍一致 + 不是符号链接 + 仍在允许根目录内」的普通文件。
fn delete_owned_managed_file(
    path: &Path,
    expected_sha256: &str,
    roots: &[PathBuf],
) -> ManagedDeleteOutcome {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return ManagedDeleteOutcome::Dropped("文件已不存在".into())
        }
        Err(error) => return ManagedDeleteOutcome::Retry(format!("读取文件元数据失败: {error}")),
    };
    if metadata.file_type().is_symlink() {
        return ManagedDeleteOutcome::Dropped("目标是符号链接，拒绝跟随或删除".into());
    }
    if !metadata.is_file() {
        return ManagedDeleteOutcome::Dropped("目标不是普通文件".into());
    }
    if !canonical_parent_within_roots(path, roots) {
        return ManagedDeleteOutcome::Dropped("父目录经符号链接解析后不在允许根目录内".into());
    }
    let content = match std::fs::read(path) {
        Ok(content) => content,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return ManagedDeleteOutcome::Dropped("文件已不存在".into())
        }
        Err(error) => return ManagedDeleteOutcome::Retry(format!("读取文件内容失败: {error}")),
    };
    if state::sha256_hex(&content) != expected_sha256 {
        return ManagedDeleteOutcome::Dropped(
            "内容哈希与受管清单不一致（可能已被用户替换），拒绝删除".into(),
        );
    }
    match std::fs::remove_file(path) {
        Ok(()) => ManagedDeleteOutcome::Removed,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            ManagedDeleteOutcome::Dropped("文件已不存在".into())
        }
        Err(error) => ManagedDeleteOutcome::Retry(format!("删除文件失败: {error}")),
    }
}

/// 计算清理后的受管文件清单：当前期望文件始终保留，旧清单里不再期望的
/// 文件仅在「路径合法 + 内容哈希仍匹配 + 非符号链接 + 删除成功」时删除。
///
/// 这个函数不触碰当前期望的文件（即使它也出现在旧清单里），删除失败
/// （权限等暂时性错误）会把条目保留在返回清单里，供下次成功 apply 重试。
fn cleanup_removed_managed_files(
    previous: &[state::AppliedFile],
    desired: &[pierwave_proto::ManagedFile],
    roots: &[PathBuf],
) -> Vec<state::AppliedFile> {
    let mut next = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut desired_keys = std::collections::HashSet::new();
    for file in desired {
        let Ok(path) = validate_managed_path(&file.path, roots) else {
            // desired 已在 apply_files 中校验过；这里防御性跳过非法项，
            // 不能因为清单计算失败让整轮已经成功的 apply 失效。
            continue;
        };
        let key = path.display().to_string();
        desired_keys.insert(key.clone());
        if seen.insert(key.clone()) {
            next.push(state::AppliedFile {
                path: key,
                sha256: state::sha256_hex(file.content.as_bytes()),
                mode: state::managed_file_mode(file.mode),
            });
        }
    }
    for old in previous {
        let path = match validate_managed_path(&old.path, roots) {
            Ok(path) => path,
            Err(error) => {
                tracing::warn!(
                    path = %old.path,
                    %error,
                    "旧受管文件路径不在允许根目录内，拒绝清理并停止追踪 / old managed-file path is outside the allowed roots; refusing to delete it"
                );
                continue;
            }
        };
        let key = path.display().to_string();
        if desired_keys.contains(&key) || !seen.insert(key.clone()) {
            // 当前期望文件绝不删除；重复的旧条目只处理一次。
            continue;
        }
        match delete_owned_managed_file(&path, &old.sha256, roots) {
            ManagedDeleteOutcome::Removed => {
                tracing::info!(
                    path = %key,
                    "已清理不再下发的受管文件 / removed a managed file no longer in the desired state"
                );
            }
            ManagedDeleteOutcome::Dropped(reason) => {
                tracing::warn!(
                    path = %key,
                    reason,
                    "跳过清理旧受管文件（不再追踪）/ skipped stale managed-file cleanup and stopped tracking it"
                );
            }
            ManagedDeleteOutcome::Retry(reason) => {
                tracing::warn!(
                    path = %key,
                    reason,
                    "清理旧受管文件失败，保留清单待下次成功 apply 重试 / failed to clean up a stale managed file; keeping it in the manifest for the next successful apply"
                );
                next.push(state::AppliedFile {
                    path: key,
                    sha256: old.sha256.clone(),
                    mode: old.mode,
                });
            }
        }
    }
    next
}

fn managed_manifest_key(raw: &str, roots: &[PathBuf]) -> String {
    validate_managed_path(raw, roots)
        .map(|path| path.display().to_string())
        .unwrap_or_else(|_| raw.to_string())
}

/// 把本轮**已经成功写入**的受管文件并入历史清单（按规范化路径去重，
/// 同一路径用最新内容哈希覆盖）。这一步在 xray 校验成功前执行：即使后面
/// xray 失败回滚，这些刚写下的文件也被记为 Agent 受管写入，之后成功 apply
/// 时若它们不再被期望，仍需能安全清理。旧文件此时不会被删除。
fn record_managed_written_files(
    local: &LocalState,
    files: &[pierwave_proto::ManagedFile],
    roots: &[PathBuf],
) {
    let mut entries = std::collections::BTreeMap::new();
    for old in local.managed_files_snapshot() {
        let key = managed_manifest_key(&old.path, roots);
        entries.insert(
            key.clone(),
            state::AppliedFile {
                path: key,
                sha256: old.sha256,
                mode: old.mode,
            },
        );
    }
    for file in files {
        let Ok(path) = validate_managed_path(&file.path, roots) else {
            continue;
        };
        let key = path.display().to_string();
        entries.insert(
            key.clone(),
            state::AppliedFile {
                path: key,
                sha256: state::sha256_hex(file.content.as_bytes()),
                mode: state::managed_file_mode(file.mode),
            },
        );
    }
    local.remember_managed_files(entries.into_values().collect());
}

/// 受管文件落盘失败所处的阶段，用于排障。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApplyFilesStage {
    /// 写临时文件阶段：还没有任何线上文件被替换。
    Prepare,
    /// rename 提交阶段：失败点之前的文件可能已经生效。
    Commit,
}

impl ApplyFilesStage {
    fn label(self) -> &'static str {
        match self {
            Self::Prepare => "写临时文件 / write-temp",
            Self::Commit => "提交 rename / commit",
        }
    }
}

/// 受管文件应用失败：带阶段与已提交清单，调用方据此区分「全失败」与「部分成功」。
///
/// 错误文本里带稳定的机器可读标记（`[agent.apply_files.partial]` /
/// `[agent.apply_files.write_failed]` / `[agent.apply_files.commit_failed]`），
/// 因为 [`ApplyResult`] 只能回传字符串，主控侧靠标记与已生效路径列表判断。
#[derive(Debug)]
struct ApplyFilesError {
    stage: ApplyFilesStage,
    /// 已经 rename 成功、对线上生效的目标文件（按提交顺序）。
    committed: Vec<PathBuf>,
    /// 本轮期望落盘的文件总数。
    total: usize,
    cause: anyhow::Error,
}

impl ApplyFilesError {
    /// 提交阶段失败且至少有一个文件已生效：这是「部分成功」，不是「全失败」。
    fn partial(&self) -> bool {
        self.stage == ApplyFilesStage::Commit && !self.committed.is_empty()
    }
}

impl std::fmt::Display for ApplyFilesError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let stage = self.stage.label();
        if self.partial() {
            let committed = self
                .committed
                .iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            write!(
                f,
                "[agent.apply_files.partial] 受管文件部分生效（partial success），阶段: {stage}；\
                 已生效 {}/{}: {committed}；其余文件未生效、临时文件已清理；失败原因: {:#}",
                self.committed.len(),
                self.total,
                self.cause
            )
        } else {
            let code = match self.stage {
                ApplyFilesStage::Prepare => "write_failed",
                ApplyFilesStage::Commit => "commit_failed",
            };
            write!(
                f,
                "[agent.apply_files.{code}] 受管文件应用失败（managed files apply failed），\
                 阶段: {stage}；没有任何文件生效（no managed file was changed）；失败原因: {:#}",
                self.cause
            )
        }
    }
}

impl std::error::Error for ApplyFilesError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.cause.as_ref())
    }
}

/// 清理临时文件；失败只记日志，避免覆盖真正要返回的错误。
fn remove_temp_quietly(path: &Path) {
    if let Err(error) = std::fs::remove_file(path) {
        if error.kind() != std::io::ErrorKind::NotFound {
            tracing::warn!(path = %path.display(), %error, "清理临时文件失败（继续返回原始错误）");
        }
    }
}

/// 其它受管文件按两阶段提交落盘，但不参与 xray 校验：
/// 1. 先校验全部路径（任何一条不合法都整体失败，不动文件系统）；
/// 2. 逐个写 `.new` 临时文件，全部成功后才进入提交；任一失败删掉全部 `.new`，
///    线上文件一行都不动；
/// 3. 逐个 rename 提交；提交阶段失败时，失败点之前的文件已经生效，错误里
///    明确列出「已生效」清单（部分成功），失败点之后的临时文件全部清理。
///
/// 证书与私钥因此不会出现「证书新、私钥旧」的错配：最坏情况是全部旧，或
/// 在提交阶段极窄的窗口内被报告为部分成功，而不是伪装成整体失败。
///
/// 权限必须按 `ManagedFile.mode` 落：证书私钥是 0600，忽略 mode 会按 umask
/// 写成 0644，同机其它用户就能读到。临时文件按目标 mode 创建，写完再校正
/// （umask 只会去掉权限位，创建时就不会比目标更宽），最后 fsync + rename。
fn apply_files(state: &DesiredState, cfg: &Config) -> Result<()> {
    apply_files_with_roots(state, &allowed_file_roots(cfg))
}

fn apply_files_with_roots(state: &DesiredState, roots: &[PathBuf]) -> Result<()> {
    // 先校验全部文件再动手：任何一条不合法都整体失败，不留下半套证书。
    let targets = state
        .files
        .iter()
        .map(|file| validate_managed_file(file, roots))
        .collect::<Result<Vec<_>>>()?;
    let total = targets.len();

    // 阶段一：写全部临时文件。失败时删掉本轮已写的全部 `.new`，线上文件不动。
    let mut staged: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(total);
    for (f, path) in state.files.iter().zip(targets) {
        let tmp = with_suffix(&path, ".new");
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            if let Err(e) = std::fs::create_dir_all(parent) {
                remove_staged_temps(&staged);
                return Err(ApplyFilesError {
                    stage: ApplyFilesStage::Prepare,
                    committed: Vec::new(),
                    total,
                    cause: anyhow::Error::new(e)
                        .context(format!("创建目录失败: {}", parent.display())),
                }
                .into());
            }
        }
        if let Err(e) = write_file_with_mode(&tmp, f.content.as_bytes(), f.mode) {
            // 写一半失败（ENOSPC 等）时不要留下半份临时文件。
            remove_temp_quietly(&tmp);
            remove_staged_temps(&staged);
            return Err(ApplyFilesError {
                stage: ApplyFilesStage::Prepare,
                committed: Vec::new(),
                total,
                cause: anyhow::Error::new(e)
                    .context(format!("写入临时文件失败: {}", tmp.display())),
            }
            .into());
        }
        staged.push((tmp, path));
    }

    // 阶段二：逐个 rename 提交。失败点之前的文件已生效，如实报告为部分成功。
    for (index, (tmp, path)) in staged.iter().enumerate() {
        if let Err(e) = std::fs::rename(tmp, path) {
            remove_temp_quietly(tmp);
            remove_staged_temps(&staged[index + 1..]);
            let committed = staged[..index]
                .iter()
                .map(|(_, path)| path.clone())
                .collect();
            return Err(ApplyFilesError {
                stage: ApplyFilesStage::Commit,
                committed,
                total,
                cause: anyhow::anyhow!("替换文件失败（{}）: {e}", path.display()),
            }
            .into());
        }
    }
    Ok(())
}

/// 删除尚未提交的临时文件（失败只告警）。
fn remove_staged_temps(staged: &[(PathBuf, PathBuf)]) {
    for (tmp, _) in staged {
        remove_temp_quietly(tmp);
    }
}

/// 按目标权限写文件：创建时就带 mode，写完再精确校正并 fsync。
///
/// `mode == 0` 表示主控没给（旧版本协议），按最保守的 0600 处理。
fn write_file_with_mode(path: &Path, content: &[u8], mode: u32) -> std::io::Result<()> {
    let mode = if mode == 0 { 0o600 } else { mode };
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(path)?;
        // 创建时的 mode 会被 umask 收窄（例如 077 会把 0644 变 0600）；
        // 写完后校正到目标值，保证最终权限精确。
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        file.write_all(content)?;
        file.sync_all()?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        std::fs::write(path, content)
    }
}

/// restart_command / 配置校验命令的默认超时。
///
/// `systemctl` 卡住时不能让收敛线程无限等待：超时按失败处理并进入回滚。
const DEFAULT_RESTART_TIMEOUT_SECS: u64 = 60;
#[cfg(test)]
const DEFAULT_RESTART_TIMEOUT: Duration = Duration::from_secs(DEFAULT_RESTART_TIMEOUT_SECS);
/// 健康检查默认预算：单次命令 2s、最多 5 次、间隔 300ms。
///
/// 启动宽限下若 stats API 端口不可达，Agent 自己的短超时 TCP 探测会跳过命令
/// 超时，并持续重试到最小启动宽限窗口（默认 5s）结束才失败；端口可达后的命令
/// 检查仍用「最多 5 次 × 单次 2s + 间隔」。全部可配。
const DEFAULT_HEALTH_CHECK_ATTEMPTS: u32 = 5;
const DEFAULT_HEALTH_CHECK_INTERVAL: Duration = Duration::from_millis(300);
const DEFAULT_HEALTH_CHECK_TIMEOUT_MS: u64 = 2000;
const DEFAULT_HEALTH_CHECK_TIMEOUT: Duration =
    Duration::from_millis(DEFAULT_HEALTH_CHECK_TIMEOUT_MS);
/// StartupGrace 下 TCP 探测失败时，无论 attempts 是否用完，至少重试到这个窗口
/// 结束才判定失败（0 = 关闭）。
const DEFAULT_HEALTH_CHECK_STARTUP_GRACE_MS: u64 = 5_000;
/// `systemctl is-active` 的超时；心跳也会调用，不能让它卡住。
const UNIT_CHECK_TIMEOUT: Duration = Duration::from_secs(2);
/// 根分区 `df -kP /` 的超时；心跳每轮都会读，坏盘 / NFS 不能拖住心跳。
const DISK_READ_TIMEOUT: Duration = Duration::from_secs(2);

/// 健康检查的预算。
/// 健康检查命令：生产用 `stats_query_command`；e2e/测试可显式覆盖，避免健康
/// 探针消耗只读的假计数器。空值按未设置处理。
fn health_command(stats_query_command: &str) -> String {
    std::env::var("PIERWAVE_HEALTH_CHECK_COMMAND")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| stats_query_command.to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HealthPolicy {
    attempts: u32,
    interval: Duration,
    command_timeout: Duration,
    /// StartupGrace 下端口不可达时的最小总宽限；0 = 只按 attempts / interval。
    startup_grace: Duration,
}

impl HealthPolicy {
    fn from_config(cfg: &Config) -> Self {
        let command_timeout_ms = if cfg.health_check_timeout_ms == 0 {
            DEFAULT_HEALTH_CHECK_TIMEOUT_MS
        } else {
            cfg.health_check_timeout_ms
        };
        Self {
            // 0 会让循环一次都不跑，直接按失败处理；这里兜底成至少 1 次。
            attempts: cfg.health_check_attempts.max(1),
            interval: Duration::from_millis(cfg.health_check_interval_ms),
            command_timeout: Duration::from_millis(command_timeout_ms),
            startup_grace: Duration::from_millis(cfg.health_check_startup_grace_ms),
        }
    }
}

impl Default for HealthPolicy {
    fn default() -> Self {
        Self {
            attempts: DEFAULT_HEALTH_CHECK_ATTEMPTS,
            interval: DEFAULT_HEALTH_CHECK_INTERVAL,
            command_timeout: DEFAULT_HEALTH_CHECK_TIMEOUT,
            startup_grace: Duration::from_millis(DEFAULT_HEALTH_CHECK_STARTUP_GRACE_MS),
        }
    }
}

/// 单次健康探测的稳定失败分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HealthFailureKind {
    /// 探针输出明确包含 connection refused：xray 的 API 端口没有进程监听，
    /// 通常就是进程没在跑。
    ConnectionRefused,
    /// 恢复模式自己做的 TCP 探测失败，或探针输出 `failed to dial`：底层 RPC
    /// 连接不通（真实 Xray 在端口没人监听时只输出这一句）。同样立即快速失败。
    Unreachable,
    /// 单次探针命令超时：可能只是启动慢或命令卡住，需要继续重试。
    Timeout,
    /// 其它失败（非零退出但没有 refused、命令缺失、被停止等）。
    Other,
}

impl HealthFailureKind {
    fn label(self) -> &'static str {
        match self {
            Self::ConnectionRefused => "connection refused",
            Self::Unreachable => "unreachable",
            Self::Timeout => "timeout",
            Self::Other => "other",
        }
    }

    /// 恢复模式可以立即失败交给调用方重启 / 重新应用的分类。
    fn is_recovery_fast_fail(self) -> bool {
        matches!(self, Self::ConnectionRefused | Self::Unreachable)
    }
}

/// 健康检查重试模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HealthCheckMode {
    /// 刚重启/刚应用后的启动宽限：任何失败（包括 TCP 探测不可达）都按
    /// attempts / interval 重试，避免误判慢启动。
    StartupGrace,
    /// 看门狗 / 配置未变时的恢复探测：connection refused 说明进程没在跑，
    /// 立即失败交给调用方重启；timeout / 其它失败仍按 attempts 重试。
    Recovery,
}

/// 一次健康检查失败（稳定分类 + 实际尝试次数 + 最后一次输出）。
#[derive(Debug, Clone)]
struct HealthCheckFailure {
    kind: HealthFailureKind,
    attempts: u32,
    detail: String,
}

impl HealthCheckFailure {
    fn into_anyhow(self, command: &str) -> anyhow::Error {
        anyhow::anyhow!(
            "xray 健康检查失败 / xray health check failed（`{command}`，{} 次尝试 / attempts，分类 / kind: {}）：{}",
            self.attempts,
            self.kind.label(),
            self.detail
        )
    }
}

/// 从健康探针输出中提取稳定分类：connection refused 与底层 RPC 的
/// `failed to dial` 都是「API 连不上」，恢复模式可立即失败；其余非零退出
/// 保持保守的重试语义。StartupGrace 不因分类跳过重试。
fn classify_health_failure(detail: &str) -> HealthFailureKind {
    let lower = detail.to_ascii_lowercase();
    if lower.contains("connection refused") {
        HealthFailureKind::ConnectionRefused
    } else if lower.contains("failed to dial") {
        HealthFailureKind::Unreachable
    } else {
        HealthFailureKind::Other
    }
}

/// 恢复探测前 Agent 自己做 TCP connect 的超时。
///
/// 真实 Xray 26.11 在 stats API 端口无人监听时会等约 3s 才输出
/// `failed to dial 127.0.0.1:10085`，超过默认单次探针的 2s 硬超时，只能拿到
/// `timeout` 并重试 5 次（约 12–20s）。300ms 的 connect 探测拒绝 / 超时都
/// 立即判定 unreachable，不再等待统计命令。
const HEALTH_TCP_PROBE_TIMEOUT: Duration = Duration::from_millis(300);

/// 解析 `--server=<host:port>` / `--server <host:port>` 中的 stats API 地址。
///
/// 支持 `[::1]:10085` 与裸 IPv6 `::1:10085`（最后一个冒号切分端口），也支持
/// 主机名（由调用方解析）。解析不到返回 `None`，保留原健康命令路径。
pub(crate) fn parse_health_server_target(command: &str) -> Option<(String, u16)> {
    fn trim_quotes(value: &str) -> &str {
        value.trim_matches(|c| c == '"' || c == '\'')
    }
    let tokens: Vec<&str> = command.split_whitespace().collect();
    for (index, token) in tokens.iter().enumerate() {
        let token = trim_quotes(token);
        let value = if let Some(value) = token.strip_prefix("--server=") {
            Some(trim_quotes(value))
        } else if token == "--server" {
            tokens.get(index + 1).map(|next| trim_quotes(next))
        } else {
            None
        };
        if let Some(value) = value {
            return parse_health_server_host_port(value);
        }
    }
    None
}

/// 把 `host:port` / `[ipv6]:port` / 裸 `ipv6:port` 拆成主机与端口。
fn parse_health_server_host_port(value: &str) -> Option<(String, u16)> {
    let value = value.trim().trim_matches(|c| c == '"' || c == '\'');
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        (host, tail.strip_prefix(':')?)
    } else {
        value.rsplit_once(':')?
    };
    if host.is_empty() {
        return None;
    }
    let port = port.parse::<u16>().ok()?;
    Some((host.to_string(), port))
}

/// 在运行健康命令前，用短超时 TCP connect 探测 stats API 地址。
///
/// 返回 `None` 表示解析不到地址 / 主机名解析失败（含被环境变量覆盖但没有
/// `--server` 的命令），沿用原健康命令路径；`Some(Ok(()))` 表示端口能连上，
/// 可以继续运行原命令；`Some(Err)` 表示拒绝或超时（调用方填写实际 attempt，
/// Recovery 立即失败、StartupGrace 继续按 attempts / interval 重试）。
fn probe_health_server_tcp(
    command: &str,
    timeout: Duration,
) -> Option<Result<(), HealthCheckFailure>> {
    let (host, port) = parse_health_server_target(command)?;
    let addresses: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        let addresses: Vec<SocketAddr> = (host.as_str(), port).to_socket_addrs().ok()?.collect();
        if addresses.is_empty() {
            return None;
        }
        addresses
    };
    let deadline = Instant::now() + timeout;
    let mut last_error = None;
    for address in addresses {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        match TcpStream::connect_timeout(&address, deadline.saturating_duration_since(now)) {
            Ok(stream) => {
                drop(stream);
                return Some(Ok(()));
            }
            Err(error) => last_error = Some((address, error)),
        }
    }
    let detail = match last_error {
        Some((address, error)) => format!(
            "TCP 探测 {address} 失败（{}ms 预算）/ TCP probe failed within {}ms: {error}",
            timeout.as_millis(),
            timeout.as_millis()
        ),
        None => format!(
            "TCP 探测超时（{}ms）/ TCP probe timed out after {}ms",
            timeout.as_millis(),
            timeout.as_millis()
        ),
    };
    Some(Err(HealthCheckFailure {
        kind: HealthFailureKind::Unreachable,
        attempts: 1,
        detail,
    }))
}

/// 单次健康探针（带超时）。超时是类型化的 `ProgramWait::TimedOut`，不依赖
/// 错误文案判断；connection refused 则从命令 stdout/stderr 中稳定识别。
fn probe_xray_health_once(command: &str, timeout: Duration) -> Result<(), HealthCheckFailure> {
    match run_program_wait(command, None, Some(timeout), None) {
        Ok(ProgramWait::Exited(out)) if out.status.success() => Ok(()),
        Ok(ProgramWait::Exited(out)) => {
            let output = command_output(&out);
            let detail = if output.is_empty() {
                format!("退出码 {} / exit code {}", out.status, out.status)
            } else {
                format!("退出码 {}：{output}", out.status)
            };
            let kind = classify_health_failure(&detail);
            Err(HealthCheckFailure {
                kind,
                attempts: 1,
                detail,
            })
        }
        Ok(ProgramWait::TimedOut { limit }) => Err(HealthCheckFailure {
            kind: HealthFailureKind::Timeout,
            attempts: 1,
            detail: format!(
                "命令超时（{}ms），已终止 / command timed out after {}ms and was killed",
                limit.as_millis(),
                limit.as_millis()
            ),
        }),
        Ok(ProgramWait::Stopped) => Err(HealthCheckFailure {
            kind: HealthFailureKind::Other,
            attempts: 1,
            detail: "健康探针被停止 / health probe stopped".to_string(),
        }),
        Err(error) => Err(HealthCheckFailure {
            kind: HealthFailureKind::Other,
            attempts: 1,
            detail: format!("{error:#}"),
        }),
    }
}

/// 读取 xray 当前进程 generation 的探针（systemd MainPID + 启动时间）。
/// `None` = 老环境 / 平台读不到（例如 macOS 无 systemd），退回旧行为。
type XrayGenerationProbe = Arc<dyn Fn() -> Option<String> + Send + Sync>;

/// 一次 xray 配置应用的命令与超时参数。
struct XrayApplyPolicy<'a> {
    test_command: &'a str,
    backup_suffix: &'a str,
    restart_command: &'a str,
    health_command: &'a str,
    /// `stats_query_command` 为空时回退的 `systemctl is-active` 单元名。
    xray_unit: &'a str,
    /// 启动 / 健康检查失败时采集最近日志的可选命令；空 = 不采集。
    log_command: &'a str,
    restart_timeout: Duration,
    health: HealthPolicy,
    /// 重启前后核对 xray 进程有没有真的换掉；None = 平台观测不到，保持旧行为。
    generation_probe: Option<XrayGenerationProbe>,
}

impl<'a> XrayApplyPolicy<'a> {
    fn from_config(cfg: &'a Config, backup_suffix: &'a str) -> Self {
        let restart_timeout_secs = if cfg.restart_timeout_secs == 0 {
            DEFAULT_RESTART_TIMEOUT_SECS
        } else {
            cfg.restart_timeout_secs
        };
        let unit = cfg.xray_unit_name().to_string();
        Self {
            test_command: &cfg.xray_test_command,
            backup_suffix,
            restart_command: &cfg.restart_command,
            health_command: &cfg.stats_query_command,
            xray_unit: cfg.xray_unit_name(),
            log_command: &cfg.xray_log_command,
            restart_timeout: Duration::from_secs(restart_timeout_secs),
            health: HealthPolicy::from_config(cfg),
            generation_probe: Some(Arc::new(move || traffic::probe_systemd_generation(&unit))),
        }
    }
}

/// 拥有所有权的应用策略：把整轮同步 apply 交给 `spawn_blocking` 时用。
///
/// 与 [`XrayApplyPolicy`] 字段一一对应，避免阻塞任务跨 await 借用 `Config`。
struct OwnedXrayApplyPolicy {
    test_command: String,
    backup_suffix: String,
    restart_command: String,
    health_command: String,
    xray_unit: String,
    log_command: String,
    restart_timeout: Duration,
    health: HealthPolicy,
    generation_probe: Option<XrayGenerationProbe>,
}

impl OwnedXrayApplyPolicy {
    fn from_config(cfg: &Config, backup_suffix: &str) -> Self {
        let borrowed = XrayApplyPolicy::from_config(cfg, backup_suffix);
        Self {
            test_command: borrowed.test_command.to_string(),
            backup_suffix: borrowed.backup_suffix.to_string(),
            restart_command: borrowed.restart_command.to_string(),
            health_command: borrowed.health_command.to_string(),
            xray_unit: borrowed.xray_unit.to_string(),
            log_command: borrowed.log_command.to_string(),
            restart_timeout: borrowed.restart_timeout,
            health: borrowed.health,
            generation_probe: borrowed.generation_probe,
        }
    }

    fn as_policy(&self) -> XrayApplyPolicy<'_> {
        XrayApplyPolicy {
            test_command: &self.test_command,
            backup_suffix: &self.backup_suffix,
            restart_command: &self.restart_command,
            health_command: &self.health_command,
            xray_unit: &self.xray_unit,
            log_command: &self.log_command,
            restart_timeout: self.restart_timeout,
            health: self.health,
            generation_probe: self.generation_probe.clone(),
        }
    }
}

/// 应用结果里真正重要的一个事实：xray 进程有没有被重启。
///
/// `restarted = false` 只可能来自「配置未变，健康检查通过」或
/// 「`restart_command` 为空，显式跳过重启」；调用方必须区别处理，不能把
/// 旧进程的健康检查当成重启成功。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct XrayApplyOutcome {
    restarted: bool,
}

/// 兼容入口：使用内置默认超时和健康检查预算。
#[cfg(test)]
fn apply_xray_atomic(
    path: &Path,
    content: &[u8],
    test_command: &str,
    backup_suffix: &str,
    restart_command: &str,
    health_command: &str,
) -> Result<()> {
    let policy = XrayApplyPolicy {
        test_command,
        backup_suffix,
        restart_command,
        health_command,
        xray_unit: "xray",
        log_command: "",
        restart_timeout: DEFAULT_RESTART_TIMEOUT,
        health: HealthPolicy::default(),
        generation_probe: None,
    };
    apply_xray_atomic_with_policy(path, content, &policy).map(|_| ())
}

/// xray 应用失败所处阶段。
///
/// 回滚前提前上报的 `ApplyResult.error` 用稳定的双语标签写明阶段，
/// 不改协议字段（复用现有字符串）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XrayApplyStage {
    /// 阻塞任务本身异常（线程 panic / 被取消），不是 xray 配置或命令失败。
    ApplyTask,
    PortPreflight,
    Validate,
    Write,
    Backup,
    Replace,
    Restart,
    HealthCheck,
    HealthCheckWithoutRestart,
}

impl XrayApplyStage {
    fn label(self) -> &'static str {
        match self {
            Self::ApplyTask => "阻塞任务 / blocking task",
            Self::PortPreflight => "端口预检 / port preflight",
            Self::Validate => "校验 / validate",
            Self::Write => "写临时配置 / write",
            Self::Backup => "备份 / backup",
            Self::Replace => "替换 / replace",
            Self::Restart => "重启 xray / restart",
            Self::HealthCheck => "健康检查 / health-check",
            Self::HealthCheckWithoutRestart => "未重启进程健康检查 / health-check without restart",
        }
    }
}

/// 新配置已写入但启动 / 健康检查失败时，回滚前的待办现场。
///
/// 先把这个失败交回 `apply_state` 上报主控、**再**调用 [`Self::rollback`]，
/// 才能让主控在耗时回滚（重启 + 健康检查）开始前就收到 `ok=false`。策略字段
/// 拷贝成拥有所有权的快照：上报要 `await`，不能跨 await 持有 `Config` 借用。
struct PendingXrayRollback {
    path: PathBuf,
    backup_path: PathBuf,
    has_backup: bool,
    restart_command: String,
    health_command: String,
    xray_unit: String,
    log_command: String,
    restart_timeout: Duration,
    health: HealthPolicy,
    stage: XrayApplyStage,
    /// 失败原因（尚未附带最近 xray 日志）：早期失败只用它，避免日志采集的
    /// 10s 超时把「尽早上报」也拖慢。
    reason: String,
}

impl PendingXrayRollback {
    fn new(
        path: &Path,
        backup_path: PathBuf,
        has_backup: bool,
        policy: &XrayApplyPolicy<'_>,
        stage: XrayApplyStage,
        reason: String,
    ) -> Self {
        Self {
            path: path.to_path_buf(),
            backup_path,
            has_backup,
            restart_command: policy.restart_command.to_string(),
            health_command: policy.health_command.to_string(),
            xray_unit: policy.xray_unit.to_string(),
            log_command: policy.log_command.to_string(),
            restart_timeout: policy.restart_timeout,
            health: policy.health,
            stage,
            reason,
        }
    }

    fn early_reason(&self) -> &str {
        &self.reason
    }

    /// 真正执行回滚：附带最近日志的原因 → 恢复上一版 → 再重启 → 再健康检查。
    fn rollback(self) -> anyhow::Error {
        let reason = with_recent_xray_log(self.reason, &self.log_command);
        let policy = XrayApplyPolicy {
            test_command: "",
            backup_suffix: "",
            restart_command: &self.restart_command,
            health_command: &self.health_command,
            xray_unit: &self.xray_unit,
            log_command: &self.log_command,
            restart_timeout: self.restart_timeout,
            health: self.health,
            generation_probe: None,
        };
        rollback_xray(
            &self.path,
            &self.backup_path,
            self.has_backup,
            &policy,
            reason,
        )
    }
}

/// 原子应用 xray 配置到「成功或需要回滚」为止。
///
/// 1. 写同目录的 `config.new.json`（保持最后扩展名 `.json`）临时文件；
/// 2. 校验，失败只删临时文件、不碰线上文件；
/// 3. 用当时磁盘上的旧配置再预检一次新配置的端口（收窄第一次预检之后的
///    TOCTOU），失败同样只删临时文件、不碰线上文件；
/// 4. 备份线上文件到 `<path><backup_suffix>`；5. rename 替换；
/// 6. 重启并做健康检查；失败会返回 [`XrayApplyAttempt::Rollback`]，由调用方
///    先上报主控再调用 [`PendingXrayRollback::rollback`]（**本函数不改线上文件**）。
#[cfg(test)]
fn run_second_port_preflight_hook() {
    let hook = SECOND_PORT_PREFLIGHT_HOOK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
    if let Some(hook) = hook {
        hook();
    }
}

// 单测注入点：在第二次端口预检之前（临时配置已写、校验已通过）执行，
// 用来确定性地构造「第一次预检通过、第二次冲突」的时序。
//
// apply 现在在 `spawn_blocking` 线程里执行，所以不能用 thread_local（hook 会
// 留在测试线程上永远不触发）；改成全局 Mutex，测试结束 / 失败路径都清理。
#[cfg(test)]
static SECOND_PORT_PREFLIGHT_HOOK: Mutex<Option<Box<dyn FnOnce() + Send>>> = Mutex::new(None);

fn apply_xray_attempt(
    path: &Path,
    content: &[u8],
    policy: &XrayApplyPolicy<'_>,
) -> XrayApplyAttempt {
    let new_path = xray_staging_path(path);
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if let Err(error) = std::fs::create_dir_all(parent)
            .with_context(|| format!("创建配置目录失败: {}", parent.display()))
        {
            return XrayApplyAttempt::Failed {
                stage: XrayApplyStage::Write,
                error,
            };
        }
    }

    // a. 新配置写在同目录的 `<name>.new.<ext>`，保证后续 rename 原子。
    //    必须保留 `.json` 作为最后扩展名：Xray 按最后扩展名判断配置格式，
    //    `config.json.new` 会被当成未知格式并报 `Failed to get format`。
    if let Err(error) = fs_security::write_private_file(&new_path, content)
        .with_context(|| format!("写入临时配置失败: {}", new_path.display()))
    {
        return XrayApplyAttempt::Failed {
            stage: XrayApplyStage::Write,
            error,
        };
    }

    // b. 校验失败：删掉临时文件原样返回，线上文件一行都不动
    if let Err(e) = validate_xray(policy.test_command, &new_path, policy.restart_timeout) {
        let _ = std::fs::remove_file(&new_path);
        return XrayApplyAttempt::Failed {
            stage: XrayApplyStage::Validate,
            error: e,
        };
    }

    // b2. 收窄端口预检的 TOCTOU：第一次预检之后，apply_files、序列化与 xray
    //     校验都可能耗时。在真正备份 / 替换 / 重启之前，用**此刻磁盘上的旧
    //     配置**（还没被覆盖）与这份新配置再预检一次；旧配置仍占着的同端口
    //     依旧跳过，不会误报当前运行中的节点。冲突直接删除本次临时配置并失败：
    //     没有备份、没有替换、没有重启，线上配置与旧节点都保持原样。
    #[cfg(test)]
    run_second_port_preflight_hook();
    match serde_json::from_slice::<serde_json::Value>(content) {
        Ok(new_config) => {
            if let Err(message) = xray_ports::preflight_path(path, &new_config) {
                let _ = std::fs::remove_file(&new_path);
                return XrayApplyAttempt::Failed {
                    stage: XrayApplyStage::PortPreflight,
                    error: anyhow::anyhow!(message),
                };
            }
        }
        Err(error) => {
            // 非合法 JSON 的新配置交给 xray 自己的校验报错；测试里的
            // `new-config` 占位内容也走这里，不因预检改变既有语义。
            tracing::warn!(
                %error,
                "xray 新配置不是合法 JSON，跳过第二次端口预检 / new xray config is not valid JSON; skipping the second port preflight"
            );
        }
    }

    // c. 线上文件存在才备份，内容保持旧版本
    let backup_path = with_suffix(path, policy.backup_suffix);
    let has_backup = path.exists();
    if has_backup {
        if let Err(error) = std::fs::copy(path, &backup_path)
            .with_context(|| format!("备份现有配置失败: {}", backup_path.display()))
        {
            return XrayApplyAttempt::Failed {
                stage: XrayApplyStage::Backup,
                error,
            };
        }
        // 旧配置可能是升级前留下的 0644；备份同样含凭据，必须一并收紧。
        if let Err(error) = fs_security::ensure_private_file(&backup_path)
            .with_context(|| format!("收紧配置备份权限失败: {}", backup_path.display()))
        {
            return XrayApplyAttempt::Failed {
                stage: XrayApplyStage::Backup,
                error,
            };
        }
    }

    // d. 原子替换
    if let Err(e) = std::fs::rename(&new_path, path) {
        let _ = std::fs::remove_file(&new_path);
        return XrayApplyAttempt::Failed {
            stage: XrayApplyStage::Replace,
            error: anyhow::anyhow!("替换配置失败（{}）: {e}", path.display()),
        };
    }
    if let Err(error) = fs_security::ensure_private_file(path)
        .with_context(|| format!("收紧配置文件权限失败: {}", path.display()))
    {
        return XrayApplyAttempt::Failed {
            stage: XrayApplyStage::Replace,
            error,
        };
    }

    // e. 重启失败：恢复旧配置并再次尝试，确保节点回到可用状态（审计 A5）。
    // 重启前先记录 xray 进程 generation（systemd MainPID + 启动时间，或 /proc
    // starttime）；重启命令退出 0 但进程根本没换时不能当成配置已生效。
    let generation_before = policy.generation_probe.as_ref().and_then(|probe| probe());
    let restarted = match restart_xray(policy.restart_command, policy.restart_timeout) {
        Ok(restarted) => restarted,
        Err(restart_err) => {
            return XrayApplyAttempt::Rollback(Box::new(PendingXrayRollback::new(
                path,
                backup_path,
                has_backup,
                policy,
                XrayApplyStage::Restart,
                format!("重启 xray 失败 / restarting xray failed: {restart_err:#}"),
            )));
        }
    };

    if restarted {
        // e2. 重启命令退出成功不代表进程真的换过：如果重启前后都能观测到
        // generation 且完全没变（例如 restart_command 是 `true`、服务管理器
        // 没实际动作），按重启失败处理并回滚。任一侧读不到 generation 的
        // 旧环境（macOS 无 systemd 等）保持旧行为，不额外拒绝。
        if let (Some(probe), Some(before)) = (&policy.generation_probe, &generation_before) {
            if let Some(after) = probe() {
                if &after == before {
                    return XrayApplyAttempt::Rollback(Box::new(PendingXrayRollback::new(
                        path,
                        backup_path,
                        has_backup,
                        policy,
                        XrayApplyStage::Restart,
                        format!(
                            "xray 重启命令退出成功但进程 generation 未变化（{before}），疑似未真正重启 / restart command exited successfully but the xray process generation did not change; the process was not actually replaced"
                        ),
                    )));
                }
            }
        }
        // f. 重启成功 ≠ xray 可用：健康检查失败同样回滚并重启旧配置。
        if let Err(health_err) =
            check_xray_health(&health_command(policy.health_command), policy.health)
        {
            return XrayApplyAttempt::Rollback(Box::new(PendingXrayRollback::new(
                path,
                backup_path,
                has_backup,
                policy,
                XrayApplyStage::HealthCheck,
                format!(
                    "xray 重启后健康检查失败 / xray health check failed after restart: {health_err:#}"
                ),
            )));
        }
    } else {
        // restart_command 为空：配置已经写盘，但 Agent 不会拉起 xray。这里
        // 只确认「旧进程还在运行」，绝不把它当成「新配置已重启成功」；
        // 调用方会记录 restart_pending，等重启命令可用时再真正重启。
        if let Err(alive_err) = require_process_running(
            &health_command(policy.health_command),
            policy.health,
            policy.xray_unit,
        ) {
            return XrayApplyAttempt::Rollback(Box::new(PendingXrayRollback::new(
                path,
                backup_path,
                has_backup,
                policy,
                XrayApplyStage::HealthCheckWithoutRestart,
                format!(
                    "restart_command 为空，未重启 xray / restart_command is empty; xray was not restarted: {alive_err:#}"
                ),
            )));
        }
        tracing::warn!(
            "restart_command 为空：配置已写入，但未重启 xray；现有进程仍健康 / restart_command is empty; config written without restarting xray and the existing process is still healthy"
        );
    }

    // g. 配置落盘（并在需要时完成了重启）
    XrayApplyAttempt::Applied(XrayApplyOutcome { restarted })
}

/// 一次 xray 应用的阶段结果：成功、直接失败（无需回滚）或待回滚。
enum XrayApplyAttempt {
    Applied(XrayApplyOutcome),
    /// 线上文件未提交或已保持旧版，无需回滚。
    Failed {
        stage: XrayApplyStage,
        error: anyhow::Error,
    },
    /// 新配置已落盘但重启 / 健康检查失败；调用方先上报再 `rollback()`。
    Rollback(Box<PendingXrayRollback>),
}

/// 同步兼容入口（既有测试与单测）：失败立即回滚，不提前上报。
#[cfg(test)]
fn apply_xray_atomic_with_policy(
    path: &Path,
    content: &[u8],
    policy: &XrayApplyPolicy<'_>,
) -> Result<XrayApplyOutcome> {
    match apply_xray_attempt(path, content, policy) {
        XrayApplyAttempt::Applied(outcome) => Ok(outcome),
        XrayApplyAttempt::Failed { error, .. } => Err(error),
        XrayApplyAttempt::Rollback(pending) => Err(pending.rollback()),
    }
}

/// 把线上文件恢复成上一版，并再用旧配置尝试 restart 一次。
///
/// 返回值永远是 `Err`：调用方已经把「新配置没成功」判定了；这里只负责把
/// 节点尽量拉回可用状态，并把每一步的结果写进错误信息，便于主控/运维判断
/// 是「已回滚、旧配置可用」还是「回滚也失败、需要人工介入」。
fn rollback_xray(
    path: &Path,
    backup_path: &Path,
    has_backup: bool,
    policy: &XrayApplyPolicy<'_>,
    reason: String,
) -> anyhow::Error {
    let restore = if has_backup {
        std::fs::rename(backup_path, path).map_err(|error| error.to_string())
    } else {
        std::fs::remove_file(path).map_err(|error| error.to_string())
    };
    let restore_note = match &restore {
        Ok(()) => "已恢复上一版配置 / restored the previous config".to_string(),
        Err(error) => format!("回滚配置文件失败 / failed to restore the previous config: {error}"),
    };

    // 文件没恢复成功也再 restart 一次：此时线上可能还是新配置，但至少要让
    // 服务管理器重新拉起进程，而不是停在半启动状态。
    let restart_outcome = restart_xray(policy.restart_command, policy.restart_timeout);
    let restarted = matches!(restart_outcome, Ok(true));
    let restart_note = match &restart_outcome {
        Ok(true) => "已用回滚后的配置重启 / restarted with the rolled-back config".to_string(),
        Ok(false) => {
            "restart_command 为空，跳过回滚重启 / restart_command is empty; skipped the restart after rollback"
                .to_string()
        }
        Err(error) => format!("回滚后重启失败 / restart after rollback failed: {error:#}"),
    };
    let health_note = if restarted {
        match check_xray_health(&health_command(policy.health_command), policy.health) {
            Ok(()) => "回滚后健康检查通过 / health check passed after rollback".to_string(),
            Err(error) => {
                format!(
                    "回滚后健康检查仍失败 / health check still failing after rollback: {error:#}"
                )
            }
        }
    } else if policy.restart_command.trim().is_empty() {
        // 没有重启命令时，至少确认旧进程还活着；这仍然不是「重启成功」。
        match require_process_running(
            &health_command(policy.health_command),
            policy.health,
            policy.xray_unit,
        ) {
            Ok(()) => {
                "未重启；现有进程健康检查通过 / not restarted; the existing process is healthy"
                    .to_string()
            }
            Err(error) => format!(
                "未重启，现有进程仍不可用 / not restarted and the existing process is still unhealthy: {error:#}"
            ),
        }
    } else {
        "未执行回滚后健康检查 / skipped the post-rollback health check".to_string()
    };

    anyhow::anyhow!("{reason}；{restore_note}；{restart_note}；{health_note}")
}

/// 在 blocking 线程执行整轮 xray 同步应用（写盘 / 校验 / 重启 / 健康检查）。
///
/// 这些都是同步阻塞调用（`Command::output` / `thread::sleep` 重试）；1 vCPU 上
/// 占住 tokio worker 会让 WS 读帧、Pong、心跳、tc 安全阀与升级监听一起冻结。
async fn apply_xray_attempt_blocking(
    path: PathBuf,
    content: Vec<u8>,
    policy: OwnedXrayApplyPolicy,
) -> XrayApplyAttempt {
    match tokio::task::spawn_blocking(move || {
        let borrowed = policy.as_policy();
        apply_xray_attempt(&path, &content, &borrowed)
    })
    .await
    {
        Ok(attempt) => attempt,
        Err(error) => XrayApplyAttempt::Failed {
            stage: XrayApplyStage::ApplyTask,
            error: anyhow::anyhow!(
                "xray 应用阻塞任务失败 / blocking xray apply task failed: {error}"
            ),
        },
    }
}

/// 在 blocking 线程执行回滚（恢复旧配置 + 重启 + 健康检查 + 日志采集）。
async fn rollback_xray_blocking(pending: PendingXrayRollback) -> anyhow::Error {
    match tokio::task::spawn_blocking(move || pending.rollback()).await {
        Ok(error) => error,
        Err(join) => {
            anyhow::anyhow!("xray 回滚阻塞任务失败 / blocking xray rollback task failed: {join}")
        }
    }
}

/// 用现成命令（默认 `xray api statsquery`）判断 xray 是否真的可用。
///
/// 命令为空 = 运维显式关闭了健康检查（例如 API 入站未启用），此时只 warn；
/// 否则必须成功退出才算健康。每次命令都有独立超时，短暂启动延迟用有限次
/// 重试吸收；总预算见 [`HealthPolicy`]。
fn check_xray_health(command: &str, policy: HealthPolicy) -> Result<()> {
    check_xray_health_with_mode(command, policy, HealthCheckMode::StartupGrace)
        .map_err(|failure| failure.into_anyhow(command))
}

/// 看门狗 / 配置未变时的恢复探测：connection refused 立即失败（调用方马上
/// 重启），timeout 等其它失败继续按 [`HealthPolicy`] 重试。
fn check_xray_health_recovery(command: &str, policy: HealthPolicy) -> Result<()> {
    check_xray_health_with_mode(command, policy, HealthCheckMode::Recovery)
        .map_err(|failure| failure.into_anyhow(command))
}

/// [`check_xray_health_recovery`] 的异步版本：健康检查内部有命令执行与
/// `thread::sleep` 重试，必须放到 blocking 线程，不能占住 tokio worker。
async fn check_xray_health_recovery_blocking(command: String, policy: HealthPolicy) -> Result<()> {
    tokio::task::spawn_blocking(move || check_xray_health_recovery(&command, policy))
        .await
        .map_err(|error| {
            anyhow::anyhow!(
                "xray 健康检查阻塞任务失败 / blocking xray health-check task failed: {error}"
            )
        })?
}

fn check_xray_health_with_mode(
    command: &str,
    policy: HealthPolicy,
    mode: HealthCheckMode,
) -> Result<(), HealthCheckFailure> {
    if command.trim().is_empty() {
        tracing::warn!(
            "stats_query_command 为空，跳过 xray 健康检查 / stats_query_command is empty; skipping the xray health check"
        );
        return Ok(());
    }
    let started = Instant::now();
    // StartupGrace 的最小总宽限：TCP 探测不可达时即使 attempts 已经用完，
    // 也继续重试到这个时刻（0 = 不额外延长）。
    let startup_deadline = (mode == HealthCheckMode::StartupGrace
        && !policy.startup_grace.is_zero())
    .then(|| started.checked_add(policy.startup_grace))
    .flatten();
    let mut last: Option<HealthCheckFailure> = None;
    // 端口探测与健康命令分别计数：StartupGrace 下端口晚开时的快速探测
    // 不再消耗命令的 attempts，端口可达后命令仍能用满完整预算。
    let mut probe_attempts: u32 = 0;
    let mut command_attempts: u32 = 0;
    loop {
        // 1) TCP 探测：端口不可达时不执行原命令，按快速重试推进；
        //    StartupGrace 下由最小宽限窗口兜底，普通模式由 attempts 限制探测次数。
        if let Some(Err(mut failure)) = probe_health_server_tcp(command, HEALTH_TCP_PROBE_TIMEOUT) {
            probe_attempts = probe_attempts.saturating_add(1);
            failure.attempts = probe_attempts;
            last = Some(failure);
            // Recovery 保持立即快速失败。
            if mode == HealthCheckMode::Recovery {
                return Err(last.expect("刚写入失败结果"));
            }
            let mut delay = policy.interval;
            if let Some(deadline) = startup_deadline {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(last.expect("刚写入失败结果"));
                }
                delay = delay.min(remaining);
                if delay.is_zero() {
                    // interval = 0 且仍要等宽限时不能热循环，退到 10ms 粒度。
                    delay = Duration::from_millis(10).min(remaining);
                }
            } else if probe_attempts >= policy.attempts {
                return Err(last.expect("刚写入失败结果"));
            }
            if !delay.is_zero() {
                std::thread::sleep(delay);
            }
            continue;
        }

        // 2) 端口可达（或命令里解析不到 --server）：这里才消耗一次命令 attempts。
        if command_attempts >= policy.attempts {
            break;
        }
        command_attempts += 1;
        match probe_xray_health_once(command, policy.command_timeout) {
            Ok(()) => return Ok(()),
            Err(mut failure) => {
                failure.attempts = command_attempts;
                let fast_fail =
                    mode == HealthCheckMode::Recovery && failure.kind.is_recovery_fast_fail();
                last = Some(failure);
                if fast_fail || command_attempts >= policy.attempts {
                    break;
                }
            }
        }
        if !policy.interval.is_zero() {
            std::thread::sleep(policy.interval);
        }
    }
    Err(last.unwrap_or_else(|| HealthCheckFailure {
        kind: HealthFailureKind::Other,
        attempts: 0,
        detail: "没有可用的输出 / no output".to_string(),
    }))
}

/// `restart_command` 为空时，要求旧进程确实还在运行。
///
/// 有 health 命令就用它探测 API；没有则退回 `systemctl is-active <xray_unit>`。
/// 两者都失败时返回错误：此时不能假装「配置已生效」。
fn require_process_running(
    health_command: &str,
    policy: HealthPolicy,
    xray_unit: &str,
) -> Result<()> {
    if !health_command.trim().is_empty() {
        return check_xray_health(health_command, policy);
    }
    let check = format!("systemctl is-active {xray_unit}");
    if unit_active(xray_unit) {
        tracing::warn!(
            %check,
            "stats_query_command 为空，改用 systemctl is-active 确认进程在运行 / stats_query_command is empty; using systemctl is-active to confirm the process is running"
        );
        return Ok(());
    }
    anyhow::bail!(
        "stats_query_command 为空，且 `{check}` 显示进程未运行 / stats_query_command is empty and `{check}` reports the process is not running"
    )
}

/// 周期看门狗的一次检查结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WatchdogCheck {
    Healthy,
    /// restart_command 为空，无法自愈；同样视为不健康。
    RestartSkipped,
    /// 执行过 restart_command；`recovered` 表示重启后的健康检查是否通过。
    RestartAttempted {
        recovered: bool,
    },
    RestartFailed,
}

impl WatchdogCheck {
    fn is_healthy(self) -> bool {
        matches!(self, Self::Healthy)
    }
}

/// 周期看门狗的一次检查：xray 不可用时执行 `restart_command`。
///
/// 与配置应用不同，这里不写配置、不校验、不回滚：配置已经在磁盘上，进程被
/// 外部杀掉只需要按现有配置重新拉起来。
#[cfg(test)]
fn xray_watchdog_check(cfg: &Config) -> WatchdogCheck {
    match xray_watchdog_health(cfg, true) {
        Ok(()) => WatchdogCheck::Healthy,
        Err(error) => xray_watchdog_restart(cfg, error),
    }
}

/// 看门狗的一次健康探测。`recovery = true` 时端口不可达 / connection refused
/// 立即失败（马上重启）；`false` 用于重启后的启动宽限检查。
fn xray_watchdog_health(cfg: &Config, recovery: bool) -> Result<()> {
    let health = health_command(&cfg.stats_query_command);
    let policy = HealthPolicy::from_config(cfg);
    let xray_unit = cfg.xray_unit_name();
    if health.trim().is_empty() {
        if unit_active(xray_unit) {
            Ok(())
        } else {
            anyhow::bail!(
                "systemctl is-active {xray_unit} 显示进程未运行 / systemctl is-active {xray_unit} reports the process is not running"
            )
        }
    } else if recovery {
        check_xray_health_recovery(&health, policy)
    } else {
        check_xray_health(&health, policy)
    }
}

/// 看门狗判定不健康后的重启动作（重启 + 启动宽限健康检查）。
fn xray_watchdog_restart(cfg: &Config, error: anyhow::Error) -> WatchdogCheck {
    if cfg.restart_command.trim().is_empty() {
        tracing::warn!(
            %error,
            "xray 看门狗检测到进程不可用，但 restart_command 为空，无法自愈 / xray watchdog found an unhealthy process but restart_command is empty"
        );
        return WatchdogCheck::RestartSkipped;
    }
    let timeout = Duration::from_secs(if cfg.restart_timeout_secs == 0 {
        DEFAULT_RESTART_TIMEOUT_SECS
    } else {
        cfg.restart_timeout_secs
    });
    tracing::warn!(
        %error,
        command = %cfg.restart_command,
        "xray 看门狗检测到进程不可用，正在重启 / xray watchdog found an unhealthy process; restarting"
    );
    match restart_xray(&cfg.restart_command, timeout) {
        Ok(true) => match xray_watchdog_health(cfg, false) {
            Ok(()) => {
                tracing::info!(
                    "xray 看门狗重启后健康检查通过 / xray is healthy after the watchdog restart"
                );
                WatchdogCheck::RestartAttempted { recovered: true }
            }
            Err(error) => {
                tracing::warn!(
                    %error,
                    "xray 看门狗重启后仍不健康 / xray is still unhealthy after the watchdog restart"
                );
                WatchdogCheck::RestartAttempted { recovered: false }
            }
        },
        Ok(false) => WatchdogCheck::RestartSkipped,
        Err(error) => {
            tracing::warn!(%error, "xray 看门狗重启失败 / xray watchdog restart failed");
            WatchdogCheck::RestartFailed
        }
    }
}

/// 看门狗重启前先冻结当前流量计数，再执行重启命令。
///
/// 冻结会把旧 xray 进程尚未上报的累计计数暂存成 pending（已有 pending 等
/// ack 时排进 frozen 队列，绝不覆盖）；重启后新进程计数从 0 开始，靠采样器
/// 的 generation 判断按整份新值上报，两段相加不漏不重。冻结失败只 warn，
/// 不能阻止看门狗自愈。
async fn xray_watchdog_restart_with_freeze(
    cfg: &Config,
    sampler: &SharedTrafficSampler,
    error: anyhow::Error,
) -> WatchdogCheck {
    match freeze_traffic_sampler(sampler, &cfg.stats_query_command).await {
        Ok(()) => {}
        Err(error) => tracing::warn!(
            %error,
            "看门狗重启前冻结流量失败（重启前这段计数可能丢失）"
        ),
    }
    let restart_cfg = cfg.clone();
    match tokio::task::spawn_blocking(move || xray_watchdog_restart(&restart_cfg, error)).await {
        Ok(outcome) => outcome,
        Err(error) => {
            tracing::warn!(%error, "xray 看门狗重启任务失败 / xray watchdog restart task failed");
            WatchdogCheck::RestartFailed
        }
    }
}

/// 兼容旧测试 / 日志语义：返回是否确实尝试过重启（成功或失败）。
#[cfg(test)]
fn xray_watchdog_once(cfg: &Config) -> bool {
    matches!(
        xray_watchdog_check(cfg),
        WatchdogCheck::RestartAttempted { .. } | WatchdogCheck::RestartFailed
    )
}

/// 连续失败/重启的退避：5s → 30s → 5min；一次健康检查通过即重置。
///
/// 刚纳管或 xray 尚未配置成功时看门狗根本不启动，不能用这里的退避代替
/// 「首次成功 apply 前不重启」的启用门。
#[derive(Debug, Default)]
struct WatchdogBackoff {
    consecutive_failures: u32,
}

impl WatchdogBackoff {
    const DELAYS: [Duration; 3] = [
        Duration::from_secs(5),
        Duration::from_secs(30),
        Duration::from_secs(300),
    ];

    fn reset(&mut self) {
        self.consecutive_failures = 0;
    }

    /// 记录一次检查结果，返回下一次检查要等多久。
    fn record(&mut self, healthy: bool) -> Duration {
        if healthy {
            self.reset();
            return Duration::ZERO;
        }
        let index = (self.consecutive_failures as usize).min(Self::DELAYS.len() - 1);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        Self::DELAYS[index]
    }
}

/// 看门狗等待期间响应停用：撤销/停用后立即醒来，不必等退避或周期结束。
async fn wait_until_watchdog_disabled(
    control: &XrayControl,
    active_rx: &mut tokio::sync::watch::Receiver<bool>,
) {
    loop {
        if !control.is_active() {
            return;
        }
        if active_rx.changed().await.is_err() && !control.is_active() {
            return;
        }
    }
}

/// 启动时是否直接启用看门狗。
///
/// 只认**本 Agent 自己写下**的已应用清单 `xray-applied.json`（原子写盘，记录
/// token 指纹 / 服务器 id / 版本 / 配置与受管文件哈希）：清单存在、身份匹配、
/// `server_id`（服务器）与 `version` 非空，且磁盘上的 xray 配置与受管文件仍与
/// 清单一致时才返回 true。`xray_config_path` 上仅有未知/第三方的非空文件
/// （例如主机原有的官方 Xray 配置）时返回 false，等首次成功 apply 写入清单后
/// 才由成功的 apply 启用看门狗；全新 Agent 同样返回 false。
fn xray_watchdog_should_restore_on_startup(cfg: &Config, local: &LocalState) -> bool {
    if cfg.xray_config_path.trim().is_empty() {
        return false;
    }
    local.applied_manifest_is_valid(Path::new(&cfg.xray_config_path))
}

/// 进程级周期看门狗：首次成功应用配置后才开始，每 `xray_watchdog_interval_ms`
/// 检查一次，默认 5s。
///
/// 独立于期望态下发与 WebSocket 心跳：即使断线或没有配置变更，被外部杀掉的
/// xray 也会在下一个周期被 `restart_command` 拉起。不过刚纳管、还没成功应用
/// 过配置时不启动（`XrayControl::active` 初始 false，由成功的 apply 打开），
/// 避免「节点还没建就把系统里的别的 xray 拉起来」。`xray_watchdog_enabled =
/// false` 或 `interval_ms = 0` 关闭。连续不健康时按 5s/30s/5min 退避，健康后
/// 恢复默认周期。
async fn run_xray_watchdog(cfg: Config, control: Arc<XrayControl>, sampler: SharedTrafficSampler) {
    if !cfg.xray_watchdog_enabled || cfg.xray_watchdog_interval_ms == 0 {
        return;
    }
    let interval = Duration::from_millis(cfg.xray_watchdog_interval_ms.max(1));
    let mut active_rx = control.subscribe();

    // 首次成功 apply 之前等待；启用后立刻进入正常周期。
    while !control.is_active() {
        if active_rx.changed().await.is_err() {
            return;
        }
    }
    active_rx.borrow_and_update();

    let mut backoff = WatchdogBackoff::default();
    let mut next_wait = interval;
    loop {
        tokio::select! {
            _ = tokio::time::sleep(next_wait) => {}
            _ = wait_until_watchdog_disabled(&control, &mut active_rx) => return,
        }
        if !control.is_active() {
            return;
        }
        let _guard = control.lock.lock().await;
        if !control.is_active() {
            return;
        }
        let check_cfg = cfg.clone();
        // 健康检查 / restart 都是阻塞命令，放到 blocking 线程里，别卡住异步调度器。
        // 先探活：不健康时先冻结已有流量计数，再执行 restart_command。
        let probe =
            tokio::task::spawn_blocking(move || xray_watchdog_health(&check_cfg, true)).await;
        let result = match probe {
            Ok(Ok(())) => Ok(WatchdogCheck::Healthy),
            Ok(Err(error)) => Ok(xray_watchdog_restart_with_freeze(&cfg, &sampler, error).await),
            Err(error) => Err(error),
        };
        drop(_guard);
        next_wait = match result {
            Ok(WatchdogCheck::Healthy) => {
                backoff.record(true);
                interval
            }
            Ok(outcome) => {
                let delay = backoff.record(outcome.is_healthy());
                if matches!(outcome, WatchdogCheck::RestartAttempted { recovered: true }) {
                    // 重启后确实恢复：本次仍按一次失败处理，下一次 5s 后复查，
                    // 连续健康超过一轮后由 Healthy 分支重置退避。
                    tracing::info!(
                        "xray 看门狗已执行自愈重启 / xray watchdog performed a self-healing restart"
                    );
                } else {
                    tracing::warn!(
                        ?outcome,
                        delay_secs = delay.as_secs(),
                        "xray 看门狗仍未恢复正常，按退避后再试 / xray watchdog is still unhealthy; retrying after backoff"
                    );
                }
                delay
            }
            Err(error) => {
                let delay = backoff.record(false);
                tracing::warn!(%error, "xray 看门狗任务失败 / xray watchdog task failed");
                delay
            }
        };
    }
}

/// 把 `config.new.json` 交给 `xray run -test -config` 之类的命令校验；命令与路径分属独立 argv。
///
/// 校验命令同样可能卡住（例如二进制损坏、等待锁），因此也带超时。
fn validate_xray(command: &str, config: &Path, timeout: Duration) -> Result<()> {
    if command.trim().is_empty() {
        anyhow::bail!("xray_test_command 为空，拒绝应用未校验的配置");
    }
    let out = run_program_bounded(command, Some(config), timeout)?;
    if out.status.success() {
        return Ok(());
    }
    let detail = command_output(&out);
    if detail.is_empty() {
        anyhow::bail!("xray 配置校验失败（{}）", out.status);
    }
    anyhow::bail!("xray 配置校验失败（{}）：{}", out.status, detail)
}

/// 执行重启命令并返回是否真的执行了。
///
/// `false` 只表示 `restart_command` 为空、显式跳过；命令失败仍然返回 `Err`，
/// 由调用方回滚。
fn restart_xray(command: &str, timeout: Duration) -> Result<bool> {
    if command.trim().is_empty() {
        tracing::warn!(
            "restart_command 为空，显式跳过 xray 重启 / restart_command is empty; skipping the xray restart"
        );
        return Ok(false);
    }
    let out = run_program_bounded(command, None, timeout)?;
    if out.status.success() {
        return Ok(true);
    }
    let detail = command_output(&out);
    if detail.is_empty() {
        anyhow::bail!("`{command}` 执行失败（{}）", out.status);
    }
    anyhow::bail!("`{command}` 执行失败（{}）：{}", out.status, detail)
}

/// 带超时的命令执行：超时后杀掉子进程并返回错误。
pub(crate) fn run_program_bounded(
    command: &str,
    extra_arg: Option<&Path>,
    timeout: Duration,
) -> Result<Output> {
    run_program_with_timeout(command, extra_arg, Some(timeout))
}

/// 命令等待结果（只有升级重启需要区分被 stop 杀掉 / 超时）。
enum ProgramWait {
    Exited(Output),
    TimedOut { limit: Duration },
    Stopped,
}

fn run_program_with_timeout(
    command: &str,
    extra_arg: Option<&Path>,
    timeout: Option<Duration>,
) -> Result<Output> {
    match run_program_wait(command, extra_arg, timeout, None)? {
        ProgramWait::Exited(output) => Ok(output),
        ProgramWait::TimedOut { limit } => bail!(
            "`{command}` 超时（{}ms），已终止 / command timed out after {}ms and was killed",
            limit.as_millis(),
            limit.as_millis()
        ),
        ProgramWait::Stopped => unreachable!("没有 stop 标志时不可能被 stop 终止"),
    }
}

fn run_program_wait(
    command: &str,
    extra_arg: Option<&Path>,
    timeout: Option<Duration>,
    stop: Option<&AtomicBool>,
) -> Result<ProgramWait> {
    use std::io::Read;
    use std::process::Stdio;

    let mut parts = command.split_whitespace();
    let Some(program) = parts.next() else {
        anyhow::bail!("命令为空");
    };
    if stop.is_some_and(|stop| stop.load(Ordering::SeqCst)) {
        return Ok(ProgramWait::Stopped);
    }
    let mut cmd = std::process::Command::new(program);
    cmd.args(parts);
    if let Some(arg) = extra_arg {
        cmd.arg(arg);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // 让子进程成为独立进程组 leader：超时 / 停止时整组 SIGKILL，避免
    // `sh -c 'sleep ...'` 这类命令只杀掉 shell、孙进程继续占着管道或资源。
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: pre_exec 闭包只调用异步信号安全的 `setpgid`，不分配内存、
        // 不持锁，符合 fork 后 exec 前只能做异步信号安全操作的要求。
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("无法执行 `{command}`"))?;

    // 两个读线程分别排空 stdout/stderr，避免子进程因管道写满而卡住。
    let stdout_reader = child.stdout.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut buffer = Vec::new();
            let _ = pipe.read_to_end(&mut buffer);
            buffer
        })
    });
    let stderr_reader = child.stderr.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut buffer = Vec::new();
            let _ = pipe.read_to_end(&mut buffer);
            buffer
        })
    });

    let deadline = timeout.and_then(|limit| {
        Instant::now()
            .checked_add(limit)
            .map(|deadline| (deadline, limit))
    });
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(error) => {
                kill_child_tree(&mut child);
                return Err(anyhow::Error::new(error).context(format!("等待 `{command}` 退出失败")));
            }
        }
        if stop.is_some_and(|stop| stop.load(Ordering::SeqCst)) {
            kill_child_tree(&mut child);
            // 不 join 读线程：子进程可能留下继承管道的孙进程，阻塞等待
            // 会把「有 stop」变成事实上的无限等待。句柄随线程结束时回收。
            return Ok(ProgramWait::Stopped);
        }
        if let Some((deadline, limit)) = deadline {
            if Instant::now() >= deadline {
                kill_child_tree(&mut child);
                // 不 join 读线程：子进程可能留下继承管道的孙进程，阻塞等待
                // 会把「有超时」变成事实上的无限等待。句柄随线程结束时回收。
                return Ok(ProgramWait::TimedOut { limit });
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    };

    let stdout = stdout_reader
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default();
    let stderr = stderr_reader
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default();
    Ok(ProgramWait::Exited(Output {
        status,
        stdout,
        stderr,
    }))
}

/// 终止子进程及其整个进程组（Unix），非 Unix 退回只杀直接子进程。
pub(crate) fn kill_child_tree(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        let pid = child.id() as i32;
        if pid > 0 {
            // SAFETY: kill(-pgid, SIGKILL) 是普通系统调用；子进程在 pre_exec
            // 里已 setpgid(0, 0)，其进程组 id 即自身 pid。
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// 合并 stdout/stderr，去 ANSI 后截断到 2KB。
pub(crate) fn command_output(out: &Output) -> String {
    let mut parts = Vec::new();
    let stdout = strip_ansi(&String::from_utf8_lossy(&out.stdout));
    if !stdout.trim().is_empty() {
        parts.push(format!("标准输出: {}", stdout.trim()));
    }
    let stderr = strip_ansi(&String::from_utf8_lossy(&out.stderr));
    if !stderr.trim().is_empty() {
        parts.push(format!("标准错误: {}", stderr.trim()));
    }
    truncate_output_balanced(&parts.join("\n"), ERROR_OUTPUT_LIMIT)
}

/// 去掉 CSI 转义序列，避免把颜色控制符写进主控日志/前端提示。
fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\u{1b}' {
            out.push(c);
            continue;
        }
        if chars.peek() == Some(&'[') {
            chars.next();
            // CSI 以 @..~ 的最后一个字节结束
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
        } else {
            // 其它转义序列：吞掉紧随的一个字符
            chars.next();
        }
    }
    out
}

/// 按 UTF-8 字符边界截断，并注明原始长度。
///
/// 生产路径用 [`truncate_output_balanced`] 保留末尾错误原因；这里保留给
/// 「只保留开头」语义的单元测试。
#[cfg(test)]
fn truncate_output(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_string();
    }
    let mut end = limit;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…（已截断，原始输出 {} 字节）", &text[..end], text.len())
}

/// 同时保留开头和末尾，总长度不超过 `limit`：命令的真实错误（xray 的
/// `failed to listen` / 证书解析失败等）经常在 stderr 最后一行，只留开头会丢掉
/// 可操作原因。截断标注占用预算，输出长度因此不会超过 `limit`。
fn truncate_output_balanced(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_string();
    }
    let marker = format!(
        "\n…（已截断，原始输出 {} 字节 / truncated, raw {} bytes）\n",
        text.len(),
        text.len()
    );
    let keep = limit.saturating_sub(marker.len());
    let head_budget = keep / 2;
    let tail_budget = keep - head_budget;
    let mut head_end = head_budget.min(text.len());
    while head_end > 0 && !text.is_char_boundary(head_end) {
        head_end -= 1;
    }
    let mut tail_start = text.len().saturating_sub(tail_budget);
    while tail_start < text.len() && !text.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    format!("{}{}{}", &text[..head_end], marker, &text[tail_start..])
}

/// 合并 stdout/stderr 并去掉 ANSI：不截断，也不加「标准输出/标准错误」前缀。
fn raw_command_output(out: &Output) -> String {
    let stdout = strip_ansi(&String::from_utf8_lossy(&out.stdout));
    let stderr = strip_ansi(&String::from_utf8_lossy(&out.stderr));
    let mut parts = Vec::new();
    if !stdout.trim().is_empty() {
        parts.push(stdout.trim().to_string());
    }
    if !stderr.trim().is_empty() {
        parts.push(stderr.trim().to_string());
    }
    parts.join("\n")
}

/// 取末尾（最新）`limit` 行：xray 的失败原因通常在日志最后。
fn tail_lines(text: &str, limit: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() <= limit {
        return text.trim_end().to_string();
    }
    lines[lines.len() - limit..].join("\n")
}

/// 采集最近 xray 日志并压缩成可回传主控的一段文本。
///
/// 默认命令是 `journalctl -u xray -n 30 --no-pager -o cat`：`systemctl restart`
/// 的 stderr 往往只有「Job for xray.service failed」，端口绑定失败、证书解析失败、
/// invalid config 等真实原因在 unit 日志里。只取末 30 行、脱敏后截断到 1KB；
/// 采集命令留空、执行失败或没有输出时返回 `None`，绝不覆盖原始 apply 失败原因。
fn recent_xray_log(command: &str) -> Option<String> {
    let command = command.trim();
    if command.is_empty() {
        return None;
    }
    let out = match run_program_bounded(command, None, XRAY_LOG_CAPTURE_TIMEOUT) {
        Ok(out) => out,
        Err(error) => {
            tracing::debug!(
                %error,
                "采集 xray 日志失败（忽略）/ failed to capture the xray log (ignored)"
            );
            return None;
        }
    };
    if !out.status.success() {
        tracing::debug!(
            status = %out.status,
            "xray 日志采集命令失败（忽略）/ xray log command failed (ignored)"
        );
        return None;
    }
    let raw = raw_command_output(&out);
    if raw.trim().is_empty() {
        return None;
    }
    let tail = tail_lines(&raw, XRAY_LOG_TAIL_LINES);
    let redacted = redact_xray_log(&tail);
    let text = redacted.trim();
    if text.is_empty() {
        return None;
    }
    Some(truncate_output_tail(text, XRAY_LOG_OUTPUT_LIMIT))
}

/// 在失败原因后附加最近 xray 日志；采集失败时原样返回原因。
fn with_recent_xray_log(reason: String, log_command: &str) -> String {
    match recent_xray_log(log_command) {
        Some(detail) => format!("{reason}；最近 xray 日志 / recent xray log: {detail}"),
        None => reason,
    }
}

/// 保留末尾（最新）`limit` 字节；用于日志，避免把真正的错误原因截掉。
fn truncate_output_tail(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_string();
    }
    let mut start = text.len() - limit;
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    format!(
        "…（已截断较早输出，原始 {} 字节 / earlier output truncated, raw {} bytes）{}",
        text.len(),
        text.len(),
        &text[start..]
    )
}

/// 日志里可能有用户 UUID、长十六进制凭据或 PEM 私钥块；回传前做最小脱敏，
/// 同时保留端口、路径、invalid config 等可操作原因。
fn redact_xray_log(text: &str) -> String {
    const REDACTED: &str = "<redacted>";
    let mut lines = Vec::new();
    let mut in_private_key = false;
    for line in text.lines() {
        if in_private_key {
            lines.push(REDACTED.to_string());
            if line.contains("PRIVATE KEY-----") && line.contains("END ") {
                in_private_key = false;
            }
            continue;
        }
        if line.contains("PRIVATE KEY-----") && line.contains("BEGIN ") {
            in_private_key = true;
            lines.push(REDACTED.to_string());
            continue;
        }
        lines.push(redact_secrets_in_line(line));
    }
    lines.join("\n")
}

/// 单行脱敏：UUID、≥32 位连续十六进制串、`Bearer <token>`。
fn redact_secrets_in_line(line: &str) -> String {
    let out = redact_uuids(line);
    let out = redact_long_hex_runs(&out);
    redact_bearer(&out)
}

fn uuid_at(bytes: &[u8], start: usize) -> Option<usize> {
    const UUID_LEN: usize = 36;
    if start + UUID_LEN > bytes.len() {
        return None;
    }
    for (offset, byte) in bytes[start..start + UUID_LEN].iter().enumerate() {
        if matches!(offset, 8 | 13 | 18 | 23) {
            if *byte != b'-' {
                return None;
            }
        } else if !byte.is_ascii_hexdigit() {
            return None;
        }
    }
    // 不能是更长十六进制串的一部分。
    if start > 0 && bytes[start - 1].is_ascii_hexdigit() {
        return None;
    }
    if start + UUID_LEN < bytes.len() && bytes[start + UUID_LEN].is_ascii_hexdigit() {
        return None;
    }
    Some(UUID_LEN)
}

fn redact_uuids(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index].is_ascii_hexdigit() {
            if let Some(len) = uuid_at(bytes, index) {
                out.extend_from_slice(b"<redacted-uuid>");
                index += len;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| text.to_string())
}

fn redact_long_hex_runs(text: &str) -> String {
    const MIN_HEX_RUN: usize = 32;
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index].is_ascii_hexdigit() {
            let mut end = index;
            while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
                end += 1;
            }
            if end - index >= MIN_HEX_RUN {
                out.extend_from_slice(b"<redacted-hex>");
            } else {
                out.extend_from_slice(&bytes[index..end]);
            }
            index = end;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| text.to_string())
}

fn redact_bearer(line: &str) -> String {
    let lowercase = line.to_ascii_lowercase();
    let Some(index) = lowercase.find("bearer ") else {
        return line.to_string();
    };
    let token_start = index + "bearer ".len();
    let rest = &line[token_start..];
    let token_len = rest.find(char::is_whitespace).unwrap_or(rest.len());
    if token_len == 0 {
        return line.to_string();
    }
    format!(
        "{}<redacted-token>{}",
        &line[..token_start],
        &rest[token_len..]
    )
}

/// 整条 `ApplyResult.error` 的最终上限：保留开头（哪个阶段失败）和结尾（回滚结果 +
/// 最新日志），中间截断，避免多段命令输出叠加后把主控/前端撑爆。
fn truncate_apply_error(text: &str) -> String {
    if text.len() <= APPLY_ERROR_LIMIT {
        return text.to_string();
    }
    let marker = format!(
        "\n…（已截断中间输出，原始 {} 字节 / middle output truncated, raw {} bytes）\n",
        text.len(),
        text.len()
    );
    let keep = APPLY_ERROR_LIMIT.saturating_sub(marker.len());
    let head_budget = keep / 2;
    let tail_budget = keep - head_budget;
    let mut head_end = head_budget.min(text.len());
    while head_end > 0 && !text.is_char_boundary(head_end) {
        head_end -= 1;
    }
    let mut tail_start = text.len().saturating_sub(tail_budget);
    while tail_start < text.len() && !text.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    format!("{}{}{}", &text[..head_end], marker, &text[tail_start..])
}

/// 在完整文件名后追加后缀（`config.json` → `config.json.new`），不替换扩展名。
///
/// 用于受管文件与状态缓存的 `.new` / `.tmp` 临时文件：它们的文件名不参与
/// 格式判断，追加即可。
fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

/// Xray 配置校验用的临时路径：在最后一个扩展名前插入 `.new`
/// （`/etc/xray/config.json` → `/etc/xray/config.new.json`）。
///
/// Xray 用最后扩展名判断配置格式；校验命令默认没有 `-format`，所以临时文件
/// 必须以 `.json` 结尾。没有扩展名时退回追加 `.new`（由运维的校验命令指定格式）。
fn xray_staging_path(path: &Path) -> PathBuf {
    let Some(extension) = path.extension() else {
        return with_suffix(path, ".new");
    };
    if extension.is_empty() {
        return with_suffix(path, ".new");
    }
    let Some(stem) = path.file_stem() else {
        return with_suffix(path, ".new");
    };
    let mut name = stem.to_os_string();
    name.push(".new.");
    name.push(extension);
    path.with_file_name(name)
}

/// 心跳里三个外部引擎能力，单独打包避免 `sample_heartbeat` 参数继续膨胀。
#[derive(Debug, Clone, Copy)]
struct EngineCapabilities {
    realm_available: bool,
    realm_transport: Option<bool>,
    nftables_available: bool,
    /// P16 隧道引擎是否可用；带 tunnel 模块的 Agent 恒为 true。
    tunnel_available: bool,
}

/// 心跳里的网卡累计收发字节 + 采集时刻。
///
/// 平台不支持（macOS 无 `/proc/net/dev`）或读取失败时三项都是 `None`：
/// 心跳照常发，主控显示 `—`，绝不编造 0。`net_at` 与计数器必须同一次采集，
/// 否则主控算出的速率会被采样间隔误差放大。
fn net_heartbeat_fields() -> (Option<u64>, Option<u64>, Option<i64>) {
    match network::collect_net_counters() {
        Some(counters) => (
            Some(counters.rx_bytes),
            Some(counters.tx_bytes),
            Some(unix_now()),
        ),
        None => (None, None, None),
    }
}

/// 当前 Unix 秒（采集时刻用）。系统时钟早于 1970 时退回 0。
fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

/// 每一轮心跳都要重新采集的标量。
///
/// 单独打包是为了让 [`sample_heartbeat`] 的参数不继续膨胀；`cpu_percent`
/// 为 `None` 表示未知（平台不支持 / 首次采样 / 读取失败），不是 0。
#[derive(Debug, Clone, Copy)]
struct HeartbeatSample {
    seq: u64,
    uptime_secs: u64,
    latency_ms: Option<u32>,
    cpu_percent: Option<f32>,
    /// `/proc/net/tcp*` 里 ESTABLISHED 的条目数；`None` = 未知。
    conn_count: Option<u32>,
    /// `/proc/loadavg` 的 `running/total` 里的 total；`None` = 未知。
    process_count: Option<u32>,
    /// 可复用的最新每秒网卡帧（协议 33）。`None` = 没有 2 秒内的新帧，
    /// 由 [`net_heartbeat_fields`] 自己读一次兜底。
    net_sample: Option<NetSample>,
}

/// 心跳里必须同步跑子进程的主机探测：`df` 与两次 `systemctl is-active`。
///
/// 这些调用单次最多等 [`UNIT_CHECK_TIMEOUT`]，不能占用 tokio 的 async worker
/// （否则同一线程上的其它任务与心跳都会被卡住）；生产路径用
/// [`host_probe_offloaded`] 移到 blocking pool，单测仍可同步调用。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct HeartbeatHostProbe {
    disk_used: u64,
    disk_total: u64,
    xray_running: bool,
    nginx_running: bool,
}

fn sample_host_probe(xray_unit: &str) -> HeartbeatHostProbe {
    sample_host_probe_with(xray_unit, unit_active)
}

fn sample_host_probe_with(
    xray_unit: &str,
    unit_active: impl Fn(&str) -> bool,
) -> HeartbeatHostProbe {
    let disk = read_disk();
    HeartbeatHostProbe {
        disk_used: disk.0,
        disk_total: disk.1,
        xray_running: unit_active(xray_unit),
        nginx_running: unit_active("nginx"),
    }
}

/// 把同步子进程探测移到 blocking pool，保留 `read_disk` / `unit_active`
/// 的失败与超时语义：探测任务 panic 时按 `(0, 0)` 与未运行上报。
async fn host_probe_offloaded(xray_unit: String) -> HeartbeatHostProbe {
    #[cfg(test)]
    let override_states = unit_active_override_snapshot();
    #[cfg(test)]
    let override_delay = UNIT_ACTIVE_DELAY.with(|cell| *cell.borrow());
    tokio::task::spawn_blocking(move || {
        #[cfg(test)]
        if let Some(states) = override_states {
            // 测试注入的「慢 systemctl」：模拟真正阻塞子进程的等待。
            if let Some(delay) = override_delay {
                std::thread::sleep(delay);
            }
            return sample_host_probe_with(&xray_unit, |unit| {
                unit_active_snapshot(unit, &states)
            });
        }
        sample_host_probe(&xray_unit)
    })
    .await
    .unwrap_or_else(|error| {
        tracing::warn!(
            %error,
            "心跳主机探测任务失败，磁盘/服务状态按探测失败处理 / heartbeat host probe failed; reporting disk/service probe failure values"
        );
        HeartbeatHostProbe::default()
    })
}

#[cfg(test)]
fn sample_heartbeat(
    sample: HeartbeatSample,
    forwards: Vec<ForwardStatus>,
    system_info: &system_info::SystemInfo,
    interfaces: Vec<NetworkInterface>,
    engines: EngineCapabilities,
    xray_unit: &str,
) -> Heartbeat {
    sample_heartbeat_with_host_probe(
        sample,
        forwards,
        system_info,
        interfaces,
        engines,
        sample_host_probe(xray_unit),
    )
}

fn sample_heartbeat_with_host_probe(
    sample: HeartbeatSample,
    forwards: Vec<ForwardStatus>,
    system_info: &system_info::SystemInfo,
    interfaces: Vec<NetworkInterface>,
    engines: EngineCapabilities,
    host: HeartbeatHostProbe,
) -> Heartbeat {
    let (load1, mem_used, mem_total) = read_load_and_mem();
    // 优先用 1 秒帧的采样（少读一次 `/proc/net/dev`）；没有新帧时才自己读。
    let (net_rx_bytes, net_tx_bytes, net_at) = match sample.net_sample {
        Some(net) => (Some(net.rx_bytes), Some(net.tx_bytes), Some(net.at)),
        None => net_heartbeat_fields(),
    };
    Heartbeat {
        seq: sample.seq,
        protocol_version: PROTOCOL_VERSION,
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        arch: std::env::consts::ARCH.to_string(),
        os_name: system_info.os_name.clone(),
        os_version: system_info.os_version.clone(),
        virt: system_info.virt.clone(),
        realm_available: Some(engines.realm_available),
        realm_transport: engines.realm_transport,
        nftables_available: Some(engines.nftables_available),
        tunnel_available: Some(engines.tunnel_available),
        latency_ms: sample.latency_ms,
        forwards,
        interfaces,
        interfaces_reported: true,
        net_rx_bytes,
        net_tx_bytes,
        net_at,
        cpu_percent: sample.cpu_percent,
        conn_count: sample.conn_count,
        process_count: sample.process_count,
        uptime_secs: sample.uptime_secs,
        load1,
        mem_used,
        mem_total,
        disk_used: host.disk_used,
        disk_total: host.disk_total,
        xray_running: host.xray_running,
        nginx_running: host.nginx_running,
    }
}

/// 心跳序号：正常心跳从 1 起递增；Ping 探测回包固定用 0，且不占用 / 推进
/// 正常序列（新主控忽略 seq=0 的探测回包，正常心跳的 seq 仍连续）。
#[derive(Debug, Default)]
struct HeartbeatSeq(u64);

impl HeartbeatSeq {
    const PROBE_SEQ: u64 = 0;

    fn next(&mut self) -> u64 {
        self.0 = self.0.saturating_add(1);
        self.0
    }

    fn probe(&self) -> u64 {
        Self::PROBE_SEQ
    }
}

/// 采集一份当前的真实健康心跳（正常心跳与 Ping 探测回包共用）。
///
/// 包括 uptime / CPU / 连接数 / 进程数 / 内存 / 磁盘 / 负载 / 网卡 /
/// realm / nftables / tunnel 能力等全部字段。Ping 回包只是把 seq 设为 0；
/// 不能再返回全零兜底快照，旧主控（0.20.0）会把它落库覆盖掉已有健康值。
///
/// 转发状态从 `ForwardHeartbeatView` 读（worker 刷新的能力缓存 + 状态句柄），
/// 不碰 `&mut ForwardEngines`，慢 apply 期间 Ping / 心跳不会被它拖住。
async fn sample_current_heartbeat(
    seq: u64,
    context: &AgentContext,
    cfg: &Config,
    probe_cache: &probe::ProbeCache,
    forwards: &ForwardHeartbeatView,
    last_net_sample: Option<NetSample>,
) -> Heartbeat {
    let caps = forwards.caps();
    let interfaces = network::collect_or_warn();
    let cpu_percent = context
        .cpu_sampler
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .sample();
    // 连接数 / 进程数每轮重新读：读不到就是 None（未知），不是 0。
    let conn_count = metrics::conn_count();
    let process_count = metrics::process_count();
    let host = host_probe_offloaded(cfg.xray_unit_name().to_string()).await;
    sample_heartbeat_with_host_probe(
        HeartbeatSample {
            seq,
            uptime_secs: context.started.elapsed().as_secs(),
            latency_ms: probe_cache.load(),
            cpu_percent,
            conn_count,
            process_count,
            // 复用最近一次每秒帧，避免与 1 秒采样同时读 `/proc/net/dev`。
            net_sample: net_sample::heartbeat_sample(last_net_sample, unix_now()),
        },
        forwards.status_snapshot(),
        &context.system_info,
        interfaces,
        EngineCapabilities {
            realm_available: realm::is_available(Path::new(&cfg.realm_bin)),
            realm_transport: caps.realm_transport,
            nftables_available: caps.nftables_available,
            tunnel_available: true,
        },
        host,
    )
}

/// 心跳帧的发送预算：主控入站上限提升到 8 MiB 后留 1 MiB 余量。
const HEARTBEAT_MAX_FRAME_BYTES: usize = 7 * 1024 * 1024;
/// 超预算心跳里错误详情字段的截断长度。
const HEARTBEAT_ERROR_DETAIL_LIMIT: usize = 256;

fn truncate_chars(value: &str, limit: usize) -> String {
    if value.chars().count() <= limit {
        value.to_string()
    } else {
        let mut out: String = value.chars().take(limit).collect();
        out.push('…');
        out
    }
}

/// 把心跳序列化成可安全发送的文本帧。
///
/// 主控入站有消息大小上限（当前 1 MiB，另一 lane 提升到 8 MiB）：心跳一旦
/// 超过上限会被主控直接断连，Agent 陷入「重连 → 发心跳 → 又被断」的死循环。
/// 这里在发送前检查序列化长度：
/// 1. 未超预算（7 MiB）→ 原样发送；
/// 2. 超预算 → 只裁剪**非关键诊断字段**（逐目标探测数组 `targets`、错误详情
///    截断），保留全部规则 `id` / `listening` / `target_ok` / 流量 / 探测计数，
///    主控不会把小规则误判成下线（空 targets 主控按「未探测」= null 处理）；
/// 3. 裁剪后仍超预算 → 记录 error 并跳过本轮心跳（不发送必被断开的帧），
///    连接保持存活，后续轮次继续尝试。
fn heartbeat_frame(hb: Heartbeat) -> Option<String> {
    let full = match serde_json::to_string(&AgentMessage::Heartbeat(hb.clone())) {
        Ok(text) => text,
        Err(error) => {
            tracing::error!(%error, "序列化心跳失败，跳过本轮 / failed to serialize heartbeat; skipping this round");
            return None;
        }
    };
    if full.len() <= HEARTBEAT_MAX_FRAME_BYTES {
        return Some(full);
    }
    let full_len = full.len();
    let mut compact = hb;
    for forward in &mut compact.forwards {
        forward.targets.clear();
        forward.error = truncate_chars(&forward.error, HEARTBEAT_ERROR_DETAIL_LIMIT);
        if let Some(target_error) = &forward.target_error {
            forward.target_error = Some(truncate_chars(target_error, HEARTBEAT_ERROR_DETAIL_LIMIT));
        }
    }
    let text = match serde_json::to_string(&AgentMessage::Heartbeat(compact)) {
        Ok(text) => text,
        Err(error) => {
            tracing::error!(%error, "序列化紧凑心跳失败，跳过本轮 / failed to serialize the compact heartbeat; skipping this round");
            return None;
        }
    };
    if text.len() <= HEARTBEAT_MAX_FRAME_BYTES {
        tracing::warn!(
            full_len,
            compact_len = text.len(),
            "心跳超过单帧预算，已裁剪逐目标探测与错误详情后发送 / heartbeat exceeded the frame budget; trimmed per-target probes and error details before sending"
        );
        Some(text)
    } else {
        tracing::error!(
            full_len,
            compact_len = text.len(),
            budget = HEARTBEAT_MAX_FRAME_BYTES,
            "心跳裁剪后仍超过单帧预算，跳过本轮发送 / heartbeat still exceeds the frame budget after trimming; skipping this round"
        );
        None
    }
}

/// 通过 `systemctl is-active` 判断某个 unit 是否在运行。
///
/// 单位不存在（没装）时 systemctl 返回非 0，也归为「没在跑」——对面板来说两者
/// 没有区别，都是「该服务不可用」。带 2s 超时：心跳每轮都会调用，不能让
/// systemctl 卡住整个心跳。
fn unit_active(unit: &str) -> bool {
    #[cfg(test)]
    if let Some(active) = unit_active_override(unit) {
        return active;
    }
    run_program_bounded(&unit_active_command(unit), None, UNIT_CHECK_TIMEOUT)
        .map(|out| out.status.success())
        .unwrap_or(false)
}

/// `systemctl is-active <unit>` 的完整命令行；拆出来便于单测确认自定义 unit
/// 名被原样传给 systemctl。
fn unit_active_command(unit: &str) -> String {
    format!("systemctl is-active {unit}")
}

/// 单测注入点：并行跑全量测试时真的 spawn `systemctl` 可能撞上 2s 超时，
/// 改 PATH 还会污染同进程的其它测试。按线程注入 unit 的活跃状态，生产构建
/// 没有这个分支。
#[cfg(test)]
fn unit_active_override(unit: &str) -> Option<bool> {
    UNIT_ACTIVE_OVERRIDE.with(|cell| {
        cell.borrow()
            .as_ref()
            .map(|states| states.get(unit).copied().unwrap_or(false))
    })
}

#[cfg(test)]
fn unit_active_override_snapshot() -> Option<std::collections::HashMap<String, bool>> {
    UNIT_ACTIVE_OVERRIDE.with(|cell| cell.borrow().clone())
}

#[cfg(test)]
fn unit_active_snapshot(unit: &str, states: &std::collections::HashMap<String, bool>) -> bool {
    states.get(unit).copied().unwrap_or(false)
}

#[cfg(test)]
std::thread_local! {
    static UNIT_ACTIVE_OVERRIDE: std::cell::RefCell<Option<std::collections::HashMap<String, bool>>> =
        const { std::cell::RefCell::new(None) };
    /// 单测注入的阻塞等待：验证 `spawn_blocking` 里的「慢 systemctl」不会
    /// 阻塞同 runtime 上的其它 async task。
    static UNIT_ACTIVE_DELAY: std::cell::RefCell<Option<Duration>> =
        const { std::cell::RefCell::new(None) };
}

/// 根分区用量，返回 (已用, 总量)，单位字节。
///
/// 用 `df -kP` 而不是引 libc/statvfs：只需要一次系统调用级别的信息，
/// 不值得为它加一个 unsafe 依赖；`-P` 保证输出是固定的单行格式。
fn read_disk() -> (u64, u64) {
    // `df` 也可能挂住（NFS / 坏盘）；心跳每轮都会读，必须有硬超时。
    let output = run_program_bounded("df -kP /", None, DISK_READ_TIMEOUT);
    match output {
        Ok(out) if out.status.success() => {
            parse_df(&String::from_utf8_lossy(&out.stdout)).unwrap_or((0, 0))
        }
        _ => (0, 0),
    }
}

/// 解析 `df -kP` 的输出：取最后一行的第 2、3 列（1K 块），换算成字节。
fn parse_df(raw: &str) -> Option<(u64, u64)> {
    let line = raw.lines().rfind(|line| !line.trim().is_empty())?;
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 3 {
        return None;
    }
    let total_kb: u64 = fields[1].parse().ok()?;
    let used_kb: u64 = fields[2].parse().ok()?;
    Some((used_kb * 1024, total_kb * 1024))
}

#[cfg(target_os = "linux")]
fn read_load_and_mem() -> (f32, u64, u64) {
    let load1 = std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f32>().ok())
        .unwrap_or(0.0);
    let mem = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let get = |key: &str| -> u64 {
        mem.lines()
            .find(|l| l.starts_with(key))
            .and_then(|l| l.split_whitespace().nth(1)?.parse::<u64>().ok())
            .unwrap_or(0)
            * 1024
    };
    let total = get("MemTotal:");
    (load1, total.saturating_sub(get("MemAvailable:")), total)
}

#[cfg(not(target_os = "linux"))]
fn read_load_and_mem() -> (f32, u64, u64) {
    (0.0, 0, 0)
}

fn hostname() -> String {
    // `hostname` 通常立即返回，但 NSS / DNS 配置异常时也可能卡住；Hello 构造
    // 在每次重连路径上，必须有硬超时。
    run_program_bounded("hostname", None, Duration::from_secs(1))
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 每个用例独立临时目录，Drop 时清理；不引入 tempfile 依赖。
    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let dir =
                std::env::temp_dir().join(format!("pierwave-agent-test-{}", uuid::Uuid::new_v4()));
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

    /// 测试用配置：把 state_dir 指向临时目录，从而把它纳入受管文件白名单。
    fn cfg_with_state_dir(state_dir: &Path) -> Config {
        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             state_dir = \"{}\"\n",
            state_dir.display()
        );
        toml::from_str(&toml).unwrap()
    }

    fn test_context(
        state_dir: &Path,
        instance_id: &str,
        process_boot_id: &str,
        traffic_boot_id: &str,
    ) -> AgentContext {
        AgentContext {
            traffic_boot_id: traffic_boot_id.into(),
            instance_id: instance_id.into(),
            process_boot_id: process_boot_id.into(),
            system_info: system_info::SystemInfo::default(),
            cpu_sampler: Mutex::new(cpu::CpuSampler::new()),
            local: Arc::new(test_local(state_dir)),
            xray: Arc::new(XrayControl::new()),
            upgrade: Arc::new(UpgradeControl::new()),
            started: std::time::Instant::now(),
        }
    }

    fn upgrade_confirm_test_config(state_dir: &Path, upgrade_dir: &Path) -> Config {
        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             state_dir = \"{}\"\n\
             upgrade_state_dir = \"{}\"\n\
             upgrade_confirm_stable_secs = 1\n\
             upgrade_watchdog_secs = 0\n\
             upgrade_systemd_run = \"\"\n",
            state_dir.display(),
            upgrade_dir.display(),
        );
        toml::from_str(&toml).unwrap()
    }

    /// 升级稳定窗口：收到 Ack 后不能立刻写 upgrade-ok，也不能立刻停看门狗；
    /// 必须等满稳定窗口才确认。窗口内进程崩溃时任务消失，看门狗仍会回滚。
    #[tokio::test]
    async fn upgrade_confirm_worker_waits_for_stable_window_after_ack() {
        let dir = TempDir::new();
        let state_dir = dir.path().join("state");
        let upgrade_dir = dir.path().join("upgrade");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::create_dir_all(&upgrade_dir).unwrap();
        std::fs::write(
            upgrade_dir.join(upgrade::PENDING_MARKER_FILE),
            AGENT_VERSION,
        )
        .unwrap();
        let cfg = upgrade_confirm_test_config(&state_dir, &upgrade_dir);
        let local = Arc::new(LocalState::load(&cfg));
        assert!(upgrade::pending_target_matches_current(
            &upgrade_dir,
            AGENT_VERSION
        ));
        local.mark_upgrade_ack();
        let worker = spawn_upgrade_confirm_worker(cfg, local.clone());

        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(
            !upgrade_dir.join(upgrade::OK_MARKER_FILE).exists(),
            "稳定窗口未满不能写 upgrade-ok"
        );

        let mut confirmed = false;
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if upgrade_dir.join(upgrade::OK_MARKER_FILE).exists() {
                confirmed = true;
                break;
            }
        }
        assert!(confirmed, "稳定窗口满后应写入 upgrade-ok");
        assert!(
            !upgrade_dir.join(upgrade::PENDING_MARKER_FILE).exists(),
            "确认后应清理 pending 标记"
        );
        worker.abort();
    }

    /// 没有收到主控 Ack 时不能确认升级（看门狗会照常回滚）。
    #[tokio::test]
    async fn upgrade_confirm_worker_requires_ack_before_confirming() {
        let dir = TempDir::new();
        let state_dir = dir.path().join("state");
        let upgrade_dir = dir.path().join("upgrade");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::create_dir_all(&upgrade_dir).unwrap();
        std::fs::write(
            upgrade_dir.join(upgrade::PENDING_MARKER_FILE),
            AGENT_VERSION,
        )
        .unwrap();
        let cfg = upgrade_confirm_test_config(&state_dir, &upgrade_dir);
        let local = Arc::new(LocalState::load(&cfg));
        let worker = spawn_upgrade_confirm_worker(cfg, local);

        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(
            !upgrade_dir.join(upgrade::OK_MARKER_FILE).exists(),
            "没有 Ack 时不能写 upgrade-ok"
        );
        assert!(
            upgrade_dir.join(upgrade::PENDING_MARKER_FILE).exists(),
            "没有 Ack 时 pending 必须保留给看门狗判断"
        );
        worker.abort();
    }

    /// 协议 38：Hello 带持久 `instance_id` 与每次启动变化的进程级 `boot_id`；
    /// 同一实例的两次启动 instance_id 不变、boot_id 变化，且都与持久流量
    /// `boot_id` 分离（不改流量幂等身份）。
    #[test]
    fn agent_hello_carries_instance_and_per_process_boot_id() {
        let dir = TempDir::new();
        let cfg = cfg_with_state_dir(dir.path());
        let instance = state::load_or_create_instance_id(dir.path()).unwrap();
        let token_fp = state::token_fingerprint(&cfg.token);
        let mut sampler = TrafficSampler::load(dir.path(), &token_fp);
        // bind_server 会把当前流量状态（含持久化 boot_id）写到 traffic-state.json。
        assert!(sampler.bind_server("srv-a"));
        let traffic_boot_id = sampler.boot_id().to_string();

        let first_boot = new_process_boot_id();
        let first = test_context(dir.path(), &instance, &first_boot, &traffic_boot_id);
        let hello = agent_hello(&cfg, &first);
        assert_eq!(hello.instance_id.as_deref(), Some(instance.as_str()));
        assert_eq!(hello.boot_id.as_deref(), Some(first_boot.as_str()));
        assert_eq!(
            uuid::Uuid::parse_str(hello.boot_id.as_deref().unwrap())
                .unwrap()
                .to_string(),
            first_boot,
            "Hello.boot_id 必须是规范 UUID"
        );
        assert_ne!(
            hello.boot_id.as_deref(),
            Some(first.traffic_boot_id.as_str()),
            "Hello.boot_id 不能复用持久化的流量 boot_id"
        );

        // 模拟同一 state_dir 的下一次进程启动：instance_id 沿用，进程级
        // boot_id 必须变化（同一安装的合法重启/重连）。
        let second_boot = new_process_boot_id();
        assert_ne!(second_boot, first_boot);
        let second = test_context(dir.path(), &instance, &second_boot, &traffic_boot_id);
        let hello2 = agent_hello(&cfg, &second);
        assert_eq!(hello2.instance_id.as_deref(), Some(instance.as_str()));
        assert_eq!(hello2.boot_id.as_deref(), Some(second_boot.as_str()));
        assert_ne!(hello.boot_id, hello2.boot_id);

        // 旧流量幂等身份：进程重启后 TrafficSampler 仍恢复同一个 boot_id。
        let reloaded = TrafficSampler::load(dir.path(), &token_fp);
        assert_eq!(
            reloaded.boot_id(),
            traffic_boot_id,
            "进程级 Hello.boot_id 不得影响持久化的流量 boot_id"
        );
    }

    fn caps(
        realm_bin: &Path,
        realm_transport: Option<bool>,
        nftables_available: bool,
    ) -> EngineCapabilities {
        EngineCapabilities {
            realm_available: realm::is_available(realm_bin),
            realm_transport,
            nftables_available,
            tunnel_available: true,
        }
    }

    /// 测试用心跳标量：默认不带 CPU 使用率（与首次采样 / macOS 一致）。
    fn sample(seq: u64, uptime_secs: u64, latency_ms: Option<u32>) -> HeartbeatSample {
        HeartbeatSample {
            seq,
            uptime_secs,
            latency_ms,
            cpu_percent: None,
            conn_count: None,
            process_count: None,
            net_sample: None,
        }
    }

    fn read(path: &Path) -> String {
        std::fs::read_to_string(path).unwrap()
    }

    /// 临时拿一个当前空闲的 TCP 端口（给 xray 入站预检用）。测试不能再写死
    /// 443 / 8443：低端口可能被系统占用或非 root 无法绑定，而且真被占用时
    /// 新的端口预检会（正确地）直接失败。
    fn free_tcp_port() -> u16 {
        let listener = std::net::TcpListener::bind(("0.0.0.0", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        port
    }

    /// 占住一个 UDP 端口、同时保证同端口 TCP 空闲（UDP 预检测试用）。
    fn occupied_udp_port() -> (u16, std::net::UdpSocket) {
        for _ in 0..64 {
            let tcp = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let port = tcp.local_addr().unwrap().port();
            drop(tcp);
            if let Ok(socket) = std::net::UdpSocket::bind(("127.0.0.1", port)) {
                return (port, socket);
            }
        }
        panic!("找不到 UDP 可占用而 TCP 空闲的测试端口");
    }

    /// 协议 35 起才等 `TrafficAck`；旧主控（34 及更早）必须回退到发送成功即
    /// ack，否则 pending 永远无人确认，采样会停住。
    #[test]
    fn traffic_ack_mode_follows_master_protocol_version() {
        assert!(!requires_traffic_ack(TRAFFIC_ACK_PROTOCOL_VERSION - 1));
        assert!(!requires_traffic_ack(34));
        assert!(requires_traffic_ack(TRAFFIC_ACK_PROTOCOL_VERSION));
        assert!(requires_traffic_ack(PROTOCOL_VERSION));
    }

    /// 应用配置前冻结的流量必须**立即**发出；已有 awaiting_ack 时不覆盖 pending；
    /// 发送失败保留 pending，下次用同一个 seq 重试；连续两次应用不丢增量。
    #[cfg(unix)]
    #[tokio::test]
    async fn frozen_traffic_is_sent_immediately_and_survives_apply_and_send_failure() {
        use futures_util::Sink;
        use std::pin::Pin;
        use std::task::{Context, Poll};

        struct RecordingSink {
            sent: Arc<Mutex<Vec<String>>>,
            fail: bool,
        }

        impl Sink<Message> for RecordingSink {
            type Error = std::io::Error;

            fn poll_ready(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                Poll::Ready(Ok(()))
            }

            fn start_send(self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
                if self.fail {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "connection closed",
                    ));
                }
                if let Message::Text(text) = item {
                    self.sent.lock().unwrap().push(text.to_string());
                }
                Ok(())
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                Poll::Ready(Ok(()))
            }

            fn poll_close(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                Poll::Ready(Ok(()))
            }
        }

        let dir = TempDir::new();
        let script = dir.path().join("stats.sh");
        let command = format!("sh {}", script.display());
        let stats = |uplink: u64, downlink: u64| {
            format!(
                r#"{{"stat":[
                    {{"name":"user>>>a@n>>>traffic>>>uplink","value":"{uplink}"}},
                    {{"name":"user>>>a@n>>>traffic>>>downlink","value":"{downlink}"}}
                ]}}"#
            )
        };
        let write_stats = |uplink: u64, downlink: u64| {
            write_exec_script(
                &script,
                &format!(
                    "#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n",
                    stats(uplink, downlink)
                ),
            );
        };

        let sampler = Arc::new(tokio::sync::Mutex::new(TrafficSampler::new()));
        write_stats(1000, 500);
        assert!(
            sampler
                .lock()
                .await
                .next_report(&command)
                .unwrap()
                .is_none(),
            "首轮只建立基线"
        );

        // 第一次应用前新增 500/200：冻结后必须立刻发出（seq=1）。
        write_stats(1500, 700);
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mut sink = RecordingSink {
            sent: sent.clone(),
            fail: false,
        };
        let mut awaiting_ack = None;
        let ack_timeout = Duration::from_secs(30);
        send_pending_traffic(
            &sampler,
            &mut sink,
            "boot",
            &command,
            true,
            ack_timeout,
            &mut awaiting_ack,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        assert_eq!(
            awaiting_ack.map(|ack| ack.seq),
            Some(1),
            "发送成功后进入等待 ack"
        );
        assert_eq!(
            sent.lock().unwrap().len(),
            1,
            "冻结后必须立刻 ws.send，不能等下一个采样周期"
        );

        // 已有 awaiting_ack 时第二次应用：不能覆盖/重采样 pending，也不能重复发送。
        write_stats(4500, 4500);
        send_pending_traffic(
            &sampler,
            &mut sink,
            "boot",
            &command,
            true,
            ack_timeout,
            &mut awaiting_ack,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        assert_eq!(sent.lock().unwrap().len(), 1, "等待 ack 期间不得重复发送");
        assert_eq!(
            sampler.lock().await.pending_seq(),
            Some(1),
            "pending 不得被覆盖"
        );

        // ack 之后进入第二次应用，再次增长 300/200 → seq=2。
        assert!(sampler.lock().await.confirm(1));
        awaiting_ack = None;
        write_stats(1800, 900);
        send_pending_traffic(
            &sampler,
            &mut sink,
            "boot",
            &command,
            true,
            ack_timeout,
            &mut awaiting_ack,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        assert_eq!(awaiting_ack.map(|ack| ack.seq), Some(2));

        let reports: Vec<TrafficReport> = sent
            .lock()
            .unwrap()
            .iter()
            .map(
                |text| match serde_json::from_str::<AgentMessage>(text).unwrap() {
                    AgentMessage::Traffic(report) => report,
                    other => panic!("unexpected agent message: {other:?}"),
                },
            )
            .collect();
        assert_eq!(
            reports.iter().map(|report| report.seq).collect::<Vec<_>>(),
            vec![1, 2]
        );
        let total_uplink: u64 = reports
            .iter()
            .flat_map(|report| report.deltas.iter())
            .map(|delta| delta.uplink)
            .sum();
        let total_downlink: u64 = reports
            .iter()
            .flat_map(|report| report.deltas.iter())
            .map(|delta| delta.downlink)
            .sum();
        assert_eq!(
            (total_uplink, total_downlink),
            (800, 400),
            "连续两次应用之间不能丢增量"
        );

        // 发送失败（未 ack）：pending 保留，下一次仍用同一个 seq 重试。
        assert!(sampler.lock().await.confirm(2));
        awaiting_ack = None;
        write_stats(2000, 1000);
        let mut failing = RecordingSink {
            sent: Arc::new(Mutex::new(Vec::new())),
            fail: true,
        };
        assert!(
            send_pending_traffic(
                &sampler,
                &mut failing,
                "boot",
                &command,
                true,
                ack_timeout,
                &mut awaiting_ack,
                Duration::from_secs(1),
            )
            .await
            .is_err(),
            "ws.send 失败必须返回错误"
        );
        assert_eq!(awaiting_ack, None, "发送失败不能推进 awaiting_ack");
        assert_eq!(
            sampler.lock().await.pending_seq(),
            Some(3),
            "发送失败必须保留 pending 和同一个 seq"
        );

        let retried = Arc::new(Mutex::new(Vec::new()));
        let mut retry_sink = RecordingSink {
            sent: retried.clone(),
            fail: false,
        };
        send_pending_traffic(
            &sampler,
            &mut retry_sink,
            "boot",
            &command,
            true,
            ack_timeout,
            &mut awaiting_ack,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        assert_eq!(awaiting_ack.map(|ack| ack.seq), Some(3));
        let replay: TrafficReport =
            match serde_json::from_str::<AgentMessage>(&retried.lock().unwrap()[0]).unwrap() {
                AgentMessage::Traffic(report) => report,
                other => panic!("unexpected agent message: {other:?}"),
            };
        assert_eq!(replay.seq, 3, "重试必须复用同一个 seq");
        assert_eq!(
            replay.deltas.iter().map(|delta| delta.uplink).sum::<u64>(),
            200,
            "重试必须是同一份增量（200/100），不能混入新采样"
        );
        assert_eq!(
            replay
                .deltas
                .iter()
                .map(|delta| delta.downlink)
                .sum::<u64>(),
            100
        );

        // 主控一次落库失败不回 Ack：调用方若一直等会永久停报。超过
        // traffic_ack_timeout_ms 后必须保留 pending 并重发同一个 seq 的
        // 同一份增量（不能重新采样、不能推进基线）。
        write_stats(6000, 6000);
        awaiting_ack.as_mut().unwrap().sent_at = Instant::now()
            .checked_sub(ack_timeout + Duration::from_millis(1))
            .unwrap();
        send_pending_traffic(
            &sampler,
            &mut retry_sink,
            "boot",
            &command,
            true,
            ack_timeout,
            &mut awaiting_ack,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        assert_eq!(awaiting_ack.map(|ack| ack.seq), Some(3));
        assert_eq!(
            retried.lock().unwrap().len(),
            2,
            "ACK 超时后必须重发同一 seq"
        );
        let resent: TrafficReport =
            match serde_json::from_str::<AgentMessage>(&retried.lock().unwrap()[1]).unwrap() {
                AgentMessage::Traffic(report) => report,
                other => panic!("unexpected agent message: {other:?}"),
            };
        assert_eq!(resent.seq, 3, "ACK 超时重发必须复用同一个 seq");
        assert_eq!(
            resent.deltas.iter().map(|delta| delta.uplink).sum::<u64>(),
            200,
            "ACK 超时重发必须是同一份增量，不能混入新采样"
        );
        assert_eq!(
            sampler.lock().await.pending_seq(),
            Some(3),
            "超时不能丢 pending"
        );
    }

    /// 第 17 轮审计 B（真实发送路径）：sampler 拆出的大报告由
    /// `send_pending_traffic` 一次发完全部分块，每帧 < 1 MiB；未全部确认前
    /// 不提交基线；ACK 超时只重发未确认块（同 seq），全部确认后才提交快照。
    #[cfg(unix)]
    #[tokio::test]
    async fn large_traffic_is_chunked_and_committed_only_after_all_chunk_acks() {
        use futures_util::Sink;
        use std::pin::Pin;
        use std::task::{Context, Poll};

        struct RecordingSink {
            sent: Arc<Mutex<Vec<String>>>,
        }

        impl Sink<Message> for RecordingSink {
            type Error = std::io::Error;

            fn poll_ready(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                Poll::Ready(Ok(()))
            }

            fn start_send(self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
                if let Message::Text(text) = item {
                    self.sent.lock().unwrap().push(text.to_string());
                }
                Ok(())
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                Poll::Ready(Ok(()))
            }

            fn poll_close(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                Poll::Ready(Ok(()))
            }
        }

        let mut snapshot = crate::traffic::Snapshot::new();
        for index in 0..5000u64 {
            snapshot.insert(
                format!("user-{index:05}-{}.example.test", "x".repeat(180)),
                (1_000_000 + index, 2_000_000 + index),
            );
        }
        let sampler = Arc::new(tokio::sync::Mutex::new(TrafficSampler::new()));
        {
            let mut guard = sampler.lock().await;
            guard.stage(crate::traffic::Snapshot::new());
            guard.stage(snapshot.clone());
            assert!(guard.has_pending());
        }
        let boot_id = sampler.lock().await.boot_id().to_string();
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mut sink = RecordingSink { sent: sent.clone() };
        let ack_timeout = Duration::from_secs(30);
        let mut awaiting_ack = None;

        send_pending_traffic(
            &sampler,
            &mut sink,
            &boot_id,
            "   ",
            true,
            ack_timeout,
            &mut awaiting_ack,
            Duration::from_secs(1),
        )
        .await
        .unwrap();

        let texts = sent.lock().unwrap().clone();
        assert!(texts.len() >= 2, "超过 1 MiB 的报告必须拆成多帧发送");
        assert!(
            texts.iter().all(|text| text.len() < 1024 * 1024),
            "每帧完整 JSON 必须低于主控 1 MiB 上限，否则会被断连并永久重发"
        );
        let reports: Vec<TrafficReport> = texts
            .iter()
            .map(
                |text| match serde_json::from_str::<AgentMessage>(text).unwrap() {
                    AgentMessage::Traffic(report) => report,
                    other => panic!("unexpected agent message: {other:?}"),
                },
            )
            .collect();
        let seqs: Vec<u64> = reports.iter().map(|report| report.seq).collect();
        assert_eq!(
            seqs,
            (1..=reports.len() as u64).collect::<Vec<_>>(),
            "每个分块必须分配唯一的新 seq"
        );
        assert!(
            reports.iter().all(|report| report.boot_id == boot_id),
            "所有分块必须沿用同一个 boot_id"
        );
        let mut received = crate::traffic::Snapshot::new();
        for report in &reports {
            for delta in &report.deltas {
                assert!(
                    received
                        .insert(delta.email.clone(), (delta.uplink, delta.downlink))
                        .is_none(),
                    "同一 email 不能跨分块重复出现"
                );
            }
        }
        assert_eq!(received, snapshot, "所有分块的增量之和必须等于完整快照");
        assert_eq!(
            awaiting_ack.map(|ack| ack.seq),
            Some(seqs[0]),
            "发送后等待该批最早未确认分块的 Ack"
        );
        assert_eq!(sampler.lock().await.pending_seq(), Some(seqs[0]));
        assert!(
            sampler.lock().await.baseline().is_empty(),
            "没有收到全部 Ack 前不能推进基线"
        );

        // 乱序先确认最后一块 + 重复确认：仍不能提交完整快照。
        let last = *seqs.last().unwrap();
        assert!(sampler.lock().await.confirm(last));
        assert!(!sampler.lock().await.confirm(last), "重复确认必须幂等");
        assert!(sampler.lock().await.has_pending());
        assert!(sampler.lock().await.baseline().is_empty());

        // 还在 awaiting 窗口内：再次调用不能重复发送任何分块。
        let before_timeout = sent.lock().unwrap().len();
        send_pending_traffic(
            &sampler,
            &mut sink,
            &boot_id,
            "   ",
            true,
            ack_timeout,
            &mut awaiting_ack,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        assert_eq!(
            sent.lock().unwrap().len(),
            before_timeout,
            "等待 ACK 期间不能重复发送"
        );

        // ACK 超时：只重发尚未确认的分块（原 seq），不能重发已确认的最后一块。
        awaiting_ack.as_mut().unwrap().sent_at = Instant::now()
            .checked_sub(ack_timeout + Duration::from_millis(1))
            .unwrap();
        send_pending_traffic(
            &sampler,
            &mut sink,
            &boot_id,
            "   ",
            true,
            ack_timeout,
            &mut awaiting_ack,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        let all_texts = sent.lock().unwrap().clone();
        assert!(
            all_texts.len() > before_timeout,
            "ACK 超时后必须重发未确认块"
        );
        let resent: Vec<TrafficReport> = all_texts[before_timeout..]
            .iter()
            .map(
                |text| match serde_json::from_str::<AgentMessage>(text).unwrap() {
                    AgentMessage::Traffic(report) => report,
                    other => panic!("unexpected agent message: {other:?}"),
                },
            )
            .collect();
        let remaining_seqs: Vec<u64> = seqs.iter().copied().filter(|seq| *seq != last).collect();
        assert_eq!(
            resent.iter().map(|report| report.seq).collect::<Vec<_>>(),
            remaining_seqs,
            "ACK 超时只重发未确认分块，且复用各自原 seq"
        );
        assert_eq!(
            awaiting_ack.map(|ack| ack.seq),
            remaining_seqs.first().copied(),
            "重发后继续等待最早未确认分块"
        );
        assert!(
            sampler.lock().await.baseline().is_empty(),
            "重发未确认块不能提前提交基线"
        );

        // 确认其余分块（含先前已确认的最后一块的重复 Ack 不再影响状态）。
        for seq in &remaining_seqs {
            assert!(sampler.lock().await.confirm(*seq));
        }
        assert!(!sampler.lock().await.has_pending());
        assert_eq!(sampler.lock().await.baseline(), &snapshot);
        assert!(!sampler.lock().await.confirm(last), "迟到的重复确认幂等");
        assert_eq!(sampler.lock().await.baseline(), &snapshot);
    }

    /// 真实连接：主控第一次流量落库失败（不回 TrafficAck）后，当前连接不能
    /// 永久停报——心跳照常回复，超时后用同一个 seq 重发同一份 pending。
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn traffic_ack_timeout_keeps_heartbeat_and_replays_same_seq() {
        use pierwave_proto::{AgentHello, ServerAck};

        let dir = TempDir::new();
        let stats = dir.path().join("stats.sh");
        let stats_body = |uplink: u64, downlink: u64| {
            format!(
                "#!/bin/sh\ncat <<'JSON'\n{{\"stat\":[\
                 {{\"name\":\"user>>>a@n>>>traffic>>>uplink\",\"value\":\"{uplink}\"}},\
                 {{\"name\":\"user>>>a@n>>>traffic>>>downlink\",\"value\":\"{downlink}\"}}\
                 ]}}\nJSON\n"
            )
        };
        write_exec_script(&stats, &stats_body(1000, 500));
        let command = format!("sh {}", stats.display());
        let sampler = Arc::new(tokio::sync::Mutex::new(TrafficSampler::new()));
        assert!(
            sampler
                .lock()
                .await
                .next_report(&command)
                .unwrap()
                .is_none(),
            "首轮只建立基线"
        );
        write_exec_script(&stats, &stats_body(1500, 700));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let hello = tokio::time::timeout(Duration::from_secs(5), ws.next())
                .await
                .expect("agent 必须发送 Hello")
                .expect("连接不能提前断开")
                .expect("Hello 帧必须合法");
            let Message::Text(text) = hello else {
                panic!("Hello 必须是文本帧");
            };
            let hello: AgentMessage = serde_json::from_str(&text).unwrap();
            assert!(matches!(hello, AgentMessage::Hello(AgentHello { .. })));

            let ack = MasterMessage::Ack(ServerAck {
                server_id: "srv-a".into(),
                protocol_version: PROTOCOL_VERSION,
                config_version: 0,
                heartbeat_secs: 15,
            });
            ws.send(Message::Text(serde_json::to_string(&ack).unwrap()))
                .await
                .unwrap();
            // Desired 会冻结当前计数并立即发第一份 Traffic（seq=1）。
            let desired = MasterMessage::Desired(DesiredState {
                version: 1,
                xray: serde_json::json!({"inbounds": []}),
                files: Vec::new(),
                agent_upgrade: None,
                forwards: Vec::new(),
                nodes: Vec::new(),
            });
            ws.send(Message::Text(serde_json::to_string(&desired).unwrap()))
                .await
                .unwrap();

            let mut first: Option<(String, u64)> = None;
            let mut heartbeat_after_traffic = false;
            let mut replayed_same_seq = false;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
            while first.is_none() || !heartbeat_after_traffic || !replayed_same_seq {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                let frame = tokio::time::timeout(remaining, ws.next())
                    .await
                    .expect("不 ACK 时连接也不能卡死")
                    .expect("主控连接不能提前关闭")
                    .expect("帧必须合法");
                let Message::Text(text) = frame else {
                    continue;
                };
                let Ok(message) = serde_json::from_str::<AgentMessage>(&text) else {
                    continue;
                };
                match message {
                    AgentMessage::Traffic(report) => {
                        if let Some((first_boot, first_seq)) = &first {
                            if &report.boot_id == first_boot && report.seq == *first_seq {
                                replayed_same_seq = true;
                                // 第二次（同 seq 重发）才确认落库成功。
                                let ack = MasterMessage::TrafficAck {
                                    boot_id: report.boot_id.clone(),
                                    seq: report.seq,
                                };
                                ws.send(Message::Text(serde_json::to_string(&ack).unwrap()))
                                    .await
                                    .unwrap();
                            }
                        } else {
                            // 模拟主控第一次落库失败：不回 TrafficAck，只发 Ping
                            // 验证心跳仍能在同一连接上继续。
                            first = Some((report.boot_id.clone(), report.seq));
                            ws.send(Message::Text(
                                serde_json::to_string(&MasterMessage::Ping).unwrap(),
                            ))
                            .await
                            .unwrap();
                        }
                    }
                    AgentMessage::Heartbeat(_) if first.is_some() => {
                        heartbeat_after_traffic = true;
                    }
                    _ => {}
                }
            }
            let _ = ws.close(None).await;
            (first, heartbeat_after_traffic, replayed_same_seq)
        });

        let toml = format!(
            "master_url = \"http://{addr}\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"true\"\n\
             stats_query_command = \"sh {}\"\n\
             stats_interval_secs = 60\n\
             traffic_ack_timeout_ms = 120\n\
             state_dir = \"{}\"\n\
             upgrade_state_dir = \"{}\"\n",
            dir.path().join("config.json").display(),
            stats.display(),
            dir.path().display(),
            dir.path().display(),
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let context = AgentContext {
            traffic_boot_id: "test-boot".into(),
            instance_id: "test-instance".into(),
            process_boot_id: "test-process-boot".into(),
            system_info: system_info::SystemInfo::default(),
            cpu_sampler: Mutex::new(cpu::CpuSampler::new()),
            local: Arc::new(test_local(dir.path())),
            xray: Arc::new(XrayControl::new()),
            upgrade: Arc::new(UpgradeControl::new()),
            started: std::time::Instant::now(),
        };
        let probe_cache = probe::ProbeCache::default();
        let tc_manager = Arc::new(Mutex::new(tc::TcManager::new(
            None,
            dir.path().join("tc-originals.json"),
        )));
        let engines = test_engines(dir.path());

        let (finished, _engines) = tokio::time::timeout(
            Duration::from_secs(15),
            run_once(&cfg, &context, &sampler, &probe_cache, &tc_manager, engines),
        )
        .await
        .expect("无 ACK 时 run_once 不能卡住");
        if let Err(error) = finished {
            let detail = format!("{error:#}");
            assert!(
                detail.contains("关闭")
                    || detail.contains("connection")
                    || detail.contains("Connection")
                    || detail.contains("closed"),
                "只应因主控关闭连接结束：{detail}"
            );
        }
        let (first, heartbeat, replayed) = server.await.unwrap();
        assert!(first.is_some(), "必须先收到第一份 Traffic");
        assert!(heartbeat, "不 ACK 期间同一连接必须仍响应心跳");
        assert!(replayed, "超时后必须重发同一 seq 的 Traffic");
    }

    /// 断线期间独立采样循环仍在跑：计数器增长必须进入冻结队列；重连后先
    /// 复用原 seq 补发 pending，确认后再把冻结快照转成新 seq 上报，合计
    /// 正好是最后一次累计计数减去已确认基线（不重复计数）。
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn traffic_is_sampled_while_disconnected_and_replayed_after_reconnect() {
        use pierwave_proto::{ServerAck, TrafficReport};

        fn delta(report: &TrafficReport) -> (u64, u64) {
            (
                report.deltas.iter().map(|d| d.uplink).sum(),
                report.deltas.iter().map(|d| d.downlink).sum(),
            )
        }

        let dir = TempDir::new();
        let stats = dir.path().join("stats.sh");
        let stats_body = |uplink: u64, downlink: u64| {
            format!(
                "#!/bin/sh\ncat <<'JSON'\n{{\"stat\":[\
                 {{\"name\":\"user>>>a@n>>>traffic>>>uplink\",\"value\":\"{uplink}\"}},\
                 {{\"name\":\"user>>>a@n>>>traffic>>>downlink\",\"value\":\"{downlink}\"}}\
                 ]}}\nJSON\n"
            )
        };
        write_exec_script(&stats, &stats_body(1000, 500));
        let command = format!("sh {}", stats.display());
        let sampler = Arc::new(tokio::sync::Mutex::new(TrafficSampler::new()));
        assert!(
            sampler
                .lock()
                .await
                .next_report(&command)
                .unwrap()
                .is_none(),
            "先建立基线"
        );
        let boot_id = sampler.lock().await.boot_id().to_string();
        write_exec_script(&stats, &stats_body(1500, 700));
        let sampler_task = {
            let sampler = sampler.clone();
            let command = command.clone();
            tokio::spawn(run_traffic_sampler_loop(
                sampler,
                command,
                Duration::from_millis(25),
            ))
        };
        // 等独立采样循环把第一份增量暂存起来，确保第一次连接 Ack 后立刻补发。
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !sampler.lock().await.has_pending() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "独立采样循环必须暂存第一份流量报告"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let toml = format!(
            "master_url = \"http://{addr}\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"true\"\n\
             stats_query_command = \"sh {}\"\n\
             stats_interval_secs = 3600\n\
             traffic_ack_timeout_ms = 120\n\
             state_dir = \"{}\"\n\
             upgrade_state_dir = \"{}\"\n",
            dir.path().join("config.json").display(),
            stats.display(),
            dir.path().display(),
            dir.path().display(),
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let context = AgentContext {
            traffic_boot_id: boot_id.clone(),
            instance_id: "test-instance".into(),
            process_boot_id: "test-process-boot".into(),
            system_info: system_info::SystemInfo::default(),
            cpu_sampler: Mutex::new(cpu::CpuSampler::new()),
            local: Arc::new(test_local(dir.path())),
            xray: Arc::new(XrayControl::new()),
            upgrade: Arc::new(UpgradeControl::new()),
            started: std::time::Instant::now(),
        };
        let probe_cache = probe::ProbeCache::default();
        let tc_manager = Arc::new(Mutex::new(tc::TcManager::new(
            None,
            dir.path().join("tc-originals.json"),
        )));
        let engines = test_engines(dir.path());

        async fn read_traffic<S>(ws: &mut S) -> TrafficReport
        where
            S: futures_util::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>>
                + Unpin,
        {
            loop {
                let frame = tokio::time::timeout(Duration::from_secs(5), ws.next())
                    .await
                    .expect("重连后必须补发 Traffic")
                    .expect("连接不能提前关闭")
                    .expect("帧必须合法");
                let Message::Text(text) = frame else { continue };
                if let Ok(AgentMessage::Traffic(report)) =
                    serde_json::from_str::<AgentMessage>(&text)
                {
                    return report;
                }
            }
        }

        // 第一次连接：收到 seq=1 后不确认、直接断线。
        let ((first_result, engines), first_report) = tokio::join!(
            run_once(&cfg, &context, &sampler, &probe_cache, &tc_manager, engines,),
            async {
                let (stream, _) = listener.accept().await.unwrap();
                let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
                let hello = tokio::time::timeout(Duration::from_secs(5), ws.next())
                    .await
                    .expect("agent 必须发送 Hello")
                    .expect("连接不能提前断开")
                    .expect("Hello 帧必须合法");
                assert!(matches!(hello, Message::Text(_)), "Hello 必须是文本帧");
                let ack = MasterMessage::Ack(ServerAck {
                    server_id: "srv-a".into(),
                    protocol_version: PROTOCOL_VERSION,
                    config_version: 0,
                    heartbeat_secs: 15,
                });
                ws.send(Message::Text(serde_json::to_string(&ack).unwrap()))
                    .await
                    .unwrap();
                let report = loop {
                    let frame = tokio::time::timeout(Duration::from_secs(5), ws.next())
                        .await
                        .expect("必须收到第一份 Traffic")
                        .expect("连接不能提前关闭")
                        .expect("帧必须合法");
                    let Message::Text(text) = frame else { continue };
                    if let Ok(AgentMessage::Traffic(report)) =
                        serde_json::from_str::<AgentMessage>(&text)
                    {
                        break report;
                    }
                };
                drop(ws);
                report
            }
        );
        // 连接被测试端主动关闭后 run_once 必然返回 Err；具体文案取决于
        // tokio-tungstenite 的平台/版本（Reset / 关闭 / 超时），这里不钉死。
        let _ = first_result;
        assert_eq!(first_report.seq, 1);
        assert_eq!(delta(&first_report), (500, 200));

        // 断线（连接循环已退出、退避中）计数器继续增长，独立采样循环必须把它
        // 冻结进队列，而不是等重连后才采样或永久漏掉。
        write_exec_script(&stats, &stats_body(2010, 910));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !sampler.lock().await.has_frozen() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "断线期间计数器增长必须被独立采样循环冻结入队"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            sampler.lock().await.pending_seq(),
            Some(1),
            "断线期间不能覆盖未确认的 pending"
        );

        // 第二次连接（重连）：先补发 seq=1，ack 后再发冻结快照产生的 seq=2。
        let ((second_result, _engines), (replayed, next)) = tokio::join!(
            run_once(&cfg, &context, &sampler, &probe_cache, &tc_manager, engines,),
            async {
                let (stream, _) = listener.accept().await.unwrap();
                let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
                let hello = tokio::time::timeout(Duration::from_secs(5), ws.next())
                    .await
                    .expect("agent 必须发送 Hello")
                    .expect("连接不能提前断开")
                    .expect("Hello 帧必须合法");
                assert!(matches!(hello, Message::Text(_)), "Hello 必须是文本帧");
                let ack = MasterMessage::Ack(ServerAck {
                    server_id: "srv-a".into(),
                    protocol_version: PROTOCOL_VERSION,
                    config_version: 0,
                    heartbeat_secs: 15,
                });
                ws.send(Message::Text(serde_json::to_string(&ack).unwrap()))
                    .await
                    .unwrap();

                let replayed = read_traffic(&mut ws).await;
                assert_eq!(replayed.seq, 1, "重连必须复用断线前的 seq");
                assert_eq!(delta(&replayed), (500, 200), "补发必须是同一份增量");
                let traffic_ack = MasterMessage::TrafficAck {
                    boot_id: replayed.boot_id.clone(),
                    seq: replayed.seq,
                };
                ws.send(Message::Text(serde_json::to_string(&traffic_ack).unwrap()))
                    .await
                    .unwrap();

                let next = read_traffic(&mut ws).await;
                assert_eq!(next.seq, 2, "确认后才为冻结快照分配新 seq");
                assert_eq!(
                    delta(&next),
                    (510, 210),
                    "冻结快照只报断线期间的新增，不重复已确认的 500/200"
                );
                let traffic_ack = MasterMessage::TrafficAck {
                    boot_id: next.boot_id.clone(),
                    seq: next.seq,
                };
                ws.send(Message::Text(serde_json::to_string(&traffic_ack).unwrap()))
                    .await
                    .unwrap();
                drop(ws);
                (replayed, next)
            }
        );
        // 第二次连接被测试端主动关闭后 run_once 的 Err 文本同样取决于平台
        // （Linux 上可能是 Broken pipe）；实际 seq/计数断言已证明重放正确。
        let _ = second_result;
        assert_eq!(
            (
                delta(&replayed).0 + delta(&next).0,
                delta(&replayed).1 + delta(&next).1
            ),
            (1010, 410),
            "累计上报必须正好等于最终计数 - 已确认基线，不重复计费"
        );
        sampler_task.abort();
    }

    /// Ping 探测回包固定 seq=0，不推进 / 重置正常心跳从 1 起的序列。
    #[test]
    fn heartbeat_probe_does_not_advance_or_reset_normal_sequence() {
        let mut seq = HeartbeatSeq::default();
        assert_eq!(seq.probe(), 0, "探测回包用 seq=0 标记");
        assert_eq!(seq.next(), 1, "正常心跳从 1 起");
        assert_eq!(seq.probe(), 0, "Ping 之后探测回包仍是 seq=0");
        assert_eq!(seq.next(), 2, "正常心跳序号不能倒退或重复");
        assert_eq!(seq.probe(), 0);
        assert_eq!(seq.next(), 3);
    }

    /// 心跳优先复用 1 秒帧：三个网卡字段必须与帧完全一致，不能再读一次文件。
    #[test]
    fn heartbeat_reuses_the_per_second_net_sample() {
        let hb = sample_heartbeat(
            HeartbeatSample {
                net_sample: Some(NetSample {
                    at: 1_763_000_042,
                    rx_bytes: 7_654_321,
                    tx_bytes: 1_234_567,
                }),
                ..sample(1, 2, None)
            },
            Vec::new(),
            &system_info::SystemInfo::default(),
            Vec::new(),
            caps(Path::new(realm::DEFAULT_BIN), None, false),
            "xray",
        );
        assert_eq!(hb.net_rx_bytes, Some(7_654_321));
        assert_eq!(hb.net_tx_bytes, Some(1_234_567));
        assert_eq!(hb.net_at, Some(1_763_000_042));
    }

    #[test]
    fn parses_df_output() {
        let sample = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/disk1s1 500000000 125000000 375000000 25% /\n";
        assert_eq!(
            parse_df(sample),
            Some((125_000_000 * 1024, 500_000_000 * 1024))
        );
        assert_eq!(parse_df(""), None);
        assert_eq!(parse_df("只 有 两 列"), None);
    }

    fn system_info_fixture() -> system_info::SystemInfo {
        system_info::SystemInfo {
            os_name: Some("Debian GNU/Linux".into()),
            os_version: Some("12".into()),
            virt: Some("kvm".into()),
        }
    }

    #[test]
    fn heartbeat_reports_cpu_arch_and_probe_latency() {
        let forwards = vec![ForwardStatus {
            id: "fwd".into(),
            listening: true,
            error: String::new(),
            target_ok: Some(true),
            target_error: None,
            targets: Vec::new(),
            traffic_in: None,
            traffic_out: None,
            probe_attempts: None,
            probe_failures: None,
        }];
        let system_info = system_info_fixture();
        let hb = sample_heartbeat(
            sample(1, 2, Some(23)),
            forwards.clone(),
            &system_info,
            vec![NetworkInterface {
                name: "eth0".into(),
                addresses: vec!["10.0.0.2".into()],
            }],
            caps(Path::new(realm::DEFAULT_BIN), None, false),
            "xray",
        );
        assert_eq!(hb.arch, std::env::consts::ARCH);
        assert!(!hb.arch.is_empty(), "主控靠心跳里的 arch 选升级产物");
        assert_eq!(hb.os_name.as_deref(), Some("Debian GNU/Linux"));
        assert_eq!(hb.os_version.as_deref(), Some("12"));
        assert_eq!(hb.virt.as_deref(), Some("kvm"));
        assert_eq!(hb.latency_ms, Some(23), "心跳应带上缓存的探测结果");
        assert_eq!(hb.interfaces.len(), 1, "心跳应带上网卡列表");
        assert_eq!(hb.interfaces[0].name, "eth0");
        assert_eq!(hb.interfaces[0].addresses, vec!["10.0.0.2"]);
        assert!(hb.interfaces_reported, "新 Agent 必须标记支持网卡上报");
        assert_eq!(hb.forwards, forwards, "心跳应带上每条转发的监听状态");
        assert_eq!(
            hb.forwards[0].target_ok,
            Some(true),
            "目标可达性必须随心跳上报"
        );
        assert_eq!(
            hb.cpu_percent, None,
            "测试默认没有 CPU 采样：未知不能写成 0"
        );
        assert_eq!(
            hb.conn_count, None,
            "测试默认没有连接数采样：未知不能写成 0"
        );
        assert_eq!(
            hb.process_count, None,
            "测试默认没有进程数采样：未知不能写成 0"
        );

        // CPU / 连接数 / 进程数原样透传到心跳，None / 有值必须能区分。
        let with_metrics = HeartbeatSample {
            cpu_percent: Some(37.5),
            conn_count: Some(0),
            process_count: Some(512),
            ..sample(2, 3, Some(23))
        };
        let hb = sample_heartbeat(
            with_metrics,
            Vec::new(),
            &system_info,
            Vec::new(),
            caps(Path::new(realm::DEFAULT_BIN), None, false),
            "xray",
        );
        assert_eq!(hb.cpu_percent, Some(37.5));
        assert_eq!(hb.conn_count, Some(0), "0 条连接是真实读数，不是未知");
        assert_eq!(hb.process_count, Some(512));

        let missing = sample_heartbeat(
            sample(1, 2, None),
            Vec::new(),
            &system_info::SystemInfo::default(),
            Vec::new(),
            caps(Path::new(realm::DEFAULT_BIN), None, false),
            "xray",
        );
        assert_eq!(missing.latency_ms, None, "探测失败必须上报 null");
        assert_eq!(missing.os_name, None, "读不到 os-release 时必须上报 null");
        assert_eq!(missing.virt, None, "裸机/读不到时必须上报 null");
        assert!(missing.forwards.is_empty());
    }

    /// `realm_available` 由配置里的 `realm_bin` 判定：存在且可执行才是 true。
    /// 每轮心跳都重新判定，所以运行中安装/删除 realm 也会在下一轮心跳反映出来。
    #[test]
    fn heartbeat_reports_realm_availability_from_bin_path() {
        let dir = TempDir::new();
        let bin = dir.path().join("realm");
        let system_info = system_info::SystemInfo::default();

        let absent = sample_heartbeat(
            sample(1, 0, None),
            Vec::new(),
            &system_info,
            Vec::new(),
            caps(&bin, None, false),
            "xray",
        );
        assert_eq!(
            absent.realm_available,
            Some(false),
            "bin 不存在时必须明确上报 false，而不是 null"
        );

        std::fs::write(&bin, b"#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let installed = sample_heartbeat(
            sample(2, 0, None),
            Vec::new(),
            &system_info,
            Vec::new(),
            caps(&bin, Some(true), true),
            "xray",
        );
        assert_eq!(installed.realm_available, Some(true));
        assert_eq!(
            installed.realm_transport,
            Some(true),
            "transport 能力必须原样上报，未知时是 null"
        );

        std::fs::remove_file(&bin).unwrap();
        let removed = sample_heartbeat(
            sample(3, 0, None),
            Vec::new(),
            &system_info,
            Vec::new(),
            caps(&bin, None, false),
            "xray",
        );
        assert_eq!(
            removed.realm_available,
            Some(false),
            "运行中删除 realm 后下一轮心跳必须变成 false"
        );
    }

    /// 轮询到 `realm_transport()` 给出期望的确定结论（`Unknown` 返回 `None` 时重试）。
    ///
    /// 并发负载下新脚本的首次 exec 可能要几百 ms 到数秒；固定 sleep 会变成
    /// 随机失败。每次探测内部有 5s 超时，这里给 15s 总预算、每 20ms 轮询。
    #[cfg(unix)]
    async fn wait_for_transport(
        engines: &mut ForwardEngines,
        expected: Option<bool>,
    ) -> Option<bool> {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let value = engines.realm_transport().await;
            if value == expected {
                return value;
            }
            assert!(
                Instant::now() < deadline,
                "realm 能力探测一直是 {value:?}（期望 {expected:?}），二进制可能一直不可执行"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// 心跳里的 `realm_transport` 来自 `realm --version` 能力探测，
    /// 按二进制缓存；换掉二进制后必须重测（不能沿用 true）。
    #[cfg(unix)]
    #[tokio::test]
    async fn heartbeat_reports_realm_transport_capability_from_binary() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new();
        let script = dir.path().join("realm");
        let write = |features: &str| {
            std::fs::write(
                &script,
                format!(
                    "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  echo \"2.9.6 {features}\"\n  exit 0\nfi\nsleep 30\n"
                ),
            )
            .unwrap();
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        write("[brutal][transport]");

        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"true\"\n\
             stats_query_command = \"true\"\n\
             realm_bin = \"{}\"\n\
             state_dir = \"{}\"\n",
            dir.path().join("config.json").display(),
            script.display(),
            dir.path().display(),
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let mut engines = ForwardEngines::new(&cfg);
        assert_eq!(
            wait_for_transport(&mut engines, Some(true)).await,
            Some(true),
            "带 [transport] 必须上报 true"
        );

        // 运行中换成 slim/旧版：文件大小变化使缓存失效，必须变成 false。
        write("[brutal][batched-udp]");
        assert_eq!(
            wait_for_transport(&mut engines, Some(false)).await,
            Some(false),
            "换二进制后不能继续沿用旧缓存"
        );

        // 心跳结构体携带该值（主控据此做能力门禁）。
        let hb = sample_heartbeat(
            sample(1, 0, None),
            Vec::new(),
            &system_info::SystemInfo::default(),
            Vec::new(),
            caps(&script, engines.realm_transport().await, false),
            "xray",
        );
        assert_eq!(hb.realm_transport, Some(false));
        assert_eq!(hb.realm_available, Some(true));

        // 探测失败（非零退出）→ 未知：心跳必须是 null，不能折叠成 false。
        std::fs::write(&script, "#!/bin/sh\nexit 1\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            engines.realm_transport().await,
            None,
            "探测失败必须上报 null（未知），不能谎报 false"
        );
    }

    #[test]
    fn only_newer_versions_are_applied() {
        assert!(should_apply(2, 1));
        assert!(!should_apply(1, 1), "同一版本重放不应重启 xray");
        assert!(!should_apply(0, 1), "旧版本不能被接受");
    }

    fn desired_with_xray(version: i64, xray: serde_json::Value) -> DesiredState {
        DesiredState {
            version,
            xray,
            files: Vec::new(),
            agent_upgrade: None,
            forwards: Vec::new(),
            nodes: Vec::new(),
        }
    }

    /// A4 决策：版本号相同但配置/受管文件变了（或磁盘漂移），也必须重新收敛。
    #[test]
    fn desired_needs_apply_compares_version_fingerprint_and_disk() {
        let dir = TempDir::new();
        let xray_path = dir.path().join("config.json");
        let cert = dir.path().join("cert.pem");
        let state = desired_with_xray(5, serde_json::json!({"inbounds": []}));
        let content = serde_json::to_vec_pretty(&state.xray).unwrap();
        std::fs::write(&xray_path, &content).unwrap();
        std::fs::write(&cert, "CERT-A").unwrap();
        let fingerprint = xray_fingerprint(&state).expect("xray 配置一定能算指纹");

        let local = test_local(dir.path());
        *local
            .applied
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(state::AppliedConfig {
            version: 5,
            config_sha256: state::sha256_hex(&content),
            fingerprint,
            files: vec![state::AppliedFile {
                path: cert.display().to_string(),
                sha256: state::sha256_hex(b"CERT-A"),
                mode: 0o644,
            }],
            server_id: "srv-a".into(),
            token_fingerprint: state::token_fingerprint("t"),
            restart_pending: false,
        });
        assert!(
            !desired_needs_apply(&state, &local, &xray_path),
            "版本相同、指纹一致且磁盘未漂移时不该重启"
        );

        // 同一版本、配置内容变化（手工改过 / 主控重发不同配置）。
        let mut changed = state.clone();
        changed.xray = serde_json::json!({"inbounds": [{"port": 443}]});
        assert!(
            desired_needs_apply(&changed, &local, &xray_path),
            "配置变化必须收敛"
        );

        // 同一版本、只换了受管文件（证书轮换）也要重启。
        let mut rotated = state.clone();
        rotated.files = vec![pierwave_proto::ManagedFile {
            path: cert.display().to_string(),
            content: "CERT-B".into(),
            mode: 0o600,
        }];
        assert!(
            desired_needs_apply(&rotated, &local, &xray_path),
            "受管文件变化必须收敛"
        );

        // 新版本无论如何都要走一轮收敛。
        let newer = desired_with_xray(6, state.xray.clone());
        assert!(
            desired_needs_apply(&newer, &local, &xray_path),
            "新版本必须收敛"
        );

        // 磁盘漂移：xray 配置被手工改过，即使版本/指纹相同也要重新应用。
        std::fs::write(&xray_path, "tampered").unwrap();
        assert!(
            desired_needs_apply(&state, &local, &xray_path),
            "线上配置被改过必须收敛"
        );
        std::fs::write(&xray_path, &content).unwrap();

        // 受管文件被删掉同样要重新应用（否则 xray 重启后会拿着不存在的证书）。
        std::fs::remove_file(&cert).unwrap();
        assert!(
            desired_needs_apply(&state, &local, &xray_path),
            "受管文件缺失必须收敛"
        );

        // 没有缓存（首次启动 / 缓存损坏）时必须收敛。
        let fresh = test_local(dir.path());
        assert!(desired_needs_apply(&state, &fresh, &xray_path));
    }

    /// 第 4 轮 P2：应用 v2 后投递 v1（配置内容不同、指纹不同）绝不能覆盖；
    /// `desired_needs_apply` 判 false、worker 回 stale 错误、缓存版本保持 2；
    /// 同版本不同指纹仍可应用；队列入队 / 出队都会丢弃旧版本。
    #[cfg(unix)]
    #[tokio::test]
    async fn stale_desired_version_is_rejected_and_newer_state_is_kept() {
        let dir = TempDir::new();
        let cfg = mode_cfg(dir.path());
        let xray_path = Path::new(&cfg.xray_config_path).to_path_buf();
        let local = Arc::new(LocalState::load(&cfg));
        let mut engines = test_engines(dir.path());

        let v2_a = desired_with_xray(2, serde_json::json!({"inbounds": [], "marker": "A"}));
        let outcome = apply_state(&v2_a, &cfg, &mut engines, &local, false).await;
        assert!(outcome.result.ok, "v2 必须成功：{:?}", outcome.result.error);
        assert_eq!(local.applied_version(), 2);
        assert!(read(&xray_path).contains("\"A\""));

        // 旧版本 v1 带着完全不同的配置来：不能因为指纹不同绕过版本单调性。
        let v1 = desired_with_xray(1, serde_json::json!({"inbounds": [], "marker": "B"}));
        assert!(
            !desired_needs_apply(&v1, &local, &xray_path),
            "stale 版本必须判不需要应用（指纹不同也不行）"
        );

        let ctx = ForwardWorkerContext {
            cfg: cfg.clone(),
            local: local.clone(),
            xray: Arc::new(XrayControl::new()),
            upgrade: Arc::new(UpgradeControl::new()),
            tc_manager: Arc::new(Mutex::new(tc::TcManager::new(
                None,
                dir.path().join("tc-originals.json"),
            ))),
            caps: Arc::new(Mutex::new(ForwardCaps {
                realm_transport: None,
                nftables_available: false,
            })),
        };
        let (events_tx, mut events_rx) = tokio::sync::mpsc::unbounded_channel();
        run_desired_job(&mut engines, &ctx, v1.clone(), &events_tx).await;
        let event = events_rx.recv().await.expect("必须回传 ApplyResult");
        let result = match event {
            ForwardWorkerEvent::Applied(result) => result,
            ForwardWorkerEvent::EarlyResult { .. } => panic!("stale 不应产生早期结果"),
        };
        assert_eq!(result.version, 1);
        assert!(!result.ok, "stale 版本必须回失败结果");
        assert!(
            result
                .error
                .as_deref()
                .is_some_and(|error| error.contains("[agent.apply.stale]")),
            "必须带稳定 stale 标记：{:?}",
            result.error
        );
        assert_eq!(local.applied_version(), 2, "已应用版本必须保持 2");
        assert!(read(&xray_path).contains("\"A\""), "线上配置不能被 v1 覆盖");
        assert!(
            !read(&xray_path).contains("\"B\""),
            "stale 配置内容不能落盘"
        );
        assert_eq!(
            local.desired_snapshot().map(|cached| cached.version),
            Some(2),
            "本地规则缓存不能被旧版本覆盖"
        );

        // 同版本但指纹不同（主控用同版本重发不同内容）：仍必须允许应用。
        let v2_b = desired_with_xray(2, serde_json::json!({"inbounds": [], "marker": "C"}));
        assert!(
            desired_needs_apply(&v2_b, &local, &xray_path),
            "同版本不同指纹仍可应用"
        );
        // stale 版本即使内容不同也不能触发应用。
        let v1_b = desired_with_xray(1, serde_json::json!({"inbounds": [], "marker": "D"}));
        assert!(!desired_needs_apply(&v1_b, &local, &xray_path));

        // 队列：入队时直接丢弃低于已应用版本的条目；出队时把因 in-flight
        // 完成而变旧的待执行条目移入 stale，两者都保留「每版本有结果」。
        let mut queue = DesiredApplyQueue::with_applied_version(4, 2);
        queue.enqueue(v1.clone());
        queue.enqueue(v2_b.clone());
        assert_eq!(queue.pop_stale(), Some(1));
        let next = queue.take_next().expect("同版本 v2 必须保留");
        assert_eq!(next.version, 2);

        let mut queue = DesiredApplyQueue::new(4);
        queue.enqueue(v2_a.clone());
        let first = queue.take_next().expect("v2 可取出");
        assert_eq!(first.version, 2);
        queue.mark_in_flight(2);
        queue.enqueue(v1.clone());
        queue.finish_in_flight(2);
        assert_eq!(
            queue.pop_stale(),
            Some(1),
            "in-flight v2 完成后，排队的 v1 必须被移入 stale"
        );
        assert!(queue.take_next().is_none(), "stale 版本不得再被执行");
        assert!(events_rx.try_recv().is_err());
    }

    /// A6：主控不可达时，启动阶段先用本地缓存把转发监听拉起来。
    #[tokio::test]
    async fn cached_local_rules_are_restored_before_connecting_to_master() {
        let dir = TempDir::new();
        let cfg = cfg_with_state_dir(dir.path());
        let forward = test_forward("cached-native");
        state::save_desired(
            dir.path(),
            &state::DesiredLocalState {
                version: 9,
                forwards: vec![forward],
                nodes: Vec::new(),
                server_id: "srv-a".into(),
                token_fingerprint: state::token_fingerprint("t"),
            },
        )
        .unwrap();

        // 模拟进程重启：只从磁盘恢复缓存，主控连接还没有建立。
        let local = LocalState::load(&cfg);
        assert_eq!(
            local.desired_snapshot().map(|cached| cached.forwards.len()),
            Some(1),
            "本地规则缓存必须能读回"
        );
        let mut engines = test_engines(dir.path());
        let tc_manager = Arc::new(Mutex::new(tc::TcManager::new(
            None,
            dir.path().join("tc-originals.json"),
        )));
        restore_cached_local_rules(&local, &mut engines, &tc_manager).await;

        let statuses = engines.status_snapshot();
        assert_eq!(statuses.len(), 1, "缓存里的转发规则必须恢复：{statuses:?}");
        assert_eq!(statuses[0].id, "cached-native");
        assert!(statuses[0].listening, "离线启动时也必须先绑上端口");
        assert!(statuses[0].error.is_empty());
    }

    /// 没有缓存时启动阶段什么都不做（不能凭空建监听）。
    #[tokio::test]
    async fn restore_without_cache_is_a_noop() {
        let dir = TempDir::new();
        let cfg = cfg_with_state_dir(dir.path());
        let local = LocalState::load(&cfg);
        let mut engines = test_engines(dir.path());
        let tc_manager = Arc::new(Mutex::new(tc::TcManager::new(
            None,
            dir.path().join("tc-originals.json"),
        )));
        restore_cached_local_rules(&local, &mut engines, &tc_manager).await;
        assert!(engines.status_snapshot().is_empty());
    }

    /// P2 回归：主控 Close(AWAY) 常发生在「同 token 的另一个连接顶替」，
    /// 退避必须显著大于 1s，否则两个实例会互相顶替成热循环。
    #[test]
    fn close_frames_impose_a_minimum_reconnect_delay() {
        assert_eq!(CLEAN_CLOSE_BACKOFF_SECS, 1, "干净关闭也要至少退避 1s");

        let away = master_closed_error(Some(1001), String::new());
        assert_eq!(reconnect_delay(&away, 1), 5, "AWAY 至少退避 5s");

        let normal = master_closed_error(Some(1000), String::new());
        assert_eq!(reconnect_delay(&normal, 1), 1, "普通 Close 至少退避 1s");

        let no_code = master_closed_error(None, String::new());
        assert_eq!(reconnect_delay(&no_code, 1), 1);

        // 非 Close 的连接错误保持原有指数退避，不额外加下限。
        let other = anyhow::anyhow!("connect failed");
        assert_eq!(reconnect_delay(&other, 8), 8);
        assert_eq!(reconnect_delay(&other, 1), 1);
    }

    /// 同 token 两实例互踢：连续「被顶替」按 5s→10s→…→300s 退避；
    /// 其它 AWAY 原因（如补发失败）与普通关闭不能误判成重复部署。
    #[test]
    fn repeated_connection_replacement_backs_off_exponentially_and_resets() {
        let replaced = master_closed_error(
            Some(AWAY_CLOSE_CODE),
            "agent connection replaced".to_string(),
        );
        assert!(connection_replaced(&replaced));
        assert!(!connection_replaced(&master_closed_error(
            Some(AWAY_CLOSE_CODE),
            "desired state resend failed".to_string()
        )));
        assert!(!connection_replaced(&master_closed_error(
            Some(1000),
            "agent connection replaced".to_string()
        )));
        assert!(!connection_replaced(&anyhow::anyhow!("connection refused")));

        let mut backoff = ReplacementBackoff::default();
        let delays: Vec<u64> = (0..8).map(|_| backoff.next_delay_secs()).collect();
        assert_eq!(delays, vec![5, 10, 20, 40, 80, 160, 300, 300]);
        assert!(backoff.is_repeated());

        // 一次健康/非顶替的重连后重新计数；稳定后再被顶替仍从 5s 开始。
        backoff.reset();
        assert_eq!(backoff.next_delay_secs(), 5);
        assert!(!backoff.is_repeated());
        assert_eq!(backoff.next_delay_secs(), 10);
        assert!(backoff.is_repeated());
    }

    /// 第 4 轮 P2：连续错误退避到 60s 后，只有「收到 Ack 且会话持续 ≥30s」
    /// 的稳定连接断线才重置回 1s；短连接 / 未 Ack / 热循环都不重置。
    #[test]
    fn reconnect_backoff_resets_only_after_a_stable_acked_session() {
        let mut backoff = ReconnectBackoff::default();
        let mut delays = Vec::new();
        for _ in 0..6 {
            delays.push(backoff.delay_for(false));
            backoff.advance();
        }
        assert_eq!(delays, vec![1, 2, 4, 8, 16, 32]);

        // 稳定连接（Ack + 会话 ≥30s）后断线：下一档重置为 1s。
        let stable = connection_is_stable(Duration::from_secs(STABLE_CONNECTION_SECS), true);
        assert!(stable);
        assert_eq!(backoff.delay_for(stable), 1);
        backoff.advance();

        // 紧接着的短连接（即使收到 Ack，但没持续满 30s）：不重置，继续 2s。
        let short_acked =
            connection_is_stable(Duration::from_secs(STABLE_CONNECTION_SECS - 1), true);
        assert!(!short_acked);
        assert_eq!(backoff.delay_for(short_acked), 2);
        backoff.advance();

        // 长时间在线但从未收到 Ack：同样不算稳定。
        let long_no_ack = connection_is_stable(Duration::from_secs(600), false);
        assert!(!long_no_ack);
        assert_eq!(backoff.delay_for(long_no_ack), 4);
        backoff.advance();
        assert_eq!(backoff.delay_for(false), 8);

        // 连续失败封顶 60s，之后稳定连接仍能重置回 1s。
        for _ in 0..10 {
            backoff.advance();
        }
        assert_eq!(backoff.delay_for(false), 60);
        assert_eq!(
            backoff.delay_for(connection_is_stable(Duration::from_secs(60), true)),
            1
        );
    }

    fn pem_der(pem: &str) -> Vec<u8> {
        use base64::Engine as _;
        let body: String = pem
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        base64::engine::general_purpose::STANDARD
            .decode(body)
            .expect("测试夹具必须是合法 PEM")
    }

    /// wss:// 必须真的做 TLS 握手并完成 WebSocket upgrade；不依赖外网。
    /// 用仓库里的 tunnel 测试 CA 链自签一张 SAN 含 127.0.0.1 的叶子证书，
    /// 客户端用自定义 Connector 信任该 CA（生产客户端用内置 Mozilla 根）。
    #[tokio::test]
    async fn wss_connects_to_local_tls_server() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use tokio::net::TcpListener;

        const CA: &str = include_str!("../tests/fixtures/tunnel-ca.pem");
        const CERT: &str = include_str!("../tests/fixtures/tunnel-server.pem");
        const KEY: &str = include_str!("../tests/fixtures/tunnel-server-key.pem");

        let server_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(pem_der(CERT))],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pem_der(KEY))),
            )
            .expect("测试证书与私钥必须匹配");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = tokio_rustls::TlsAcceptor::from(Arc::new(server_config))
                .accept(tcp)
                .await
                .expect("TLS 握手应成功");
            let mut ws = tokio_tungstenite::accept_async(tls)
                .await
                .expect("TLS 上应完成 WebSocket upgrade");
            ws.send(Message::Text("hello-over-wss".into()))
                .await
                .unwrap();
        });

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(pem_der(CA)))
            .expect("测试 CA 必须可加入信任根");
        let client = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let url = format!("wss://127.0.0.1:{}/api/agent/ws", addr.port());
        let (mut ws, _) = tokio::time::timeout(
            Duration::from_secs(5),
            tokio_tungstenite::connect_async_tls_with_config(
                url,
                None,
                false,
                Some(tokio_tungstenite::Connector::Rustls(Arc::new(client))),
            ),
        )
        .await
        .expect("wss 连接不能卡住")
        .expect("wss:// 必须完成 TLS 握手与 WebSocket upgrade");

        let frame = ws.next().await.unwrap().unwrap();
        let Message::Text(text) = frame else {
            panic!("expected text frame, got {frame:?}");
        };
        assert_eq!(text.as_str(), "hello-over-wss");
        task.await.unwrap();
    }

    /// 生产 `connect_async` 走 wss:// 时真的发 TLS ClientHello（0x16），
    /// 而不是只建 TCP 或发明文 HTTP；自签证书不被 Mozilla 根信任，握手应失败。
    #[tokio::test]
    async fn production_wss_client_sends_a_tls_client_hello() {
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut first = [0u8; 1];
            tcp.read_exact(&mut first).await.unwrap();
            first[0]
        });

        let url = format!("wss://127.0.0.1:{}/api/agent/ws", addr.port());
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            tokio_tungstenite::connect_async(url),
        )
        .await
        .expect("connect_async 不能卡住");
        assert!(
            result.is_err(),
            "本地自签证书不在 Mozilla 根里，wss 握手必须失败"
        );
        let first_byte = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("服务端等待 ClientHello 不能卡住")
            .unwrap();
        assert_eq!(
            first_byte, 0x16,
            "wss:// 必须发送 TLS handshake record（0x16），不能退化成明文"
        );
    }

    /// ws:// 明文（回环）仍然可用：开启 TLS feature 不影响本地开发连接。
    #[tokio::test]
    async fn ws_connects_to_local_plaintext_server() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            ws.send(Message::Text("hello-over-ws".into()))
                .await
                .unwrap();
        });
        let url = format!("ws://127.0.0.1:{}/api/agent/ws", addr.port());
        let (mut ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
        let frame = ws.next().await.unwrap().unwrap();
        assert_eq!(frame.into_text().unwrap().as_str(), "hello-over-ws");
        task.await.unwrap();
    }

    /// 第 4 轮 P1：建连阶段（对端 accept 后不完成 HTTP upgrade）必须有超时，
    /// 不能永远卡在 `connect_async`。用可配的 120ms 预算验证快速返回错误。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn websocket_connect_times_out_when_handshake_stalls() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            // 接受 TCP 后既不读也不写：握手永远无法完成。
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let dir = TempDir::new();
        let toml = format!(
            "master_url = \"http://{addr}\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             state_dir = \"{}\"\n\
             ws_connect_timeout_ms = 120\n\
             xray_watchdog_enabled = false\n",
            dir.path().join("config.json").display(),
            dir.path().display()
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let context = test_context(dir.path(), "test-instance", "test-boot", "test-traffic");
        let sampler = Arc::new(tokio::sync::Mutex::new(TrafficSampler::new()));
        let probe_cache = probe::ProbeCache::default();
        let tc_manager = Arc::new(Mutex::new(tc::TcManager::new(
            None,
            dir.path().join("tc-originals.json"),
        )));
        let engines = test_engines(dir.path());

        let started = Instant::now();
        let (outcome, _engines) = tokio::time::timeout(
            Duration::from_secs(2),
            run_once(&cfg, &context, &sampler, &probe_cache, &tc_manager, engines),
        )
        .await
        .expect("建连超时后 run_once 必须返回，不能永远等下去");
        let error = outcome.expect_err("半开握手必须返回错误，交给外层重连退避");
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(1),
            "120ms 建连超时不能被拖成数秒，实际 {elapsed:?}"
        );
        let message = format!("{error:#}");
        assert!(
            message.contains("连接主控超时") || message.contains("timed out connecting to master"),
            "错误必须说明是建连超时：{message}"
        );
        server.abort();
    }

    /// 第 4 轮 P1：`ws.send` / `ws.flush` 统一 helper 在有界时间内失败。
    ///
    /// 用一个永不就绪的 Sink 直接验证 helper；随后用真实本地 WS 服务端
    /// 「握手后停止读」+ 大帧验证写路径确实会超时而不是永久挂住。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ws_send_and_flush_helpers_time_out_on_a_stalled_peer() {
        use futures_util::Sink;
        use std::pin::Pin;
        use std::task::{Context, Poll};
        use tokio::net::TcpListener;

        struct StalledSink;
        impl Sink<Message> for StalledSink {
            type Error = std::io::Error;
            fn poll_ready(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                Poll::Pending
            }
            fn start_send(self: Pin<&mut Self>, _item: Message) -> Result<(), Self::Error> {
                Ok(())
            }
            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                Poll::Pending
            }
            fn poll_close(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                Poll::Pending
            }
        }

        let mut sink = StalledSink;
        let started = Instant::now();
        let error = ws_send_bounded(
            &mut sink,
            Message::Text("x".into()),
            Duration::from_millis(60),
            "stalled",
        )
        .await
        .expect_err("poll_ready 永不就绪的 Sink 必须超时");
        assert!(format!("{error:#}").contains("超时"), "{error:#}");
        assert!(started.elapsed() < Duration::from_secs(1));

        let mut sink = StalledSink;
        let started = Instant::now();
        let error = ws_flush_bounded(&mut sink, Duration::from_millis(60), "stalled")
            .await
            .expect_err("poll_flush 永不就绪的 Sink 必须超时");
        assert!(format!("{error:#}").contains("超时"), "{error:#}");
        assert!(started.elapsed() < Duration::from_secs(1));

        // 真实 WS：服务端握手后停止读，Agent 发送大帧会写满内核缓冲并阻塞。
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let _ = ws.next().await;
            // 不再轮询 socket（不读任何后续帧），但保持连接打开。
            tokio::time::sleep(Duration::from_secs(4)).await;
        });
        let url = format!("ws://127.0.0.1:{}/api/agent/ws", addr.port());
        let (mut ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
        // 小帧先确认连接可用。
        ws_send_bounded(
            &mut ws,
            Message::Text("hello".into()),
            Duration::from_millis(500),
            "hello",
        )
        .await
        .unwrap();
        let huge = "x".repeat(16 * 1024 * 1024);
        let started = Instant::now();
        let error = ws_send_bounded(
            &mut ws,
            Message::Text(huge),
            Duration::from_millis(120),
            "huge",
        )
        .await
        .expect_err("对端不读时发送大帧必须在超时窗口内失败");
        assert!(format!("{error:#}").contains("超时"), "{error:#}");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "写超时不能拖太久，实际 {:?}",
            started.elapsed()
        );
        server.abort();
    }

    /// 第 4 轮 P1：单 worker 的 tokio runtime 下，apply 里的阻塞命令（这里让
    /// restart 脚本 sleep 1.5s）不能冻结 WS 主循环：apply 期间 Ping 回包必须在
    /// 200ms 内到达，每秒 NetSample 也要继续发出，最终 ApplyResult 成功。
    ///
    /// 服务端跑在独立 OS 线程 / runtime 上，这样即使 Agent runtime 被阻塞，
    /// 服务端仍能按真实时间观察 marker 并计时，不会出现「两边一起卡住」的假通过。
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn blocking_apply_does_not_starve_websocket_on_a_single_worker_runtime() {
        use pierwave_proto::ServerAck;

        let dir = TempDir::new();
        let marker = dir.path().join("restart-started");
        let restart = dir.path().join("slow-restart.sh");
        write_exec_script(
            &restart,
            &format!(
                "#!/bin/sh\n\
                 echo started > \"{}\"\n\
                 sleep 1.5\n\
                 exit 0\n",
                marker.display()
            ),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let marker_for_server = marker.clone();
        let server = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let (stream, _) = listener.accept().await.unwrap();
                let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
                let hello = ws.next().await.unwrap().unwrap();
                assert!(matches!(hello, Message::Text(_)), "首帧必须是 Hello");
                let ack = MasterMessage::Ack(ServerAck {
                    server_id: "srv-a".into(),
                    protocol_version: PROTOCOL_VERSION,
                    config_version: 0,
                    heartbeat_secs: 15,
                });
                ws.send(Message::Text(serde_json::to_string(&ack).unwrap()))
                    .await
                    .unwrap();
                let desired = desired_with_xray(1, serde_json::json!({"inbounds": []}));
                ws.send(Message::Text(
                    serde_json::to_string(&MasterMessage::Desired(desired)).unwrap(),
                ))
                .await
                .unwrap();
                // 等外部脚本落 marker：脚本在 blocking 线程里跑，marker 一出现
                // 就说明 apply 已经开始。
                let deadline = std::time::Instant::now() + Duration::from_secs(4);
                while !marker_for_server.exists() {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "restart 脚本从未启动，apply 没走到重启阶段"
                    );
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                let ping_sent = std::time::Instant::now();
                ws.send(Message::Text(
                    serde_json::to_string(&MasterMessage::Ping).unwrap(),
                ))
                .await
                .unwrap();
                let mut ping_latency = None;
                let mut net_samples_before_apply = 0u32;
                let mut apply_result = None;
                let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
                while apply_result.is_none() {
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    assert!(!remaining.is_zero(), "等待 ApplyResult 超时");
                    let frame = match tokio::time::timeout(remaining, ws.next()).await {
                        Ok(Some(Ok(frame))) => frame,
                        _ => break,
                    };
                    match frame {
                        Message::Ping(payload) => {
                            let _ = ws.send(Message::Pong(payload)).await;
                        }
                        Message::Text(text) => {
                            if let Ok(message) = serde_json::from_str::<AgentMessage>(&text) {
                                match message {
                                    AgentMessage::Heartbeat(hb) if hb.seq == 0 => {
                                        ping_latency = Some(ping_sent.elapsed());
                                    }
                                    AgentMessage::NetSample(_) => {
                                        net_samples_before_apply += 1;
                                    }
                                    AgentMessage::ApplyResult(result) => {
                                        apply_result = Some(result);
                                    }
                                    _ => {}
                                }
                            }
                        }
                        _ => {}
                    }
                }
                (ping_latency, net_samples_before_apply, apply_result)
            })
        });

        let toml = format!(
            "master_url = \"http://{addr}\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             state_dir = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"{}\"\n\
             stats_query_command = \"true\"\n\
             health_check_attempts = 1\n\
             health_check_startup_grace_ms = 0\n\
             health_check_timeout_ms = 500\n\
             xray_watchdog_enabled = false\n\
             xray_watchdog_interval_ms = 0\n\
             ws_idle_timeout_ms = 3000\n\
             ws_ping_interval_ms = 300\n",
            dir.path().join("config.json").display(),
            dir.path().display(),
            restart.display()
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let context = test_context(dir.path(), "test-instance", "test-boot", "test-traffic");
        let sampler = Arc::new(tokio::sync::Mutex::new(TrafficSampler::new()));
        let probe_cache = probe::ProbeCache::default();
        let tc_manager = Arc::new(Mutex::new(tc::TcManager::new(
            None,
            dir.path().join("tc-originals.json"),
        )));
        let engines = test_engines(dir.path());

        let (_outcome, _engines) = tokio::time::timeout(
            Duration::from_secs(15),
            run_once(&cfg, &context, &sampler, &probe_cache, &tc_manager, engines),
        )
        .await
        .expect("run_once 不能卡住");
        let (ping_latency, net_samples, apply_result) = server.join().unwrap();
        let ping_latency = ping_latency.expect("apply 期间必须收到 Ping 回包");
        assert!(
            ping_latency < Duration::from_millis(200),
            "单 worker runtime 下 Ping 回包被阻塞命令拖慢：{ping_latency:?}"
        );
        let result = apply_result.expect("必须收到 ApplyResult");
        assert!(result.ok, "apply 必须成功：{:?}", result.error);
        // macOS 没有 /proc/net/dev，不会发送 NetSample（按设计不发 0）；Linux 上
        // 必须看到 apply 阻塞期间仍继续发出的每秒帧（首帧 + 1s 后的一帧）。
        #[cfg(target_os = "linux")]
        assert!(
            net_samples >= 2,
            "apply 阻塞期间每秒 NetSample 必须继续发出（至少 2 帧），实际 {net_samples}"
        );
        #[cfg(not(target_os = "linux"))]
        let _ = net_samples;
    }

    /// 第 4 项：主控明确撤销（私有 Close code / invalid token）必须停止重连，
    /// 普通网络错误、主控临时故障（temporary auth error / ERROR Close）继续重试。
    #[test]
    fn revocation_decisions_stop_but_transient_and_network_errors_retry() {
        for code in [SERVER_DELETED_CLOSE_CODE, TOKEN_RESET_CLOSE_CODE] {
            let error = auth_rejected_error("revoked");
            assert!(matches!(
                reconnect_decision(&error, 1),
                ReconnectDecision::Stop
            ));
            assert!(
                close_revocation(Some(code), "agent connection closed").is_some(),
                "私有 code {code} 必须被识别为撤销"
            );
        }
        assert_eq!(
            close_revocation(Some(SERVER_DELETED_CLOSE_CODE), "anything"),
            Some("server deleted")
        );
        assert_eq!(
            close_revocation(Some(TOKEN_RESET_CLOSE_CODE), "anything"),
            Some("token reset")
        );
        // reason 兜底：即使主控换了 code，可读原因仍能区分。
        assert_eq!(
            close_revocation(None, "server deleted"),
            Some("server deleted")
        );
        assert_eq!(close_revocation(None, "token reset"), Some("token reset"));
        assert_eq!(
            close_revocation(None, "invalid token"),
            Some("invalid token")
        );
        // 顶替（AWAY 1001）不是撤销：两个同 token 实例不能互相把对方停服。
        assert_eq!(
            close_revocation(Some(AWAY_CLOSE_CODE), "agent connection replaced"),
            None
        );
        assert_eq!(
            master_auth_rejection("invalid token"),
            Some("invalid token")
        );
        assert_eq!(
            master_auth_rejection("too many auth failures"),
            Some("too many auth failures")
        );
        // 主控查库临时失败 → 必须继续重试，不能误判成删除。
        assert_eq!(master_auth_rejection("temporary auth error"), None);
        assert!(matches!(
            reconnect_decision(
                &anyhow::anyhow!("master rejected agent: temporary auth error"),
                1
            ),
            ReconnectDecision::Retry { .. }
        ));
        let master_closed = master_closed_error(Some(1011), "temporary auth error".into());
        assert_eq!(master_auth_rejection("temporary auth error"), None);
        assert!(matches!(
            reconnect_decision(&master_closed, 1),
            ReconnectDecision::Retry { .. }
        ));
        let network = anyhow::anyhow!("connection refused");
        assert_eq!(
            reconnect_decision(&network, 8),
            ReconnectDecision::Retry { delay: 8 },
            "网络错误必须继续指数退避重试"
        );
    }

    /// 真实 WebSocket：主控回 `Error{"invalid token"}` 时 `run_once` 返回
    /// `AuthRejected`，外层循环据此进入安全态而不是继续重连。
    #[tokio::test]
    async fn invalid_token_from_master_stops_the_reconnect_loop() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let _ = ws.next().await;
            let message = MasterMessage::Error {
                message: "invalid token".into(),
            };
            ws.send(Message::Text(serde_json::to_string(&message).unwrap()))
                .await
                .unwrap();
            // 等客户端读到 Error 后主动关闭，避免服务端先关导致 Agent 写入/读取
            // 竞态成 Broken pipe（这不是鉴权拒绝）。
            let _ = tokio::time::timeout(Duration::from_secs(2), async {
                while ws.next().await.is_some() {}
            })
            .await;
            let _ = ws.close(None).await;
        });

        let dir = TempDir::new();
        let toml = format!(
            "master_url = \"http://{addr}\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             state_dir = \"{}\"\n",
            dir.path().join("config.json").display(),
            dir.path().display()
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let context = AgentContext {
            traffic_boot_id: "test-boot".into(),
            instance_id: "test-instance".into(),
            process_boot_id: "test-process-boot".into(),
            system_info: system_info::SystemInfo::default(),
            cpu_sampler: Mutex::new(cpu::CpuSampler::new()),
            local: Arc::new(test_local(dir.path())),
            xray: Arc::new(XrayControl::new()),
            upgrade: Arc::new(UpgradeControl::new()),
            started: std::time::Instant::now(),
        };
        let sampler = Arc::new(tokio::sync::Mutex::new(TrafficSampler::new()));
        let probe_cache = probe::ProbeCache::default();
        let tc_manager = Arc::new(Mutex::new(tc::TcManager::new(
            None,
            dir.path().join("tc-originals.json"),
        )));
        let engines = test_engines(dir.path());

        let (outcome, _engines) = tokio::time::timeout(
            Duration::from_secs(5),
            run_once(&cfg, &context, &sampler, &probe_cache, &tc_manager, engines),
        )
        .await
        .expect("run_once 不能卡住");
        let error = outcome.expect_err("invalid token 必须返回错误");
        assert!(
            error.downcast_ref::<AuthRejected>().is_some(),
            "必须是永久鉴权拒绝：{error:#}"
        );
        assert!(matches!(
            reconnect_decision(&error, 1),
            ReconnectDecision::Stop
        ));
        server.await.unwrap();
    }

    /// 静默连接（不响应任何 Ping、Pong）读空闲超时必须让 run_once 返回错误，
    /// 让外层走重连退避；间隔可由配置缩短以便测试。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn websocket_silent_connection_hits_read_idle_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            // 读掉 Hello 后彻底静默：不轮询 socket，也就不会自动回 Pong。
            let hello = ws.next().await.unwrap().unwrap();
            assert!(matches!(hello, Message::Text(_)), "首帧必须是 Hello");
            tokio::time::sleep(Duration::from_secs(3)).await;
            let _ = ws.close(None).await;
        });

        let dir = TempDir::new();
        let toml = format!(
            "master_url = \"http://{addr}\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             state_dir = \"{}\"\n\
             ws_ping_interval_ms = 20\n\
             ws_idle_timeout_ms = 80\n",
            dir.path().join("config.json").display(),
            dir.path().display()
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let context = test_context(dir.path(), "test-instance", "test-boot", "test-traffic");
        let sampler = Arc::new(tokio::sync::Mutex::new(TrafficSampler::new()));
        let probe_cache = probe::ProbeCache::default();
        let tc_manager = Arc::new(Mutex::new(tc::TcManager::new(
            None,
            dir.path().join("tc-originals.json"),
        )));
        let engines = test_engines(dir.path());

        let started = Instant::now();
        let (outcome, _engines) = tokio::time::timeout(
            Duration::from_secs(2),
            run_once(&cfg, &context, &sampler, &probe_cache, &tc_manager, engines),
        )
        .await
        .expect("静默连接必须在读空闲超时后返回，不能永远等下去");
        let error = outcome.expect_err("静默连接必须判死并返回错误供外层重连");
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(1),
            "配置的 80ms 读超时不能拖太久，实际 {elapsed:?}"
        );
        assert!(
            elapsed >= Duration::from_millis(50),
            "读超时不能连接后立刻误判，实际 {elapsed:?}"
        );
        let message = format!("{error:#}");
        assert!(
            message.contains("没有收到任何帧") || message.contains("no WebSocket frame"),
            "错误必须说明是读空闲超时：{message}"
        );
        assert!(
            !message.contains("发送 WebSocket Ping 超时"),
            "静默连接应先在读空闲超时判定，而不是等写 Ping 卡住：{message}"
        );
        server.abort();
    }

    /// 正常 Pong 必须算链路活跃：服务端只回 Pong、不发任何业务消息，连接
    /// 也要活过多个读空闲周期（不能误重连）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn websocket_pong_frames_keep_the_connection_alive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let _ = ws.next().await;
            let deadline = tokio::time::Instant::now() + Duration::from_millis(450);
            let mut pings = 0u32;
            loop {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    break;
                }
                match tokio::time::timeout(remaining, ws.next()).await {
                    Ok(Some(Ok(Message::Ping(payload)))) => {
                        pings += 1;
                        ws.send(Message::Pong(payload)).await.unwrap();
                    }
                    Ok(Some(Ok(Message::Close(_)))) | Ok(None) => break,
                    Ok(Some(Ok(_))) => {}
                    Ok(Some(Err(_))) => break,
                    Err(_) => break,
                }
            }
            let _ = ws.close(None).await;
            pings
        });

        let dir = TempDir::new();
        let toml = format!(
            "master_url = \"http://{addr}\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             state_dir = \"{}\"\n\
             ws_ping_interval_ms = 20\n\
             ws_idle_timeout_ms = 80\n",
            dir.path().join("config.json").display(),
            dir.path().display()
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let context = test_context(dir.path(), "test-instance", "test-boot", "test-traffic");
        let sampler = Arc::new(tokio::sync::Mutex::new(TrafficSampler::new()));
        let probe_cache = probe::ProbeCache::default();
        let tc_manager = Arc::new(Mutex::new(tc::TcManager::new(
            None,
            dir.path().join("tc-originals.json"),
        )));
        let engines = test_engines(dir.path());

        let started = Instant::now();
        let (result, _engines) = tokio::time::timeout(
            Duration::from_secs(3),
            run_once(&cfg, &context, &sampler, &probe_cache, &tc_manager, engines),
        )
        .await
        .expect("收到 Pong 的连接应在服务端 Close 后正常返回");
        let elapsed = started.elapsed();
        let pings = server.await.unwrap();
        assert!(
            pings >= 3,
            "Ping 间隔 20ms、450ms 内应发出多次 Ping：{pings}"
        );
        assert!(
            elapsed >= Duration::from_millis(350),
            "Pong 应保持连接活着，不能 80ms 就判读超时：{elapsed:?}"
        );
        if let Err(error) = result {
            assert!(
                !format!("{error:#}").contains("没有收到任何帧"),
                "Pong 正常时应是服务端 Close，不是读空闲超时：{error:#}"
            );
        }
    }

    /// 没有 Pong、但主控正常发来一条无 id 的文本消息（MasterMessage::Ping，
    /// 序列化后没有标识字段）也证明链路活着，不能误判读空闲。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn websocket_master_text_message_without_id_keeps_the_connection_alive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let _ = ws.next().await;
            // 一直不轮询 socket（因此绝不自动回 Pong），只周期发无 id 的
            // MasterMessage::Ping 文本消息。
            let message = serde_json::to_string(&MasterMessage::Ping).unwrap();
            for _ in 0..10 {
                tokio::time::sleep(Duration::from_millis(35)).await;
                ws.send(Message::Text(message.clone())).await.unwrap();
            }
            let _ = ws.close(None).await;
        });

        let dir = TempDir::new();
        let toml = format!(
            "master_url = \"http://{addr}\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             state_dir = \"{}\"\n\
             ws_ping_interval_ms = 20\n\
             ws_idle_timeout_ms = 80\n",
            dir.path().join("config.json").display(),
            dir.path().display()
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let context = test_context(dir.path(), "test-instance", "test-boot", "test-traffic");
        let sampler = Arc::new(tokio::sync::Mutex::new(TrafficSampler::new()));
        let probe_cache = probe::ProbeCache::default();
        let tc_manager = Arc::new(Mutex::new(tc::TcManager::new(
            None,
            dir.path().join("tc-originals.json"),
        )));
        let engines = test_engines(dir.path());

        let started = Instant::now();
        let (result, _engines) = tokio::time::timeout(
            Duration::from_secs(3),
            run_once(&cfg, &context, &sampler, &probe_cache, &tc_manager, engines),
        )
        .await
        .expect("正常文本消息应让连接活到服务端 Close");
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(300),
            "35ms 一次的文本消息应持续刷新读空闲，不能早退：{elapsed:?}"
        );
        if let Err(error) = result {
            assert!(
                !format!("{error:#}").contains("没有收到任何帧"),
                "文本消息保活期间不能报读空闲超时：{error:#}"
            );
        }
        server.await.unwrap();
    }

    /// 真实 run_once：连续两次期望态下发，冻结的流量报告必须在 apply/restart
    /// **之前**发出（restart 脚本会等待主控收到 Traffic 后才继续），并且首次
    /// 成功 apply 后才启用看门狗。
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn desired_apply_flushes_traffic_before_restart_and_enables_watchdog() {
        use pierwave_proto::{AgentHello, ServerAck};

        let dir = TempDir::new();
        let marker = dir.path().join("traffic-received");
        let restart_log = dir.path().join("restart.log");
        let restart = dir.path().join("restart.sh");
        write_exec_script(
            &restart,
            &format!(
                "#!/bin/sh\n\
                 i=0\n\
                 while [ ! -f \"{marker}\" ] && [ $i -lt 300 ]; do\n\
                   i=$((i+1))\n\
                   sleep 0.01\n\
                 done\n\
                 if [ ! -f \"{marker}\" ]; then\n\
                   echo 'traffic was not sent before restart' >&2\n\
                   exit 1\n\
                 fi\n\
                 rm -f \"{marker}\"\n\
                 echo x >> \"{log}\"\n\
                 exit 0\n",
                marker = marker.display(),
                log = restart_log.display(),
            ),
        );
        let stats = dir.path().join("stats.sh");
        let stats_body = |uplink: u64, downlink: u64| {
            format!(
                "#!/bin/sh\ncat <<'JSON'\n{{\"stat\":[\
                 {{\"name\":\"user>>>a@n>>>traffic>>>uplink\",\"value\":\"{uplink}\"}},\
                 {{\"name\":\"user>>>a@n>>>traffic>>>downlink\",\"value\":\"{downlink}\"}}\
                 ]}}\nJSON\n"
            )
        };
        write_exec_script(&stats, &stats_body(1000, 500));
        let second_stats = stats_body(1800, 900);
        let command = format!("sh {}", stats.display());
        let sampler = Arc::new(tokio::sync::Mutex::new(TrafficSampler::new()));
        assert!(
            sampler
                .lock()
                .await
                .next_report(&command)
                .unwrap()
                .is_none(),
            "首轮只建立基线"
        );
        write_exec_script(&stats, &stats_body(1500, 700));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stats_for_server = stats.clone();
        let marker_for_server = marker.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let hello = tokio::time::timeout(Duration::from_secs(5), ws.next())
                .await
                .expect("agent 必须发送 Hello")
                .expect("连接不能提前断开")
                .expect("Hello 帧必须合法");
            let Message::Text(text) = hello else {
                panic!("Hello 必须是文本帧");
            };
            let hello: AgentMessage = serde_json::from_str(&text).unwrap();
            assert!(matches!(hello, AgentMessage::Hello(AgentHello { .. })));

            let ack = MasterMessage::Ack(ServerAck {
                server_id: "srv-a".into(),
                protocol_version: PROTOCOL_VERSION,
                config_version: 0,
                heartbeat_secs: 15,
            });
            ws.send(Message::Text(serde_json::to_string(&ack).unwrap()))
                .await
                .unwrap();
            let desired = |version: i64, xray: serde_json::Value| {
                MasterMessage::Desired(DesiredState {
                    version,
                    xray,
                    files: Vec::new(),
                    agent_upgrade: None,
                    forwards: Vec::new(),
                    nodes: Vec::new(),
                })
            };
            ws.send(Message::Text(
                serde_json::to_string(&desired(1, serde_json::json!({"inbounds": []}))).unwrap(),
            ))
            .await
            .unwrap();

            let mut reports = Vec::new();
            let mut results = Vec::new();
            while results.len() < 2 {
                let Some(Ok(frame)) = ws.next().await else {
                    break;
                };
                let Message::Text(text) = frame else {
                    continue;
                };
                let Ok(message) = serde_json::from_str::<AgentMessage>(&text) else {
                    continue;
                };
                match message {
                    AgentMessage::Traffic(report) => {
                        // restart 脚本只有在看到这个 marker 后才会成功退出；
                        // 因此 Traffic 必须先于 apply/restart 发出。
                        std::fs::write(&marker_for_server, b"traffic").unwrap();
                        let ack = MasterMessage::TrafficAck {
                            boot_id: report.boot_id.clone(),
                            seq: report.seq,
                        };
                        ws.send(Message::Text(serde_json::to_string(&ack).unwrap()))
                            .await
                            .unwrap();
                        reports.push(report);
                    }
                    AgentMessage::ApplyResult(result) => {
                        results.push(result);
                        if results.len() == 1 {
                            // 第二次应用前把计数器从 1500/700 推到 1800/900。
                            std::fs::write(&stats_for_server, &second_stats).unwrap();
                            let xray_port = free_tcp_port();
                            ws.send(Message::Text(
                                serde_json::to_string(&desired(
                                    2,
                                    serde_json::json!({"inbounds": [{"port": xray_port}]}),
                                ))
                                .unwrap(),
                            ))
                            .await
                            .unwrap();
                        }
                    }
                    _ => {}
                }
            }
            let _ = ws.close(None).await;
            (reports, results)
        });

        let toml = format!(
            "master_url = \"http://{addr}\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"{}\"\n\
             stats_query_command = \"sh {}\"\n\
             stats_interval_secs = 3600\n\
             restart_timeout_secs = 5\n\
             health_check_attempts = 1\n\
             health_check_interval_ms = 1\n\
             health_check_timeout_ms = 10000\n\
             xray_watchdog_interval_ms = 10000\n\
             state_dir = \"{}\"\n\
             upgrade_state_dir = \"{}\"\n",
            dir.path().join("config.json").display(),
            restart.display(),
            stats.display(),
            dir.path().display(),
            dir.path().display(),
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let context = AgentContext {
            traffic_boot_id: "test-boot".into(),
            instance_id: "test-instance".into(),
            process_boot_id: "test-process-boot".into(),
            system_info: system_info::SystemInfo::default(),
            cpu_sampler: Mutex::new(cpu::CpuSampler::new()),
            local: Arc::new(test_local(dir.path())),
            xray: Arc::new(XrayControl::new()),
            upgrade: Arc::new(UpgradeControl::new()),
            started: std::time::Instant::now(),
        };
        let probe_cache = probe::ProbeCache::default();
        let tc_manager = Arc::new(Mutex::new(tc::TcManager::new(
            None,
            dir.path().join("tc-originals.json"),
        )));
        let engines = test_engines(dir.path());

        let (finished, _engines) = tokio::time::timeout(
            Duration::from_secs(15),
            run_once(&cfg, &context, &sampler, &probe_cache, &tc_manager, engines),
        )
        .await
        .expect("run_once 不能卡在 apply / 等待 marker 上");
        // 假主控收集完结果后会主动 Close；此时 run_once 返回 Err 也正常，
        // 这里只要求没有卡到超时（与原断言语义一致）。
        let _ = finished;
        let (reports, results) = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("fake master 必须结束")
            .unwrap();

        assert_eq!(
            results.len(),
            2,
            "两次应用都必须回 ApplyResult：{results:?}"
        );
        assert!(
            results.iter().all(|result| result.ok),
            "每次应用都应成功（restart 脚本等待 Traffic 的断言没超时）：{results:?}"
        );
        assert_eq!(results[0].version, 1);
        assert_eq!(results[1].version, 2);
        assert_eq!(reports.len(), 2, "两次应用前都必须发出流量报告");
        assert_eq!(
            reports.iter().map(|report| report.seq).collect::<Vec<_>>(),
            vec![1, 2]
        );
        let deltas = |report: &TrafficReport| {
            (
                report.deltas.iter().map(|delta| delta.uplink).sum::<u64>(),
                report
                    .deltas
                    .iter()
                    .map(|delta| delta.downlink)
                    .sum::<u64>(),
            )
        };
        assert_eq!(deltas(&reports[0]), (500, 200));
        assert_eq!(deltas(&reports[1]), (300, 200));
        assert_eq!(
            read(&restart_log).lines().count(),
            2,
            "每次 apply 都真实执行了 restart"
        );
        assert!(context.xray.is_active(), "首次成功 apply 后必须启用看门狗");
    }

    /// 第八轮接线：真实主循环收到期望态后，健康检查失败必须**先**通过当前
    /// WebSocket 发出早期失败，回滚重启脚本会等这个早期结果到达；回滚完成后
    /// 仍照常发最终失败。全部是失败结果，不能出现 ok。
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn desired_health_failure_reports_early_result_before_rollback() {
        use pierwave_proto::{AgentHello, ServerAck};

        let dir = TempDir::new();
        let restart_counter = dir.path().join("restarts");
        let early_seen = dir.path().join("early-seen");
        let rollback_wait_failed = dir.path().join("rollback-wait-failed");
        let restart = dir.path().join("restart.sh");
        write_exec_script(
            &restart,
            &format!(
                "#!/bin/sh\n\
                 echo x >> \"{counter}\"\n\
                 n=$(wc -l < \"{counter}\" | tr -d ' ')\n\
                 if [ \"$n\" -ge 2 ]; then\n\
                   i=0\n\
                   while [ ! -f \"{seen}\" ] && [ $i -lt 300 ]; do\n\
                     i=$((i+1))\n\
                     sleep 0.01\n\
                   done\n\
                   if [ ! -f \"{seen}\" ]; then\n\
                     echo late > \"{failed}\"\n\
                     exit 1\n\
                   fi\n\
                 fi\n\
                 exit 0\n",
                counter = restart_counter.display(),
                seen = early_seen.display(),
                failed = rollback_wait_failed.display(),
            ),
        );
        let health = dir.path().join("health.sh");
        write_exec_script(
            &health,
            "#!/bin/sh\n\
             printf 'rpc error: dial tcp 127.0.0.1:10085: connect: connection refused\\n' >&2\n\
             exit 1\n",
        );
        let xray_path = dir.path().join("config.json");
        std::fs::write(&xray_path, "old-config").unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let early_seen_for_server = early_seen.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let hello = tokio::time::timeout(Duration::from_secs(5), ws.next())
                .await
                .expect("agent 必须发送 Hello")
                .expect("连接不能提前断开")
                .expect("Hello 帧必须合法");
            let Message::Text(text) = hello else {
                panic!("Hello 必须是文本帧");
            };
            let hello: AgentMessage = serde_json::from_str(&text).unwrap();
            assert!(matches!(hello, AgentMessage::Hello(AgentHello { .. })));

            let ack = MasterMessage::Ack(ServerAck {
                server_id: "srv-a".into(),
                protocol_version: PROTOCOL_VERSION,
                config_version: 0,
                heartbeat_secs: 15,
            });
            ws.send(Message::Text(serde_json::to_string(&ack).unwrap()))
                .await
                .unwrap();
            let xray_port = free_tcp_port();
            let desired = MasterMessage::Desired(DesiredState {
                version: 1,
                xray: serde_json::json!({"inbounds": [{"port": xray_port}]}),
                files: Vec::new(),
                agent_upgrade: None,
                forwards: Vec::new(),
                nodes: Vec::new(),
            });
            ws.send(Message::Text(serde_json::to_string(&desired).unwrap()))
                .await
                .unwrap();

            let mut results = Vec::new();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
            while results.len() < 2 {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                let Some(Ok(frame)) = tokio::time::timeout(remaining, ws.next())
                    .await
                    .ok()
                    .flatten()
                else {
                    break;
                };
                let Message::Text(text) = frame else {
                    continue;
                };
                let Ok(message) = serde_json::from_str::<AgentMessage>(&text) else {
                    continue;
                };
                if let AgentMessage::ApplyResult(result) = message {
                    if !result.ok
                        && result
                            .error
                            .as_deref()
                            .is_some_and(|error| error.starts_with("[agent.apply.early]"))
                    {
                        // 收到早期失败后立刻落 marker：回滚重启脚本会等它。
                        std::fs::write(&early_seen_for_server, b"early").unwrap();
                    }
                    results.push(result);
                }
            }
            let _ = ws.close(None).await;
            results
        });

        let toml = format!(
            "master_url = \"http://{addr}\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"{}\"\n\
             stats_query_command = \"sh {}\"\n\
             stats_interval_secs = 3600\n\
             health_check_attempts = 1\n\
             health_check_interval_ms = 0\n\
             health_check_timeout_ms = 10000\n\
             xray_log_command = \"\"\n\
             xray_watchdog_interval_ms = 10000\n\
             restart_timeout_secs = 10\n\
             state_dir = \"{}\"\n\
             upgrade_state_dir = \"{}\"\n",
            xray_path.display(),
            restart.display(),
            health.display(),
            dir.path().display(),
            dir.path().display(),
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let context = AgentContext {
            traffic_boot_id: "test-boot".into(),
            instance_id: "test-instance".into(),
            process_boot_id: "test-process-boot".into(),
            system_info: system_info::SystemInfo::default(),
            cpu_sampler: Mutex::new(cpu::CpuSampler::new()),
            local: Arc::new(test_local(dir.path())),
            xray: Arc::new(XrayControl::new()),
            upgrade: Arc::new(UpgradeControl::new()),
            started: std::time::Instant::now(),
        };
        let probe_cache = probe::ProbeCache::default();
        let tc_manager = Arc::new(Mutex::new(tc::TcManager::new(
            None,
            dir.path().join("tc-originals.json"),
        )));
        let sampler = Arc::new(tokio::sync::Mutex::new(TrafficSampler::new()));
        let engines = test_engines(dir.path());

        let (finished, _engines) = tokio::time::timeout(
            Duration::from_secs(20),
            run_once(&cfg, &context, &sampler, &probe_cache, &tc_manager, engines),
        )
        .await
        .expect("run_once 不能卡在回滚 / 早期上报上");
        // 假主控收集完结果后会主动 Close；此时 run_once 返回 Err 也正常，
        // 这里只要求没有卡到超时（与原断言语义一致）。
        let _ = finished;
        let results = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("假主控必须结束")
            .unwrap();

        assert_eq!(
            results.len(),
            2,
            "健康失败必须先早报、回滚后再发最终结果：{results:?}"
        );
        assert!(
            results.iter().all(|result| !result.ok),
            "失败路径绝不能报 ok：{results:?}"
        );
        assert_eq!(results[0].version, 1);
        assert_eq!(results[1].version, 1);
        let early_error = results[0].error.as_deref().expect("早期失败必须带 error");
        assert!(
            early_error.starts_with("[agent.apply.early]"),
            "{early_error}"
        );
        assert!(
            early_error.contains("阶段 / stage: 健康检查 / health-check"),
            "{early_error}"
        );
        assert!(early_error.contains("connection refused"), "{early_error}");
        assert!(
            !early_error.contains("已恢复上一版配置"),
            "早期结果不能等到回滚完成才发：{early_error}"
        );
        let final_error = results[1].error.as_deref().expect("最终失败必须带 error");
        assert!(final_error.contains("已恢复上一版配置"), "{final_error}");
        assert!(final_error.contains("connection refused"), "{final_error}");
        assert!(
            !rollback_wait_failed.exists(),
            "回滚重启开始时早期失败必须已经发出"
        );
        assert_eq!(
            std::fs::read_to_string(&restart_counter)
                .unwrap_or_default()
                .lines()
                .count(),
            2,
            "只能有一次新配置重启 + 一次回滚重启"
        );
        assert_eq!(read(&xray_path), "old-config");
        assert_eq!(context.local.applied_version(), 0);
    }

    /// P2 回归：Desired 的 apply（校验 / 重启 / 健康检查）在独立串行 worker
    /// 里执行；阻塞的慢 restart 期间，WS 主循环必须继续读帧并立刻回 Ping，
    /// ApplyResult 要等 apply 真正结束后才发。
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn slow_desired_apply_keeps_ping_responsive() {
        use pierwave_proto::{AgentHello, ServerAck};

        let dir = TempDir::new();
        let restart_started = dir.path().join("restart-started");
        let restart = dir.path().join("slow-restart.sh");
        write_exec_script(
            &restart,
            &format!(
                "#!/bin/sh\n\
                 touch \"{}\"\n\
                 sleep 1.2\n",
                restart_started.display()
            ),
        );
        let xray_path = dir.path().join("config.json");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let started_for_server = restart_started.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let hello = tokio::time::timeout(Duration::from_secs(5), ws.next())
                .await
                .expect("agent 必须发送 Hello")
                .expect("连接不能提前断开")
                .expect("Hello 帧必须合法");
            let Message::Text(text) = hello else {
                panic!("Hello 必须是文本帧");
            };
            assert!(matches!(
                serde_json::from_str::<AgentMessage>(&text).unwrap(),
                AgentMessage::Hello(AgentHello { .. })
            ));

            let ack = MasterMessage::Ack(ServerAck {
                server_id: "srv-a".into(),
                protocol_version: PROTOCOL_VERSION,
                config_version: 0,
                heartbeat_secs: 15,
            });
            ws.send(Message::Text(serde_json::to_string(&ack).unwrap()))
                .await
                .unwrap();
            let desired = MasterMessage::Desired(DesiredState {
                version: 1,
                xray: serde_json::json!({"inbounds": []}),
                files: Vec::new(),
                agent_upgrade: None,
                forwards: Vec::new(),
                nodes: Vec::new(),
            });
            ws.send(Message::Text(serde_json::to_string(&desired).unwrap()))
                .await
                .unwrap();

            // 等 restart 脚本真正开始（apply 进入同步阻塞子进程）。
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while !started_for_server.is_file() {
                assert!(tokio::time::Instant::now() < deadline, "apply 必须开始");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let ping_sent = tokio::time::Instant::now();
            ws.send(Message::Text(
                serde_json::to_string(&MasterMessage::Ping).unwrap(),
            ))
            .await
            .unwrap();

            let mut heartbeat_delay: Option<Duration> = None;
            let mut result: Option<ApplyResult> = None;
            let mut result_delay: Option<Duration> = None;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            while heartbeat_delay.is_none() || result.is_none() {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                let frame = tokio::time::timeout(remaining, ws.next())
                    .await
                    .expect("慢 apply 期间主循环必须继续读帧并回 Ping")
                    .expect("连接不能提前断开")
                    .expect("帧必须合法");
                let Message::Text(text) = frame else {
                    continue;
                };
                let Ok(message) = serde_json::from_str::<AgentMessage>(&text) else {
                    continue;
                };
                match message {
                    AgentMessage::Heartbeat(hb) if hb.seq == 0 => {
                        heartbeat_delay = Some(ping_sent.elapsed());
                    }
                    AgentMessage::ApplyResult(res) => {
                        result_delay = Some(ping_sent.elapsed());
                        result = Some(res);
                    }
                    _ => {}
                }
            }
            let _ = ws.close(None).await;
            (
                heartbeat_delay.unwrap(),
                result.unwrap(),
                result_delay.unwrap(),
            )
        });

        let toml = format!(
            "master_url = \"http://{addr}\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"sh {}\"\n\
             stats_query_command = \"true\"\n\
             stats_interval_secs = 3600\n\
             restart_timeout_secs = 5\n\
             health_check_attempts = 1\n\
             health_check_interval_ms = 1\n\
             health_check_timeout_ms = 5000\n\
             state_dir = \"{}\"\n\
             upgrade_state_dir = \"{}\"\n",
            xray_path.display(),
            restart.display(),
            dir.path().display(),
            dir.path().display(),
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let context = test_context(
            dir.path(),
            "test-instance",
            "test-process-boot",
            "test-boot",
        );
        let sampler = Arc::new(tokio::sync::Mutex::new(TrafficSampler::new()));
        let probe_cache = probe::ProbeCache::default();
        let tc_manager = Arc::new(Mutex::new(tc::TcManager::new(
            None,
            dir.path().join("tc-originals.json"),
        )));
        let engines = test_engines(dir.path());

        let _ = tokio::time::timeout(
            Duration::from_secs(15),
            run_once(&cfg, &context, &sampler, &probe_cache, &tc_manager, engines),
        )
        .await
        .expect("run_once 不能卡住");
        let (heartbeat_delay, result, result_delay) =
            tokio::time::timeout(Duration::from_secs(5), server)
                .await
                .expect("假主控必须结束")
                .unwrap();
        assert!(result.ok, "慢 apply 最终仍必须成功：{result:?}");
        assert_eq!(result.version, 1);
        assert!(
            heartbeat_delay < Duration::from_millis(900),
            "慢 apply 期间 Ping 必须立刻得到心跳回包：{heartbeat_delay:?}"
        );
        assert!(
            result_delay >= Duration::from_millis(1000),
            "ApplyResult 必须等 restart 真正结束才发：{result_delay:?}"
        );
        assert!(
            heartbeat_delay < result_delay,
            "Ping 回包必须先于 ApplyResult 到达：hb={heartbeat_delay:?} result={result_delay:?}"
        );
        assert!(restart_started.is_file(), "restart 必须真的执行过");
    }

    /// P2 回归：慢 apply 期间连续到达多个 Desired：worker 严格串行（restart
    /// 不重叠）按版本顺序应用；每个版本按顺序得到自己的 ApplyResult，xray
    /// 配置依次为 generation 1 → 2 → 3（不会乱序或只保留最后一份）。
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rapid_desired_apply_is_serial_and_reports_each_version_in_order() {
        use pierwave_proto::{AgentHello, ServerAck};

        let dir = TempDir::new();
        let xray_path = dir.path().join("config.json");
        let applied_log = dir.path().join("applied.log");
        let overlap_log = dir.path().join("overlap.log");
        let busy = dir.path().join("restart-busy");
        let restart = dir.path().join("restart.sh");
        write_exec_script(
            &restart,
            &format!(
                "#!/bin/sh\n\
                 if [ -e \"{busy}\" ]; then echo overlap >> \"{overlap}\"; fi\n\
                 touch \"{busy}\"\n\
                 cat \"{config}\" >> \"{log}\"\n\
                 printf '\\n---\\n' >> \"{log}\"\n\
                 sleep 0.2\n\
                 rm -f \"{busy}\"\n",
                busy = busy.display(),
                config = xray_path.display(),
                log = applied_log.display(),
                overlap = overlap_log.display(),
            ),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let hello = tokio::time::timeout(Duration::from_secs(5), ws.next())
                .await
                .expect("agent 必须发送 Hello")
                .expect("连接不能提前断开")
                .expect("Hello 帧必须合法");
            let Message::Text(text) = hello else {
                panic!("Hello 必须是文本帧");
            };
            assert!(matches!(
                serde_json::from_str::<AgentMessage>(&text).unwrap(),
                AgentMessage::Hello(AgentHello { .. })
            ));
            let ack = MasterMessage::Ack(ServerAck {
                server_id: "srv-a".into(),
                protocol_version: PROTOCOL_VERSION,
                config_version: 0,
                heartbeat_secs: 15,
            });
            ws.send(Message::Text(serde_json::to_string(&ack).unwrap()))
                .await
                .unwrap();
            // 一次连发三个版本：v1 的 apply 阻塞时 v2/v3 已在主循环排队。
            for version in 1..=3 {
                let desired = MasterMessage::Desired(DesiredState {
                    version,
                    xray: serde_json::json!({"inbounds": [], "generation": version}),
                    files: Vec::new(),
                    agent_upgrade: None,
                    forwards: Vec::new(),
                    nodes: Vec::new(),
                });
                ws.send(Message::Text(serde_json::to_string(&desired).unwrap()))
                    .await
                    .unwrap();
            }
            let mut results = Vec::new();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
            while results.len() < 3 {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                let frame = tokio::time::timeout(remaining, ws.next())
                    .await
                    .expect("连续 Desired 必须按顺序全部回 ApplyResult")
                    .expect("连接不能提前断开")
                    .expect("帧必须合法");
                let Message::Text(text) = frame else {
                    continue;
                };
                let Ok(message) = serde_json::from_str::<AgentMessage>(&text) else {
                    continue;
                };
                if let AgentMessage::ApplyResult(result) = message {
                    results.push(result);
                }
            }
            let _ = ws.close(None).await;
            results
        });

        let toml = format!(
            "master_url = \"http://{addr}\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"sh {}\"\n\
             stats_query_command = \"true\"\n\
             stats_interval_secs = 3600\n\
             restart_timeout_secs = 5\n\
             health_check_attempts = 1\n\
             health_check_interval_ms = 1\n\
             health_check_timeout_ms = 5000\n\
             state_dir = \"{}\"\n\
             upgrade_state_dir = \"{}\"\n",
            xray_path.display(),
            restart.display(),
            dir.path().display(),
            dir.path().display(),
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let context = test_context(
            dir.path(),
            "test-instance",
            "test-process-boot",
            "test-boot",
        );
        let sampler = Arc::new(tokio::sync::Mutex::new(TrafficSampler::new()));
        let probe_cache = probe::ProbeCache::default();
        let tc_manager = Arc::new(Mutex::new(tc::TcManager::new(
            None,
            dir.path().join("tc-originals.json"),
        )));
        let engines = test_engines(dir.path());

        let _ = tokio::time::timeout(
            Duration::from_secs(20),
            run_once(&cfg, &context, &sampler, &probe_cache, &tc_manager, engines),
        )
        .await
        .expect("run_once 不能卡住");
        let results = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("假主控必须结束")
            .unwrap();
        assert_eq!(
            results.iter().map(|r| r.version).collect::<Vec<_>>(),
            vec![1, 2, 3],
            "ApplyResult 必须严格按版本顺序回传：{results:?}"
        );
        assert!(
            results.iter().all(|r| r.ok),
            "三个版本都必须成功应用：{results:?}"
        );
        assert!(
            !overlap_log.exists(),
            "worker 必须串行 apply，两次 restart 不能重叠"
        );
        assert_eq!(context.local.applied_version(), 3);
        let applied = read(&applied_log);
        let generations: Vec<i64> = applied
            .split("---")
            .filter_map(|chunk| {
                let chunk = chunk.trim();
                if chunk.is_empty() {
                    return None;
                }
                serde_json::from_str::<serde_json::Value>(chunk)
                    .ok()
                    .and_then(|value| value.get("generation").and_then(|g| g.as_i64()))
            })
            .collect();
        assert_eq!(
            generations,
            vec![1, 2, 3],
            "xray 配置必须按版本顺序依次生效：{applied}"
        );
        assert!(
            read(&xray_path).contains("\"generation\": 3"),
            "最终磁盘配置必须是最后一个版本"
        );
    }

    /// P2 回归：慢 apply 期间连续收到超过队列容量的 Desired（10 条 > 容量 8）
    /// 不会无限积压、也不会卡住主循环：最旧的待执行版本被合并成
    /// `[agent.apply.superseded]` 失败结果；版本结果仍严格按 1..=10 顺序回传，
    /// 其余版本依次串行应用，期间 Ping 照常立刻得到心跳。
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rapid_desired_overflow_coalesces_oldest_pending_in_order() {
        use pierwave_proto::{AgentHello, ServerAck};

        let dir = TempDir::new();
        let xray_path = dir.path().join("config.json");
        let applied_log = dir.path().join("applied.log");
        let restart = dir.path().join("restart.sh");
        write_exec_script(
            &restart,
            &format!(
                "#!/bin/sh\n\
                 cat \"{config}\" >> \"{log}\"\n\
                 printf '\\n---\\n' >> \"{log}\"\n\
                 sleep 0.2\n",
                config = xray_path.display(),
                log = applied_log.display(),
            ),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let hello = tokio::time::timeout(Duration::from_secs(5), ws.next())
                .await
                .expect("agent 必须发送 Hello")
                .expect("连接不能提前断开")
                .expect("Hello 帧必须合法");
            let Message::Text(text) = hello else {
                panic!("Hello 必须是文本帧");
            };
            assert!(matches!(
                serde_json::from_str::<AgentMessage>(&text).unwrap(),
                AgentMessage::Hello(AgentHello { .. })
            ));
            let ack = MasterMessage::Ack(ServerAck {
                server_id: "srv-a".into(),
                protocol_version: PROTOCOL_VERSION,
                config_version: 0,
                heartbeat_secs: 15,
            });
            ws.send(Message::Text(serde_json::to_string(&ack).unwrap()))
                .await
                .unwrap();
            for version in 1..=10 {
                let desired = MasterMessage::Desired(DesiredState {
                    version,
                    xray: serde_json::json!({"inbounds": [], "generation": version}),
                    files: Vec::new(),
                    agent_upgrade: None,
                    forwards: Vec::new(),
                    nodes: Vec::new(),
                });
                ws.send(Message::Text(serde_json::to_string(&desired).unwrap()))
                    .await
                    .unwrap();
            }
            let ping_sent = tokio::time::Instant::now();
            ws.send(Message::Text(
                serde_json::to_string(&MasterMessage::Ping).unwrap(),
            ))
            .await
            .unwrap();

            let mut results = Vec::new();
            let mut result_delays = Vec::new();
            let mut heartbeat_delay: Option<Duration> = None;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
            while results.len() < 10 || heartbeat_delay.is_none() {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                let frame = tokio::time::timeout(remaining, ws.next())
                    .await
                    .expect("快速连续 Desired 期间主循环仍必须读帧 / 回 Ping")
                    .expect("连接不能提前断开")
                    .expect("帧必须合法");
                let Message::Text(text) = frame else {
                    continue;
                };
                let Ok(message) = serde_json::from_str::<AgentMessage>(&text) else {
                    continue;
                };
                match message {
                    AgentMessage::Heartbeat(hb) if hb.seq == 0 => {
                        heartbeat_delay = Some(ping_sent.elapsed());
                    }
                    AgentMessage::ApplyResult(result) => {
                        result_delays.push(ping_sent.elapsed());
                        results.push(result);
                    }
                    _ => {}
                }
            }
            let _ = ws.close(None).await;
            (results, result_delays, heartbeat_delay.unwrap())
        });

        let toml = format!(
            "master_url = \"http://{addr}\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"sh {}\"\n\
             stats_query_command = \"true\"\n\
             stats_interval_secs = 3600\n\
             restart_timeout_secs = 5\n\
             health_check_attempts = 1\n\
             health_check_interval_ms = 1\n\
             health_check_timeout_ms = 5000\n\
             state_dir = \"{}\"\n\
             upgrade_state_dir = \"{}\"\n",
            xray_path.display(),
            restart.display(),
            dir.path().display(),
            dir.path().display(),
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let context = test_context(
            dir.path(),
            "test-instance",
            "test-process-boot",
            "test-boot",
        );
        let sampler = Arc::new(tokio::sync::Mutex::new(TrafficSampler::new()));
        let probe_cache = probe::ProbeCache::default();
        let tc_manager = Arc::new(Mutex::new(tc::TcManager::new(
            None,
            dir.path().join("tc-originals.json"),
        )));
        let engines = test_engines(dir.path());

        let _ = tokio::time::timeout(
            Duration::from_secs(25),
            run_once(&cfg, &context, &sampler, &probe_cache, &tc_manager, engines),
        )
        .await
        .expect("run_once 不能卡住");
        let (results, result_delays, heartbeat_delay) =
            tokio::time::timeout(Duration::from_secs(5), server)
                .await
                .expect("假主控必须结束")
                .unwrap();

        assert_eq!(
            results.iter().map(|r| r.version).collect::<Vec<_>>(),
            (1..=10).collect::<Vec<_>>(),
            "每个 Desired 版本都必须按顺序得到 ApplyResult：{results:?}"
        );
        let superseded = &results[1];
        assert!(
            !superseded.ok
                && superseded
                    .error
                    .as_deref()
                    .is_some_and(|e| e.contains("[agent.apply.superseded]")),
            "队列溢出时最旧的待执行版本必须按顺序回 superseded 失败：{superseded:?}"
        );
        assert!(
            results.iter().enumerate().all(|(i, r)| i == 1 || r.ok),
            "除被合并的 v2 外其余版本必须成功：{results:?}"
        );
        let applied = read(&applied_log);
        let generations: Vec<i64> = applied
            .split("---")
            .filter_map(|chunk| {
                let chunk = chunk.trim();
                if chunk.is_empty() {
                    return None;
                }
                serde_json::from_str::<serde_json::Value>(chunk)
                    .ok()
                    .and_then(|value| value.get("generation").and_then(|g| g.as_i64()))
            })
            .collect();
        assert_eq!(
            generations,
            vec![1, 3, 4, 5, 6, 7, 8, 9, 10],
            "被合并的 v2 不能执行，其余版本必须串行按顺序生效：{applied}"
        );
        let last_result_delay = *result_delays.last().expect("至少一条结果");
        assert!(
            heartbeat_delay < last_result_delay,
            "Ping 回包必须在全部 apply 结束前到达：hb={heartbeat_delay:?} last={last_result_delay:?}"
        );
        assert!(
            last_result_delay >= Duration::from_millis(700),
            "队列中的版本是串行应用的，不能瞬间全部完成：{last_result_delay:?}"
        );
    }

    /// P2 回归：apply 进行中连接被主控关闭时，in-flight 的 apply 仍会等它跑完
    /// 才退出本轮连接（与改造前同步 apply 语义一致，不把 restart 拦腰取消），
    /// 并把 `ForwardEngines` 交还外层重连 / 撤销清理。
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn disconnect_during_slow_apply_finishes_in_flight_before_returning() {
        use pierwave_proto::{AgentHello, ServerAck};

        let dir = TempDir::new();
        let started = dir.path().join("restart-started");
        let finished = dir.path().join("restart-finished");
        let restart = dir.path().join("slow-restart.sh");
        write_exec_script(
            &restart,
            &format!(
                "#!/bin/sh\n\
                 touch \"{}\"\n\
                 sleep 0.4\n\
                 touch \"{}\"\n",
                started.display(),
                finished.display()
            ),
        );
        let xray_path = dir.path().join("config.json");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let started_for_server = started.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let hello = tokio::time::timeout(Duration::from_secs(5), ws.next())
                .await
                .expect("agent 必须发送 Hello")
                .expect("连接不能提前断开")
                .expect("Hello 帧必须合法");
            let Message::Text(text) = hello else {
                panic!("Hello 必须是文本帧");
            };
            assert!(matches!(
                serde_json::from_str::<AgentMessage>(&text).unwrap(),
                AgentMessage::Hello(AgentHello { .. })
            ));
            let ack = MasterMessage::Ack(ServerAck {
                server_id: "srv-a".into(),
                protocol_version: PROTOCOL_VERSION,
                config_version: 0,
                heartbeat_secs: 15,
            });
            ws.send(Message::Text(serde_json::to_string(&ack).unwrap()))
                .await
                .unwrap();
            let desired = MasterMessage::Desired(DesiredState {
                version: 1,
                xray: serde_json::json!({"inbounds": []}),
                files: Vec::new(),
                agent_upgrade: None,
                forwards: Vec::new(),
                nodes: Vec::new(),
            });
            ws.send(Message::Text(serde_json::to_string(&desired).unwrap()))
                .await
                .unwrap();

            // 等 apply 真正进入慢 restart 后，主控立刻关连接。
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while !started_for_server.is_file() {
                assert!(tokio::time::Instant::now() < deadline, "apply 必须开始");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let _ = ws.close(None).await;
            // 保持连接一段时间，别让 socket 在 in-flight 完成前消失。
            tokio::time::sleep(Duration::from_millis(900)).await;
        });

        let toml = format!(
            "master_url = \"http://{addr}\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"sh {}\"\n\
             stats_query_command = \"true\"\n\
             stats_interval_secs = 3600\n\
             restart_timeout_secs = 5\n\
             health_check_attempts = 1\n\
             health_check_interval_ms = 1\n\
             health_check_timeout_ms = 5000\n\
             state_dir = \"{}\"\n\
             upgrade_state_dir = \"{}\"\n",
            xray_path.display(),
            restart.display(),
            dir.path().display(),
            dir.path().display(),
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let context = test_context(
            dir.path(),
            "test-instance",
            "test-process-boot",
            "test-boot",
        );
        let sampler = Arc::new(tokio::sync::Mutex::new(TrafficSampler::new()));
        let probe_cache = probe::ProbeCache::default();
        let tc_manager = Arc::new(Mutex::new(tc::TcManager::new(
            None,
            dir.path().join("tc-originals.json"),
        )));
        let engines = test_engines(dir.path());

        let (outcome, engines) = tokio::time::timeout(
            Duration::from_secs(15),
            run_once(&cfg, &context, &sampler, &probe_cache, &tc_manager, engines),
        )
        .await
        .expect("run_once 不能卡住");
        let error = outcome.expect_err("主控关闭后本轮必须返回错误供外层重连");
        let detail = format!("{error:#}");
        assert!(
            error.downcast_ref::<MasterClosed>().is_some()
                || detail.contains("closed")
                || detail.contains("Broken pipe")
                || detail.contains("Connection reset"),
            "应是主控关闭连接导致的退出：{detail}"
        );
        assert!(
            finished.is_file(),
            "run_once 返回前必须等 in-flight 的 apply 完成，不能取消 restart"
        );
        assert_eq!(context.local.applied_version(), 1);
        // 取回的引擎必须仍然可用（外层下一轮重连 / 撤销清理会继续用它）。
        assert!(engines.status_snapshot().is_empty());
        let _ = tokio::time::timeout(Duration::from_secs(3), server).await;
    }

    /// 队列容量满时把最旧的待执行版本合并为 superseded；in-flight 不受影响；
    /// 无论怎么合并，回传顺序始终是版本顺序、每个版本都有结果。
    #[test]
    fn desired_apply_queue_bounds_pending_and_preserves_order() {
        fn desired(version: i64) -> DesiredState {
            desired_with_xray(version, serde_json::json!({"inbounds": []}))
        }

        // 先验证 in-flight 的版本不会被合并，且一次性模拟 1..=6 连续到达。
        let mut queue = DesiredApplyQueue::new(2);
        queue.enqueue(desired(1));
        let first = queue.take_next().expect("v1 必须可取出");
        assert_eq!(first.version, 1);
        queue.mark_in_flight(1);
        for version in 2..=6 {
            queue.enqueue(desired(version));
        }
        assert!(queue.has_in_flight(), "in-flight 不能被合并 / 取消");
        queue.finish_in_flight(1);

        let mut order = vec![1];
        loop {
            if let Some(version) = queue.pop_superseded() {
                order.push(version);
                continue;
            }
            match queue.take_next() {
                Some(state) => {
                    let version = state.version;
                    order.push(version);
                    queue.mark_in_flight(version);
                    queue.finish_in_flight(version);
                }
                None => break,
            }
        }
        assert_eq!(
            order,
            vec![1, 2, 3, 4, 5, 6],
            "每个版本都必须按顺序得到结果（被合并的版本走 superseded）"
        );

        // 未满时按 FIFO 排队，不合并任何版本。
        let mut queue = DesiredApplyQueue::new(3);
        for version in 1..=3 {
            queue.enqueue(desired(version));
        }
        assert!(!queue.has_in_flight());
        assert_eq!(queue.pop_superseded(), None);
        assert_eq!(queue.take_next().unwrap().version, 1);
        queue.mark_in_flight(1);
        queue.finish_in_flight(1);
        assert_eq!(queue.take_next().unwrap().version, 2);
        queue.mark_in_flight(2);
        queue.finish_in_flight(2);
        assert_eq!(queue.take_next().unwrap().version, 3);
        queue.mark_in_flight(3);
        queue.finish_in_flight(3);
        assert!(queue.take_next().is_none());
        assert!(queue.pop_superseded().is_none());
    }

    /// 被撤销时：执行 xray 停止命令、停掉转发监听、删除两份缓存文件。
    #[cfg(unix)]
    #[tokio::test]
    async fn revocation_stops_managed_services_and_clears_caches() {
        let dir = TempDir::new();
        let stopped = dir.path().join("xray-stopped");
        let stop_script = dir.path().join("stop-xray.sh");
        write_exec_script(
            &stop_script,
            &format!("#!/bin/sh\necho stopped > \"{}\"\n", stopped.display()),
        );
        let xray_config = dir.path().join("config.json");
        std::fs::write(&xray_config, "{}").unwrap();
        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_stop_command = \"{}\"\n\
             state_dir = \"{}\"\n",
            xray_config.display(),
            stop_script.display(),
            dir.path().display()
        );
        let cfg: Config = toml::from_str(&toml).unwrap();

        let mut engines = test_engines(dir.path());
        engines.apply(&[test_forward("revoked-native")]).await;
        assert_eq!(engines.status_snapshot().len(), 1, "先有一条正在监听的转发");

        let local = test_local(dir.path());
        state::save_desired(
            dir.path(),
            &state::DesiredLocalState {
                version: 1,
                forwards: vec![test_forward("cached-native")],
                nodes: Vec::new(),
                server_id: "srv-a".into(),
                token_fingerprint: state::token_fingerprint("t"),
            },
        )
        .unwrap();
        state::save_applied(
            dir.path(),
            &state::AppliedConfig {
                version: 1,
                config_sha256: "x".into(),
                fingerprint: "f".into(),
                files: Vec::new(),
                server_id: "srv-a".into(),
                token_fingerprint: state::token_fingerprint("t"),
                restart_pending: false,
            },
        )
        .unwrap();
        assert!(state::desired_path(dir.path()).is_file());
        assert!(state::applied_path(dir.path()).is_file());

        let tc_manager = Arc::new(Mutex::new(tc::TcManager::new(
            None,
            dir.path().join("tc-originals.json"),
        )));
        let nft_cleanup = engines.nftables_cleanup();
        let xray = XrayControl::new();
        stop_managed_services_for_revocation(
            &cfg,
            &mut engines,
            &tc_manager,
            &nft_cleanup,
            &local,
            &xray,
        )
        .await;

        assert!(
            stopped.is_file(),
            "xray_stop_command 必须被执行，停止自己管理的 xray"
        );
        assert!(
            !xray.is_active(),
            "主控撤销/停服后看门狗必须停用，不能把 xray 再拉起来"
        );
        assert!(
            engines.status_snapshot().is_empty(),
            "转发 / 隧道监听必须全部停止：{:?}",
            engines.status_snapshot()
        );
        assert!(
            !state::desired_path(dir.path()).exists() && !state::applied_path(dir.path()).exists(),
            "本地缓存必须清空，避免重启后按旧缓存恢复监听"
        );
        assert!(local.desired_snapshot().is_none());
        assert!(
            !xray_config.exists(),
            "撤销后必须删除 Agent 管理的 xray 配置，避免重启时被 systemd 用旧配置拉起"
        );
        assert!(
            !xray_watchdog_should_restore_on_startup(&cfg, &local),
            "撤销清掉清单后即使进程重启也不能再启用看门狗"
        );
    }

    /// 撤销清理只删 Agent 自己管理的配置派生文件，同目录的自建文件必须保留。
    #[test]
    fn revocation_cleanup_removes_only_managed_xray_files() {
        let dir = TempDir::new();
        let xray_config = dir.path().join("config.json");
        let backup = with_suffix(&xray_config, ".bak");
        let staging = xray_staging_path(&xray_config);
        let legacy_temp = with_suffix(&xray_config, ".new");
        let custom = dir.path().join("custom.json");
        let lookalike = dir.path().join("config.json.bak.user");
        let other = dir.path().join("other.conf");
        for path in [
            &xray_config,
            &backup,
            &staging,
            &legacy_temp,
            &custom,
            &lookalike,
            &other,
        ] {
            std::fs::write(path, "DATA").unwrap();
        }
        let cfg: Config = toml::from_str(&format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n",
            xray_config.display()
        ))
        .unwrap();

        remove_managed_xray_files(&cfg);

        assert!(!xray_config.exists(), "配置本体必须删除");
        assert!(!backup.exists(), "备份必须删除");
        assert!(!staging.exists(), "当前命名的校验暂存文件必须删除");
        assert!(!legacy_temp.exists(), "旧版命名的暂存文件也必须删除");
        assert_eq!(read(&custom), "DATA", "非受管的自建配置不能删除");
        assert_eq!(read(&lookalike), "DATA", "只按精确后缀识别，不能扩大匹配");
        assert_eq!(read(&other), "DATA", "同目录其它文件不能删除");

        // 幂等：再次清理（文件已不存在）不应报错或留下副作用。
        remove_managed_xray_files(&cfg);
        assert_eq!(read(&custom), "DATA");
    }

    /// 配置里换过备份后缀时只删当前约定的后缀，不猜测其它后缀。
    #[test]
    fn revocation_cleanup_uses_configured_backup_suffix() {
        let dir = TempDir::new();
        let xray_config = dir.path().join("config.json");
        let configured = with_suffix(&xray_config, ".old");
        let default_suffix = with_suffix(&xray_config, ".bak");
        std::fs::write(&xray_config, "DATA").unwrap();
        std::fs::write(&configured, "DATA").unwrap();
        std::fs::write(&default_suffix, "DATA").unwrap();
        let cfg: Config = toml::from_str(&format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             backup_suffix = \".old\"\n",
            xray_config.display()
        ))
        .unwrap();

        remove_managed_xray_files(&cfg);

        assert!(!xray_config.exists());
        assert!(!configured.exists(), "必须删除配置约定的备份后缀");
        assert!(
            default_suffix.exists(),
            "未配置的后缀不属于当前受管命名，不能误删"
        );
    }

    /// 删除失败只 warn，不影响继续删除其它受管文件。
    #[test]
    fn revocation_cleanup_failure_only_warns() {
        let dir = TempDir::new();
        let xray_config = dir.path().join("config.json");
        // 让配置路径变成目录：remove_file 会失败（EISDIR），模拟只读/权限异常。
        std::fs::create_dir(&xray_config).unwrap();
        let backup = with_suffix(&xray_config, ".bak");
        let staging = xray_staging_path(&xray_config);
        std::fs::write(&backup, "DATA").unwrap();
        std::fs::write(&staging, "DATA").unwrap();
        let cfg: Config = toml::from_str(&format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n",
            xray_config.display()
        ))
        .unwrap();

        struct SharedWriter(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for SharedWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(move || SharedWriter(writer.clone()))
            .finish();
        {
            let _guard = tracing::subscriber::set_default(subscriber);
            remove_managed_xray_files(&cfg);
        }
        let logs = String::from_utf8_lossy(&buffer.lock().unwrap()).into_owned();

        assert!(
            logs.contains("删除 Agent 管理的 xray 配置派生文件失败"),
            "清理失败必须 warn：{logs}"
        );
        assert!(
            xray_config.is_dir(),
            "失败的路径保持原样，不 panic 也不阻塞后续清理"
        );
        assert!(!backup.exists(), "一个路径删除失败不能中断其它受管文件清理");
        assert!(!staging.exists());
    }

    /// 清理失败不能阻断撤销进入安全态：转发照停、缓存照清。
    #[cfg(unix)]
    #[tokio::test]
    async fn revocation_cleanup_failure_still_enters_safe_state() {
        let dir = TempDir::new();
        let xray_config = dir.path().join("config.json");
        std::fs::create_dir(&xray_config).unwrap();
        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_stop_command = \"true\"\n\
             state_dir = \"{}\"\n",
            xray_config.display(),
            dir.path().display()
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let mut engines = test_engines(dir.path());
        engines.apply(&[test_forward("revoked-native")]).await;
        let local = test_local(dir.path());
        state::save_desired(
            dir.path(),
            &state::DesiredLocalState {
                version: 1,
                forwards: vec![test_forward("cached-native")],
                nodes: Vec::new(),
                server_id: "srv-a".into(),
                token_fingerprint: state::token_fingerprint("t"),
            },
        )
        .unwrap();
        state::save_applied(
            dir.path(),
            &state::AppliedConfig {
                version: 1,
                config_sha256: "x".into(),
                fingerprint: "f".into(),
                files: Vec::new(),
                server_id: "srv-a".into(),
                token_fingerprint: state::token_fingerprint("t"),
                restart_pending: false,
            },
        )
        .unwrap();
        let tc_manager = Arc::new(Mutex::new(tc::TcManager::new(
            None,
            dir.path().join("tc-originals.json"),
        )));
        let nft_cleanup = engines.nftables_cleanup();
        let xray = XrayControl::new();

        stop_managed_services_for_revocation(
            &cfg,
            &mut engines,
            &tc_manager,
            &nft_cleanup,
            &local,
            &xray,
        )
        .await;

        assert!(
            engines.status_snapshot().is_empty(),
            "清理失败也必须停掉全部转发"
        );
        assert!(
            !state::desired_path(dir.path()).exists() && !state::applied_path(dir.path()).exists(),
            "清理失败也必须清空缓存"
        );
        assert!(local.desired_snapshot().is_none());
    }

    /// 重新配对后拿到新期望态，必须能在清理过的磁盘上重新写出配置与备份。
    #[cfg(unix)]
    #[tokio::test]
    async fn xray_config_is_rebuilt_after_revocation_cleanup() {
        let dir = TempDir::new();
        let xray_config = dir.path().join("config.json");
        for path in [
            xray_config.clone(),
            with_suffix(&xray_config, ".bak"),
            xray_staging_path(&xray_config),
        ] {
            std::fs::write(&path, "STALE").unwrap();
        }
        let cfg: Config = toml::from_str(&format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"new-token\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"true\"\n\
             stats_query_command = \"true\"\n\
             health_check_attempts = 1\n\
             health_check_interval_ms = 0\n\
             health_check_timeout_ms = 1000\n\
             state_dir = \"{}\"\n",
            xray_config.display(),
            dir.path().display()
        ))
        .unwrap();

        remove_managed_xray_files(&cfg);
        assert!(
            !xray_config.exists(),
            "撤销清理后配置必须不存在，systemd 拉起 xray 也没有可用配置"
        );

        // 本用例验证撤销清理后能重建 xray 配置；不用 free_tcp_port 抢占
        // 会被并发测试复用的端口，避免误触端口预检。
        let first = desired_with_xray(1, serde_json::json!({"log": {"loglevel": "warning"}}));
        let mut engines = test_engines(dir.path());
        let local = LocalState::load(&cfg);
        assert!(
            !xray_watchdog_should_restore_on_startup(&cfg, &local),
            "清理后、重新配对 apply 前看门狗仍必须保持关闭"
        );
        // 重新配对：注册 Ack 先给服务器身份，再收到期望态。
        local.confirm_server("srv-repaired");
        let outcome = apply_state(&first, &cfg, &mut engines, &local, false).await;
        assert!(outcome.result.ok, "{:?}", outcome.result.error);
        assert!(
            xray_watchdog_should_restore_on_startup(&cfg, &local),
            "重新配对成功 apply 后应重新写下本 Agent 的可信清单并允许启用看门狗"
        );
        assert!(xray_config.is_file(), "重新应用必须能重建 xray 配置");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&read(&xray_config)).unwrap(),
            first.xray
        );
        assert!(
            !xray_staging_path(&xray_config).exists(),
            "重建后不能残留校验暂存文件"
        );

        // 再次应用新版本：备份机制照常工作，说明清理没有破坏后续收敛。
        let second = desired_with_xray(2, serde_json::json!({"log": {"loglevel": "debug"}}));
        let outcome = apply_state(&second, &cfg, &mut engines, &local, false).await;
        assert!(outcome.result.ok, "{:?}", outcome.result.error);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&read(&xray_config)).unwrap(),
            second.xray
        );
        assert!(
            with_suffix(&xray_config, ".bak").is_file(),
            "后续应用必须重新生成备份"
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&read(&with_suffix(&xray_config, ".bak")))
                .unwrap(),
            first.xray
        );
    }

    #[test]
    fn validation_failure_leaves_live_file_untouched() {
        let dir = TempDir::new();
        let live = dir.path().join("config.json");
        std::fs::write(&live, "old-config").unwrap();

        let err =
            apply_xray_atomic(&live, b"new-config", "false", ".bak", "true", "true").unwrap_err();

        assert!(err.to_string().contains("校验失败"), "{err}");
        assert_eq!(read(&live), "old-config", "校验失败时线上文件必须原样保留");
        assert!(
            !xray_staging_path(&live).exists(),
            "校验失败不能残留临时文件"
        );
        assert!(!with_suffix(&live, ".bak").exists(), "校验失败不应产生备份");
    }

    #[test]
    fn restart_failure_restores_previous_config() {
        let dir = TempDir::new();
        let live = dir.path().join("config.json");
        std::fs::write(&live, "old-config").unwrap();

        let err =
            apply_xray_atomic(&live, b"new-config", "true", ".bak", "false", "true").unwrap_err();

        assert!(err.to_string().contains("回滚"), "{err}");
        assert_eq!(read(&live), "old-config", "重启失败必须还原旧配置");
        assert!(!xray_staging_path(&live).exists(), "回滚后不能残留临时文件");
    }

    #[test]
    fn restart_failure_without_previous_file_removes_new_file() {
        let dir = TempDir::new();
        let live = dir.path().join("config.json");

        apply_xray_atomic(&live, b"new-config", "true", ".bak", "false", "true").unwrap_err();

        assert!(!live.exists(), "原本没有线上文件时，失败应回到「无文件」");
    }

    #[test]
    fn success_installs_new_config_and_keeps_backup() {
        let dir = TempDir::new();
        let live = dir.path().join("config.json");
        std::fs::write(&live, "old-config").unwrap();

        apply_xray_atomic(&live, b"new-config", "true", ".bak", "true", "true").unwrap();

        assert_eq!(read(&live), "new-config");
        assert_eq!(read(&with_suffix(&live, ".bak")), "old-config");
        assert!(!xray_staging_path(&live).exists());
    }

    #[test]
    fn custom_backup_suffix_is_respected() {
        let dir = TempDir::new();
        let live = dir.path().join("config.json");
        std::fs::write(&live, "old-config").unwrap();

        apply_xray_atomic(&live, b"new-config", "true", ".old", "true", "true").unwrap();

        assert_eq!(read(&with_suffix(&live, ".old")), "old-config");
        assert!(!with_suffix(&live, ".bak").exists());
    }

    /// A5：重启命令成功退出但 xray 不可用（健康检查失败）时必须回滚旧配置
    /// 并再次重启；ApplyResult 的错误信息要说明回滚结果。
    #[cfg(unix)]
    #[test]
    fn health_check_failure_rolls_back_and_restarts_previous_config() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new();
        let counter = dir.path().join("restarts");
        let script = dir.path().join("restart.sh");
        // 重启命令自身总是成功：只有健康检查能发现「xray 其实没起来」。
        std::fs::write(
            &script,
            format!("#!/bin/sh\necho x >> \"{}\"\nexit 0\n", counter.display()),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let live = dir.path().join("config.json");
        std::fs::write(&live, "old-config").unwrap();
        let err = apply_xray_atomic(
            &live,
            b"new-config",
            "true",
            ".bak",
            script.to_str().unwrap(),
            "false",
        )
        .unwrap_err();
        let message = err.to_string();

        assert!(message.contains("健康检查"), "{message}");
        assert!(message.contains("回滚"), "{message}");
        assert_eq!(read(&live), "old-config", "健康检查失败必须还原旧配置");
        assert_eq!(
            std::fs::read_to_string(&counter)
                .unwrap_or_default()
                .lines()
                .count(),
            2,
            "新配置重启一次 + 回滚后重启一次"
        );
        assert!(!xray_staging_path(&live).exists(), "回滚后不能残留临时文件");
    }

    /// A5：健康检查通过时新配置保留，不触发回滚。
    #[test]
    fn health_check_success_keeps_the_new_config() {
        let dir = TempDir::new();
        let live = dir.path().join("config.json");
        std::fs::write(&live, "old-config").unwrap();

        apply_xray_atomic(&live, b"new-config", "true", ".bak", "true", "true").unwrap();
        assert_eq!(read(&live), "new-config");
    }

    /// A5：重启命令失败 + 回滚后再次重启也失败时，错误里必须同时说明两者，
    /// 不能把「回滚命令执行过了」当成成功。
    #[test]
    fn rollback_restart_failure_is_reported() {
        let dir = TempDir::new();
        let live = dir.path().join("config.json");
        std::fs::write(&live, "old-config").unwrap();

        let err =
            apply_xray_atomic(&live, b"new-config", "true", ".bak", "false", "true").unwrap_err();
        let message = err.to_string();
        assert!(message.contains("重启 xray 失败"), "{message}");
        assert!(message.contains("回滚"), "{message}");
        assert!(message.contains("回滚后重启失败"), "{message}");
        assert_eq!(read(&live), "old-config");
    }

    /// A4：配置未变化（且缓存持久化后重启进程）不再重启 xray；配置或受管
    /// 文件变化时必须重启。同时验证状态缓存文件落到 state_dir。
    #[cfg(unix)]
    #[tokio::test]
    async fn unchanged_config_is_not_restarted_across_process_restart() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new();
        let counter = dir.path().join("restarts");
        let script = dir.path().join("restart.sh");
        std::fs::write(
            &script,
            format!("#!/bin/sh\necho x >> \"{}\"\nexit 0\n", counter.display()),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let cert = dir.path().join("cert.pem");
        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"{}\"\n\
             stats_query_command = \"true\"\n\
             state_dir = \"{}\"\n",
            dir.path().join("config.json").display(),
            script.display(),
            dir.path().display()
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let state = DesiredState {
            version: 7,
            // 这个用例验证的只是“配置变化会触发重启”，不依赖真实端口；
            // 用空闲端口会在并发测试里被别的用例抢走并误触端口预检。
            xray: serde_json::json!({"inbounds": []}),
            files: vec![pierwave_proto::ManagedFile {
                path: cert.display().to_string(),
                content: "CERT-A".into(),
                mode: 0o600,
            }],
            agent_upgrade: None,
            forwards: Vec::new(),
            nodes: Vec::new(),
        };
        let restarts = || {
            std::fs::read_to_string(&counter)
                .unwrap_or_default()
                .lines()
                .count()
        };

        let mut engines = test_engines(dir.path());
        let local = test_local(dir.path());
        let outcome = apply_state(&state, &cfg, &mut engines, &local, false).await;
        assert!(outcome.result.ok, "{:?}", outcome.result.error);
        assert_eq!(restarts(), 1, "首次应用必须重启一次");
        assert_eq!(local.applied_version(), 7);
        assert!(
            state::applied_path(dir.path()).is_file(),
            "状态文件必须落盘，供进程重启后比较"
        );

        // 模拟 Agent 重启：从磁盘重新加载缓存，再收到同一份期望态。
        let restarted = LocalState::load(&cfg);
        assert_eq!(restarted.applied_version(), 7);
        let mut engines = test_engines(dir.path());
        let outcome = apply_state(&state, &cfg, &mut engines, &restarted, false).await;
        assert!(outcome.result.ok);
        assert_eq!(restarts(), 1, "配置未变：重启进程后也不能再 restart");

        // 同一版本、证书内容变化（轮换）：必须重启让 xray 重新加载文件。
        let rotated = DesiredState {
            files: vec![pierwave_proto::ManagedFile {
                path: cert.display().to_string(),
                content: "CERT-B".into(),
                mode: 0o600,
            }],
            ..state.clone()
        };
        let mut engines = test_engines(dir.path());
        let outcome = apply_state(&rotated, &cfg, &mut engines, &restarted, false).await;
        assert!(outcome.result.ok);
        assert_eq!(restarts(), 2, "受管文件变化必须 restart");

        // 同一版本的 xray 配置变化：同样必须重启。
        let changed = DesiredState {
            xray: serde_json::json!({"log": {"loglevel": "debug"}}),
            ..state.clone()
        };
        let mut engines = test_engines(dir.path());
        let outcome = apply_state(&changed, &cfg, &mut engines, &restarted, false).await;
        assert!(outcome.result.ok);
        assert_eq!(restarts(), 3, "xray 配置变化必须 restart");
    }

    /// xray 配置里含用户凭据/私钥引用：线上文件与备份都必须是 0600，
    /// 即使上一版配置是 0644 也要在替换时一并收紧。
    #[cfg(unix)]
    #[test]
    fn xray_config_and_backup_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new();
        let live = dir.path().join("config.json");
        std::fs::write(&live, "old-config").unwrap();
        std::fs::set_permissions(&live, std::fs::Permissions::from_mode(0o644)).unwrap();

        apply_xray_atomic(&live, b"new-config", "true", ".bak", "true", "true").unwrap();

        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&live), 0o600, "xray 配置必须是 0600");
        assert_eq!(
            mode(&with_suffix(&live, ".bak")),
            0o600,
            "xray 配置备份必须是 0600"
        );
    }

    /// 升级前的旧文件大多是 0644：启动自检必须自动收紧，而不是要求用户手动 chmod。
    #[cfg(unix)]
    #[test]
    fn startup_hardening_tightens_legacy_wide_files() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new();
        let config = dir.path().join("config.toml");
        let xray = dir.path().join("xray/config.json");
        let backup = with_suffix(&xray, ".bak");
        let state_dir = dir.path().join("state");
        let realm_config = state_dir.join(realm::CONFIG_FILE_NAME);
        let nft_script = state_dir.join(nftables::SCRIPT_FILE_NAME);
        std::fs::create_dir_all(xray.parent().unwrap()).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();

        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             state_dir = \"{}\"\n",
            xray.display(),
            state_dir.display()
        );
        let cfg: Config = toml::from_str(&toml).unwrap();

        for path in [&config, &xray, &backup, &realm_config, &nft_script] {
            std::fs::write(path, b"secret").unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        harden_existing_secret_files(&cfg, &config);

        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        for path in [&config, &xray, &backup, &realm_config, &nft_script] {
            assert_eq!(mode(path), 0o600, "{} 启动后必须是 0600", path.display());
        }
        assert_eq!(mode(&state_dir), 0o700, "state_dir 必须是 0700");
    }

    #[test]
    fn empty_test_command_rejects_apply() {
        let dir = TempDir::new();
        let live = dir.path().join("config.json");
        std::fs::write(&live, "old-config").unwrap();

        let err =
            apply_xray_atomic(&live, b"new-config", "  ", ".bak", "true", "true").unwrap_err();

        assert!(err.to_string().contains("xray_test_command"), "{err}");
        assert_eq!(read(&live), "old-config");
        assert!(!xray_staging_path(&live).exists());
    }

    /// 用假 xray 脚本验证：错误回传会去掉 ANSI，并把长输出截断到 2KB。
    #[cfg(unix)]
    #[test]
    fn validation_error_includes_ansi_stripped_and_truncated_output() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new();
        let script = dir.path().join("bad-xray");
        let body = format!(
            "#!/bin/sh\nprintf '\\033[31m{}\\033[0m\\n' >&2\nexit 2\n",
            "x".repeat(3000)
        );
        std::fs::write(&script, body).unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();

        let live = dir.path().join("config.json");
        std::fs::write(&live, "old-config").unwrap();
        let err = apply_xray_atomic(
            &live,
            b"new-config",
            script.to_str().unwrap(),
            ".bak",
            "true",
            "true",
        )
        .unwrap_err();
        let msg = err.to_string();

        assert!(msg.contains("校验失败"), "{msg}");
        assert!(!msg.contains('\u{1b}'), "错误里不应残留 ANSI: {msg}");
        assert!(msg.contains("已截断"), "超长输出应被截断: {}", msg.len());
        assert!(msg.len() < ERROR_OUTPUT_LIMIT + 128, "输出应限制在 2KB");
        assert_eq!(read(&live), "old-config");
        assert!(!xray_staging_path(&live).exists());
    }

    /// ApplyResult.error 必须带上 xray 校验命令的具体 stderr（端口占用 / 证书
    /// 解析失败 / invalid config），而不是只有一句通用失败；超长输出仍被截断。
    #[cfg(unix)]
    #[tokio::test]
    async fn apply_result_carries_xray_validation_stderr() {
        let dir = TempDir::new();
        let script = dir.path().join("bad-xray.sh");
        write_exec_script(
            &script,
            "#!/bin/sh\n\
             printf 'validating config\\n'\n\
             i=0\n\
             while [ $i -lt 300 ]; do printf 'xxxxxxxxxx' >&2; i=$((i+1)); done\n\
             printf '\\nfailed to load certificate: tls: failed to parse certificate\\n' >&2\n\
             printf 'failed to listen: address already in use (invalid config)\\n' >&2\n\
             exit 2\n",
        );
        let xray_path = dir.path().join("config.json");
        std::fs::write(&xray_path, "old-config").unwrap();
        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"{}\"\n\
             restart_command = \"true\"\n\
             stats_query_command = \"true\"\n\
             state_dir = \"{}\"\n",
            xray_path.display(),
            script.display(),
            dir.path().display(),
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let xray_port = free_tcp_port();
        let state = desired_with_xray(3, serde_json::json!({"inbounds": [{"port": xray_port}]}));
        let local = test_local(dir.path());
        let mut engines = test_engines(dir.path());

        let outcome = apply_state(&state, &cfg, &mut engines, &local, false).await;

        assert!(!outcome.result.ok);
        let error = outcome.result.error.expect("校验失败必须带 error");
        assert!(error.contains("校验失败"), "{error}");
        assert!(
            error.contains("failed to load certificate"),
            "证书解析失败原因必须透传：{error}"
        );
        assert!(
            error.contains("address already in use"),
            "端口绑定失败原因必须透传：{error}"
        );
        assert!(error.contains("invalid config"), "{error}");
        assert!(
            error.contains("已截断"),
            "超长校验输出必须截断：{}",
            error.len()
        );
        assert!(
            error.len() <= ERROR_OUTPUT_LIMIT + 256,
            "ApplyResult.error 不应无限增长：{}",
            error.len()
        );
        assert_eq!(read(&xray_path), "old-config", "校验失败不能覆盖线上配置");
        assert_eq!(local.applied_version(), 0, "校验失败不能写已应用缓存");
        assert!(!xray_staging_path(&xray_path).exists());
    }

    /// 健康检查失败必须带探测命令的 stderr，并附上最近 xray 日志（真正说明
    /// 端口占用 / 证书解析失败 / invalid config 的 unit 日志）。
    #[cfg(unix)]
    #[tokio::test]
    async fn apply_result_health_failure_includes_probe_and_xray_log_detail() {
        let dir = TempDir::new();
        let health = dir.path().join("health.sh");
        write_exec_script(
            &health,
            "#!/bin/sh\n\
             printf 'rpc error: code = Unavailable desc = connection error: dial tcp 127.0.0.1:10085: connect: connection refused\\n' >&2\n\
             exit 1\n",
        );
        let log_script = dir.path().join("xray-log.sh");
        write_exec_script(
            &log_script,
            "#!/bin/sh\n\
             printf '2026/12/17 [Warning] failed to start: app/proxyman/inbound: failed to listen TCP on 443: listen tcp 0.0.0.0:443: bind: address already in use\\n'\n\
             exit 0\n",
        );
        let xray_path = dir.path().join("config.json");
        std::fs::write(&xray_path, "old-config").unwrap();
        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"true\"\n\
             stats_query_command = \"sh {}\"\n\
             health_check_attempts = 1\n\
             health_check_interval_ms = 0\n\
             health_check_timeout_ms = 10000\n\
             xray_log_command = \"{}\"\n\
             state_dir = \"{}\"\n",
            xray_path.display(),
            health.display(),
            log_script.display(),
            dir.path().display(),
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let xray_port = free_tcp_port();
        let state = desired_with_xray(3, serde_json::json!({"inbounds": [{"port": xray_port}]}));
        let local = test_local(dir.path());
        let mut engines = test_engines(dir.path());

        let outcome = apply_state(&state, &cfg, &mut engines, &local, false).await;

        assert!(!outcome.result.ok);
        let error = outcome.result.error.expect("健康检查失败必须带 error");
        assert!(error.contains("健康检查失败"), "{error}");
        assert!(
            error.contains("connection refused"),
            "健康检查命令的 stderr 必须透传：{error}"
        );
        assert!(
            error.contains("address already in use")
                && error.contains("failed to listen TCP on 443"),
            "最近 xray 日志必须带上可操作原因：{error}"
        );
        assert!(error.contains("回滚"), "{error}");
        assert_eq!(read(&xray_path), "old-config", "健康检查失败必须回滚旧配置");
        assert_eq!(local.applied_version(), 0, "失败不能写已应用缓存");
    }

    /// 成功时 ApplyResult.error 必须是 None，且不应为了报错去执行日志采集。
    #[cfg(unix)]
    #[tokio::test]
    async fn successful_apply_result_has_no_error_and_skips_log_capture() {
        let dir = TempDir::new();
        let marker = dir.path().join("log-ran");
        let log_script = dir.path().join("xray-log.sh");
        write_exec_script(
            &log_script,
            &format!(
                "#!/bin/sh\ntouch \"{}\"\necho should-not-run\nexit 0\n",
                marker.display()
            ),
        );
        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"true\"\n\
             stats_query_command = \"true\"\n\
             xray_log_command = \"{}\"\n\
             state_dir = \"{}\"\n",
            dir.path().join("config.json").display(),
            log_script.display(),
            dir.path().display(),
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let state = desired_with_xray(4, serde_json::json!({"inbounds": []}));
        let local = test_local(dir.path());
        let mut engines = test_engines(dir.path());

        let outcome = apply_state(&state, &cfg, &mut engines, &local, false).await;

        assert!(outcome.result.ok, "{:?}", outcome.result.error);
        assert_eq!(outcome.result.error, None, "成功时不能带 error");
        assert_eq!(local.applied_version(), 4);
        assert!(!marker.exists(), "成功路径不应执行日志采集");
    }

    /// 第八轮：健康检查失败后必须**先**发送早期失败 `ApplyResult`，再执行回滚。
    ///
    /// 早期结果带阶段与健康检查详情（不声称回滚已完成）；回滚完成后仍照常
    /// 发送最终失败结果。回滚前不能先等最近日志采集（它单独有 10s 超时）。
    #[cfg(unix)]
    #[tokio::test]
    async fn health_failure_reports_early_result_before_rollback() {
        let dir = TempDir::new();
        let restart_counter = dir.path().join("restarts");
        let restart = dir.path().join("restart.sh");
        write_exec_script(
            &restart,
            &format!(
                "#!/bin/sh\necho x >> \"{}\"\nexit 0\n",
                restart_counter.display()
            ),
        );
        let health = dir.path().join("health.sh");
        write_exec_script(
            &health,
            "#!/bin/sh\n\
             printf 'rpc error: dial tcp 127.0.0.1:10085: connect: connection refused\\n' >&2\n\
             exit 1\n",
        );
        let log_marker = dir.path().join("log-ran");
        let log_script = dir.path().join("xray-log.sh");
        write_exec_script(
            &log_script,
            &format!(
                "#!/bin/sh\ntouch \"{}\"\n\
                 printf 'failed to listen tcp 0.0.0.0:443: bind: address already in use\\n'\n\
                 exit 0\n",
                log_marker.display()
            ),
        );
        let xray_path = dir.path().join("config.json");
        std::fs::write(&xray_path, "old-config").unwrap();
        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"{}\"\n\
             stats_query_command = \"sh {}\"\n\
             health_check_attempts = 1\n\
             health_check_interval_ms = 0\n\
             health_check_timeout_ms = 10000\n\
             xray_log_command = \"{}\"\n\
             state_dir = \"{}\"\n",
            xray_path.display(),
            restart.display(),
            health.display(),
            log_script.display(),
            dir.path().display(),
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let xray_port = free_tcp_port();
        let state = desired_with_xray(3, serde_json::json!({"inbounds": [{"port": xray_port}]}));
        let local = test_local(dir.path());
        let mut engines = test_engines(dir.path());
        let restart_count = |path: &Path| {
            std::fs::read_to_string(path)
                .unwrap_or_default()
                .lines()
                .count()
        };

        let mut early = Vec::new();
        let mut inspect = |result: ApplyResult| {
            assert_ne!(
                read(&xray_path),
                "old-config",
                "早期上报时还没开始回滚（线上仍是新配置）"
            );
            assert!(
                read(&xray_path).contains("inbounds"),
                "早期上报时线上应是刚写入的新配置"
            );
            assert_eq!(
                restart_count(&restart_counter),
                1,
                "早期上报时只应执行过新配置那一次重启"
            );
            assert!(
                !log_marker.exists(),
                "早期上报不能等最近日志采集（它有 10s 超时）"
            );
            early.push(result);
        };
        let outcome = apply_state_with_reporter(
            &state,
            &cfg,
            &mut engines,
            &local,
            false,
            &mut EarlyApplyReporter::Callback(&mut inspect),
        )
        .await;

        assert!(!outcome.result.ok);
        assert_eq!(early.len(), 1, "一次健康检查失败只应早报一次：{early:?}");
        let early_result = &early[0];
        assert_eq!(early_result.version, 3);
        assert!(!early_result.ok);
        let early_error = early_result.error.as_deref().expect("早期失败必须带 error");
        assert!(
            early_error.starts_with("[agent.apply.early]"),
            "早期失败必须带稳定标记：{early_error}"
        );
        assert!(
            early_error.contains("阶段 / stage: 健康检查 / health-check"),
            "早期失败必须带阶段：{early_error}"
        );
        assert!(
            early_error.contains("connection refused"),
            "早期失败必须带健康检查命令的输出详情：{early_error}"
        );
        assert!(
            !early_error.contains("已恢复上一版配置"),
            "早期上报不能声称回滚已完成：{early_error}"
        );

        let final_error = outcome
            .result
            .error
            .as_deref()
            .expect("最终失败必须带 error");
        assert!(final_error.contains("connection refused"), "{final_error}");
        assert!(
            final_error.contains("address already in use")
                && final_error.contains("failed to listen tcp 0.0.0.0:443"),
            "最终结果仍要带最近日志详情：{final_error}"
        );
        assert!(final_error.contains("已恢复上一版配置"), "{final_error}");
        assert_eq!(read(&xray_path), "old-config", "健康检查失败仍必须回滚");
        assert_eq!(
            restart_count(&restart_counter),
            2,
            "只应有新配置重启 + 回滚重启各一次，不能重复应用"
        );
        assert!(
            log_marker.exists(),
            "最终结果会附带最近日志，日志采集仍要执行"
        );
        assert_eq!(local.applied_version(), 0, "失败不能写已应用缓存");

        // 失败后缓存不变、重试语义不变：同一版本再次下发仍会重新收敛，
        // 并再次各发一次早期失败与最终失败（不会因为早报而跳过回滚或缓存）。
        let mut early_retry = Vec::new();
        let mut inspect_retry = |result: ApplyResult| early_retry.push(result);
        let retry = apply_state_with_reporter(
            &state,
            &cfg,
            &mut engines,
            &local,
            false,
            &mut EarlyApplyReporter::Callback(&mut inspect_retry),
        )
        .await;
        assert!(!retry.result.ok);
        assert_eq!(early_retry.len(), 1, "重试失败同样只早报一次");
        assert_eq!(
            restart_count(&restart_counter),
            4,
            "重试会再应用并回滚一轮，不会因上一次失败而停止"
        );
        assert_eq!(read(&xray_path), "old-config");
        assert_eq!(local.applied_version(), 0);
    }

    /// 第八轮：校验失败也要带阶段与 stderr 详情先上报；它不写线上文件、不回滚。
    #[cfg(unix)]
    #[tokio::test]
    async fn validation_failure_reports_early_result_with_detail() {
        let dir = TempDir::new();
        let bad = dir.path().join("bad-xray.sh");
        write_exec_script(
            &bad,
            "#!/bin/sh\n\
             printf 'failed to load certificate: tls: failed to parse certificate\\n' >&2\n\
             printf 'failed to listen: address already in use\\n' >&2\n\
             exit 2\n",
        );
        let xray_path = dir.path().join("config.json");
        std::fs::write(&xray_path, "old-config").unwrap();
        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"{}\"\n\
             restart_command = \"true\"\n\
             stats_query_command = \"true\"\n\
             state_dir = \"{}\"\n",
            xray_path.display(),
            bad.display(),
            dir.path().display(),
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let xray_port = free_tcp_port();
        let state = desired_with_xray(5, serde_json::json!({"inbounds": [{"port": xray_port}]}));
        let local = test_local(dir.path());
        let mut engines = test_engines(dir.path());

        let mut early = Vec::new();
        let mut inspect = |result: ApplyResult| {
            assert_eq!(read(&xray_path), "old-config", "校验失败不能覆盖线上配置");
            early.push(result);
        };
        let outcome = apply_state_with_reporter(
            &state,
            &cfg,
            &mut engines,
            &local,
            false,
            &mut EarlyApplyReporter::Callback(&mut inspect),
        )
        .await;

        assert!(!outcome.result.ok);
        assert_eq!(early.len(), 1, "校验失败只应早报一次：{early:?}");
        let early_error = early[0].error.as_deref().expect("早期失败必须带 error");
        assert_eq!(early[0].version, 5);
        assert!(!early[0].ok);
        assert!(
            early_error.contains("阶段 / stage: 校验 / validate"),
            "校验失败必须带阶段：{early_error}"
        );
        assert!(
            early_error.contains("failed to load certificate")
                && early_error.contains("address already in use"),
            "校验失败必须带命令输出详情：{early_error}"
        );
        let final_error = outcome
            .result
            .error
            .as_deref()
            .expect("最终失败必须带 error");
        assert!(final_error.contains("校验失败"), "{final_error}");
        assert!(
            final_error.contains("failed to load certificate"),
            "{final_error}"
        );
        assert_eq!(read(&xray_path), "old-config");
        assert!(!xray_staging_path(&xray_path).exists());
        assert!(
            !with_suffix(&xray_path, ".bak").exists(),
            "校验失败不应产生备份"
        );
        assert_eq!(local.applied_version(), 0);
    }

    /// 第八轮：重启失败（同样会触发回滚）也要先发早期失败，再回滚。
    #[cfg(unix)]
    #[tokio::test]
    async fn restart_failure_reports_early_result_with_stage() {
        let dir = TempDir::new();
        let xray_path = dir.path().join("config.json");
        std::fs::write(&xray_path, "old-config").unwrap();
        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"false\"\n\
             stats_query_command = \"true\"\n\
             health_check_attempts = 1\n\
             health_check_interval_ms = 0\n\
             state_dir = \"{}\"\n",
            xray_path.display(),
            dir.path().display(),
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let state = desired_with_xray(6, serde_json::json!({"inbounds": []}));
        let local = test_local(dir.path());
        let mut engines = test_engines(dir.path());

        let mut early = Vec::new();
        let mut inspect = |result: ApplyResult| {
            assert_ne!(
                read(&xray_path),
                "old-config",
                "重启失败后必须先上报，再恢复线上配置"
            );
            early.push(result);
        };
        let outcome = apply_state_with_reporter(
            &state,
            &cfg,
            &mut engines,
            &local,
            false,
            &mut EarlyApplyReporter::Callback(&mut inspect),
        )
        .await;

        assert!(!outcome.result.ok);
        assert_eq!(early.len(), 1, "重启失败只应早报一次：{early:?}");
        let early_error = early[0].error.as_deref().expect("早期失败必须带 error");
        assert!(
            early_error.contains("阶段 / stage: 重启 xray / restart"),
            "{early_error}"
        );
        assert!(early_error.contains("重启 xray 失败"), "{early_error}");
        assert!(!early_error.contains("已恢复上一版配置"), "{early_error}");
        let final_error = outcome
            .result
            .error
            .as_deref()
            .expect("最终失败必须带 error");
        assert!(final_error.contains("已恢复上一版配置"), "{final_error}");
        assert_eq!(read(&xray_path), "old-config");
        assert_eq!(local.applied_version(), 0);
    }

    /// 第九轮：新节点端口被外部占用 → 写配置 / 重启 xray 之前就失败。
    /// 不写新配置、不重启、不回滚，旧节点（旧端口监听）继续可用；错误带
    /// 稳定 `port_preflight` 标记、端口与 `address in use`，并走现有早期
    /// ApplyResult（主控据此判定确定性失败、不自动重试）。
    #[cfg(unix)]
    #[tokio::test]
    async fn occupied_new_port_fails_preflight_without_restart_or_rollback() {
        let dir = TempDir::new();
        let counter = dir.path().join("restarts");
        let restart = dir.path().join("restart.sh");
        write_exec_script(
            &restart,
            &format!("#!/bin/sh\necho x >> \"{}\"\nexit 0\n", counter.display()),
        );
        let xray_path = dir.path().join("config.json");
        let old_port = free_tcp_port();
        let old_text = serde_json::to_string_pretty(&serde_json::json!({
            "inbounds": [
                {"listen": "127.0.0.1", "port": old_port, "protocol": "vless", "settings": {}}
            ]
        }))
        .unwrap();
        std::fs::write(&xray_path, &old_text).unwrap();
        // 旧节点仍在监听；新端口被外部进程占住。
        let old_listener = std::net::TcpListener::bind(("127.0.0.1", old_port)).unwrap();
        let occupied = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let occupied_port = occupied.local_addr().unwrap().port();

        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"{}\"\n\
             stats_query_command = \"true\"\n\
             state_dir = \"{}\"\n",
            xray_path.display(),
            restart.display(),
            dir.path().display(),
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let state = desired_with_xray(
            3,
            serde_json::json!({"inbounds": [
                {"listen": "127.0.0.1", "port": old_port, "protocol": "vless", "settings": {}},
                {"listen": "127.0.0.1", "port": occupied_port, "protocol": "vless", "settings": {}}
            ]}),
        );
        let local = test_local(dir.path());
        let mut engines = test_engines(dir.path());
        let mut early = Vec::new();
        let mut inspect = |result: ApplyResult| early.push(result);
        let outcome = apply_state_with_reporter(
            &state,
            &cfg,
            &mut engines,
            &local,
            false,
            &mut EarlyApplyReporter::Callback(&mut inspect),
        )
        .await;

        assert!(!outcome.result.ok, "端口被占用必须失败");
        assert_eq!(early.len(), 1, "端口预检失败只应早报一次：{early:?}");
        let early_error = early[0].error.as_deref().expect("早期失败必须带 error");
        assert!(
            early_error.starts_with("[agent.apply.early]"),
            "{early_error}"
        );
        assert!(
            early_error.contains("阶段 / stage: 端口预检 / port preflight"),
            "{early_error}"
        );
        assert!(
            early_error.contains("[agent.apply.port_preflight]"),
            "{early_error}"
        );
        assert!(
            early_error.contains(&occupied_port.to_string()),
            "{early_error}"
        );
        assert!(early_error.contains("address in use"), "{early_error}");

        let final_error = outcome
            .result
            .error
            .as_deref()
            .expect("最终失败必须带 error");
        assert!(final_error.contains("port_preflight"), "{final_error}");
        assert!(
            final_error.contains(&occupied_port.to_string()),
            "{final_error}"
        );
        assert!(final_error.contains("address in use"), "{final_error}");
        assert!(
            !final_error.contains("已恢复上一版配置"),
            "端口预检失败没有改配置，不能触发回滚：{final_error}"
        );
        assert_eq!(read(&xray_path), old_text, "预检失败不能写线上配置");
        assert_eq!(
            std::fs::read_to_string(&counter)
                .unwrap_or_default()
                .lines()
                .count(),
            0,
            "预检失败不能重启 xray"
        );
        assert!(
            !xray_staging_path(&xray_path).exists(),
            "预检失败不能写临时配置"
        );
        assert!(
            !with_suffix(&xray_path, ".bak").exists(),
            "预检失败不能产生备份"
        );
        assert_eq!(local.applied_version(), 0);
        // 旧节点仍在监听，旧配置没有被换掉。
        std::net::TcpStream::connect(("127.0.0.1", old_port)).expect("旧节点必须持续可用");
        drop(old_listener);
        drop(occupied);
    }

    /// 第十四轮：xray 端口预检失败不能跳过独立转发引擎的删除 / 更新。
    /// 失败结果仍是 ok=false（不能谎报全部成功），但错误里要如实带出
    /// `[agent.apply.forwards_applied]`，并且旧监听端口确实被释放。
    #[cfg(unix)]
    #[tokio::test]
    async fn preflight_failure_still_applies_forward_removals() {
        let dir = TempDir::new();
        let xray_path = dir.path().join("config.json");
        let old_port = free_tcp_port();
        let old_config = serde_json::json!({
            "inbounds": [
                {"listen": "127.0.0.1", "port": old_port, "protocol": "vless", "settings": {}}
            ]
        });
        std::fs::write(&xray_path, serde_json::to_string(&old_config).unwrap()).unwrap();
        let occupied = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let occupied_port = occupied.local_addr().unwrap().port();

        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"true\"\n\
             stats_query_command = \"true\"\n\
             state_dir = \"{}\"\n",
            xray_path.display(),
            dir.path().display(),
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let local = test_local(dir.path());
        let mut engines = test_engines(dir.path());

        let forward_port = free_tcp_port();
        let mut forward = test_forward("f1");
        forward.listen_port = i64::from(forward_port);
        let mut first = desired_with_xray(1, old_config.clone());
        first.forwards = vec![forward];
        let outcome = apply_state(&first, &cfg, &mut engines, &local, false).await;
        assert!(
            outcome.result.ok,
            "建立旧监听不应失败：{:?}",
            outcome.result
        );
        assert!(
            engines
                .status_snapshot()
                .iter()
                .any(|status| status.id == "f1" && status.listening),
            "旧转发监听必须已建立"
        );
        std::net::TcpStream::connect(("127.0.0.1", forward_port)).expect("旧转发端口必须可连接");

        // 新 xray 配置多了一个被外部占住的入站端口 → 预检失败；转发期望态
        // 同时把 f1 删除。删除必须真正停掉旧监听。
        let new_xray = serde_json::json!({
            "inbounds": [
                {"listen": "127.0.0.1", "port": old_port, "protocol": "vless", "settings": {}},
                {"listen": "127.0.0.1", "port": occupied_port, "protocol": "vless", "settings": {}}
            ]
        });
        let second = desired_with_xray(2, new_xray);
        let outcome = apply_state(&second, &cfg, &mut engines, &local, false).await;
        assert!(!outcome.result.ok, "xray 预检失败不能报 ok=true");
        let error = outcome.result.error.expect("失败必须带 error");
        assert!(error.contains("port_preflight"), "{error}");
        assert!(
            error.contains("[agent.apply.forwards_applied]"),
            "失败结果必须说明转发已经应用：{error}"
        );
        assert!(
            engines.status_snapshot().is_empty(),
            "被删除的转发不能再出现在状态里：{:?}",
            engines.status_snapshot()
        );
        assert!(
            std::net::TcpStream::connect(("127.0.0.1", forward_port)).is_err(),
            "预检失败时也必须真正停止被删除的转发监听"
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(
                &std::fs::read_to_string(&xray_path).unwrap()
            )
            .unwrap(),
            old_config,
            "预检失败仍不能改动线上 xray 配置"
        );
        drop(occupied);
    }

    /// 第九轮：旧配置里已在监听的同端口（含 listen 从 127.0.0.1 改成
    /// 0.0.0.0、以及 API 10085）必须跳过，不能把运行中的 xray 误报成冲突。
    #[cfg(unix)]
    #[tokio::test]
    async fn same_port_used_by_current_xray_is_not_a_preflight_conflict() {
        let dir = TempDir::new();
        let counter = dir.path().join("restarts");
        let restart = dir.path().join("restart.sh");
        write_exec_script(
            &restart,
            &format!("#!/bin/sh\necho x >> \"{}\"\nexit 0\n", counter.display()),
        );
        let xray_path = dir.path().join("config.json");
        let port = free_tcp_port();
        let old_config = serde_json::json!({"inbounds": [
            {"listen": "127.0.0.1", "port": port, "protocol": "vless", "settings": {}},
            {
                "tag": "api", "listen": "127.0.0.1", "port": 10085,
                "protocol": "dokodemo-door", "settings": {"network": "tcp"}
            }
        ]});
        std::fs::write(&xray_path, serde_json::to_string(&old_config).unwrap()).unwrap();
        // 模拟当前 xray 还占着这个端口。
        let current = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"{}\"\n\
             stats_query_command = \"true\"\n\
             state_dir = \"{}\"\n",
            xray_path.display(),
            restart.display(),
            dir.path().display(),
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let state = desired_with_xray(
            4,
            serde_json::json!({"inbounds": [
                {"listen": "0.0.0.0", "port": port, "protocol": "vless", "settings": {}},
                {
                    "tag": "api", "listen": "127.0.0.1", "port": 10085,
                    "protocol": "dokodemo-door", "settings": {"network": "tcp"}
                }
            ]}),
        );
        let local = test_local(dir.path());
        let mut engines = test_engines(dir.path());
        let outcome = apply_state(&state, &cfg, &mut engines, &local, false).await;

        assert!(outcome.result.ok, "{:?}", outcome.result.error);
        assert_eq!(
            std::fs::read_to_string(&counter)
                .unwrap_or_default()
                .lines()
                .count(),
            1,
            "同端口已由当前 xray 使用，不是端口冲突，应正常应用并重启"
        );
        assert_eq!(local.applied_version(), 4);
        drop(current);
    }

    /// 第十轮：第一次预检通过后、真正替换 / 重启之前的第二次预检仍发现新端口
    /// 被抢走（测试 hook 在两次预检之间占住端口）→ 立即失败：删掉本次暂存
    /// 临时配置，不备份、不替换、不重启，旧配置与旧节点保持可用；错误保留
    /// `[agent.apply.port_preflight]` 标记并走现有早期 + 最终结果。
    #[cfg(unix)]
    #[tokio::test]
    async fn second_port_preflight_conflict_keeps_running_xray_and_does_not_restart() {
        let dir = TempDir::new();
        let counter = dir.path().join("restarts");
        let restart = dir.path().join("restart.sh");
        write_exec_script(
            &restart,
            &format!("#!/bin/sh\necho x >> \"{}\"\nexit 0\n", counter.display()),
        );
        let xray_path = dir.path().join("config.json");
        let old_port = free_tcp_port();
        let new_port = loop {
            let port = free_tcp_port();
            if port != old_port {
                break port;
            }
        };
        let old_text = serde_json::to_string_pretty(&serde_json::json!({"inbounds": [
            {"listen": "127.0.0.1", "port": old_port, "protocol": "vless", "settings": {}}
        ]}))
        .unwrap();
        std::fs::write(&xray_path, &old_text).unwrap();
        // 模拟当前运行中的 xray 仍占着旧端口。
        let old_listener = std::net::TcpListener::bind(("127.0.0.1", old_port)).unwrap();

        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"{}\"\n\
             stats_query_command = \"true\"\n\
             state_dir = \"{}\"\n",
            xray_path.display(),
            restart.display(),
            dir.path().display(),
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let state = desired_with_xray(
            8,
            serde_json::json!({"inbounds": [
                {"listen": "127.0.0.1", "port": old_port, "protocol": "vless", "settings": {}},
                {"listen": "127.0.0.1", "port": new_port, "protocol": "vless", "settings": {}}
            ]}),
        );
        let local = test_local(dir.path());
        let mut engines = test_engines(dir.path());

        // 第一次预检时 new_port 还是空闲的；hook 在临时配置写完、xray 校验
        // 通过、第二次预检开始前把它占住，确定的「第一次过、第二次冲突」时序。
        let grabbed: Arc<Mutex<Option<std::net::TcpListener>>> = Arc::new(Mutex::new(None));
        {
            let grabbed = grabbed.clone();
            *SECOND_PORT_PREFLIGHT_HOOK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Box::new(move || {
                *grabbed
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                    Some(std::net::TcpListener::bind(("127.0.0.1", new_port)).unwrap());
            }));
        }

        let mut early = Vec::new();
        let mut inspect = |result: ApplyResult| early.push(result);
        let outcome = apply_state_with_reporter(
            &state,
            &cfg,
            &mut engines,
            &local,
            false,
            &mut EarlyApplyReporter::Callback(&mut inspect),
        )
        .await;
        // 前一步若意外提前失败，别把 hook 留给后面的同线程测试。
        SECOND_PORT_PREFLIGHT_HOOK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();

        assert!(!outcome.result.ok, "第二次预检冲突必须失败");
        assert!(
            grabbed
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .is_some(),
            "注入 hook 必须真的在两次预检之间执行"
        );
        assert_eq!(early.len(), 1, "第二次预检失败只应早报一次：{early:?}");
        let early_error = early[0].error.as_deref().expect("早期失败必须带 error");
        assert!(
            early_error.starts_with("[agent.apply.early]"),
            "{early_error}"
        );
        assert!(
            early_error.contains("阶段 / stage: 端口预检 / port preflight"),
            "{early_error}"
        );
        assert!(
            early_error.contains("[agent.apply.port_preflight]"),
            "{early_error}"
        );
        assert!(early_error.contains(&new_port.to_string()), "{early_error}");
        assert!(early_error.contains("address in use"), "{early_error}");
        let final_error = outcome
            .result
            .error
            .as_deref()
            .expect("最终失败必须带 error");
        assert!(
            final_error.contains("[agent.apply.port_preflight]"),
            "{final_error}"
        );
        assert!(final_error.contains(&new_port.to_string()), "{final_error}");
        assert!(final_error.contains("address in use"), "{final_error}");
        assert!(
            !final_error.contains("已恢复上一版配置"),
            "第二次预检失败没有改线上配置，不能触发回滚：{final_error}"
        );
        assert_eq!(read(&xray_path), old_text, "第二次预检失败不能替换线上配置");
        assert!(
            !xray_staging_path(&xray_path).exists(),
            "第二次预检失败必须清理本次暂存的临时配置"
        );
        assert!(
            !with_suffix(&xray_path, ".bak").exists(),
            "第二次预检失败不能产生备份"
        );
        assert_eq!(
            std::fs::read_to_string(&counter)
                .unwrap_or_default()
                .lines()
                .count(),
            0,
            "第二次预检失败不能重启 xray"
        );
        assert_eq!(local.applied_version(), 0);
        // 旧节点仍在监听，旧配置没有被换掉。
        std::net::TcpStream::connect(("127.0.0.1", old_port)).expect("旧节点必须持续可用");
        drop(old_listener);
        drop(grabbed);
    }

    /// 第九轮：新端口空闲时预检通过并立即释放探测绑定；应用成功，之后同地址
    /// 仍可重新绑定（证明预检没有把 socket 留到 xray 启动时）。
    #[cfg(unix)]
    #[tokio::test]
    async fn free_new_port_passes_preflight_and_probe_binding_is_released() {
        let dir = TempDir::new();
        let counter = dir.path().join("restarts");
        let restart = dir.path().join("restart.sh");
        write_exec_script(
            &restart,
            &format!("#!/bin/sh\necho x >> \"{}\"\nexit 0\n", counter.display()),
        );
        let xray_path = dir.path().join("config.json");
        let old_port = free_tcp_port();
        let new_port = loop {
            let port = free_tcp_port();
            if port != old_port {
                break port;
            }
        };
        std::fs::write(
            &xray_path,
            serde_json::to_string(&serde_json::json!({"inbounds": [
                {"listen": "127.0.0.1", "port": old_port, "protocol": "vless", "settings": {}}
            ]}))
            .unwrap(),
        )
        .unwrap();
        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"{}\"\n\
             stats_query_command = \"true\"\n\
             state_dir = \"{}\"\n",
            xray_path.display(),
            restart.display(),
            dir.path().display(),
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let state = desired_with_xray(
            5,
            serde_json::json!({"inbounds": [
                {"listen": "127.0.0.1", "port": old_port, "protocol": "vless", "settings": {}},
                {"listen": "127.0.0.1", "port": new_port, "protocol": "vless", "settings": {}}
            ]}),
        );
        let local = test_local(dir.path());
        let mut engines = test_engines(dir.path());
        let outcome = apply_state(&state, &cfg, &mut engines, &local, false).await;

        assert!(outcome.result.ok, "{:?}", outcome.result.error);
        assert_eq!(local.applied_version(), 5);
        assert_eq!(
            std::fs::read_to_string(&counter)
                .unwrap_or_default()
                .lines()
                .count(),
            1
        );
        let rebound = std::net::TcpListener::bind(("127.0.0.1", new_port))
            .expect("预检绑定必须立即释放，端口应可再次绑定");
        drop(rebound);
    }

    /// 第九轮：UDP 入站（`settings.network` 含 udp）的端口被占也要在写入 /
    /// 重启前失败；错误要带端口、udp 与 `address in use`。
    #[cfg(unix)]
    #[tokio::test]
    async fn occupied_udp_inbound_port_fails_preflight_before_restart() {
        let dir = TempDir::new();
        let counter = dir.path().join("restarts");
        let restart = dir.path().join("restart.sh");
        write_exec_script(
            &restart,
            &format!("#!/bin/sh\necho x >> \"{}\"\nexit 0\n", counter.display()),
        );
        let xray_path = dir.path().join("config.json");
        let old_port = free_tcp_port();
        let old_text = serde_json::to_string(&serde_json::json!({"inbounds": [
            {"listen": "127.0.0.1", "port": old_port, "protocol": "vless", "settings": {}}
        ]}))
        .unwrap();
        std::fs::write(&xray_path, &old_text).unwrap();
        let (udp_port, _udp_socket) = occupied_udp_port();
        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"{}\"\n\
             stats_query_command = \"true\"\n\
             state_dir = \"{}\"\n",
            xray_path.display(),
            restart.display(),
            dir.path().display(),
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let state = desired_with_xray(
            6,
            serde_json::json!({"inbounds": [
                {"listen": "127.0.0.1", "port": old_port, "protocol": "vless", "settings": {}},
                {
                    "listen": "127.0.0.1", "port": udp_port, "protocol": "shadowsocks",
                    "settings": {"network": "tcp,udp"}
                }
            ]}),
        );
        let local = test_local(dir.path());
        let mut engines = test_engines(dir.path());
        let outcome = apply_state(&state, &cfg, &mut engines, &local, false).await;

        assert!(!outcome.result.ok);
        let error = outcome.result.error.as_deref().expect("必须带 error");
        assert!(error.contains("port_preflight"), "{error}");
        assert!(error.contains(&udp_port.to_string()), "{error}");
        assert!(error.contains("address in use"), "{error}");
        assert!(error.contains("udp"), "{error}");
        assert_eq!(read(&xray_path), old_text, "UDP 预检失败不能写配置");
        assert_eq!(
            std::fs::read_to_string(&counter)
                .unwrap_or_default()
                .lines()
                .count(),
            0,
            "UDP 预检失败不能重启 xray"
        );
        assert_eq!(local.applied_version(), 0);
    }

    /// 第九轮：API 入站端口（与业务节点一样参与预检）被占时提前失败，
    /// 不写配置、不重启；错误含端口与 `address in use`。
    #[cfg(unix)]
    #[tokio::test]
    async fn occupied_api_inbound_port_fails_preflight_before_restart() {
        let dir = TempDir::new();
        let counter = dir.path().join("restarts");
        let restart = dir.path().join("restart.sh");
        write_exec_script(
            &restart,
            &format!("#!/bin/sh\necho x >> \"{}\"\nexit 0\n", counter.display()),
        );
        let xray_path = dir.path().join("config.json");
        let old_port = free_tcp_port();
        let old_text = serde_json::to_string(&serde_json::json!({"inbounds": [
            {"listen": "127.0.0.1", "port": old_port, "protocol": "vless", "settings": {}}
        ]}))
        .unwrap();
        std::fs::write(&xray_path, &old_text).unwrap();
        let occupied = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let api_port = occupied.local_addr().unwrap().port();
        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"{}\"\n\
             stats_query_command = \"true\"\n\
             state_dir = \"{}\"\n",
            xray_path.display(),
            restart.display(),
            dir.path().display(),
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let state = desired_with_xray(
            7,
            serde_json::json!({"inbounds": [
                {"listen": "127.0.0.1", "port": old_port, "protocol": "vless", "settings": {}},
                {
                    "tag": "api", "listen": "127.0.0.1", "port": api_port,
                    "protocol": "dokodemo-door", "settings": {"network": "tcp"}
                }
            ]}),
        );
        let local = test_local(dir.path());
        let mut engines = test_engines(dir.path());
        let outcome = apply_state(&state, &cfg, &mut engines, &local, false).await;

        assert!(!outcome.result.ok);
        let error = outcome.result.error.as_deref().expect("必须带 error");
        assert!(error.contains("port_preflight"), "{error}");
        assert!(error.contains(&api_port.to_string()), "{error}");
        assert!(error.contains("address in use"), "{error}");
        assert_eq!(read(&xray_path), old_text, "API 预检失败不能写配置");
        assert_eq!(
            std::fs::read_to_string(&counter)
                .unwrap_or_default()
                .lines()
                .count(),
            0,
            "API 预检失败不能重启 xray"
        );
        assert_eq!(local.applied_version(), 0);
        drop(occupied);
    }

    /// 第八轮：成功路径只报一次 `ok = true`（error=null），绝不产生早期失败；
    /// 同一份期望态重放也同样不产生任何早期/误报。
    #[cfg(unix)]
    #[tokio::test]
    async fn successful_apply_reports_only_ok_and_no_early_failure() {
        let dir = TempDir::new();
        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"true\"\n\
             stats_query_command = \"true\"\n\
             state_dir = \"{}\"\n",
            dir.path().join("config.json").display(),
            dir.path().display(),
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let state = desired_with_xray(7, serde_json::json!({"inbounds": []}));
        let local = test_local(dir.path());
        let mut engines = test_engines(dir.path());

        let mut early = Vec::new();
        let mut inspect = |result: ApplyResult| early.push(result);
        let outcome = apply_state_with_reporter(
            &state,
            &cfg,
            &mut engines,
            &local,
            false,
            &mut EarlyApplyReporter::Callback(&mut inspect),
        )
        .await;
        assert!(outcome.result.ok, "{:?}", outcome.result.error);
        assert_eq!(outcome.result.error, None);
        assert_eq!(outcome.result.version, 7);
        assert!(early.is_empty(), "成功绝不能报早期失败：{early:?}");
        assert_eq!(local.applied_version(), 7);

        // 同一版本/同一指纹重放：配置未变且健康，直接返回 ok，仍无早期结果。
        let mut early_replay = Vec::new();
        let mut inspect_replay = |result: ApplyResult| early_replay.push(result);
        let replay = apply_state_with_reporter(
            &state,
            &cfg,
            &mut engines,
            &local,
            false,
            &mut EarlyApplyReporter::Callback(&mut inspect_replay),
        )
        .await;
        assert!(replay.result.ok, "{:?}", replay.result.error);
        assert_eq!(replay.result.error, None);
        assert!(
            early_replay.is_empty(),
            "重放成功不能误报早期失败：{early_replay:?}"
        );
    }

    /// 最近日志采集：只取末尾行、脱敏 UUID / 长十六进制 / Bearer / PEM 私钥，
    /// 超长时保留末尾并截断；采集失败不能覆盖原始失败原因。
    #[cfg(unix)]
    #[test]
    fn recent_xray_log_redacts_truncates_and_keeps_original_reason() {
        let dir = TempDir::new();
        let script = dir.path().join("xray-log.sh");
        let uuid = "123e4567-e89b-12d3-a456-426614174000";
        let long_hex = "a".repeat(64);
        write_exec_script(
            &script,
            &format!(
                "#!/bin/sh\n\
                 printf '2026/12/17 fake user {uuid} hex {long_hex}\\n'\n\
                 printf '%s\\n' 'Authorization: Bearer super-secret-token'\n\
                 printf '%s\\n' '-----BEGIN PRIVATE KEY-----'\n\
                 printf '%s\\n' 'MIIEowIBAAKCAQEAsecret'\n\
                 printf '%s\\n' '-----END PRIVATE KEY-----'\n\
                 printf 'failed to listen tcp 0.0.0.0:443: bind: address already in use\\n'\n\
                 exit 0\n"
            ),
        );

        let detail = recent_xray_log(script.to_str().unwrap()).expect("必须采到日志");
        assert!(detail.contains("address already in use"), "{detail}");
        assert!(detail.contains("<redacted-uuid>"), "{detail}");
        assert!(detail.contains("<redacted-hex>"), "{detail}");
        assert!(detail.contains("<redacted-token>"), "{detail}");
        assert!(detail.contains("<redacted>"), "{detail}");
        assert!(!detail.contains(uuid), "UUID 必须脱敏：{detail}");
        assert!(!detail.contains(&long_hex), "长十六进制必须脱敏：{detail}");
        assert!(!detail.contains("super-secret-token"), "{detail}");
        assert!(
            !detail.contains("MIIEowIBAAKCAQEAsecret"),
            "私钥内容必须脱敏：{detail}"
        );

        // 超过 30 行的旧日志被丢弃，最新一行保留。
        let script = dir.path().join("long-log.sh");
        write_exec_script(
            &script,
            "#!/bin/sh\n\
             i=1\n\
             while [ $i -le 40 ]; do printf 'old-log-line-%s\\n' \"$i\"; i=$((i+1)); done\n\
             printf 'newest failure: invalid config\\n'\n\
             exit 0\n",
        );
        let detail = recent_xray_log(script.to_str().unwrap()).expect("必须采到日志");
        assert!(
            detail.contains("newest failure: invalid config"),
            "{detail}"
        );
        assert!(
            !detail.contains("old-log-line-1\n"),
            "只保留末 30 行：{detail}"
        );

        // 单行超长日志：保留末尾，长度不超过 1KB + 标注。
        let script = dir.path().join("huge-log.sh");
        write_exec_script(
            &script,
            "#!/bin/sh\n\
             i=0\n\
             while [ $i -lt 5000 ]; do printf 'x'; i=$((i+1)); done\n\
             printf '\\nfinal error: bind: address already in use\\n'\n\
             exit 0\n",
        );
        let detail = recent_xray_log(script.to_str().unwrap()).expect("必须采到日志");
        assert!(
            detail.contains("final error: bind: address already in use"),
            "{detail}"
        );
        assert!(detail.contains("已截断较早输出"), "{}", detail.len());
        assert!(
            detail.len() <= XRAY_LOG_OUTPUT_LIMIT + 128,
            "{}",
            detail.len()
        );

        assert_eq!(
            with_recent_xray_log("original".into(), "/no/such/xray-log-command"),
            "original",
            "日志采集命令失败不得覆盖原始原因"
        );
        assert_eq!(with_recent_xray_log("original".into(), ""), "original");
    }

    #[test]
    fn strips_ansi_escape_sequences() {
        assert_eq!(strip_ansi("\u{1b}[31m失败\u{1b}[0m\r\n"), "失败\r\n");
        assert_eq!(strip_ansi("plain text"), "plain text");
        assert_eq!(strip_ansi("\u{1b}[1;32mok\u{1b}[m"), "ok");
    }

    #[test]
    fn truncates_output_to_limit_on_char_boundary() {
        let long = "错".repeat(2000);
        let out = truncate_output(&long, ERROR_OUTPUT_LIMIT);
        assert!(out.contains("已截断"));
        assert!(out.starts_with(&"错".repeat(ERROR_OUTPUT_LIMIT / 3)));
        assert!(out.len() <= ERROR_OUTPUT_LIMIT + 64);
        assert_eq!(truncate_output("短", ERROR_OUTPUT_LIMIT), "短");
    }

    #[test]
    fn appends_suffix_to_full_file_name() {
        assert_eq!(
            with_suffix(Path::new("/etc/xray/config.json"), ".new"),
            PathBuf::from("/etc/xray/config.json.new")
        );
    }

    /// Xray 校验临时文件名必须保留 `.json` 作为最后扩展名；否则 xray
    /// 会按扩展名判断格式时报 `Failed to get format`。
    #[test]
    fn xray_staging_path_keeps_json_extension_last() {
        assert_eq!(
            xray_staging_path(Path::new("/etc/xray/config.json")),
            PathBuf::from("/etc/xray/config.new.json")
        );
        assert_eq!(
            xray_staging_path(Path::new("config.json")),
            PathBuf::from("config.new.json")
        );
        assert_eq!(
            xray_staging_path(Path::new("/etc/xray/node.config.json")),
            PathBuf::from("/etc/xray/node.config.new.json")
        );
        assert_eq!(
            xray_staging_path(Path::new("/etc/xray/config")),
            PathBuf::from("/etc/xray/config.new"),
            "没有扩展名时追加 .new，不伪造扩展名"
        );
    }

    /// 真实格式名：假 xray 像真 xray 一样只接受 `.json` 结尾，确认校验
    /// 命令收到的是 `config.new.json` 而不是 `config.json.new`。
    #[cfg(unix)]
    #[test]
    fn xray_validation_sees_a_json_temp_file() {
        let dir = TempDir::new();
        let script = dir.path().join("fake-xray");
        let args_file = dir.path().join("args.txt");
        write_exec_script(
            &script,
            &format!(
                "#!/bin/sh\nprintf '%s' \"$1\" > '{}'\ncase \"$1\" in\n  *.json) exit 0 ;;\n  *) echo 'Failed to get format' >&2; exit 2 ;;\nesac\n",
                args_file.display()
            ),
        );
        let live = dir.path().join("config.json");
        std::fs::write(&live, "old-config").unwrap();

        apply_xray_atomic(
            &live,
            b"new-config",
            script.to_str().unwrap(),
            ".bak",
            "true",
            "true",
        )
        .unwrap();

        assert_eq!(
            std::fs::read_to_string(&args_file).unwrap(),
            dir.path().join("config.new.json").display().to_string(),
            "校验命令必须拿到以 .json 结尾的临时文件"
        );
        assert!(
            !xray_staging_path(&live).exists(),
            "校验成功后临时文件已 rename 到线上，不应残留"
        );
        assert_eq!(read(&live), "new-config");
    }

    /// 测试用的双引擎集合：realm 指向一个不存在的二进制，
    /// 只关心 native 行为的用例不会被 realm 影响。
    fn test_engines(state_dir: &Path) -> ForwardEngines {
        ForwardEngines {
            native: forward::ForwardSupervisor::new("127.0.0.1"),
            realm: realm::RealmSupervisor::new(
                state_dir.join("no-such-realm"),
                state_dir,
                "127.0.0.1",
            ),
            nftables: nftables::NftablesSupervisor::new(
                state_dir.join("no-such-nft"),
                state_dir,
                "127.0.0.1",
            )
            .with_conntrack_bin(state_dir.join("no-such-conntrack")),
            tunnel: tunnel::TunnelSupervisor::new(),
        }
    }

    /// 测试用的本地状态缓存：状态目录在临时目录里，不读宿主机上的真实缓存。
    fn test_local(state_dir: &Path) -> LocalState {
        LocalState {
            state_dir: state_dir.to_path_buf(),
            applied: Mutex::new(None),
            desired: Mutex::new(None),
            managed: Mutex::new(None),
            token_fingerprint: state::token_fingerprint("t"),
            server_id: Mutex::new(None),
            connection_acked_at: Mutex::new(None),
            upgrade_ack_at: Mutex::new(None),
        }
    }

    /// 假升级执行器：记录调用次数，按顺序返回预设结果，不碰网络 / 磁盘。
    ///
    /// `blocking` 构造的实例会像慢下载一样卡在 attempt 里，直到测试释放
    /// `release` permit；`started` 用来等「下载已经开始」。
    struct FakeUpgradeExecutor {
        outcomes: Mutex<std::collections::VecDeque<Result<upgrade::UpgradeOutcome>>>,
        calls: std::sync::atomic::AtomicUsize,
        in_flight: std::sync::atomic::AtomicUsize,
        max_in_flight: std::sync::atomic::AtomicUsize,
        started: Arc<tokio::sync::Semaphore>,
        release: Option<Arc<tokio::sync::Semaphore>>,
    }

    impl FakeUpgradeExecutor {
        fn new(outcomes: Vec<Result<upgrade::UpgradeOutcome>>) -> Self {
            Self {
                outcomes: Mutex::new(outcomes.into()),
                calls: std::sync::atomic::AtomicUsize::new(0),
                in_flight: std::sync::atomic::AtomicUsize::new(0),
                max_in_flight: std::sync::atomic::AtomicUsize::new(0),
                started: Arc::new(tokio::sync::Semaphore::new(0)),
                release: None,
            }
        }

        /// 模拟慢下载：attempt 会阻塞到测试释放 `release`。
        fn blocking(outcomes: Vec<Result<upgrade::UpgradeOutcome>>) -> Self {
            let mut executor = Self::new(outcomes);
            executor.release = Some(Arc::new(tokio::sync::Semaphore::new(0)));
            executor
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }

        fn max_in_flight(&self) -> usize {
            self.max_in_flight.load(Ordering::SeqCst)
        }

        fn started(&self) -> Arc<tokio::sync::Semaphore> {
            self.started.clone()
        }

        fn release(&self) -> Arc<tokio::sync::Semaphore> {
            self.release
                .clone()
                .expect("只有 blocking 执行器才有 release")
        }
    }

    impl UpgradeExecutor for FakeUpgradeExecutor {
        fn attempt<'a>(
            &'a self,
            _plan: &'a AgentUpgradePlan,
            _cfg: &'a Config,
        ) -> UpgradeFuture<'a> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let current = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_in_flight.fetch_max(current, Ordering::SeqCst);
            let outcome = self
                .outcomes
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .pop_front();
            let started = self.started.clone();
            let release = self.release.clone();
            Box::pin(async move {
                started.add_permits(1);
                if let Some(release) = release {
                    release.acquire().await.unwrap().forget();
                }
                // 让并发的第二次调用有机会争抢锁，验证串行化。
                tokio::task::yield_now().await;
                self.in_flight.fetch_sub(1, Ordering::SeqCst);
                outcome.unwrap_or(Ok(upgrade::UpgradeOutcome::Noop))
            })
        }
    }

    fn upgrade_plan(version: &str) -> AgentUpgradePlan {
        AgentUpgradePlan {
            version: version.into(),
            asset_url: format!("https://panel.example.com/{version}/agent"),
            sums_url: format!("https://panel.example.com/{version}/SHA256SUMS"),
            sig_url: format!("https://panel.example.com/{version}/SHA256SUMS.sig"),
        }
    }

    /// 轮询等待后台任务进入预期状态（测试里不依赖固定 sleep 时长）。
    async fn wait_for_condition(mut condition: impl FnMut() -> bool) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if condition() {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "condition not met before deadline"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    fn spawn_test_upgrade_worker(
        control: &Arc<UpgradeControl>,
        cfg: &Config,
        executor: &Arc<FakeUpgradeExecutor>,
    ) -> tokio::task::JoinHandle<()> {
        spawn_upgrade_worker(control.clone(), cfg.clone(), executor.clone())
    }

    /// 慢下载阻塞期间，同一个计划被反复下发也只能有一次尝试，不能并发下载。
    #[tokio::test]
    async fn repeated_desired_during_slow_download_starts_only_one_attempt() {
        let dir = TempDir::new();
        let cfg = cfg_with_state_dir(dir.path());
        let control = Arc::new(UpgradeControl::new());
        let executor = Arc::new(FakeUpgradeExecutor::blocking(vec![Ok(
            upgrade::UpgradeOutcome::Upgraded {
                version: "999.0.0".into(),
            },
        )]));
        let worker = spawn_test_upgrade_worker(&control, &cfg, &executor);
        let plan = upgrade_plan("999.0.0");

        control.observe_desired(Some(&plan));
        executor.started().acquire().await.unwrap().forget();

        // 下载阻塞期间主控会继续重放期望态；同一目标版本不能并发尝试。
        for _ in 0..10 {
            control.observe_desired(Some(&plan));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(executor.calls(), 1);
        assert_eq!(executor.max_in_flight(), 1, "同一目标版本不能并发下载");

        executor.release().add_permits(1);
        wait_for_condition(|| control.upgraded_version().as_deref() == Some("999.0.0")).await;
        tokio::time::timeout(Duration::from_secs(2), worker)
            .await
            .expect("升级成功后后台任务应退出")
            .unwrap();
    }

    /// 未替换的瞬时失败只走内存 30s 退避：不写持久失败标记，30 秒到期后
    /// 同一目标仍可重试，不能被 30 分钟持久冷却错误挡住。
    #[tokio::test]
    async fn transient_upgrade_failure_retries_after_backoff_without_persisting_failed_target() {
        let dir = TempDir::new();
        let mut cfg = cfg_with_state_dir(dir.path());
        cfg.upgrade_state_dir = dir.path().display().to_string();
        let control = Arc::new(UpgradeControl::with_state_dir(PathBuf::from(
            &cfg.upgrade_state_dir,
        )));
        let executor = Arc::new(FakeUpgradeExecutor::new(vec![
            Err(anyhow::anyhow!("download failed")),
            Ok(upgrade::UpgradeOutcome::Noop),
        ]));
        let worker = spawn_test_upgrade_worker(&control, &cfg, &executor);
        let plan = upgrade_plan("999.0.0");

        control.observe_desired(Some(&plan));
        wait_for_condition(|| control.pending_retry_deadline().is_some()).await;
        assert_eq!(executor.calls(), 1);
        let deadline = control.pending_retry_deadline().unwrap();
        assert!(
            deadline > Instant::now() + Duration::from_secs(25),
            "首次失败后应进入 30 秒退避窗口"
        );
        assert!(
            deadline < Instant::now() + Duration::from_secs(35),
            "瞬时失败只能用内存 30 秒退避，不能进入 30 分钟持久冷却"
        );
        let failed_path = dir.path().join(upgrade::FAILED_MARKER_FILE);
        assert!(
            !failed_path.exists(),
            "下载失败发生在替换之前，不能落盘 upgrade-failed"
        );
        assert!(
            control.failed_target_wait(&plan.version).is_none(),
            "进程内也不能记录持久失败目标"
        );

        for _ in 0..10 {
            control.observe_desired(Some(&plan));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(executor.calls(), 1, "退避窗口内重放期望态不能重复下载");
        assert_eq!(executor.max_in_flight(), 1);

        // 模拟 30 秒到期（不真的睡 30 秒）：把内存退避的基准移到 310 秒前，
        // 第二次失败后的 300 秒退避因此已到期，同一目标必须允许重试。
        {
            let mut retry = control
                .retry
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            retry.on_failure(&plan.version, Instant::now() - Duration::from_secs(310));
        }
        control.wake.notify_one();
        wait_for_condition(|| executor.calls() == 2).await;
        assert!(
            !failed_path.exists(),
            "重试期间仍不能写持久失败标记：目标仍在也只是普通瞬时失败"
        );

        control.stop();
        tokio::time::timeout(Duration::from_secs(2), worker)
            .await
            .expect("stop 后后台任务应退出")
            .unwrap();
    }

    /// 真正回滚（startup_check 看到 pending 目标仍比当前新）必须落盘持久
    /// 失败目标；重启后同版本仍不下载，目标版本变化才恢复。
    #[tokio::test]
    async fn rollback_failed_target_is_persisted_and_blocks_same_version_after_restart() {
        let dir = TempDir::new();
        let mut cfg = cfg_with_state_dir(dir.path());
        cfg.upgrade_state_dir = dir.path().display().to_string();
        let plan = upgrade_plan("999.0.0");
        let state = PathBuf::from(&cfg.upgrade_state_dir);
        let failed_path = dir.path().join(upgrade::FAILED_MARKER_FILE);
        // 看门狗 helper 回滚后留下 upgrade-pending（目标 999.0.0），旧版本
        // 启动自检会把它转成持久失败目标。
        std::fs::write(state.join(upgrade::PENDING_MARKER_FILE), "999.0.0").unwrap();
        upgrade::startup_check(&state, "0.0.1", None, 0).unwrap();
        let marker = std::fs::read_to_string(&failed_path).expect("失败目标版本必须落盘");
        assert!(marker.contains("999.0.0"), "{marker}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&failed_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "失败标记必须是 0600 私有文件");
        }

        // 模拟看门狗回滚后 systemd 拉起旧进程：内存状态清零，但持久失败
        // 记录仍在，必须先阻止同一版本的自动重装。
        let restarted = Arc::new(UpgradeControl::with_state_dir(PathBuf::from(
            &cfg.upgrade_state_dir,
        )));
        let restarted_executor = Arc::new(FakeUpgradeExecutor::new(vec![Ok(
            upgrade::UpgradeOutcome::Noop,
        )]));
        let restarted_worker = spawn_test_upgrade_worker(&restarted, &cfg, &restarted_executor);
        restarted.observe_desired(Some(&plan));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            restarted_executor.calls(),
            0,
            "进程重启后持久化的失败目标仍须阻止同版本重装"
        );
        assert!(restarted.pending_retry_deadline().is_some());
        for _ in 0..10 {
            restarted.observe_desired(Some(&plan));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            restarted_executor.calls(),
            0,
            "持久冷却窗口内反复重放期望态不能重装"
        );

        // 主控换到新目标版本：立即清除旧失败记录并允许尝试。
        restarted.observe_desired(Some(&upgrade_plan("999.0.1")));
        wait_for_condition(|| restarted_executor.calls() == 1).await;
        assert!(!failed_path.exists(), "目标版本变化后应清除旧失败记录");
        restarted.stop();
        tokio::time::timeout(Duration::from_secs(2), restarted_worker)
            .await
            .expect("stop 后后台任务应退出")
            .unwrap();
    }

    /// 主控 900 秒超时清空 target 后（空计划）：失败记录与退避必须一起清掉，
    /// 之后再次设置同一目标版本仍可重试。
    #[tokio::test]
    async fn master_clearing_target_resets_failed_upgrade_cooldown() {
        let dir = TempDir::new();
        let mut cfg = cfg_with_state_dir(dir.path());
        cfg.upgrade_state_dir = dir.path().display().to_string();
        let plan = upgrade_plan("999.0.0");
        let failed_path = dir.path().join(upgrade::FAILED_MARKER_FILE);
        upgrade::write_failed_target(Path::new(&cfg.upgrade_state_dir), "999.0.0").unwrap();
        let control = Arc::new(UpgradeControl::with_state_dir(PathBuf::from(
            &cfg.upgrade_state_dir,
        )));
        let executor = Arc::new(FakeUpgradeExecutor::new(vec![Ok(
            upgrade::UpgradeOutcome::Noop,
        )]));
        let worker = spawn_test_upgrade_worker(&control, &cfg, &executor);

        control.observe_desired(Some(&plan));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(executor.calls(), 0, "持久失败冷却仍在时必须阻止同版本");
        assert!(control.pending_retry_deadline().is_some());

        // 900 秒后主控下发不含 agent_upgrade 的期望态。
        control.observe_desired(None);
        assert!(
            !failed_path.exists(),
            "主控清 target 后必须清理持久失败记录"
        );
        assert!(control.pending_retry_deadline().is_none());

        // 管理员再次设置同一目标版本：应重新尝试，而不是被永久拒绝。
        control.observe_desired(Some(&plan));
        wait_for_condition(|| executor.calls() == 1).await;
        control.stop();
        tokio::time::timeout(Duration::from_secs(2), worker)
            .await
            .expect("stop 后后台任务应退出")
            .unwrap();
    }

    /// 升级成功（含幂等 Noop）必须清除持久失败目标标记。
    #[tokio::test]
    async fn successful_upgrade_clears_failed_target_marker() {
        let dir = TempDir::new();
        let mut cfg = cfg_with_state_dir(dir.path());
        cfg.upgrade_state_dir = dir.path().display().to_string();
        let state = PathBuf::from(&cfg.upgrade_state_dir);
        let failed_path = dir.path().join(upgrade::FAILED_MARKER_FILE);
        upgrade::write_failed_target(&state, "999.0.0").unwrap();
        let control = Arc::new(UpgradeControl::with_state_dir(state));
        let plan = upgrade_plan("999.0.0");
        control.observe_desired(Some(&plan));

        assert!(!control.finish_attempt(&plan, Ok(upgrade::UpgradeOutcome::Noop)));

        assert!(
            !failed_path.exists(),
            "成功回来后必须清掉旧的 upgrade-failed 标记"
        );
        assert!(control.failed_target_wait(&plan.version).is_none());
        assert!(control.is_target_succeeded(&plan.version));
    }

    /// 协议 39：升级替换前失败进入 RuntimeReport（目标版本 / 可读错误 / 现有
    /// 退避的剩余秒数），成功、目标变化、计划清除后都不再报告旧错误。
    #[test]
    fn runtime_report_carries_upgrade_failure_and_clears_it() {
        let dir = TempDir::new();
        let control = UpgradeControl::new();
        let tc = Mutex::new(tc::TcManager::new(
            None,
            dir.path().join("tc-originals.json"),
        ));
        assert!(
            runtime_report_from(&control, &tc).is_none(),
            "没有升级失败 / tc 错误时不能产生空 RuntimeReport"
        );

        let plan = upgrade_plan("999.0.0");
        control.observe_desired(Some(&plan));
        assert!(!control.finish_attempt(&plan, Err(anyhow::anyhow!("下载失败：403 Forbidden"))));
        let report = runtime_report_from(&control, &tc).expect("升级失败后必须有 RuntimeReport");
        let failure = report.upgrade_failure.expect("必须带 upgrade_failure");
        assert_eq!(failure.version, "999.0.0");
        assert!(failure.error.contains("403 Forbidden"), "{}", failure.error);
        assert!(
            (25..=30).contains(&failure.retry_after_secs),
            "retry_after_secs 应来自现有 30 秒退避：{}",
            failure.retry_after_secs
        );
        assert!(report.tc_error.is_none());

        // 目标版本变化：旧目标的失败不能再上报。
        let newer = upgrade_plan("999.0.1");
        control.observe_desired(Some(&newer));
        assert!(
            runtime_report_from(&control, &tc).is_none(),
            "目标版本变化后旧失败必须清空"
        );

        // 新目标失败 -> 上报；成功（Noop）后立刻清空。
        assert!(!control.finish_attempt(&newer, Err(anyhow::anyhow!("签名校验失败"))));
        assert!(runtime_report_from(&control, &tc).is_some());
        assert!(!control.finish_attempt(&newer, Ok(upgrade::UpgradeOutcome::Noop)));
        assert!(
            runtime_report_from(&control, &tc).is_none(),
            "升级成功后不能再报告旧错误"
        );

        // 计划清除同样清空。
        let third = upgrade_plan("999.0.2");
        control.observe_desired(Some(&third));
        assert!(!control.finish_attempt(&third, Err(anyhow::anyhow!("again"))));
        assert!(runtime_report_from(&control, &tc).is_some());
        control.observe_desired(None);
        assert!(
            runtime_report_from(&control, &tc).is_none(),
            "计划清除后不能再报告旧错误"
        );
    }

    /// tc 失败原因（`last_error`）进入 `RuntimeReport.tc_error`；成功后不再上报。
    #[test]
    fn runtime_report_carries_tc_error_and_clears_after_success() {
        let dir = TempDir::new();
        let control = UpgradeControl::new();
        let mut manager =
            tc::TcManager::with_failing_apply_for_test(dir.path().join("tc-originals.json"));
        let nodes = vec![pierwave_proto::DesiredNode {
            id: "node-1".into(),
            tag: "node-1".into(),
            port: 443,
            bandwidth_kbps: 100_000,
        }];
        let error = manager.apply(&nodes, Instant::now()).unwrap_err();
        assert!(
            format!("{error:#}").contains("tc show boom"),
            "失败 apply 必须带可读错误：{error:#}"
        );
        assert!(manager.last_error().is_some());
        let tc = Mutex::new(manager);

        let report = runtime_report_from(&control, &tc).expect("tc 失败后必须有 RuntimeReport");
        assert!(report.upgrade_failure.is_none());
        assert!(
            report
                .tc_error
                .as_deref()
                .is_some_and(|error| error.contains("tc show boom")),
            "tc_error 必须来自 TcManager::last_error：{:?}",
            report.tc_error
        );

        // 期望态清空（当前没有 applied，apply(&[]) 是成功 no-op）后清除错误。
        tc.lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .apply(&[], Instant::now())
            .unwrap();
        assert!(tc
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .last_error()
            .is_none());
        assert!(
            runtime_report_from(&control, &tc).is_none(),
            "tc 成功后不能再报旧错误"
        );
    }

    /// 同一目标成功后重复期望态不再尝试；换到更新的目标版本才重新尝试。
    #[tokio::test]
    async fn upgrade_success_is_not_repeated_for_the_same_target_version() {
        let dir = TempDir::new();
        let cfg = cfg_with_state_dir(dir.path());
        let control = Arc::new(UpgradeControl::new());
        let executor = Arc::new(FakeUpgradeExecutor::new(vec![
            Ok(upgrade::UpgradeOutcome::Noop),
            Err(anyhow::anyhow!("download failed")),
        ]));
        let worker = spawn_test_upgrade_worker(&control, &cfg, &executor);
        let plan = upgrade_plan("999.0.0");

        control.observe_desired(Some(&plan));
        wait_for_condition(|| control.is_target_succeeded("999.0.0")).await;
        assert_eq!(executor.calls(), 1);

        for _ in 0..10 {
            control.observe_desired(Some(&plan));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(executor.calls(), 1, "成功过同一版本不再重复尝试");

        // 新目标版本重置成功/退避状态，应重新尝试一次。
        let newer = upgrade_plan("999.0.1");
        control.observe_desired(Some(&newer));
        wait_for_condition(|| executor.calls() == 2).await;

        control.stop();
        tokio::time::timeout(Duration::from_secs(2), worker)
            .await
            .expect("stop 后后台任务应退出")
            .unwrap();
    }

    /// 撤销/停服后不能开始新升级；正在阻塞的下载必须被取消且不写成功通知。
    #[tokio::test]
    async fn stop_prevents_new_upgrade_and_cancels_in_flight_download() {
        let dir = TempDir::new();
        let cfg = cfg_with_state_dir(dir.path());
        let plan = upgrade_plan("999.0.0");

        // 启动前已停服：不发起任何下载。
        let control = Arc::new(UpgradeControl::new());
        let executor = Arc::new(FakeUpgradeExecutor::blocking(vec![Ok(
            upgrade::UpgradeOutcome::Upgraded {
                version: "999.0.0".into(),
            },
        )]));
        control.stop();
        let worker = spawn_test_upgrade_worker(&control, &cfg, &executor);
        control.observe_desired(Some(&plan));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(executor.calls(), 0);
        tokio::time::timeout(Duration::from_secs(2), worker)
            .await
            .expect("已停止的后台任务应直接退出")
            .unwrap();

        // 下载中撤销：正在等待的尝试被取消，不写成功通知。
        let control = Arc::new(UpgradeControl::new());
        let executor = Arc::new(FakeUpgradeExecutor::blocking(vec![Ok(
            upgrade::UpgradeOutcome::Upgraded {
                version: "999.0.0".into(),
            },
        )]));
        let worker = spawn_test_upgrade_worker(&control, &cfg, &executor);
        control.observe_desired(Some(&plan));
        executor.started().acquire().await.unwrap().forget();

        control.stop();
        tokio::time::timeout(Duration::from_secs(2), worker)
            .await
            .expect("stop 必须取消阻塞中的下载")
            .unwrap();
        assert!(
            control.upgraded_version().is_none(),
            "撤销后不能写升级成功通知"
        );
    }

    /// 慢下载（阻塞 mock）期间，主循环仍要响应心跳并继续上报流量。
    ///
    /// 用真实 `run_once` + 假主控：期望态里 xray 配置校验失败（同时验证
    /// 「apply 失败也登记升级」），后台升级任务卡在阻塞的假执行器里；主控
    /// 仍应立刻收到 Ping 的心跳回包，并在阻塞期间收到周期流量报告。
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn slow_upgrade_download_keeps_heartbeat_and_traffic_alive() {
        use pierwave_proto::{AgentHello, ServerAck};

        let dir = TempDir::new();
        let stats = dir.path().join("stats.sh");
        let counter = dir.path().join("stats-counter");
        write_exec_script(
            &stats,
            &format!(
                "#!/bin/sh\n\
                 n=$(cat '{}' 2>/dev/null || echo 0)\n\
                 n=$((n + 100))\n\
                 echo \"$n\" > '{}'\n\
                 cat <<JSON\n\
                 {{\"stat\":[{{\"name\":\"user>>>a@n>>>traffic>>>uplink\",\"value\":\"$n\"}},{{\"name\":\"user>>>a@n>>>traffic>>>downlink\",\"value\":\"$((n / 2))\"}}]}}\n\
                 JSON\n",
                counter.display(),
                counter.display()
            ),
        );
        let sampler = Arc::new(tokio::sync::Mutex::new(TrafficSampler::new()));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let executor = Arc::new(FakeUpgradeExecutor::blocking(vec![Err(anyhow::anyhow!(
            "slow download failed"
        ))]));
        let started = executor.started();
        let release = executor.release();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let hello = tokio::time::timeout(Duration::from_secs(5), ws.next())
                .await
                .expect("agent 必须发送 Hello")
                .expect("连接不能提前断开")
                .expect("Hello 帧必须合法");
            let Message::Text(text) = hello else {
                panic!("Hello 必须是文本帧");
            };
            let hello: AgentMessage = serde_json::from_str(&text).unwrap();
            assert!(matches!(hello, AgentMessage::Hello(AgentHello { .. })));

            let ack = MasterMessage::Ack(ServerAck {
                server_id: "srv-a".into(),
                protocol_version: PROTOCOL_VERSION,
                config_version: 0,
                heartbeat_secs: 15,
            });
            ws.send(Message::Text(serde_json::to_string(&ack).unwrap()))
                .await
                .unwrap();
            // xray 校验失败（xray_test_command = "false"）+ 升级计划：
            // apply 失败也必须照常登记升级。
            let desired = MasterMessage::Desired(DesiredState {
                version: 1,
                xray: serde_json::json!({"inbounds": []}),
                files: Vec::new(),
                agent_upgrade: Some(upgrade_plan("999.0.0")),
                forwards: Vec::new(),
                nodes: Vec::new(),
            });
            ws.send(Message::Text(serde_json::to_string(&desired).unwrap()))
                .await
                .unwrap();

            tokio::time::timeout(Duration::from_secs(5), started.acquire())
                .await
                .expect("升级尝试应开始")
                .unwrap()
                .forget();

            // 升级尝试仍卡在下载里：主控发 Ping，主循环必须立刻回心跳。
            ws.send(Message::Text(
                serde_json::to_string(&MasterMessage::Ping).unwrap(),
            ))
            .await
            .unwrap();

            let mut heartbeat_seen = false;
            let mut traffic_seen = false;
            let mut apply_failed = false;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            while !(heartbeat_seen && traffic_seen && apply_failed) {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                let frame = tokio::time::timeout(remaining, ws.next())
                    .await
                    .expect("慢下载期间主循环仍应推进心跳/流量")
                    .expect("连接不能提前断开")
                    .expect("帧必须合法");
                let Message::Text(text) = frame else {
                    continue;
                };
                let Ok(message) = serde_json::from_str::<AgentMessage>(&text) else {
                    continue;
                };
                match message {
                    AgentMessage::Traffic(report) => {
                        let ack = MasterMessage::TrafficAck {
                            boot_id: report.boot_id.clone(),
                            seq: report.seq,
                        };
                        ws.send(Message::Text(serde_json::to_string(&ack).unwrap()))
                            .await
                            .unwrap();
                        // 只统计心跳回包之后产生的流量：这能排除升级开始前
                        // Desired 分支冻结并立刻发出的那一份。
                        if heartbeat_seen {
                            traffic_seen = true;
                        }
                    }
                    AgentMessage::Heartbeat(_) => heartbeat_seen = true,
                    AgentMessage::ApplyResult(result) if !result.ok => apply_failed = true,
                    _ => {}
                }
            }
            release.add_permits(1);
            // 放行后假执行器返回 Err：升级 worker 记录替换前失败并唤醒主循环，
            // 必须立刻发 RuntimeReport（不用等下一次 15 秒心跳）。
            let mut upgrade_report: Option<RuntimeReport> = None;
            let report_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            while upgrade_report.is_none() {
                let remaining =
                    report_deadline.saturating_duration_since(tokio::time::Instant::now());
                let frame = tokio::time::timeout(remaining, ws.next())
                    .await
                    .expect("升级失败后必须及时收到 RuntimeReport")
                    .expect("连接不能提前断开")
                    .expect("帧必须合法");
                let Message::Text(text) = frame else {
                    continue;
                };
                let Ok(message) = serde_json::from_str::<AgentMessage>(&text) else {
                    continue;
                };
                if let AgentMessage::RuntimeReport(report) = message {
                    upgrade_report = Some(report);
                }
            }
            let _ = ws.close(None).await;
            (heartbeat_seen, traffic_seen, apply_failed, upgrade_report)
        });

        let toml = format!(
            "master_url = \"http://{addr}\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"false\"\n\
             restart_command = \"true\"\n\
             stats_query_command = \"sh {}\"\n\
             stats_interval_secs = 1\n\
             state_dir = \"{}\"\n\
             upgrade_state_dir = \"{}\"\n",
            dir.path().join("config.json").display(),
            stats.display(),
            dir.path().display(),
            dir.path().display(),
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let context = AgentContext {
            traffic_boot_id: "test-boot".into(),
            instance_id: "test-instance".into(),
            process_boot_id: "test-process-boot".into(),
            system_info: system_info::SystemInfo::default(),
            cpu_sampler: Mutex::new(cpu::CpuSampler::new()),
            local: Arc::new(test_local(dir.path())),
            xray: Arc::new(XrayControl::new()),
            upgrade: Arc::new(UpgradeControl::new()),
            started: std::time::Instant::now(),
        };
        let worker = spawn_test_upgrade_worker(&context.upgrade, &cfg, &executor);
        let probe_cache = probe::ProbeCache::default();
        let tc_manager = Arc::new(Mutex::new(tc::TcManager::new(
            None,
            dir.path().join("tc-originals.json"),
        )));
        let engines = test_engines(dir.path());

        let (finished, _engines) = tokio::time::timeout(
            Duration::from_secs(20),
            run_once(&cfg, &context, &sampler, &probe_cache, &tc_manager, engines),
        )
        .await
        .expect("run_once 不能卡在升级下载上");
        if let Err(error) = finished {
            let detail = format!("{error:#}");
            // 假主控收集完断言后会主动关闭连接；此时 run_once 可能先看到
            // TokioTungstenite 的 Broken pipe / Connection reset，而不是
            // MasterClosed。两者都说明连接已断开、主循环没有卡住。
            let closed = error.downcast_ref::<MasterClosed>().is_some()
                || detail.contains("Broken pipe")
                || detail.contains("Connection reset")
                || detail.contains("Connection closed")
                || detail.contains("Connection reset without closing handshake");
            assert!(closed, "run_once 不应以其它错误结束：{detail}");
        }

        let (heartbeat_seen, traffic_seen, apply_failed, upgrade_report) =
            tokio::time::timeout(Duration::from_secs(5), server)
                .await
                .expect("假主控必须结束")
                .unwrap();
        assert!(heartbeat_seen, "慢下载期间 Ping 必须立刻得到心跳回包");
        assert!(traffic_seen, "慢下载期间流量上报必须继续推进");
        assert!(apply_failed, "xray 校验失败时 ApplyResult 必须报告失败");
        let upgrade_report = upgrade_report.expect("升级失败后必须收到 RuntimeReport");
        let failure = upgrade_report
            .upgrade_failure
            .expect("RuntimeReport 必须带 upgrade_failure");
        assert_eq!(failure.version, "999.0.0");
        assert!(
            failure.error.contains("slow download failed"),
            "升级失败原因必须可读回传：{}",
            failure.error
        );
        assert!(
            (25..=30).contains(&failure.retry_after_secs),
            "retry_after_secs 应来自现有 30 秒退避：{}",
            failure.retry_after_secs
        );
        assert!(
            upgrade_report.tc_error.is_none(),
            "没有 tc 错误时不能误报：{:?}",
            upgrade_report.tc_error
        );
        assert_eq!(executor.calls(), 1, "同一计划只应发起一次升级尝试");

        context.upgrade.stop();
        let _ = tokio::time::timeout(Duration::from_secs(2), worker).await;
    }

    /// tc 失败原因必须通过 RuntimeReport 回传主控（且只在有错误时发）：
    /// 失败出现 -> 上报；成功清理 -> 去重状态重置、不再报旧错误；再次失败 ->
    /// 重新上报。用 `with_failing_apply_for_test` 模拟 show 失败，不依赖宿主机 tc。
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tc_failure_is_reported_until_success_clears_it() {
        use pierwave_proto::{AgentHello, DesiredNode, ServerAck};

        let dir = TempDir::new();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let hello = tokio::time::timeout(Duration::from_secs(5), ws.next())
                .await
                .expect("agent 必须发送 Hello")
                .expect("连接不能提前断开")
                .expect("Hello 帧必须合法");
            let Message::Text(text) = hello else {
                panic!("Hello 必须是文本帧");
            };
            let hello: AgentMessage = serde_json::from_str(&text).unwrap();
            assert!(matches!(hello, AgentMessage::Hello(AgentHello { .. })));

            let ack = MasterMessage::Ack(ServerAck {
                server_id: "srv-a".into(),
                protocol_version: PROTOCOL_VERSION,
                config_version: 0,
                heartbeat_secs: 15,
            });
            ws.send(Message::Text(serde_json::to_string(&ack).unwrap()))
                .await
                .unwrap();

            let node = DesiredNode {
                id: "node-1".into(),
                tag: "node-1".into(),
                port: 443,
                bandwidth_kbps: 100_000,
            };
            let desired = |version: i64, nodes: Vec<DesiredNode>| {
                serde_json::to_string(&MasterMessage::Desired(DesiredState {
                    version,
                    xray: serde_json::json!({"inbounds": []}),
                    files: Vec::new(),
                    agent_upgrade: None,
                    forwards: Vec::new(),
                    nodes,
                }))
                .unwrap()
            };
            // xray 校验失败不影响 tc 收敛：tc show 失败必须被上报。
            ws.send(Message::Text(desired(1, vec![node.clone()])))
                .await
                .unwrap();

            let mut reports: Vec<RuntimeReport> = Vec::new();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
            while reports.is_empty() {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                let frame = tokio::time::timeout(remaining, ws.next())
                    .await
                    .expect("tc 失败后必须收到 RuntimeReport")
                    .expect("连接不能提前断开")
                    .expect("帧必须合法");
                let Message::Text(text) = frame else {
                    continue;
                };
                let Ok(message) = serde_json::from_str::<AgentMessage>(&text) else {
                    continue;
                };
                if let AgentMessage::RuntimeReport(report) = message {
                    reports.push(report);
                }
            }

            // 清空节点（tc 成功清理）+ 再次要求限速（tc 再次失败）：成功后
            // 去重状态必须重置，否则同样的错误文本不会再次上报。
            ws.send(Message::Text(desired(2, Vec::new())))
                .await
                .unwrap();
            ws.send(Message::Text(desired(3, vec![node])))
                .await
                .unwrap();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
            while reports.len() < 2 {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                let frame = tokio::time::timeout(remaining, ws.next())
                    .await
                    .expect("tc 再次失败后必须重新收到 RuntimeReport")
                    .expect("连接不能提前断开")
                    .expect("帧必须合法");
                let Message::Text(text) = frame else {
                    continue;
                };
                let Ok(message) = serde_json::from_str::<AgentMessage>(&text) else {
                    continue;
                };
                if let AgentMessage::RuntimeReport(report) = message {
                    reports.push(report);
                }
            }
            let _ = ws.close(None).await;
            reports
        });

        let toml = format!(
            "master_url = \"http://{addr}\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"false\"\n\
             restart_command = \"true\"\n\
             stats_query_command = \"true\"\n\
             stats_interval_secs = 3600\n\
             state_dir = \"{}\"\n\
             upgrade_state_dir = \"{}\"\n",
            dir.path().join("config.json").display(),
            dir.path().display(),
            dir.path().display(),
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let context = test_context(
            dir.path(),
            "test-instance",
            "test-process-boot",
            "test-boot",
        );
        let sampler = Arc::new(tokio::sync::Mutex::new(TrafficSampler::new()));
        let probe_cache = probe::ProbeCache::default();
        let tc_manager = Arc::new(Mutex::new(tc::TcManager::with_failing_apply_for_test(
            dir.path().join("tc-originals.json"),
        )));
        let engines = test_engines(dir.path());

        let (finished, _engines) = tokio::time::timeout(
            Duration::from_secs(20),
            run_once(&cfg, &context, &sampler, &probe_cache, &tc_manager, engines),
        )
        .await
        .expect("run_once 不能卡在 tc 错误上报上");
        if let Err(error) = finished {
            let detail = format!("{error:#}");
            let closed = error.downcast_ref::<MasterClosed>().is_some()
                || detail.contains("Broken pipe")
                || detail.contains("Connection reset")
                || detail.contains("Connection closed")
                || detail.contains("Connection reset without closing handshake");
            assert!(closed, "run_once 不应以其它错误结束：{detail}");
        }

        let reports = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("假主控必须结束")
            .unwrap();
        assert_eq!(reports.len(), 2);
        for report in &reports {
            assert!(
                report.upgrade_failure.is_none(),
                "没有升级失败时不能误报：{:?}",
                report.upgrade_failure
            );
            let tc_error = report
                .tc_error
                .as_deref()
                .expect("RuntimeReport 必须带 tc_error");
            assert!(
                tc_error.contains("tc show boom"),
                "tc_error 必须来自 TcManager::last_error：{tc_error}"
            );
        }
    }

    /// Ping 必须回一份当前真实健康快照（seq=0 仅作探测标记），不能再是全零 /
    /// 缺能力字段的兜底：旧主控（0.20.0）会把这些字段直接落库。
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ping_replies_with_current_health_snapshot_not_zero_fallback() {
        use pierwave_proto::{AgentHello, ServerAck};

        let dir = TempDir::new();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let hello = tokio::time::timeout(Duration::from_secs(5), ws.next())
                .await
                .expect("agent 必须发送 Hello")
                .expect("连接不能提前断开")
                .expect("Hello 帧必须合法");
            let Message::Text(text) = hello else {
                panic!("Hello 必须是文本帧");
            };
            let hello: AgentMessage = serde_json::from_str(&text).unwrap();
            assert!(matches!(hello, AgentMessage::Hello(AgentHello { .. })));

            let ack = MasterMessage::Ack(ServerAck {
                server_id: "srv-a".into(),
                protocol_version: PROTOCOL_VERSION,
                config_version: 0,
                heartbeat_secs: 15,
            });
            ws.send(Message::Text(serde_json::to_string(&ack).unwrap()))
                .await
                .unwrap();
            ws.send(Message::Text(
                serde_json::to_string(&MasterMessage::Ping).unwrap(),
            ))
            .await
            .unwrap();

            let mut probe: Option<Heartbeat> = None;
            let mut normal_seq: Option<u64> = None;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            while probe.is_none() || normal_seq.is_none() {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                let frame = tokio::time::timeout(remaining, ws.next())
                    .await
                    .expect("Ping 必须立刻得到心跳回包")
                    .expect("连接不能提前断开")
                    .expect("帧必须合法");
                let Message::Text(text) = frame else {
                    continue;
                };
                let Ok(message) = serde_json::from_str::<AgentMessage>(&text) else {
                    continue;
                };
                if let AgentMessage::Heartbeat(hb) = message {
                    if hb.seq == 0 {
                        probe = Some(hb);
                    } else {
                        normal_seq = Some(hb.seq);
                    }
                }
            }
            let _ = ws.close(None).await;
            (probe.unwrap(), normal_seq.unwrap())
        });

        let toml = format!(
            "master_url = \"http://{addr}\"\n\
             token = \"t\"\n\
             stats_query_command = \"true\"\n\
             stats_interval_secs = 3600\n\
             xray_test_command = \"true\"\n\
             restart_command = \"true\"\n\
             state_dir = \"{}\"\n\
             upgrade_state_dir = \"{}\"\n",
            dir.path().display(),
            dir.path().display()
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let mut context = test_context(
            dir.path(),
            "test-instance",
            "test-process-boot",
            "test-traffic-boot",
        );
        context.system_info = system_info::SystemInfo {
            os_name: Some("Debian GNU/Linux".into()),
            os_version: Some("12".into()),
            virt: Some("kvm".into()),
        };
        context.started = std::time::Instant::now() - Duration::from_secs(42);
        let sampler = Arc::new(tokio::sync::Mutex::new(TrafficSampler::new()));
        let probe_cache = probe::ProbeCache::default();
        let tc_manager = Arc::new(Mutex::new(tc::TcManager::new(
            None,
            dir.path().join("tc-originals.json"),
        )));
        let engines = test_engines(dir.path());

        let (finished, _engines) = tokio::time::timeout(
            Duration::from_secs(20),
            run_once(&cfg, &context, &sampler, &probe_cache, &tc_manager, engines),
        )
        .await
        .expect("Ping 回包不能卡住主循环");
        if let Err(error) = finished {
            let detail = format!("{error:#}");
            let closed = error.downcast_ref::<MasterClosed>().is_some()
                || detail.contains("Broken pipe")
                || detail.contains("Connection reset")
                || detail.contains("Connection closed")
                || detail.contains("Connection reset without closing handshake");
            assert!(closed, "run_once 不应以其它错误结束：{detail}");
        }

        let (probe, normal_seq) = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("假主控必须结束")
            .unwrap();
        assert_eq!(normal_seq, 1, "正常心跳必须从 seq=1 起");
        assert_eq!(probe.seq, 0, "Ping 回包必须是 seq=0 探测标记");
        assert_eq!(probe.protocol_version, PROTOCOL_VERSION);
        assert_eq!(probe.agent_version, env!("CARGO_PKG_VERSION"));
        assert!(!probe.arch.is_empty());
        assert_eq!(probe.os_name.as_deref(), Some("Debian GNU/Linux"));
        assert!(
            probe.uptime_secs >= 42,
            "必须带当前 uptime，而不是 0：{}",
            probe.uptime_secs
        );
        assert!(probe.disk_total > 0, "必须带真实磁盘容量，而不是全零");
        assert!(probe.disk_used > 0);
        assert_eq!(probe.tunnel_available, Some(true));
        assert!(
            probe.realm_available.is_some(),
            "能力字段必须存在（即使是 false）"
        );
        assert!(
            probe.nftables_available.is_some(),
            "能力字段必须存在（即使是 false）"
        );
        assert!(probe.interfaces_reported);

        // 旧主控（0.20.0）会把这些字段直接落库：用同样的字段集合反序列化
        // 一次，任何缺字段 / 类型不对都会在这里失败。
        let legacy: serde_json::Value = serde_json::to_value(&probe).unwrap();
        #[derive(serde::Deserialize)]
        struct LegacyHealthRow {
            uptime_secs: u64,
            load1: f32,
            mem_used: u64,
            mem_total: u64,
            disk_used: u64,
            disk_total: u64,
            realm_available: Option<bool>,
            realm_transport: Option<bool>,
            nftables_available: Option<bool>,
            tunnel_available: Option<bool>,
            xray_running: bool,
            nginx_running: bool,
            latency_ms: Option<u32>,
            agent_version: String,
            arch: String,
            os_name: Option<String>,
            os_version: Option<String>,
            virt: Option<String>,
            interfaces_reported: bool,
            cpu_percent: Option<f32>,
            conn_count: Option<u32>,
            process_count: Option<u32>,
            net_rx_bytes: Option<u64>,
            net_tx_bytes: Option<u64>,
            net_at: Option<i64>,
            interfaces: Vec<serde_json::Value>,
            forwards: Vec<serde_json::Value>,
        }
        let row: LegacyHealthRow = serde_json::from_value(legacy).unwrap();
        assert_eq!(row.uptime_secs, probe.uptime_secs);
        assert_eq!(row.load1, probe.load1);
        assert_eq!(row.mem_used, probe.mem_used);
        assert_eq!(row.mem_total, probe.mem_total);
        assert_eq!(row.disk_used, probe.disk_used);
        assert!(row.disk_used > 0);
        assert!(row.disk_total > 0);
        assert_eq!(row.realm_available, probe.realm_available);
        assert_eq!(row.realm_transport, probe.realm_transport);
        assert_eq!(row.nftables_available, probe.nftables_available);
        assert_eq!(row.tunnel_available, Some(true));
        assert_eq!(row.xray_running, probe.xray_running);
        assert_eq!(row.nginx_running, probe.nginx_running);
        assert_eq!(row.latency_ms, probe.latency_ms);
        assert_eq!(row.agent_version, probe.agent_version);
        assert!(!row.arch.is_empty());
        assert_eq!(row.os_name.as_deref(), Some("Debian GNU/Linux"));
        assert_eq!(row.os_version.as_deref(), Some("12"));
        assert_eq!(row.virt.as_deref(), Some("kvm"));
        assert_eq!(row.interfaces_reported, probe.interfaces_reported);
        assert_eq!(row.cpu_percent, probe.cpu_percent);
        assert_eq!(row.conn_count, probe.conn_count);
        assert_eq!(row.process_count, probe.process_count);
        assert_eq!(row.net_rx_bytes, probe.net_rx_bytes);
        assert_eq!(row.net_tx_bytes, probe.net_tx_bytes);
        assert_eq!(row.net_at, probe.net_at);
        assert_eq!(row.interfaces.len(), probe.interfaces.len());
        assert_eq!(row.forwards.len(), probe.forwards.len());
    }

    fn test_forward(id: &str) -> DesiredForward {
        DesiredForward {
            id: id.into(),
            listen_port: 0,
            target_host: "127.0.0.1".into(),
            target_port: 1,
            resolved_ip: None,
            targets: Vec::new(),
            strategy: Default::default(),
            engine: ForwardEngine::Native,
            protocol: Default::default(),
            udp: false,
            listen_transport: None,
            remote_transport: None,
            disable_udp: false,
            proxy_protocol: false,
            listen_host: None,
            tunnel: None,
        }
    }

    #[cfg(unix)]
    fn write_exec_script(path: &Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;

        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[cfg(unix)]
    fn realm_launch_lines(path: &Path) -> Vec<(String, String)> {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .filter_map(|line| {
                let (pid, config) = line.split_once(' ')?;
                Some((pid.to_string(), config.to_string()))
            })
            .collect()
    }

    #[cfg(unix)]
    async fn wait_for_realm_launches(
        path: &Path,
        what: &str,
        predicate: impl Fn(&[(String, String)]) -> bool,
    ) {
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        loop {
            let lines = realm_launch_lines(path);
            if predicate(&lines) {
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "等待{what}超时：{lines:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// 在本线程注入 `unit_active` 的返回值；离开作用域（包括 panic 展开）时
    /// 自动清空，避免影响同一线程后面的测试。
    struct UnitStateGuard;

    impl Drop for UnitStateGuard {
        fn drop(&mut self) {
            super::UNIT_ACTIVE_OVERRIDE.with(|cell| *cell.borrow_mut() = None);
            super::UNIT_ACTIVE_DELAY.with(|cell| *cell.borrow_mut() = None);
        }
    }

    fn with_unit_states<T>(states: &[(&str, bool)], f: impl FnOnce() -> T) -> T {
        super::UNIT_ACTIVE_OVERRIDE.with(|cell| {
            *cell.borrow_mut() = Some(
                states
                    .iter()
                    .map(|(unit, active)| ((*unit).to_string(), *active))
                    .collect(),
            );
        });
        let _guard = UnitStateGuard;
        f()
    }

    /// 心跳的 `xray_running` 必须跟随配置的 `xray_unit`：默认 `xray`、自定义
    /// unit，以及空值回落 `xray`；不能只看默认 unit 的状态。
    #[test]
    fn heartbeat_xray_running_follows_configured_unit() {
        let system_info = system_info::SystemInfo::default();
        let cfg = |extra: &str| -> Config {
            toml::from_str(&format!(
                "master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n{extra}"
            ))
            .unwrap()
        };
        let heartbeat = |cfg: &Config| {
            sample_heartbeat(
                sample(1, 0, None),
                Vec::new(),
                &system_info,
                Vec::new(),
                caps(Path::new(realm::DEFAULT_BIN), None, false),
                cfg.xray_unit_name(),
            )
        };
        let default_cfg = cfg("");
        let custom_cfg = cfg("xray_unit = \"xray@node\"\n");
        let empty_cfg = cfg("xray_unit = \"\"\n");

        with_unit_states(&[("xray", true), ("xray@node", false)], || {
            assert!(
                heartbeat(&default_cfg).xray_running,
                "默认 xray unit active 时心跳必须上报 true"
            );
            assert!(
                !heartbeat(&custom_cfg).xray_running,
                "只看默认 xray active 时，自定义 unit 的心跳必须是 false"
            );
            assert!(
                heartbeat(&empty_cfg).xray_running,
                "xray_unit 为空必须回落默认 xray"
            );
        });
        with_unit_states(&[("xray", false), ("xray@node", true)], || {
            assert!(
                !heartbeat(&default_cfg).xray_running,
                "默认 xray unit inactive 时心跳必须上报 false"
            );
            assert!(
                heartbeat(&custom_cfg).xray_running,
                "自定义 unit active 时 xray_running 必须是 true"
            );
            assert!(
                !heartbeat(&empty_cfg).xray_running,
                "xray_unit 为空时仍应按 xray 的状态上报"
            );
        });
        assert_eq!(
            unit_active_command("xray@node"),
            "systemctl is-active xray@node",
            "自定义 unit 名必须原样传给 systemctl"
        );
    }

    /// 慢 `systemctl` 的阻塞探测必须跑在 blocking pool：同 runtime 上的其它
    /// async task 不能被卡住，并且探测值仍按既有语义上报。
    #[tokio::test]
    async fn slow_systemctl_probe_does_not_block_other_async_tasks() {
        super::UNIT_ACTIVE_OVERRIDE.with(|cell| {
            *cell.borrow_mut() = Some(
                [("xray".to_string(), true), ("nginx".to_string(), false)]
                    .into_iter()
                    .collect(),
            );
        });
        super::UNIT_ACTIVE_DELAY.with(|cell| {
            *cell.borrow_mut() = Some(Duration::from_millis(300));
        });
        let _guard = UnitStateGuard;

        let probe = tokio::spawn(host_probe_offloaded("xray".into()));
        let ticker = tokio::spawn(async {
            tokio::time::sleep(Duration::from_millis(30)).await;
            true
        });
        let started = Instant::now();
        let ticked = tokio::time::timeout(Duration::from_millis(150), ticker).await;
        assert!(
            ticked.is_ok(),
            "慢 systemctl 阻塞了 async worker：其它 task 在 150ms 内没有机会运行"
        );
        assert!(
            started.elapsed() < Duration::from_millis(250),
            "其它 async task 应与阻塞探测并行完成，耗时 {:?}",
            started.elapsed()
        );
        let probe = probe.await.unwrap();
        assert!(probe.xray_running, "xray unit active 必须原样上报");
        assert!(!probe.nginx_running, "nginx unit inactive 必须原样上报");
        assert!(
            probe.disk_total > 0 && probe.disk_used <= probe.disk_total,
            "磁盘探测值必须保持非空且合法：{probe:?}"
        );
    }

    /// 完整心跳采样（`sample_current_heartbeat`）里的慢 systemctl 同样不能
    /// 阻塞同 runtime 上的其它 async task；心跳的正常字段值保持不变。
    #[tokio::test]
    async fn slow_systemctl_heartbeat_sampling_does_not_block_other_async_tasks() {
        let dir = TempDir::new();
        let cfg = cfg_with_state_dir(dir.path());
        let context = test_context(dir.path(), "instance", "boot", "traffic-boot");
        let mut engines = test_engines(dir.path());
        let probe_cache = probe::ProbeCache::default();
        super::UNIT_ACTIVE_OVERRIDE.with(|cell| {
            *cell.borrow_mut() = Some(
                [("xray".to_string(), true), ("nginx".to_string(), false)]
                    .into_iter()
                    .collect(),
            );
        });
        super::UNIT_ACTIVE_DELAY.with(|cell| {
            *cell.borrow_mut() = Some(Duration::from_millis(300));
        });
        let _guard = UnitStateGuard;

        let beat = tokio::spawn(async move {
            let view = ForwardHeartbeatView::from_engines(&mut engines).await;
            sample_current_heartbeat(7, &context, &cfg, &probe_cache, &view, None).await
        });
        let ticker = tokio::spawn(async {
            tokio::time::sleep(Duration::from_millis(30)).await;
            true
        });
        let ticked = tokio::time::timeout(Duration::from_millis(150), ticker).await;
        assert!(
            ticked.is_ok(),
            "慢 systemctl 阻塞了 async worker：其它 task 在 150ms 内没有运行"
        );
        let heartbeat = beat.await.unwrap();
        assert_eq!(heartbeat.seq, 7);
        assert!(heartbeat.xray_running, "xray unit active 必须保持上报");
        assert!(!heartbeat.nginx_running, "nginx unit inactive 必须保持上报");
        assert!(
            heartbeat.disk_total > 0 && heartbeat.disk_used <= heartbeat.disk_total,
            "心跳的磁盘字段必须保持正常值：{} / {}",
            heartbeat.disk_used,
            heartbeat.disk_total
        );
    }

    /// `restart_command` 为空时的进程检查必须检查配置的 xray unit，
    /// 不能写死默认 `xray`。
    #[test]
    fn require_process_running_uses_configured_xray_unit() {
        let policy = HealthPolicy::default();
        with_unit_states(&[("xray@node", true)], || {
            assert!(
                require_process_running("", policy, "xray@node").is_ok(),
                "自定义 unit active 时必须判定旧进程仍在运行"
            );
        });
        with_unit_states(&[("xray", true)], || {
            let error = require_process_running("", policy, "xray@node").unwrap_err();
            let message = format!("{error:#}");
            assert!(
                message.contains("systemctl is-active xray@node"),
                "失败信息必须指出检查的是自定义 unit：{message}"
            );
            assert!(
                require_process_running("", policy, "xray").is_ok(),
                "默认 unit 行为不变"
            );
        });
        let empty_cfg: Config = toml::from_str(
            "master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\nxray_unit = \"\"\n",
        )
        .unwrap();
        with_unit_states(&[("xray", true)], || {
            assert!(
                require_process_running("", policy, empty_cfg.xray_unit_name()).is_ok(),
                "空 xray_unit 必须回落默认 xray"
            );
        });
    }

    /// 看门狗在 `stats_query_command` 为空时用配置的 xray unit 做健康回退：
    /// 默认 unit active 不能算自定义 unit 健康，必须按自定义 unit 的状态判断。
    #[cfg(unix)]
    #[test]
    fn watchdog_health_fallback_uses_configured_xray_unit() {
        let dir = TempDir::new();
        let counter = dir.path().join("watchdog-restarts");
        let restart = dir.path().join("restart.sh");
        write_exec_script(
            &restart,
            &format!("#!/bin/sh\necho x >> \"{}\"\nexit 0\n", counter.display()),
        );
        let cfg = |unit_line: &str| -> Config {
            let toml = format!(
                "master_url = \"http://127.0.0.1:8787\"\n\
                 token = \"t\"\n\
                 state_dir = \"{}\"\n\
                 restart_command = \"{}\"\n\
                 stats_query_command = \"\"\n\
                 health_check_attempts = 1\n\
                 health_check_interval_ms = 0\n\
                 health_check_timeout_ms = 100\n\
                 {unit_line}",
                dir.path().display(),
                restart.display()
            );
            toml::from_str(&toml).unwrap()
        };
        let restarts = || {
            std::fs::read_to_string(&counter)
                .unwrap_or_default()
                .lines()
                .count()
        };

        let custom = cfg("xray_unit = \"xray@node\"\n");
        with_unit_states(&[("xray@node", true)], || {
            assert_eq!(xray_watchdog_check(&custom), WatchdogCheck::Healthy);
        });
        assert_eq!(restarts(), 0, "自定义 unit 健康时看门狗不能重启");

        with_unit_states(&[("xray", true)], || {
            assert_eq!(
                xray_watchdog_check(&custom),
                WatchdogCheck::RestartAttempted { recovered: false },
                "默认 unit active 不能算自定义 unit 健康，必须尝试重启"
            );
        });
        assert_eq!(restarts(), 1);

        let default = cfg("");
        let empty = cfg("xray_unit = \"\"\n");
        with_unit_states(&[("xray", true)], || {
            assert_eq!(
                xray_watchdog_check(&default),
                WatchdogCheck::Healthy,
                "默认配置仍按 xray unit 判断"
            );
            assert_eq!(
                xray_watchdog_check(&empty),
                WatchdogCheck::Healthy,
                "空 xray_unit 必须回落默认 xray"
            );
        });
        assert_eq!(restarts(), 1);
    }

    /// 接线测试：期望态里的 forwards 要经 apply_state 落到 supervisor，
    /// 空列表要停掉监听，心跳从状态句柄读到同一份结果。
    #[tokio::test]
    async fn apply_state_converges_forward_listeners_into_heartbeat() {
        let dir = TempDir::new();
        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"true\"\n\
             stats_query_command = \"true\"\n",
            dir.path().join("config.json").display()
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let mut supervisor = test_engines(dir.path());
        let local = test_local(dir.path());

        let forward = pierwave_proto::DesiredForward {
            id: "f1".into(),
            // 0 交给内核选端口，测试不关心具体值，只要真的绑上。
            listen_port: 0,
            target_host: "127.0.0.1".into(),
            target_port: 1,
            resolved_ip: None,
            targets: Vec::new(),
            strategy: Default::default(),
            engine: Default::default(),
            protocol: Default::default(),
            udp: false,
            listen_transport: None,
            remote_transport: None,
            disable_udp: false,
            proxy_protocol: false,
            listen_host: None,
            tunnel: None,
        };
        let state = DesiredState {
            version: 1,
            xray: serde_json::json!({}),
            files: Vec::new(),
            agent_upgrade: None,
            forwards: vec![forward],
            nodes: Vec::new(),
        };

        let outcome = apply_state(&state, &cfg, &mut supervisor, &local, false).await;
        assert!(outcome.result.ok, "转发监听不应影响 xray 应用结果");

        let status = supervisor.status_snapshot();
        assert_eq!(status.len(), 1);
        assert_eq!(status[0].id, "f1");
        assert!(status[0].listening);
        assert!(status[0].error.is_empty());

        let hb = sample_heartbeat(
            sample(1, 0, None),
            supervisor.status_snapshot(),
            &system_info::SystemInfo::default(),
            Vec::new(),
            caps(Path::new(realm::DEFAULT_BIN), None, false),
            "xray",
        );
        assert_eq!(hb.forwards, status, "心跳必须带上 supervisor 的监听状态");

        // 空 forwards = 停止所有监听。
        let state = DesiredState {
            version: 2,
            forwards: Vec::new(),
            ..state
        };
        let outcome = apply_state(&state, &cfg, &mut supervisor, &local, false).await;
        assert!(outcome.result.ok);
        assert!(
            supervisor.status_snapshot().is_empty(),
            "空期望列表必须停掉全部转发监听"
        );
    }

    /// realm 未安装时：realm 规则报「realm 未安装」，同一次收敛里的 native 规则
    /// 必须照常监听——两个引擎的状态互不影响。
    #[tokio::test]
    async fn apply_state_keeps_native_listening_when_realm_is_missing() {
        let dir = TempDir::new();
        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"true\"\n\
             stats_query_command = \"true\"\n\
             realm_bin = \"{}\"\n\
             state_dir = \"{}\"\n",
            dir.path().join("config.json").display(),
            dir.path().join("no-such-realm").display(),
            dir.path().display()
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let mut engines = ForwardEngines::new(&cfg);
        let local = test_local(dir.path());

        let native = DesiredForward {
            id: "native-1".into(),
            listen_port: 0,
            target_host: "127.0.0.1".into(),
            target_port: 1,
            resolved_ip: None,
            targets: Vec::new(),
            strategy: Default::default(),
            engine: ForwardEngine::Native,
            protocol: Default::default(),
            udp: false,
            listen_transport: None,
            remote_transport: None,
            disable_udp: false,
            proxy_protocol: false,
            listen_host: None,
            tunnel: None,
        };
        let realm_rule = DesiredForward {
            id: "realm-1".into(),
            listen_port: 0,
            target_host: "10.0.0.8".into(),
            target_port: 443,
            resolved_ip: None,
            targets: Vec::new(),
            strategy: Default::default(),
            engine: ForwardEngine::Realm,
            protocol: Default::default(),
            udp: false,
            listen_transport: None,
            remote_transport: None,
            disable_udp: false,
            proxy_protocol: false,
            listen_host: None,
            tunnel: None,
        };
        let state = DesiredState {
            version: 1,
            xray: serde_json::json!({}),
            files: Vec::new(),
            agent_upgrade: None,
            forwards: vec![native, realm_rule],
            nodes: Vec::new(),
        };

        let outcome = apply_state(&state, &cfg, &mut engines, &local, false).await;
        assert!(outcome.result.ok, "realm 未安装不能把整次 apply 判失败");

        let statuses = engines.status_snapshot();
        assert_eq!(statuses.len(), 2, "两条规则都要有状态：{statuses:?}");
        let native_status = statuses
            .iter()
            .find(|status| status.id == "native-1")
            .expect("native 规则必须有状态");
        assert!(
            native_status.listening && native_status.error.is_empty(),
            "native 规则不受 realm 缺失影响：{native_status:?}"
        );
        let realm_status = statuses
            .iter()
            .find(|status| status.id == "realm-1")
            .expect("realm 规则必须有状态");
        assert!(!realm_status.listening, "没装 realm 时必须报未监听");
        assert_eq!(realm_status.error, realm::NOT_INSTALLED);
        assert_eq!(
            realm_status.target_ok,
            Some(false),
            "realm 不可用要显式报目标不可达，主控才会累计降级"
        );
    }
    /// 同一台服务器上 native 与 realm 规则混用：native 真的转发字节，
    /// realm 因未安装而保持未监听，两者互不破坏。
    ///
    /// 与 `apply_state_keeps_native_listening_when_realm_is_missing` 的区别：
    /// 那条只比状态字段，这条**真的建立 TCP 连接收发数据**——证明 realm
    /// 配置生成/写盘/探测的代码路径不会碰掉 native 的数据面。
    #[tokio::test]
    async fn native_and_realm_rules_coexist_and_native_still_carries_bytes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = TempDir::new();
        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"true\"\n\
             stats_query_command = \"true\"\n\
             realm_bin = \"{}\"\n\
             state_dir = \"{}\"\n",
            dir.path().join("config.json").display(),
            dir.path().join("no-such-realm").display(),
            dir.path().display()
        );
        let cfg: Config = toml::from_str(&toml).unwrap();

        // 目标回声服务
        let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = match echo.accept().await {
                    Ok(pair) => pair,
                    Err(_) => return,
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = socket.read(&mut buf).await {
                        let _ = socket.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        // native 与 realm 各占一个端口；listen_port 0 让内核分配后读回。
        let native = DesiredForward {
            id: "native-live".into(),
            listen_port: 0,
            target_host: "127.0.0.1".into(),
            target_port: echo_port as i64,
            resolved_ip: None,
            targets: Vec::new(),
            strategy: Default::default(),
            engine: ForwardEngine::Native,
            protocol: Default::default(),
            udp: false,
            listen_transport: None,
            remote_transport: None,
            disable_udp: false,
            proxy_protocol: false,
            listen_host: None,
            tunnel: None,
        };
        let realm_rule = DesiredForward {
            id: "realm-pending".into(),
            listen_port: 0,
            target_host: "10.0.0.8".into(),
            target_port: 443,
            resolved_ip: None,
            targets: Vec::new(),
            strategy: Default::default(),
            engine: ForwardEngine::Realm,
            protocol: Default::default(),
            udp: false,
            listen_transport: None,
            remote_transport: None,
            disable_udp: false,
            proxy_protocol: false,
            listen_host: None,
            tunnel: None,
        };

        let state = DesiredState {
            version: 1,
            xray: serde_json::json!({}),
            files: Vec::new(),
            agent_upgrade: None,
            forwards: vec![native, realm_rule],
            nodes: Vec::new(),
        };

        let mut engines = ForwardEngines::new(&cfg);
        let local = test_local(dir.path());

        let outcome = apply_state(&state, &cfg, &mut engines, &local, false).await;
        assert!(outcome.result.ok, "realm 缺失不能让整次 apply 失败");

        let statuses = engines.status_snapshot();
        assert_eq!(statuses.len(), 2, "两条规则都要有状态：{statuses:?}");
        let realm_status = statuses
            .iter()
            .find(|status| status.id == "realm-pending")
            .expect("realm 规则必须有状态");
        assert!(!realm_status.listening);
        assert_eq!(realm_status.error, realm::NOT_INSTALLED);
        assert_eq!(
            realm_status.target_ok,
            Some(false),
            "realm 不可用要显式报目标不可达，主控才会累计降级"
        );

        // 数据面：native 规则必须真的把字节送到回声服务并原样返回。
        let native_port = engines
            .native
            .bound_port("native-live")
            .expect("native 监听端口应可读回");
        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", native_port))
            .await
            .expect("应能连上 native 监听的端口");
        client.write_all(b"coexist").await.unwrap();
        let mut buf = [0u8; 7];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"coexist", "native 规则应完成一次完整回环");
    }

    /// 热加载接线：改 Agent 主配置里的 realm 字段能切换 realm 进程模型，
    /// 同一次切换不能动 native 监听/状态。只走 realm supervisor，不重启 Agent。
    #[cfg(unix)]
    #[tokio::test]
    async fn config_hot_reload_switches_realm_without_touching_native() {
        let dir = TempDir::new();
        let launches = dir.path().join("realm-launches");
        let script = dir.path().join("realm-hot");
        write_exec_script(
            &script,
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  echo '2.9.6 [transport]'\n  exit 0\nfi\nprintf '%s %s\\n' \"$$\" \"$2\" >> \"{}\"\nsleep 30\n",
                launches.display()
            ),
        );
        let config_path = dir.path().join("agent-config.toml");
        let base = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             state_dir = \"{}\"\n\
             realm_bin = \"{}\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"true\"\n\
             stats_query_command = \"true\"\n",
            dir.path().display(),
            script.display(),
            dir.path().join("config.json").display()
        );
        let per_rule_config =
            format!("{base}realm_process_mode = \"per_rule\"\nrealm_max_workers = 2\n");
        std::fs::write(&config_path, &per_rule_config).unwrap();
        let cfg: Config = toml::from_str(&per_rule_config).unwrap();
        let mut engines = ForwardEngines::new(&cfg);
        engines.watch_config_file(&config_path);

        let native = DesiredForward {
            id: "hot-native".into(),
            listen_port: 0,
            target_host: "127.0.0.1".into(),
            target_port: 1,
            resolved_ip: None,
            targets: Vec::new(),
            strategy: Default::default(),
            engine: ForwardEngine::Native,
            protocol: Default::default(),
            udp: false,
            listen_transport: None,
            remote_transport: None,
            disable_udp: false,
            proxy_protocol: false,
            listen_host: None,
            tunnel: None,
        };
        let realm_rule = DesiredForward {
            id: "hot-realm".into(),
            // 假 realm 不真的绑定端口，只验证进程模型切换。
            listen_port: 0,
            target_host: "10.0.0.8".into(),
            target_port: 443,
            resolved_ip: None,
            targets: Vec::new(),
            strategy: Default::default(),
            engine: ForwardEngine::Realm,
            protocol: Default::default(),
            udp: false,
            listen_transport: None,
            remote_transport: None,
            disable_udp: false,
            proxy_protocol: false,
            listen_host: None,
            tunnel: None,
        };
        engines.apply(&[native.clone(), realm_rule.clone()]).await;
        let worker_prefix = format!("{}/", dir.path().join("realm").display());
        wait_for_realm_launches(&launches, "per-rule worker 启动", |lines| {
            lines
                .iter()
                .any(|(_, config)| config.starts_with(&worker_prefix))
        })
        .await;
        let native_before = engines
            .status_snapshot()
            .into_iter()
            .find(|status| status.id == "hot-native")
            .expect("native 规则必须有状态");
        assert!(native_before.listening && native_before.error.is_empty());

        // per_rule → legacy：realm 只停 workers、起合并的单进程。
        let legacy_config = per_rule_config.replace(
            "realm_process_mode = \"per_rule\"",
            "realm_process_mode = \"legacy\"",
        );
        std::fs::write(&config_path, &legacy_config).unwrap();
        engines.reload_realm_config().await;
        let legacy_path = dir
            .path()
            .join(realm::CONFIG_FILE_NAME)
            .display()
            .to_string();
        wait_for_realm_launches(&launches, "legacy 单进程启动", |lines| {
            lines.iter().any(|(_, config)| config == &legacy_path)
        })
        .await;
        assert!(
            !dir.path().join("realm").exists(),
            "切 legacy 后 per-rule 配置目录必须清掉"
        );
        let statuses = engines.status_snapshot();
        assert_eq!(statuses.len(), 2, "两条规则的状态都必须保留：{statuses:?}");
        let native_legacy = statuses
            .iter()
            .find(|status| status.id == "hot-native")
            .expect("native 状态不能丢");
        assert_eq!(native_legacy.listening, native_before.listening);
        assert_eq!(native_legacy.error, native_before.error);

        // legacy → per_rule：单进程停止，worker 恢复；native 仍不受影响。
        let per_rule_again =
            per_rule_config.replace("realm_max_workers = 2", "realm_max_workers = 1");
        std::fs::write(&config_path, &per_rule_again).unwrap();
        engines.reload_realm_config().await;
        wait_for_realm_launches(&launches, "per-rule worker 恢复", |lines| {
            lines
                .iter()
                .filter(|(_, config)| config.starts_with(&worker_prefix))
                .count()
                >= 2
        })
        .await;
        let statuses = engines.status_snapshot();
        assert_eq!(statuses.len(), 2);
        let native_final = statuses
            .iter()
            .find(|status| status.id == "hot-native")
            .expect("native 状态不能丢");
        assert_eq!(native_final.listening, native_before.listening);
        assert_eq!(native_final.error, native_before.error);
        assert!(
            dir.path().join("realm").exists(),
            "切回 per_rule 后 worker 配置目录必须重建"
        );

        // 再跑一次心跳会用的对账：legacy 进程不能被再次拉起。
        engines.reconcile().await;
        let legacy_launches = realm_launch_lines(&launches)
            .into_iter()
            .filter(|(_, config)| config == &legacy_path)
            .count();
        assert_eq!(legacy_launches, 1);
        engines.apply(&[]).await;
    }

    /// 受管文件的权限必须精确按 `ManagedFile.mode` 落盘：私钥 0600、证书 0644。
    ///
    /// 预置一个 0644 的临时文件，模拟上一次残留 / umask 收窄：写入后必须校正。
    #[cfg(unix)]
    #[tokio::test]
    async fn apply_files_honours_managed_file_modes() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new();
        let cert = dir.path().join("certs/server.crt");
        let key = dir.path().join("certs/server.key");
        std::fs::create_dir_all(cert.parent().unwrap()).unwrap();
        // 旧实现只会 std::fs::write，残留临时文件大概率是 0644；这里先造出这个状态。
        let stale_tmp = with_suffix(&key, ".new");
        std::fs::write(&stale_tmp, "stale").unwrap();
        std::fs::set_permissions(&stale_tmp, std::fs::Permissions::from_mode(0o644)).unwrap();

        let state = DesiredState {
            version: 1,
            xray: serde_json::json!({}),
            files: vec![
                pierwave_proto::ManagedFile {
                    path: cert.display().to_string(),
                    content: "CERT".into(),
                    mode: 0o644,
                },
                pierwave_proto::ManagedFile {
                    path: key.display().to_string(),
                    content: "KEY".into(),
                    mode: 0o600,
                },
            ],
            agent_upgrade: None,
            forwards: Vec::new(),
            nodes: Vec::new(),
        };

        apply_files(&state, &cfg_with_state_dir(dir.path())).unwrap();

        assert_eq!(read(&cert), "CERT");
        assert_eq!(read(&key), "KEY");
        let cert_mode = std::fs::metadata(&cert).unwrap().permissions().mode() & 0o777;
        let key_mode = std::fs::metadata(&key).unwrap().permissions().mode() & 0o777;
        assert_eq!(cert_mode, 0o644, "证书应是 0644");
        assert_eq!(key_mode, 0o600, "私钥必须是 0600，不能受 umask/残留影响");
        assert!(!stale_tmp.exists(), "rename 后不能残留 .new");
    }

    fn mode_cfg(dir: &Path) -> Config {
        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             state_dir = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"true\"\n\
             stats_query_command = \"true\"\n\
             health_check_attempts = 1\n\
             health_check_startup_grace_ms = 0\n\
             health_check_timeout_ms = 500\n\
             xray_watchdog_enabled = false\n",
            dir.join("config.json").display(),
            dir.display()
        );
        toml::from_str(&toml).unwrap()
    }

    fn mode_state(dir: &Path) -> DesiredState {
        DesiredState {
            version: 7,
            xray: serde_json::json!({"inbounds": []}),
            files: vec![
                pierwave_proto::ManagedFile {
                    path: dir.join("certs/server.crt").display().to_string(),
                    content: "CERT".into(),
                    mode: 0o644,
                },
                pierwave_proto::ManagedFile {
                    path: dir.join("certs/server.key").display().to_string(),
                    content: "KEY".into(),
                    mode: 0o600,
                },
            ],
            agent_upgrade: None,
            forwards: Vec::new(),
            nodes: Vec::new(),
        }
    }

    /// 第 4 轮 P1：受管私钥被 chmod 0644 后，缓存必须判不完整、`desired_needs_apply`
    /// 必须为真（即便版本 / 内容指纹都没变），启动加载丢弃缓存，重放同一期望态
    /// 能把权限修回 0600；期望 mode 变化（同版本）同样触发重新收敛。
    #[cfg(unix)]
    #[tokio::test]
    async fn managed_file_mode_drift_forces_reapply_and_is_repaired() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new();
        let cfg = mode_cfg(dir.path());
        let state = mode_state(dir.path());
        let xray_config = Path::new(&cfg.xray_config_path);
        let local = LocalState::load(&cfg);
        let mut engines = test_engines(dir.path());

        let outcome = apply_state(&state, &cfg, &mut engines, &local, false).await;
        assert!(
            outcome.result.ok,
            "首次 apply 必须成功：{:?}",
            outcome.result.error
        );
        let cert = dir.path().join("certs/server.crt");
        let key = dir.path().join("certs/server.key");
        let mode_of = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode_of(&cert), 0o644);
        assert_eq!(mode_of(&key), 0o600);
        assert!(!desired_needs_apply(&state, &local, xray_config));

        // 模拟运维 / 其它程序把私钥放宽成 0644。
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            !local.applied_is_intact(xray_config),
            "权限漂移必须让已应用缓存判不完整"
        );
        assert!(
            desired_needs_apply(&state, &local, xray_config),
            "chmod 漂移必须触发重新应用"
        );

        // 模拟 Agent 重启：加载时发现权限不匹配，丢弃缓存。
        let reloaded = LocalState::load(&cfg);
        assert_eq!(
            reloaded.applied_version(),
            0,
            "启动加载时权限漂移的已应用缓存必须判不完整并丢弃"
        );
        assert!(desired_needs_apply(&state, &reloaded, xray_config));

        // 重放同一期望态：必须把权限修回 0600，且之后不再需要应用。
        let outcome = apply_state(&state, &cfg, &mut engines, &reloaded, false).await;
        assert!(
            outcome.result.ok,
            "重放 apply 必须成功：{:?}",
            outcome.result.error
        );
        assert_eq!(mode_of(&key), 0o600, "重放后私钥权限必须修复为 0600");
        assert!(
            !desired_needs_apply(&state, &reloaded, xray_config),
            "修复后同一期望态不应再触发重启"
        );

        // 同版本、期望 mode 变化（证书 0644 → 0600）：指纹与权限检查都必须触发。
        let mut changed = state.clone();
        changed.files[0].mode = 0o600;
        assert_ne!(
            xray_fingerprint(&changed),
            xray_fingerprint(&state),
            "期望 mode 变化必须改变联合指纹"
        );
        assert!(
            desired_needs_apply(&changed, &reloaded, xray_config),
            "期望 mode 变化必须触发重新应用"
        );
    }

    /// 第 4 轮 P1：启动 harden 读取受管清单，只对「内容哈希仍匹配」的文件收紧
    /// 权限；用户替换过内容的文件绝不改，已比期望更严的权限绝不放宽。
    #[cfg(unix)]
    #[tokio::test]
    async fn startup_harden_tightens_managed_files_only_when_content_matches() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new();
        let cfg = mode_cfg(dir.path());
        let state = mode_state(dir.path());
        let local = LocalState::load(&cfg);
        let mut engines = test_engines(dir.path());
        let outcome = apply_state(&state, &cfg, &mut engines, &local, false).await;
        assert!(
            outcome.result.ok,
            "首次 apply 必须成功：{:?}",
            outcome.result.error
        );
        let cert = dir.path().join("certs/server.crt");
        let key = dir.path().join("certs/server.key");
        let mode_of = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let config_path = dir.path().join("agent-config.toml");

        // 私钥 0600 → 0644：内容没变，启动 harden 必须收紧回 0600。
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        harden_existing_secret_files(&cfg, &config_path);
        assert_eq!(mode_of(&key), 0o600, "启动 harden 必须收紧受管私钥权限");

        // 用户替换了内容：不再归 Agent 所有，不能改权限。
        std::fs::write(&key, "USER-REPLACED-CONTENT").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        harden_existing_secret_files(&cfg, &config_path);
        assert_eq!(
            mode_of(&key),
            0o644,
            "内容哈希不匹配（用户文件）时不得改动权限"
        );

        // 证书被收得更严（0600）时绝不放宽到期望的 0644。
        std::fs::set_permissions(&cert, std::fs::Permissions::from_mode(0o600)).unwrap();
        harden_existing_secret_files(&cfg, &config_path);
        assert_eq!(mode_of(&cert), 0o600, "harden 只能收紧，不能放宽");
    }

    /// 旧证书/私钥清理只删除「清单记录 + 哈希一致 + 普通文件 + 根目录内」的
    /// 文件：当前文件、外部文件、被用户改过的文件、符号链接与越界路径都不能删。
    #[cfg(unix)]
    #[test]
    fn managed_file_cleanup_only_deletes_stale_files_owned_by_agent() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new();
        let outside = TempDir::new();
        let roots = vec![dir.path().to_path_buf()];
        let certs = dir.path().join("certs");
        std::fs::create_dir_all(&certs).unwrap();

        let old_cert = certs.join("old.crt");
        let old_key = certs.join("old.key");
        let current = certs.join("current.crt");
        let external = dir.path().join("user-external.pem");
        let changed = certs.join("user-changed.pem");
        let link_target = dir.path().join("link-target.pem");
        let link = certs.join("link.pem");
        let outside_file = outside.path().join("outside.pem");
        let escape = dir.path().join("escape");
        let escaped_file = escape.join("outside.pem");
        let untracked = dir.path().join("untracked-user.pem");
        for (path, content) in [
            (&old_cert, "OLD-CERT"),
            (&old_key, "OLD-KEY"),
            (&current, "CURRENT"),
            (&external, "USER-EXTERNAL"),
            (&changed, "USER-REPLACED"),
            (&link_target, "LINK-TARGET"),
            (&outside_file, "OUTSIDE"),
            (&untracked, "UNTRACKED"),
        ] {
            std::fs::write(path, content).unwrap();
        }
        symlink(&link_target, &link).unwrap();
        // 父目录是符号链接、真实路径逃出允许根目录。
        symlink(outside.path(), &escape).unwrap();

        let previous = vec![
            state::AppliedFile {
                path: old_cert.display().to_string(),
                sha256: state::sha256_hex(b"OLD-CERT"),
                mode: 0o644,
            },
            state::AppliedFile {
                path: old_key.display().to_string(),
                sha256: state::sha256_hex(b"OLD-KEY"),
                mode: 0o600,
            },
            // 当前仍被期望的路径也在旧清单里：必须保留。
            state::AppliedFile {
                path: current.display().to_string(),
                sha256: state::sha256_hex(b"CURRENT"),
                mode: 0o644,
            },
            // 从未被 Agent 写入的外部文件：不按清单外扫描，绝不动。
            state::AppliedFile {
                path: external.display().to_string(),
                sha256: state::sha256_hex(b"different-content"),
                mode: 0o644,
            },
            // 用户替换过内容：哈希不一致，拒绝删除。
            state::AppliedFile {
                path: changed.display().to_string(),
                sha256: state::sha256_hex(b"AGENT-OLD"),
                mode: 0o644,
            },
            // 目标是一个符号链接：拒绝跟随/删除。
            state::AppliedFile {
                path: link.display().to_string(),
                sha256: state::sha256_hex(b"LINK-TARGET"),
                mode: 0o644,
            },
            // 清单里的越界路径：路径校验拒绝。
            state::AppliedFile {
                path: outside_file.display().to_string(),
                sha256: state::sha256_hex(b"OUTSIDE"),
                mode: 0o644,
            },
            state::AppliedFile {
                path: escaped_file.display().to_string(),
                sha256: state::sha256_hex(b"OUTSIDE"),
                mode: 0o644,
            },
        ];
        let desired = vec![managed(current.display().to_string(), "CURRENT", 0o644)];

        let next = cleanup_removed_managed_files(&previous, &desired, &roots);

        assert!(!old_cert.exists(), "不再下发的旧证书应被删除");
        assert!(!old_key.exists(), "不再下发的旧私钥应被删除");
        assert_eq!(read(&current), "CURRENT", "当前期望的证书必须保留");
        assert_eq!(read(&external), "USER-EXTERNAL", "外部文件绝不能被删除");
        assert_eq!(
            read(&changed),
            "USER-REPLACED",
            "被用户替换的文件不能被删除"
        );
        assert_eq!(read(&link_target), "LINK-TARGET", "符号链接目标不能被删除");
        assert!(
            std::fs::symlink_metadata(&link).is_ok(),
            "符号链接本身也不能被当作普通受管文件删掉"
        );
        assert_eq!(read(&outside_file), "OUTSIDE", "越界路径必须拒绝清理");
        assert_eq!(
            read(&escaped_file),
            "OUTSIDE",
            "父目录符号链接逃逸时也必须拒绝清理"
        );
        assert_eq!(
            read(&untracked),
            "UNTRACKED",
            "从未进入受管清单的外部文件绝不能被删除"
        );

        let remaining: Vec<String> = next.iter().map(|file| file.path.clone()).collect();
        assert_eq!(
            remaining,
            vec![current.display().to_string()],
            "清单应只剩当前受管文件（无法安全删除的旧项不再追踪）"
        );
    }

    /// 给 `apply_state` 用的完整配置：xray 校验/重启/健康检查都由调用方指定命令。
    fn cfg_for_managed_apply(state_dir: &Path, health_command: &str) -> Config {
        cfg_for_managed_apply_with_restart(state_dir, health_command, "true")
    }

    fn cfg_for_managed_apply_with_restart(
        state_dir: &Path,
        health_command: &str,
        restart_command: &str,
    ) -> Config {
        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"{}\"\n\
             stats_query_command = \"{}\"\n\
             health_check_attempts = 1\n\
             health_check_interval_ms = 0\n\
             health_check_timeout_ms = 2000\n\
             state_dir = \"{}\"\n",
            state_dir.join("xray-config.json").display(),
            restart_command,
            health_command,
            state_dir.display()
        );
        toml::from_str(&toml).unwrap()
    }

    fn managed_state(version: i64, files: Vec<pierwave_proto::ManagedFile>) -> DesiredState {
        DesiredState {
            version,
            xray: serde_json::json!({"inbounds": []}),
            files,
            agent_upgrade: None,
            forwards: Vec::new(),
            nodes: Vec::new(),
        }
    }

    /// 成功 apply 后删除已从期望态移除的旧证书/私钥，保留当前文件与外部文件。
    #[cfg(unix)]
    #[tokio::test]
    async fn apply_state_cleans_removed_managed_files_after_success() {
        let dir = TempDir::new();
        let cfg = cfg_for_managed_apply(dir.path(), "true");
        let old_cert = dir.path().join("certs/old/server.crt");
        let old_key = dir.path().join("certs/old/server.key");
        let new_cert = dir.path().join("certs/new/server.crt");
        let new_key = dir.path().join("certs/new/server.key");
        let external = dir.path().join("user-own.pem");
        std::fs::create_dir_all(old_cert.parent().unwrap()).unwrap();
        std::fs::create_dir_all(new_cert.parent().unwrap()).unwrap();
        std::fs::write(&external, "USER-OWN").unwrap();
        let local = test_local(dir.path());
        let mut engines = test_engines(dir.path());

        let old = managed_state(
            1,
            vec![
                managed(old_cert.display().to_string(), "OLD-CERT", 0o644),
                managed(old_key.display().to_string(), "OLD-KEY", 0o600),
            ],
        );
        let outcome = apply_state(&old, &cfg, &mut engines, &local, false).await;
        assert!(outcome.result.ok, "{:?}", outcome.result.error);
        assert_eq!(read(&old_cert), "OLD-CERT");
        assert_eq!(read(&old_key), "OLD-KEY");
        assert!(
            state::load_managed_files(dir.path())
                .unwrap()
                .files
                .iter()
                .any(|file| file.path == old_cert.display().to_string()),
            "成功写入的受管文件必须进入持久化历史清单"
        );

        let new = managed_state(
            2,
            vec![
                managed(new_cert.display().to_string(), "NEW-CERT", 0o644),
                managed(new_key.display().to_string(), "NEW-KEY", 0o600),
            ],
        );
        let outcome = apply_state(&new, &cfg, &mut engines, &local, false).await;
        assert!(outcome.result.ok, "{:?}", outcome.result.error);

        assert!(!old_cert.exists(), "旧证书应清理");
        assert!(!old_key.exists(), "旧私钥应清理");
        assert_eq!(read(&new_cert), "NEW-CERT", "当前证书必须保留");
        assert_eq!(read(&new_key), "NEW-KEY", "当前私钥必须保留");
        assert_eq!(read(&external), "USER-OWN", "外部文件必须保留");
        let manifest = state::load_managed_files(dir.path()).unwrap();
        let paths: std::collections::HashSet<_> = manifest
            .files
            .iter()
            .map(|file| file.path.clone())
            .collect();
        assert!(paths.contains(&new_cert.display().to_string()));
        assert!(paths.contains(&new_key.display().to_string()));
        assert!(!paths.contains(&old_cert.display().to_string()));
        assert!(!paths.contains(&external.display().to_string()));
    }

    /// apply 失败并回滚时不能清理旧证书/私钥：旧配置仍需引用它们；下一次
    /// 成功 apply 才清理。
    #[cfg(unix)]
    #[tokio::test]
    async fn failed_apply_rollback_keeps_old_managed_files_until_success() {
        let dir = TempDir::new();
        let cfg_ok = cfg_for_managed_apply(dir.path(), "true");
        let health_fail = dir.path().join("health-fail.sh");
        write_exec_script(&health_fail, "#!/bin/sh\nexit 1\n");
        let cfg_fail = cfg_for_managed_apply(dir.path(), &format!("sh {}", health_fail.display()));
        let old_cert = dir.path().join("certs/old/server.crt");
        let old_key = dir.path().join("certs/old/server.key");
        let new_cert = dir.path().join("certs/new/server.crt");
        let new_key = dir.path().join("certs/new/server.key");
        std::fs::create_dir_all(old_cert.parent().unwrap()).unwrap();
        std::fs::create_dir_all(new_cert.parent().unwrap()).unwrap();
        let local = test_local(dir.path());
        let mut engines = test_engines(dir.path());

        let old = managed_state(
            1,
            vec![
                managed(old_cert.display().to_string(), "OLD-CERT", 0o644),
                managed(old_key.display().to_string(), "OLD-KEY", 0o600),
            ],
        );
        let outcome = apply_state(&old, &cfg_ok, &mut engines, &local, false).await;
        assert!(outcome.result.ok, "{:?}", outcome.result.error);

        let new = managed_state(
            2,
            vec![
                managed(new_cert.display().to_string(), "NEW-CERT", 0o644),
                managed(new_key.display().to_string(), "NEW-KEY", 0o600),
            ],
        );
        let outcome = apply_state(&new, &cfg_fail, &mut engines, &local, false).await;
        assert!(!outcome.result.ok, "健康检查失败应触发回滚并返回失败");
        assert_eq!(read(&old_cert), "OLD-CERT", "回滚后旧证书必须还在");
        assert_eq!(read(&old_key), "OLD-KEY", "回滚后旧私钥必须还在");
        assert_eq!(
            read(&new_cert),
            "NEW-CERT",
            "失败路径也不能删掉新写入的当前文件"
        );

        let outcome = apply_state(&new, &cfg_ok, &mut engines, &local, false).await;
        assert!(outcome.result.ok, "{:?}", outcome.result.error);
        assert!(!old_cert.exists(), "重试成功后旧证书才应被清理");
        assert!(!old_key.exists(), "重试成功后旧私钥才应被清理");
        assert_eq!(read(&new_cert), "NEW-CERT");
        assert_eq!(read(&new_key), "NEW-KEY");
    }

    /// `restart_command` 为空（restart_pending）时旧进程仍引用旧证书：
    /// 本轮不能清理，等下一次真正重启成功再清理。
    #[cfg(unix)]
    #[tokio::test]
    async fn restart_pending_defers_managed_file_cleanup_until_real_restart() {
        let dir = TempDir::new();
        let cfg_ok = cfg_for_managed_apply(dir.path(), "true");
        let cfg_pending = cfg_for_managed_apply_with_restart(dir.path(), "true", "");
        let old_cert = dir.path().join("certs/old/server.crt");
        let new_cert = dir.path().join("certs/new/server.crt");
        std::fs::create_dir_all(old_cert.parent().unwrap()).unwrap();
        std::fs::create_dir_all(new_cert.parent().unwrap()).unwrap();
        let local = test_local(dir.path());
        let mut engines = test_engines(dir.path());

        let old = managed_state(
            1,
            vec![managed(old_cert.display().to_string(), "OLD-CERT", 0o644)],
        );
        let outcome = apply_state(&old, &cfg_ok, &mut engines, &local, false).await;
        assert!(outcome.result.ok, "{:?}", outcome.result.error);

        let new = managed_state(
            2,
            vec![managed(new_cert.display().to_string(), "NEW-CERT", 0o644)],
        );
        let outcome = apply_state(&new, &cfg_pending, &mut engines, &local, false).await;
        assert!(
            outcome.result.ok,
            "restart_command 为空只标记 restart_pending，不是 apply 失败: {:?}",
            outcome.result.error
        );
        assert!(local.applied_needs_restart());
        assert_eq!(read(&old_cert), "OLD-CERT", "待重启时旧证书不能清理");
        assert_eq!(read(&new_cert), "NEW-CERT");

        let outcome = apply_state(&new, &cfg_ok, &mut engines, &local, false).await;
        assert!(outcome.result.ok, "{:?}", outcome.result.error);
        assert!(!local.applied_needs_restart());
        assert!(!old_cert.exists(), "真正重启成功后才清理旧证书");
        assert_eq!(read(&new_cert), "NEW-CERT");
    }

    /// 旧状态目录没有独立清单时，从旧 `AppliedConfig.files` 迁移候选集合，
    /// 且迁移只信任当前 token 的缓存。
    #[test]
    fn managed_manifest_migrates_from_legacy_applied_files() {
        let dir = TempDir::new();
        let cfg = cfg_with_state_dir(dir.path());
        let old_path = dir.path().join("legacy.crt");
        let applied = state::AppliedConfig {
            version: 1,
            config_sha256: state::sha256_hex(b"{}"),
            fingerprint: state::sha256_hex(b"legacy"),
            files: vec![state::AppliedFile {
                path: old_path.display().to_string(),
                sha256: state::sha256_hex(b"LEGACY"),
                mode: 0,
            }],
            server_id: "srv-a".into(),
            token_fingerprint: state::token_fingerprint("t"),
            restart_pending: false,
        };
        state::save_applied(dir.path(), &applied).unwrap();
        assert!(state::load_managed_files(dir.path()).is_none());

        let local = LocalState::load(&cfg);
        assert_eq!(
            local.managed_files_snapshot(),
            applied.files,
            "没有独立清单时必须从旧 AppliedConfig.files 迁移历史受管文件"
        );

        // 不同 token 的旧缓存不能作为清理依据。
        state::save_applied(
            dir.path(),
            &state::AppliedConfig {
                token_fingerprint: state::token_fingerprint("other"),
                ..applied
            },
        )
        .unwrap();
        let local = LocalState::load(&cfg);
        assert!(local.managed_files_snapshot().is_empty());
    }

    /// `ManagedFile.mode == 0`（旧主控没给）按最保守的 0600 处理，绝不写成世界可读。
    #[cfg(unix)]
    #[tokio::test]
    async fn missing_mode_defaults_to_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new();
        let path = dir.path().join("certs/unknown.pem");
        let state = DesiredState {
            version: 1,
            xray: serde_json::json!({}),
            files: vec![pierwave_proto::ManagedFile {
                path: path.display().to_string(),
                content: "PEM".into(),
                mode: 0,
            }],
            agent_upgrade: None,
            forwards: Vec::new(),
            nodes: Vec::new(),
        };

        apply_files(&state, &cfg_with_state_dir(dir.path())).unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "缺省权限必须保守处理");
    }

    fn desired_with_files(files: Vec<pierwave_proto::ManagedFile>) -> DesiredState {
        DesiredState {
            version: 1,
            xray: serde_json::json!({}),
            files,
            agent_upgrade: None,
            forwards: Vec::new(),
            nodes: Vec::new(),
        }
    }

    fn managed(path: impl Into<String>, content: &str, mode: u32) -> pierwave_proto::ManagedFile {
        pierwave_proto::ManagedFile {
            path: path.into(),
            content: content.into(),
            mode,
        }
    }

    /// 白名单之外的路径必须在动手之前整体拒绝：包括第一个文件合法、第二个非法。
    #[cfg(unix)]
    #[tokio::test]
    async fn rejects_paths_outside_whitelist_without_creating_anything() {
        let dir = TempDir::new();
        let cfg = cfg_with_state_dir(dir.path());
        let legal = dir.path().join("certs/should-not-exist.pem");

        for (raw, reason) in [
            ("/etc/cron.d/x", "允许"),
            ("../../root/.ssh/authorized_keys", "绝对路径"),
            ("/tmp/x", "允许"),
            ("/usr/local/etc/xray/../../root/.ssh/authorized_keys", ".."),
        ] {
            let state = desired_with_files(vec![
                managed(legal.display().to_string(), "CERT", 0o600),
                managed(raw, "evil", 0o600),
            ]);
            let error = apply_files(&state, &cfg).unwrap_err().to_string();
            assert!(error.contains(reason), "错误里要说明原因（{raw}）：{error}");
            assert!(!legal.exists(), "任一文件不合法时不能写入任何文件（{raw}）");
            assert!(!Path::new(raw).exists(), "非法路径不能被创建：{raw}");
        }
    }

    /// 三个允许根目录都要能通过校验；state_dir 下真实写盘。
    #[cfg(unix)]
    #[tokio::test]
    async fn accepts_the_three_allowed_roots() {
        let dir = TempDir::new();
        let cfg = cfg_with_state_dir(dir.path());
        let roots = allowed_file_roots(&cfg);

        for (path, mode) in [
            ("/usr/local/etc/xray/certs/a.pem".to_string(), 0o644),
            ("/usr/local/etc/pierwave/tunnel/srv.key".to_string(), 0o600),
            (dir.path().join("certs/b.pem").display().to_string(), 0o644),
        ] {
            validate_managed_file(&managed(path.clone(), "x", mode), &roots)
                .unwrap_or_else(|error| panic!("合法路径被拒（{path}）：{error}"));
        }

        // state_dir 根真实写盘（测试沙箱不可写 /usr/local/etc）。
        let target = dir.path().join("certs/written.pem");
        let state = desired_with_files(vec![managed(target.display().to_string(), "CERT", 0o644)]);
        apply_files(&state, &cfg).unwrap();
        assert_eq!(read(&target), "CERT");
    }

    /// 写盘逻辑对三个根目录一致：用临时目录重映射后逐个验证。
    #[cfg(unix)]
    #[tokio::test]
    async fn writes_files_under_each_allowed_root() {
        let dir = TempDir::new();
        let roots = vec![
            dir.path().join("xray"),
            dir.path().join("pierwave"),
            dir.path().join("state"),
        ];
        let files: Vec<_> = roots
            .iter()
            .enumerate()
            .map(|(index, root)| {
                managed(
                    root.join(format!("f{index}.pem")).display().to_string(),
                    "DATA",
                    0o644,
                )
            })
            .collect();
        apply_files_with_roots(&desired_with_files(files), &roots).unwrap();
        for (index, root) in roots.iter().enumerate() {
            assert_eq!(read(&root.join(format!("f{index}.pem"))), "DATA");
        }
    }

    /// 写临时文件阶段失败：第一个文件已写好 `.new`，第二个文件根本写不下去 →
    /// 第一个文件保持旧内容、临时文件全部清理，绝不进入 rename。
    #[cfg(unix)]
    #[tokio::test]
    async fn write_failure_rolls_back_all_temps_and_keeps_old_files() {
        let dir = TempDir::new();
        let cfg = cfg_with_state_dir(dir.path());
        let cert = dir.path().join("certs/server.crt");
        std::fs::create_dir_all(cert.parent().unwrap()).unwrap();
        std::fs::write(&cert, "OLD-CERT").unwrap();
        // 第二个文件的父路径是普通文件：create_dir_all 必然失败，与临时后缀无关。
        let blocker = dir.path().join("blocked");
        std::fs::write(&blocker, "not a directory").unwrap();
        let key = blocker.join("server.key");

        let state = desired_with_files(vec![
            managed(cert.display().to_string(), "NEW-CERT", 0o644),
            managed(key.display().to_string(), "NEW-KEY", 0o600),
        ]);
        let error = apply_files(&state, &cfg).unwrap_err();
        let message = error.to_string();

        assert!(
            message.contains("写临时文件") && message.contains("write-temp"),
            "错误里要标明失败阶段：{message}"
        );
        assert_eq!(read(&cert), "OLD-CERT", "写临时阶段失败不能动已有文件");
        assert!(!key.exists(), "失败点之后的文件不能落盘");
        assert!(
            !with_suffix(&cert, ".new").exists(),
            "第一个文件的 .new 必须被清理"
        );
        let failure = error
            .downcast_ref::<ApplyFilesError>()
            .expect("错误必须带阶段信息");
        assert_eq!(failure.stage, ApplyFilesStage::Prepare);
        assert!(!failure.partial(), "写临时阶段失败不是部分成功");
        assert!(failure.committed.is_empty());
    }

    /// 全部临时文件写成功后才逐个提交：所有文件都更新，不残留 `.new`。
    #[cfg(unix)]
    #[tokio::test]
    async fn all_files_are_updated_when_every_temp_write_succeeds() {
        let dir = TempDir::new();
        let cfg = cfg_with_state_dir(dir.path());
        let files = [
            ("certs/server.crt", "NEW-CERT", 0o644),
            ("certs/server.key", "NEW-KEY", 0o600),
            ("certs/ca.pem", "NEW-CA", 0o644),
        ];
        let mut managed_files = Vec::new();
        for (name, content, mode) in files {
            let path = dir.path().join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, "OLD").unwrap();
            managed_files.push(managed(path.display().to_string(), content, mode));
        }

        apply_files(&desired_with_files(managed_files), &cfg).unwrap();

        for (name, content, _) in files {
            let path = dir.path().join(name);
            assert_eq!(read(&path), content, "所有文件都必须更新：{name}");
            assert!(
                !with_suffix(&path, ".new").exists(),
                "提交后不能残留 .new：{name}"
            );
        }
    }

    /// 提交阶段失败：失败点之前的文件已经生效，必须报告为「部分成功」并列出路径，
    /// 不能伪装成整体失败；失败点之后的文件不能生效。
    #[cfg(unix)]
    #[tokio::test]
    async fn commit_failure_reports_partial_success_with_effective_paths() {
        let dir = TempDir::new();
        let cfg = cfg_with_state_dir(dir.path());
        let cert = dir.path().join("certs/server.crt");
        let blocked = dir.path().join("certs/server.key");
        let later = dir.path().join("certs/ca.pem");
        std::fs::create_dir_all(cert.parent().unwrap()).unwrap();
        std::fs::write(&cert, "OLD-CERT").unwrap();
        // 目标位置是目录 → rename 覆盖必然失败（EISDIR）。
        std::fs::create_dir_all(&blocked).unwrap();

        let state = desired_with_files(vec![
            managed(cert.display().to_string(), "NEW-CERT", 0o644),
            managed(blocked.display().to_string(), "NEW-KEY", 0o600),
            managed(later.display().to_string(), "NEW-CA", 0o644),
        ]);
        let error = apply_files(&state, &cfg).unwrap_err();
        let message = error.to_string();

        assert!(
            message.contains("部分生效") && message.contains("partial success"),
            "提交失败必须说明部分成功：{message}"
        );
        assert!(
            message.contains(&cert.display().to_string()),
            "错误里要列出已生效的文件：{message}"
        );
        assert!(
            message.contains("提交 rename") && message.contains("commit"),
            "错误里要标明提交阶段：{message}"
        );
        assert_eq!(read(&cert), "NEW-CERT", "已提交的文件确实已生效");
        assert!(!later.exists(), "失败点之后的文件不能生效");
        assert!(blocked.is_dir(), "被占用的目标目录不能被删掉");
        assert!(!with_suffix(&cert, ".new").exists());
        assert!(!with_suffix(&later, ".new").exists());
        let failure = error
            .downcast_ref::<ApplyFilesError>()
            .expect("错误必须带阶段信息");
        assert_eq!(failure.stage, ApplyFilesStage::Commit);
        assert!(failure.partial(), "有已生效文件时必须标记为部分成功");
        assert_eq!(failure.committed, vec![cert.clone()]);
        assert_eq!(failure.total, 3);
    }

    /// 私钥与证书成对更新：成功时两份内容同属一对；失败时双双保持旧的一对，
    /// 绝不能出现「证书新、私钥旧」的错配。
    #[cfg(unix)]
    #[tokio::test]
    async fn certificate_and_key_are_never_left_mismatched() {
        fn assert_pair(cert: &Path, key: &Path, tag: &str) {
            assert_eq!(read(cert), format!("{tag}-cert"), "证书内容配对错误");
            assert_eq!(read(key), format!("{tag}-key"), "私钥内容配对错误");
        }

        let dir = TempDir::new();
        let cfg = cfg_with_state_dir(dir.path());

        // 成功：旧的一对 A 换成新的一对 B。
        let cert = dir.path().join("pair/ok/server.crt");
        let key = dir.path().join("pair/ok/server.key");
        std::fs::create_dir_all(cert.parent().unwrap()).unwrap();
        std::fs::write(&cert, "A-cert").unwrap();
        std::fs::write(&key, "A-key").unwrap();
        let state = desired_with_files(vec![
            managed(cert.display().to_string(), "B-cert", 0o644),
            managed(key.display().to_string(), "B-key", 0o600),
        ]);
        apply_files(&state, &cfg).unwrap();
        assert_pair(&cert, &key, "B");

        // 失败：私钥临时文件写不下去（`.new`/`.tmp` 都占成目录，模拟写失败），
        // 证书必须留在旧的一对 A，不能单独升到 B。
        let cert = dir.path().join("pair/fail/server.crt");
        let key = dir.path().join("pair/fail/server.key");
        std::fs::create_dir_all(cert.parent().unwrap()).unwrap();
        std::fs::write(&cert, "A-cert").unwrap();
        std::fs::write(&key, "A-key").unwrap();
        std::fs::create_dir_all(with_suffix(&key, ".new")).unwrap();
        std::fs::create_dir_all(with_suffix(&key, ".tmp")).unwrap();
        let state = desired_with_files(vec![
            managed(cert.display().to_string(), "B-cert", 0o644),
            managed(key.display().to_string(), "B-key", 0o600),
        ]);
        apply_files(&state, &cfg).unwrap_err();
        assert_pair(&cert, &key, "A");
        assert!(
            !with_suffix(&cert, ".new").exists(),
            "配对失败时不能留下新证书的临时文件"
        );
    }

    /// `ApplyResult` 只能回传字符串：部分成功的标记与已生效路径必须透传到主控。
    #[cfg(unix)]
    #[tokio::test]
    async fn apply_state_reports_partial_success_in_apply_result() {
        let dir = TempDir::new();
        let cfg = cfg_with_state_dir(dir.path());
        let cert = dir.path().join("certs/server.crt");
        let blocked = dir.path().join("certs/server.key");
        std::fs::create_dir_all(cert.parent().unwrap()).unwrap();
        std::fs::write(&cert, "OLD-CERT").unwrap();
        std::fs::create_dir_all(&blocked).unwrap();
        let state = desired_with_files(vec![
            managed(cert.display().to_string(), "NEW-CERT", 0o644),
            managed(blocked.display().to_string(), "NEW-KEY", 0o600),
        ]);
        let mut engines = ForwardEngines::new(&cfg);
        let local = test_local(dir.path());

        let outcome = apply_state(&state, &cfg, &mut engines, &local, false).await;

        assert!(!outcome.result.ok);
        let reported = outcome.result.error.expect("失败时必须带错误信息");
        assert!(
            reported.contains("[agent.apply_files.partial]"),
            "机器可读标记必须透传：{reported}"
        );
        assert!(
            reported.contains(&cert.display().to_string()),
            "已生效路径必须透传：{reported}"
        );
        assert_eq!(read(&cert), "NEW-CERT");
    }

    /// 私钥类路径必须 ≤ 0600：group/other 可读或带执行位都拒绝。
    #[cfg(unix)]
    #[tokio::test]
    async fn rejects_over_permissive_private_keys() {
        let dir = TempDir::new();
        let cfg = cfg_with_state_dir(dir.path());

        for mode in [0o644, 0o640, 0o604, 0o601, 0o700] {
            let key = dir.path().join(format!("certs/key-{mode:o}.key"));
            let state =
                desired_with_files(vec![managed(key.display().to_string(), "PRIVATE", mode)]);
            let error = apply_files(&state, &cfg).unwrap_err().to_string();
            assert!(
                error.contains("0600"),
                "私钥权限过宽必须拒绝（mode {mode:04o}）：{error}"
            );
            assert!(!key.exists(), "被拒绝的私钥不能落盘");
        }

        let key = dir.path().join("certs/ok.key");
        let state = desired_with_files(vec![managed(key.display().to_string(), "KEY", 0o600)]);
        apply_files(&state, &cfg).unwrap();
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(&key).unwrap().permissions().mode() & 0o777
        };
        assert_eq!(mode, 0o600);
    }

    /// state_dir 为空 / 相对路径时回退到内置默认目录（并在日志里说明）。
    #[test]
    fn empty_or_relative_state_dir_falls_back_to_default() {
        for state_dir in ["", "relative/state"] {
            let toml = format!(
                "master_url = \"http://127.0.0.1:8787\"\n\
                 token = \"t\"\n\
                 state_dir = \"{state_dir}\"\n"
            );
            let cfg: Config = toml::from_str(&toml).unwrap();
            let roots = allowed_file_roots(&cfg);
            assert!(
                roots.contains(&PathBuf::from(config::DEFAULT_STATE_DIR)),
                "state_dir={state_dir:?} 时必须回退到默认目录：{roots:?}"
            );
        }
    }

    /// 文件写失败 → 整轮 apply 失败，且**不能碰 realm**：旧进程继续用旧证书跑。
    #[cfg(unix)]
    #[tokio::test]
    async fn managed_file_failure_does_not_restart_forwards_or_realm() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new();
        let counter = dir.path().join("launches");
        let script = dir.path().join("realm");
        std::fs::write(
            &script,
            format!("#!/bin/sh\necho x >> \"{}\"\nsleep 30\n", counter.display()),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();

        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"true\"\n\
             stats_query_command = \"true\"\n\
             realm_bin = \"{}\"\n\
             state_dir = \"{}\"\n",
            dir.path().join("config.json").display(),
            script.display(),
            dir.path().display()
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let mut engines = ForwardEngines::new(&cfg);
        let local = test_local(dir.path());

        // 父路径是一个普通文件 → create_dir_all 必然失败。
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, "not a directory").unwrap();
        let state = DesiredState {
            version: 1,
            xray: serde_json::json!({}),
            files: vec![pierwave_proto::ManagedFile {
                path: blocker.join("cert.pem").display().to_string(),
                content: "CERT".into(),
                mode: 0o600,
            }],
            agent_upgrade: None,
            forwards: vec![DesiredForward {
                id: "realm-1".into(),
                listen_port: 0,
                target_host: "10.0.0.8".into(),
                target_port: 443,
                resolved_ip: None,
                targets: Vec::new(),
                strategy: Default::default(),
                engine: ForwardEngine::Realm,
                protocol: Default::default(),
                udp: false,
                listen_transport: None,
                remote_transport: None,
                disable_udp: false,
                proxy_protocol: false,
                listen_host: None,
                tunnel: None,
            }],
            nodes: Vec::new(),
        };

        let outcome = apply_state(&state, &cfg, &mut engines, &local, false).await;

        assert!(!outcome.result.ok, "文件写不下去时整轮 apply 必须失败");
        assert!(
            !counter.exists(),
            "apply_files 失败时不能启动/重启 realm（旧进程继续跑）"
        );
        assert!(
            engines.status_snapshot().is_empty(),
            "连转发状态都不该被改动"
        );
    }

    /// 顺序断言：文件先落盘，realm 才启动——realm 启动时新证书路径必须已存在。
    #[cfg(unix)]
    #[tokio::test]
    async fn managed_files_are_on_disk_before_realm_starts() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new();
        let cert = dir.path().join("certs/server.crt");
        let marker = dir.path().join("seen");
        // 默认 per_rule 的 worker 配置目录是 `<state_dir>/realm/`，假二进制不能
        // 与它同名（同目录下 `realm` 会是文件，导致创建工作目录失败）。
        let script = dir.path().join("realm-bin");
        // 假 realm：启动瞬间记录证书文件是否已经存在，然后睡到被 kill。
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nif [ -f \"{}\" ]; then echo present > \"{}\"; else echo missing > \"{}\"; fi\nsleep 30\n",
                cert.display(),
                marker.display(),
                marker.display()
            ),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();

        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"true\"\n\
             stats_query_command = \"true\"\n\
             realm_bin = \"{}\"\n\
             state_dir = \"{}\"\n",
            dir.path().join("config.json").display(),
            script.display(),
            dir.path().display()
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let mut engines = ForwardEngines::new(&cfg);
        let local = test_local(dir.path());
        let state = DesiredState {
            version: 1,
            xray: serde_json::json!({}),
            files: vec![pierwave_proto::ManagedFile {
                path: cert.display().to_string(),
                content: "CERT".into(),
                mode: 0o644,
            }],
            agent_upgrade: None,
            forwards: vec![DesiredForward {
                id: "realm-1".into(),
                listen_port: 0,
                target_host: "10.0.0.8".into(),
                target_port: 443,
                resolved_ip: None,
                targets: Vec::new(),
                strategy: Default::default(),
                engine: ForwardEngine::Realm,
                protocol: Default::default(),
                udp: false,
                listen_transport: None,
                remote_transport: None,
                disable_udp: false,
                proxy_protocol: false,
                listen_host: None,
                tunnel: None,
            }],
            nodes: Vec::new(),
        };

        let outcome = apply_state(&state, &cfg, &mut engines, &local, false).await;
        assert!(outcome.result.ok, "realm 未监听不影响 apply 结果");

        // 假 realm 用 `echo present > marker` 写观测文件：shell 重定向会**先创建**
        // 文件、再写入内容，只等 `exists()` 可能读到空文件；这里等**内容非空**。
        //
        // 5s 不够：并行跑测试时新脚本的首次 exec 会被进程调度/沙箱扫描拖慢，
        // 实测可达数秒（本仓库其它用例已为此留 15s）。超时时把观测文件的
        // 存在性、内容和脚本路径一起带出来，避免只剩一句“超时”没法定位。
        let deadline = Instant::now() + Duration::from_secs(15);
        let seen = loop {
            match std::fs::read_to_string(&marker) {
                Ok(text) if !text.trim().is_empty() => break text,
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => panic!("读取假 realm 观测文件失败（{}）：{error}", marker.display()),
            }
            assert!(
                Instant::now() < deadline,
                "等待假 realm 启动超时（15s）：观测文件 {} 存在={}，脚本 {}",
                marker.display(),
                marker.exists(),
                script.display()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        assert_eq!(
            seen.trim(),
            "present",
            "realm 启动时证书文件必须已经落盘（假 realm 判定：{}）",
            seen.trim()
        );
    }

    /// 审计回归：配置指纹没变，但 xray 已经挂了（健康检查失败）时必须重启。
    /// 健康检查失败不能被当成「配置变了」，指纹要保持一致。
    #[cfg(unix)]
    #[tokio::test]
    async fn unchanged_config_with_unhealthy_xray_restarts() {
        let dir = TempDir::new();
        let counter = dir.path().join("restarts");
        let healthy = dir.path().join("healthy");
        let restart = dir.path().join("restart.sh");
        write_exec_script(
            &restart,
            &format!(
                "#!/bin/sh\necho x >> \"{}\"\ntouch \"{}\"\nexit 0\n",
                counter.display(),
                healthy.display()
            ),
        );
        let health = dir.path().join("health.sh");
        write_exec_script(
            &health,
            &format!(
                "#!/bin/sh\n[ -f \"{}\" ] && exit 0\nexit 1\n",
                healthy.display()
            ),
        );

        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             xray_test_command = \"true\"\n\
             restart_command = \"{}\"\n\
             stats_query_command = \"sh {}\"\n\
             health_check_attempts = 2\n\
             health_check_interval_ms = 10\n\
             health_check_timeout_ms = 10000\n\
             state_dir = \"{}\"\n",
            dir.path().join("config.json").display(),
            restart.display(),
            health.display(),
            dir.path().display(),
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let xray_port = free_tcp_port();
        let state = desired_with_xray(7, serde_json::json!({"inbounds": [{"port": xray_port}]}));
        let restarts = || {
            std::fs::read_to_string(&counter)
                .unwrap_or_default()
                .lines()
                .count()
        };

        let local = test_local(dir.path());
        let mut engines = test_engines(dir.path());
        let outcome = apply_state(&state, &cfg, &mut engines, &local, false).await;
        assert!(outcome.result.ok, "{:?}", outcome.result.error);
        assert_eq!(restarts(), 1, "首次应用必须重启一次");
        let fingerprint = local.applied_fingerprint().expect("首次应用必须写缓存");

        // 模拟 xray 在两次期望态之间挂掉：API 探活失败，但配置指纹未变。
        std::fs::remove_file(&healthy).unwrap();
        let mut engines = test_engines(dir.path());
        let outcome = apply_state(&state, &cfg, &mut engines, &local, false).await;
        assert!(outcome.result.ok, "{:?}", outcome.result.error);
        assert_eq!(restarts(), 2, "配置未变但 xray 不健康时必须重新重启");
        assert_eq!(
            local.applied_fingerprint().as_deref(),
            Some(fingerprint.as_str()),
            "健康检查失败不能改配置指纹"
        );
    }

    /// 连续不健康的 watchdog 按 5s → 30s → 5min 退避；一次健康即重置。
    #[test]
    fn watchdog_backoff_steps_and_resets_after_health() {
        let mut backoff = WatchdogBackoff::default();
        assert_eq!(backoff.record(false), Duration::from_secs(5));
        assert_eq!(backoff.record(false), Duration::from_secs(30));
        assert_eq!(backoff.record(false), Duration::from_secs(300));
        assert_eq!(
            backoff.record(false),
            Duration::from_secs(300),
            "超过 5min 后保持上限，不能无限增长"
        );

        // 稳定（健康）后重置回 5s 档。
        assert_eq!(backoff.record(true), Duration::ZERO);
        assert_eq!(backoff.record(false), Duration::from_secs(5));
    }

    /// 周期看门狗：进程被杀（健康探针失败）后即使没有新期望态也会重启。
    ///
    /// 用 marker 文件模拟 xray 进程：`health.sh` 在 marker 存在时成功，
    /// `restart.sh` 重新创建 marker 并计数。删掉 marker = 模拟被外部杀掉。
    #[cfg(unix)]
    #[test]
    fn xray_watchdog_restarts_a_killed_process() {
        let dir = TempDir::new();
        let healthy = dir.path().join("xray-alive");
        let counter = dir.path().join("watchdog-restarts");
        let restart = dir.path().join("restart.sh");
        write_exec_script(
            &restart,
            &format!(
                "#!/bin/sh\necho x >> \"{}\"\ntouch \"{}\"\nexit 0\n",
                counter.display(),
                healthy.display()
            ),
        );
        let health = dir.path().join("health.sh");
        write_exec_script(
            &health,
            &format!(
                "#!/bin/sh\n[ -f \"{}\" ] && exit 0\nexit 1\n",
                healthy.display()
            ),
        );
        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             restart_command = \"{}\"\n\
             stats_query_command = \"sh {}\"\n\
             restart_timeout_secs = 30\n\
             health_check_attempts = 1\n\
             health_check_interval_ms = 1\n\
             health_check_timeout_ms = 10000\n\
             xray_watchdog_interval_ms = 250\n\
             state_dir = \"{}\"\n",
            dir.path().join("config.json").display(),
            restart.display(),
            health.display(),
            dir.path().display(),
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let restarts = || {
            std::fs::read_to_string(&counter)
                .unwrap_or_default()
                .lines()
                .count()
        };

        assert!(!healthy.exists());
        assert!(
            xray_watchdog_once(&cfg),
            "首次检查发现进程不在时必须尝试重启"
        );
        assert!(healthy.exists(), "restart_command 必须被真正执行");
        assert_eq!(restarts(), 1);
        assert!(!xray_watchdog_once(&cfg), "健康时不得重复重启");
        assert_eq!(restarts(), 1);

        // 模拟 xray 被外部杀掉：marker 消失。
        std::fs::remove_file(&healthy).unwrap();
        assert!(xray_watchdog_once(&cfg), "进程被杀后必须自愈重启");
        assert!(healthy.exists(), "被杀的进程必须被重新拉起");
        assert_eq!(restarts(), 2);
    }

    /// 慢 generation 探测 / statsquery 在采样状态锁之外（spawn_blocking）
    /// 执行：探测睡 400ms 时，其它 async 任务仍能立刻拿到采样锁，不会被
    /// 整个采样周期卡住。
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn slow_generation_probe_does_not_block_the_sampler_lock() {
        let dir = TempDir::new();
        let stats = dir.path().join("stats.sh");
        write_exec_script(&stats, "#!/bin/sh\nprintf '{\"stat\":[]}\n'\n");
        let command = format!("sh {}", stats.display());
        let probe_started = Arc::new(AtomicBool::new(false));
        let flag = probe_started.clone();
        let sampler = Arc::new(tokio::sync::Mutex::new(
            TrafficSampler::new().with_generation_probe(move || {
                flag.store(true, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(400));
                Some("g1".to_string())
            }),
        ));

        let task = tokio::spawn({
            let sampler = sampler.clone();
            let command = command.clone();
            async move { sample_periodic_traffic(&sampler, &command).await }
        });
        while !probe_started.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        let started = Instant::now();
        let guard = tokio::time::timeout(Duration::from_millis(150), sampler.lock())
            .await
            .expect("慢 generation 探测不能持锁阻塞其它 async 任务获取采样锁");
        drop(guard);
        assert!(
            started.elapsed() < Duration::from_millis(150),
            "采样锁必须立即可用：{:?}",
            started.elapsed()
        );

        task.await.unwrap().expect("采样本身应正常完成");
        let guard = sampler.lock().await;
        assert!(!guard.has_pending(), "空快照首轮只建立基线");
        assert!(!guard.has_frozen());
    }

    /// 看门狗重启前必须冻结旧进程的累计计数；重启后 generation 变化，
    /// 旧 pending + 重启前冻结段 + 重启后新段按序上报，总和 = 重启前 + 重启后。
    #[cfg(unix)]
    #[tokio::test]
    async fn watchdog_restart_freezes_traffic_and_counts_new_generation_afterwards() {
        let dir = TempDir::new();
        let values = dir.path().join("values");
        let restarts = dir.path().join("restarts");
        let stats = dir.path().join("stats.sh");
        write_exec_script(
            &stats,
            &format!(
                "#!/bin/sh\nread up down < \"{}\"\nprintf '{{\"stat\":[{{\"name\":\"user>>>a@n>>>traffic>>>uplink\",\"value\":\"%s\"}},{{\"name\":\"user>>>a@n>>>traffic>>>downlink\",\"value\":\"%s\"}}]}}\\n' \"$up\" \"$down\"\n",
                values.display()
            ),
        );
        let restart = dir.path().join("restart.sh");
        write_exec_script(
            &restart,
            &format!(
                "#!/bin/sh\nprintf '0 0\\n' > \"{}\"\necho x >> \"{}\"\n",
                values.display(),
                restarts.display()
            ),
        );
        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             restart_command = \"{}\"\n\
             stats_query_command = \"sh {}\"\n\
             restart_timeout_secs = 30\n\
             health_check_attempts = 1\n\
             health_check_interval_ms = 1\n\
             health_check_timeout_ms = 10000\n\
             xray_watchdog_interval_ms = 10000\n\
             state_dir = \"{}\"\n",
            dir.path().join("config.json").display(),
            restart.display(),
            stats.display(),
            dir.path().display(),
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let command = format!("sh {}", stats.display());
        let generation = Arc::new(std::sync::Mutex::new("g1".to_string()));
        let probe_generation = Arc::clone(&generation);
        let sampler = Arc::new(tokio::sync::Mutex::new(
            TrafficSampler::new().with_generation_probe(move || {
                Some(
                    probe_generation
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .clone(),
                )
            }),
        ));

        // 基线 1000/500；随后旧进程又多了 400/150（尚未采样）。
        std::fs::write(&values, "1000 500\n").unwrap();
        assert!(sampler
            .lock()
            .await
            .next_report(&command)
            .unwrap()
            .is_none());
        std::fs::write(&values, "1400 650\n").unwrap();

        let outcome = xray_watchdog_restart_with_freeze(
            &cfg,
            &sampler,
            anyhow::anyhow!("simulated unhealthy"),
        )
        .await;
        assert!(
            matches!(outcome, WatchdogCheck::RestartAttempted { recovered: true }),
            "看门狗重启后必须健康: {outcome:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&restarts)
                .unwrap_or_default()
                .lines()
                .count(),
            1
        );
        let delta_of = |report: &crate::traffic::PendingReport| -> (u64, u64) {
            report
                .deltas
                .iter()
                .find(|delta| delta.email == "a@n")
                .map(|delta| (delta.uplink, delta.downlink))
                .unwrap_or((0, 0))
        };
        // 重启完成：generation 变了，新进程计数器从 0 涨到 3000/2000（超过旧基线）。
        // first 必须仍然是重启前冻结的 400/150（而不是重启后的 3000/2000），
        // 证明 freeze 发生在 restart_command 之前。
        *generation.lock().unwrap() = "g2".to_string();
        std::fs::write(&values, "3000 2000\n").unwrap();
        sampler.lock().await.sample_periodic(&command).unwrap();
        let first = sampler.lock().await.next_report(&command).unwrap().unwrap();
        assert_eq!(delta_of(&first), (400, 150));
        assert!(sampler.lock().await.confirm(first.seq));
        let second = sampler.lock().await.next_report(&command).unwrap().unwrap();
        assert!(second.reset);
        assert_eq!(delta_of(&second), (3000, 2000));
        assert!(sampler.lock().await.confirm(second.seq));
        // 总上报 =（1400-1000）+ 3000 = 3400 /（650-500）+ 2000 = 2150。
        assert_eq!(
            (
                delta_of(&first).0 + delta_of(&second).0,
                delta_of(&first).1 + delta_of(&second).1,
            ),
            (3400, 2150)
        );
    }

    /// 看门狗任务按配置的短周期运行；停用后不再把 xray 拉起来。
    #[cfg(unix)]
    #[tokio::test]
    async fn xray_watchdog_loop_self_heals_on_a_short_interval() {
        let dir = TempDir::new();
        let healthy = dir.path().join("xray-alive");
        let counter = dir.path().join("watchdog-restarts");
        let restart = dir.path().join("restart.sh");
        write_exec_script(
            &restart,
            &format!(
                "#!/bin/sh\necho x >> \"{}\"\ntouch \"{}\"\nexit 0\n",
                counter.display(),
                healthy.display()
            ),
        );
        let health = dir.path().join("health.sh");
        write_exec_script(
            &health,
            &format!(
                "#!/bin/sh\n[ -f \"{}\" ] && exit 0\nexit 1\n",
                healthy.display()
            ),
        );
        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             restart_command = \"{}\"\n\
             stats_query_command = \"sh {}\"\n\
             restart_timeout_secs = 30\n\
             health_check_attempts = 1\n\
             health_check_interval_ms = 1\n\
             health_check_timeout_ms = 10000\n\
             xray_watchdog_interval_ms = 250\n\
             state_dir = \"{}\"\n",
            dir.path().join("config.json").display(),
            restart.display(),
            health.display(),
            dir.path().display(),
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let control = Arc::new(XrayControl::new());
        let sampler = Arc::new(tokio::sync::Mutex::new(TrafficSampler::new()));
        let watchdog = tokio::spawn(run_xray_watchdog(cfg, control.clone(), sampler));

        let wait_for = |predicate: Box<dyn Fn() -> bool + Send + 'static>| async move {
            for _ in 0..1000 {
                if predicate() {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            false
        };

        // 首次成功 apply 之前：即使 xray 不可用也绝不能重启。
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(
            !healthy.exists(),
            "首次成功应用配置前 watchdog 不得启动/重启 xray"
        );
        assert_eq!(
            std::fs::read_to_string(&counter)
                .unwrap_or_default()
                .lines()
                .count(),
            0,
            "未启用时不执行 restart_command"
        );

        // 模拟首次 apply 成功：启用后看门狗按周期自愈。
        control.enable();
        let healthy_path = healthy.clone();
        assert!(
            wait_for(Box::new(move || healthy_path.is_file())).await,
            "启用后看门狗必须在短周期内拉起 xray"
        );

        assert_eq!(
            std::fs::read_to_string(&counter)
                .unwrap_or_default()
                .lines()
                .count(),
            1,
            "短周期看门狗只需把被杀进程拉起一次"
        );

        // 主控撤销后停用开关生效：再杀一次也不会被拉起来。
        control.disable();
        assert!(
            tokio::time::timeout(Duration::from_secs(10), watchdog)
                .await
                .is_ok(),
            "停用后看门狗任务必须退出"
        );
        std::fs::remove_file(&healthy).unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(!healthy.exists(), "撤销后看门狗不得再把 xray 拉起来");
    }

    /// 启动看门狗只认本 Agent 写下的已应用清单：第三方/未知非空配置、
    /// 别 token 的缓存、缺服务器身份或版本、磁盘已漂移时都不启用。
    #[test]
    fn watchdog_startup_restore_requires_agent_written_manifest() {
        let dir = TempDir::new();
        let xray_config = dir.path().join("config.json");
        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             state_dir = \"{}\"\n",
            xray_config.display(),
            dir.path().display()
        );
        let cfg: Config = toml::from_str(&toml).unwrap();

        // 全新 Agent：没有缓存也没有配置，保持关闭。
        let fresh = LocalState::load(&cfg);
        assert!(!xray_watchdog_should_restore_on_startup(&cfg, &fresh));

        // 主机原有的官方/第三方 Xray 配置：文件非空、路径相同，但没有 Agent
        // 写下的清单，绝不能启用看门狗（否则会按无 stats API 的旧配置反复重启）。
        std::fs::write(&xray_config, b"{\"inbounds\":[]}").unwrap();
        let third_party = LocalState::load(&cfg);
        assert!(third_party.applied_fingerprint().is_none());
        assert!(!xray_watchdog_should_restore_on_startup(&cfg, &third_party));

        let content = std::fs::read(&xray_config).unwrap();
        let manifest = |token: &str, server_id: &str, version: i64| state::AppliedConfig {
            version,
            config_sha256: state::sha256_hex(&content),
            fingerprint: "f".into(),
            files: Vec::new(),
            server_id: server_id.into(),
            token_fingerprint: state::token_fingerprint(token),
            restart_pending: false,
        };

        // 别的 token 的清单在 LocalState::load 就被丢弃，不能启用。
        state::save_applied(dir.path(), &manifest("other-token", "srv-a", 1)).unwrap();
        let foreign_token = LocalState::load(&cfg);
        assert!(foreign_token.applied_fingerprint().is_none());
        assert!(!xray_watchdog_should_restore_on_startup(
            &cfg,
            &foreign_token
        ));

        // 清单缺少服务器身份或版本号不算「本 Agent 写的有效清单」。
        state::save_applied(dir.path(), &manifest("t", "", 1)).unwrap();
        let no_server = LocalState::load(&cfg);
        assert!(!xray_watchdog_should_restore_on_startup(&cfg, &no_server));
        state::save_applied(dir.path(), &manifest("t", "srv-a", 0)).unwrap();
        let no_version = LocalState::load(&cfg);
        assert!(!xray_watchdog_should_restore_on_startup(&cfg, &no_version));

        // 有效的已应用清单：token 指纹、服务器/版本与磁盘哈希全部通过。
        state::save_applied(dir.path(), &manifest("t", "srv-a", 1)).unwrap();
        let cached = LocalState::load(&cfg);
        assert!(cached.applied_fingerprint().is_some());
        assert!(xray_watchdog_should_restore_on_startup(&cfg, &cached));

        // 第三方把配置内容改了：清单与磁盘不一致，不能启用。
        std::fs::write(&xray_config, b"{\"inbounds\":[{\"port\":443}]}").unwrap();
        let drifted = LocalState::load(&cfg);
        assert!(!xray_watchdog_should_restore_on_startup(&cfg, &drifted));

        // 空文件同样不是受管配置；清单清掉后保持关闭。
        std::fs::remove_file(state::applied_path(dir.path())).unwrap();
        std::fs::write(&xray_config, b"").unwrap();
        let empty = LocalState::load(&cfg);
        assert!(empty.applied_fingerprint().is_none());
        assert!(!xray_watchdog_should_restore_on_startup(&cfg, &empty));
    }

    /// 启动时按受管路径上的配置直接启用看门狗：xray 被杀后会被拉起；
    /// 主控撤销走真实停服流程后看门狗退出，不再拉起。
    #[cfg(unix)]
    #[tokio::test]
    async fn startup_watchdog_restores_managed_config_and_stops_after_revocation() {
        let dir = TempDir::new();
        let healthy = dir.path().join("xray-alive");
        let counter = dir.path().join("watchdog-restarts");
        let restart = dir.path().join("restart.sh");
        write_exec_script(
            &restart,
            &format!(
                "#!/bin/sh\necho x >> \"{}\"\ntouch \"{}\"\nexit 0\n",
                counter.display(),
                healthy.display()
            ),
        );
        let health = dir.path().join("health.sh");
        write_exec_script(
            &health,
            &format!(
                "#!/bin/sh\n[ -f \"{}\" ] && exit 0\nexit 1\n",
                healthy.display()
            ),
        );
        let stop_script = dir.path().join("stop-xray.sh");
        write_exec_script(
            &stop_script,
            &format!("#!/bin/sh\nrm -f \"{}\"\n", healthy.display()),
        );
        let xray_config = dir.path().join("config.json");
        std::fs::write(&xray_config, "{}").unwrap();
        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             restart_command = \"{}\"\n\
             xray_stop_command = \"{}\"\n\
             stats_query_command = \"sh {}\"\n\
             restart_timeout_secs = 30\n\
             health_check_attempts = 1\n\
             health_check_interval_ms = 1\n\
             health_check_timeout_ms = 10000\n\
             xray_watchdog_interval_ms = 200\n\
             state_dir = \"{}\"\n",
            xray_config.display(),
            restart.display(),
            stop_script.display(),
            health.display(),
            dir.path().display(),
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let content = std::fs::read(&xray_config).unwrap();
        state::save_applied(
            dir.path(),
            &state::AppliedConfig {
                version: 1,
                config_sha256: state::sha256_hex(&content),
                fingerprint: "f".into(),
                files: Vec::new(),
                server_id: "srv-a".into(),
                token_fingerprint: state::token_fingerprint("t"),
                restart_pending: false,
            },
        )
        .unwrap();
        let local = LocalState::load(&cfg);
        assert!(
            xray_watchdog_should_restore_on_startup(&cfg, &local),
            "本 Agent 的已应用清单 + 磁盘一致时必须启用看门狗"
        );
        let control = Arc::new(XrayControl::new());
        control.enable();
        let sampler = Arc::new(tokio::sync::Mutex::new(TrafficSampler::new()));
        let watchdog = tokio::spawn(run_xray_watchdog(cfg.clone(), control.clone(), sampler));

        // 并行跑全量测试时进程负载较高，给子进程探活/重启留更宽的窗口；
        // 首次恢复失败的 5 秒退避也必须覆盖。
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while !healthy.is_file() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "启动看门狗必须在期限内拉起 xray"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let restarts = || {
            std::fs::read_to_string(&counter)
                .unwrap_or_default()
                .lines()
                .count()
        };
        assert_eq!(restarts(), 1, "启动后看门狗必须把不存在的 xray 拉起一次");

        // 真实撤销流程：disable → 等锁 → 停 xray → 删受管配置并清缓存。
        let mut engines = test_engines(dir.path());
        let tc_manager = Arc::new(Mutex::new(tc::TcManager::new(
            None,
            dir.path().join("tc-originals.json"),
        )));
        let nft_cleanup = engines.nftables_cleanup();
        stop_managed_services_for_revocation(
            &cfg,
            &mut engines,
            &tc_manager,
            &nft_cleanup,
            &local,
            &control,
        )
        .await;
        assert!(!control.is_active());
        tokio::time::timeout(Duration::from_secs(10), watchdog)
            .await
            .expect("撤销停用后看门狗任务必须退出")
            .unwrap();
        let restarts_after_revocation = restarts();
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(!healthy.exists(), "撤销后看门狗不得再把 xray 拉起来");
        assert_eq!(
            restarts(),
            restarts_after_revocation,
            "撤销后不得再执行 restart_command"
        );
    }

    /// 全新 Agent 没有缓存也没有受管配置：即使 xray 不可用也不得启动看门狗。
    #[cfg(unix)]
    #[tokio::test]
    async fn fresh_agent_does_not_enable_watchdog_without_cache_or_config() {
        let dir = TempDir::new();
        let healthy = dir.path().join("xray-alive");
        let counter = dir.path().join("watchdog-restarts");
        let restart = dir.path().join("restart.sh");
        write_exec_script(
            &restart,
            &format!(
                "#!/bin/sh\necho x >> \"{}\"\ntouch \"{}\"\nexit 0\n",
                counter.display(),
                healthy.display()
            ),
        );
        let health = dir.path().join("health.sh");
        write_exec_script(
            &health,
            &format!(
                "#!/bin/sh\n[ -f \"{}\" ] && exit 0\nexit 1\n",
                healthy.display()
            ),
        );
        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             restart_command = \"{}\"\n\
             stats_query_command = \"sh {}\"\n\
             restart_timeout_secs = 30\n\
             health_check_attempts = 1\n\
             health_check_interval_ms = 1\n\
             health_check_timeout_ms = 10000\n\
             xray_watchdog_interval_ms = 100\n\
             state_dir = \"{}\"\n",
            dir.path().join("config.json").display(),
            restart.display(),
            health.display(),
            dir.path().display(),
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let local = test_local(dir.path());
        assert!(!xray_watchdog_should_restore_on_startup(&cfg, &local));
        let control = Arc::new(XrayControl::new());
        let sampler = Arc::new(tokio::sync::Mutex::new(TrafficSampler::new()));
        let watchdog = tokio::spawn(run_xray_watchdog(cfg.clone(), control.clone(), sampler));

        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(!healthy.exists(), "无配置的全新 Agent 不得拉起 xray");
        assert_eq!(
            std::fs::read_to_string(&counter)
                .unwrap_or_default()
                .lines()
                .count(),
            0,
            "未启用时不得执行 restart_command"
        );
        watchdog.abort();
        let _ = watchdog.await;
    }

    /// 卡住的 restart_command 必须在超时后被杀掉，并回滚旧配置。
    #[cfg(unix)]
    #[test]
    fn stuck_restart_command_times_out_and_rolls_back() {
        let dir = TempDir::new();
        let live = dir.path().join("config.json");
        std::fs::write(&live, "old-config").unwrap();
        let policy = XrayApplyPolicy {
            test_command: "true",
            backup_suffix: ".bak",
            restart_command: "sleep 30",
            health_command: "true",
            xray_unit: "xray",
            log_command: "",
            restart_timeout: Duration::from_millis(100),
            health: HealthPolicy {
                attempts: 1,
                interval: Duration::ZERO,
                command_timeout: Duration::from_millis(100),
                startup_grace: Duration::ZERO,
            },
            generation_probe: None,
        };

        let started = Instant::now();
        let err = apply_xray_atomic_with_policy(&live, b"new-config", &policy).unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "卡住的命令必须由超时终止，不能无限等待"
        );
        let message = err.to_string();
        assert!(message.contains("超时"), "{message}");
        assert!(message.contains("回滚"), "{message}");
        assert_eq!(read(&live), "old-config", "重启超时后必须回滚旧配置");
    }

    /// 卡住的健康检查命令同样有单次超时；失败后走现有回滚逻辑。
    #[cfg(unix)]
    #[test]
    fn stuck_health_command_times_out_and_rolls_back() {
        let dir = TempDir::new();
        let live = dir.path().join("config.json");
        std::fs::write(&live, "old-config").unwrap();
        let policy = XrayApplyPolicy {
            test_command: "true",
            backup_suffix: ".bak",
            restart_command: "true",
            health_command: "sleep 30",
            xray_unit: "xray",
            log_command: "",
            restart_timeout: Duration::from_millis(100),
            health: HealthPolicy {
                attempts: 1,
                interval: Duration::ZERO,
                command_timeout: Duration::from_millis(100),
                startup_grace: Duration::ZERO,
            },
            generation_probe: None,
        };

        let started = Instant::now();
        let err = apply_xray_atomic_with_policy(&live, b"new-config", &policy).unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "健康检查超时必须尽快失败"
        );
        let message = err.to_string();
        assert!(message.contains("超时"), "{message}");
        assert!(message.contains("健康检查"), "{message}");
        assert_eq!(read(&live), "old-config", "健康检查失败必须回滚旧配置");
    }

    /// 重启命令退出 0 但 xray 进程 generation 没变：不能报 applied=true，
    /// 要按重启失败回滚旧配置并返回错误。
    #[cfg(unix)]
    #[test]
    fn restart_command_that_leaves_process_generation_unchanged_fails() {
        let dir = TempDir::new();
        let live = dir.path().join("config.json");
        std::fs::write(&live, "old-config").unwrap();
        let policy = XrayApplyPolicy {
            test_command: "true",
            backup_suffix: ".bak",
            restart_command: "true",
            health_command: "true",
            xray_unit: "xray",
            log_command: "",
            restart_timeout: Duration::from_millis(1000),
            health: HealthPolicy {
                attempts: 1,
                interval: Duration::ZERO,
                command_timeout: Duration::from_millis(500),
                startup_grace: Duration::ZERO,
            },
            generation_probe: Some(Arc::new(|| Some("pid-1:start-1".to_string()))),
        };

        let err = apply_xray_atomic_with_policy(&live, b"new-config", &policy).unwrap_err();
        let message = format!("{err:#}");
        assert!(
            message.contains("generation") || message.contains("未真正重启"),
            "错误必须指出进程没有换过：{message}"
        );
        assert_eq!(read(&live), "old-config", "generation 未变必须回滚旧配置");
    }

    /// 真实换进程（generation 变化）时正常通过；generation 始终读不到时
    /// 保持旧行为（macOS 无 systemd 不留回归）。
    #[cfg(unix)]
    #[test]
    fn restart_that_changes_generation_succeeds_and_unknown_generation_keeps_old_behavior() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new();
        let live = dir.path().join("config.json");
        std::fs::write(&live, "old-config").unwrap();
        let generation_file = dir.path().join("generation");
        std::fs::write(&generation_file, "g1").unwrap();
        let restart = dir.path().join("restart.sh");
        write_exec_script(
            &restart,
            &format!("#!/bin/sh\nprintf 'g2' > '{}'\n", generation_file.display()),
        );
        let probe_path = generation_file.clone();
        let health = HealthPolicy {
            attempts: 1,
            interval: Duration::ZERO,
            command_timeout: Duration::from_millis(500),
            startup_grace: Duration::ZERO,
        };
        let policy = XrayApplyPolicy {
            test_command: "true",
            backup_suffix: ".bak",
            restart_command: restart.to_str().unwrap(),
            health_command: "true",
            xray_unit: "xray",
            log_command: "",
            restart_timeout: Duration::from_secs(15),
            health,
            generation_probe: Some(Arc::new(move || {
                std::fs::read_to_string(&probe_path)
                    .ok()
                    .map(|value| value.trim().to_string())
            })),
        };
        let outcome = apply_xray_atomic_with_policy(&live, b"new-config", &policy).unwrap();
        assert!(outcome.restarted);
        assert_eq!(read(&live), "new-config");
        assert_eq!(
            std::fs::read_to_string(&generation_file).unwrap().trim(),
            "g2"
        );

        let _ = std::fs::set_permissions(&restart, std::fs::Permissions::from_mode(0o755));
        let unknown_policy = XrayApplyPolicy {
            test_command: "true",
            backup_suffix: ".bak",
            restart_command: "true",
            health_command: "true",
            xray_unit: "xray",
            log_command: "",
            restart_timeout: Duration::from_millis(1000),
            health,
            generation_probe: Some(Arc::new(|| None)),
        };
        std::fs::write(&live, "old-config").unwrap();
        let outcome = apply_xray_atomic_with_policy(&live, b"new-config", &unknown_policy).unwrap();
        assert!(
            outcome.restarted,
            "读不到 generation 时保持旧行为，不误判失败"
        );
        assert_eq!(read(&live), "new-config");
    }

    /// 健康检查预算必须覆盖慢启动：旧实现只有 4×300ms = 1.2s。
    /// 这里验证单次探测可以真的跑过 1.2s，且默认总窗口远大于旧预算。
    #[cfg(unix)]
    #[test]
    fn health_check_budget_covers_slow_start_beyond_1_2s() {
        let dir = TempDir::new();
        let slow = dir.path().join("slow-health.sh");
        write_exec_script(&slow, "#!/bin/sh\nsleep 1.4\nexit 0\n");

        let started = Instant::now();
        check_xray_health(
            slow.to_str().unwrap(),
            HealthPolicy {
                attempts: 1,
                interval: Duration::ZERO,
                command_timeout: Duration::from_secs(30),
                startup_grace: Duration::ZERO,
            },
        )
        .expect("慢启动 1.2s 以上也必须视为健康");
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(1200),
            "测试必须真的超过旧预算，实际 {elapsed:?}"
        );
        assert!(elapsed < Duration::from_secs(30), "单次探测不能无限放大");

        // 默认预算：5 × 2s + 4 × 300ms ≈ 11.2s，并且实际重试次数不止 1 次。
        let cfg = cfg_with_state_dir(dir.path());
        let policy = HealthPolicy::from_config(&cfg);
        let total = policy.command_timeout * policy.attempts
            + policy.interval * policy.attempts.saturating_sub(1);
        assert!(
            total > Duration::from_millis(1200),
            "默认总窗口不能退回 1.2s：{total:?}"
        );
        assert_eq!(policy.attempts, 5);
        assert_eq!(policy.command_timeout, Duration::from_secs(2));
        assert_eq!(policy.startup_grace, Duration::from_secs(5));

        // 0 不能被解释成 1ms 立即超时；按默认 2s 处理。
        let mut zero = cfg;
        zero.health_check_timeout_ms = 0;
        assert_eq!(
            HealthPolicy::from_config(&zero).command_timeout,
            Duration::from_secs(2)
        );
    }

    /// 健康失败分类必须稳定：只有明确的 connection refused 算快速路径，
    /// 其它文本（包括 timeout）不能被误分。
    #[test]
    fn health_failure_classification_is_stable() {
        assert_eq!(
            classify_health_failure(
                "rpc error: dial tcp 127.0.0.1:10085: connect: connection refused"
            ),
            HealthFailureKind::ConnectionRefused
        );
        assert_eq!(
            classify_health_failure("Connection refused (os error 111)"),
            HealthFailureKind::ConnectionRefused
        );
        assert_eq!(
            classify_health_failure("i/o timeout"),
            HealthFailureKind::Other
        );
        assert_eq!(classify_health_failure(""), HealthFailureKind::Other);
    }

    /// 恢复探测（看门狗 / 配置未变）遇到 connection refused 时只能尝试一次，
    /// 不能等满 attempts × interval；否则进程已停的节点恢复很慢。
    #[cfg(unix)]
    #[test]
    fn recovery_health_check_fast_fails_on_connection_refused() {
        let dir = TempDir::new();
        let log = dir.path().join("health.calls");
        let health = dir.path().join("health.sh");
        write_exec_script(
            &health,
            &format!(
                "#!/bin/sh\necho h >> \"{}\"\nprintf 'rpc error: dial tcp 127.0.0.1:10085: connect: connection refused\\n' >&2\nexit 1\n",
                log.display()
            ),
        );
        let policy = HealthPolicy {
            attempts: 5,
            interval: Duration::from_secs(1),
            command_timeout: Duration::from_secs(5),
            startup_grace: Duration::from_secs(30),
        };
        let failure = check_xray_health_with_mode(
            health.to_str().unwrap(),
            policy,
            HealthCheckMode::Recovery,
        )
        .unwrap_err();
        assert_eq!(failure.kind, HealthFailureKind::ConnectionRefused);
        assert_eq!(failure.attempts, 1, "connection refused 必须立即失败");
        assert_eq!(
            std::fs::read_to_string(&log)
                .unwrap_or_default()
                .lines()
                .count(),
            1,
            "不能等待后续重试"
        );
        let message = failure.into_anyhow(health.to_str().unwrap()).to_string();
        assert!(message.contains("connection refused"), "{message}");
    }

    /// apply 刚重启后的启动宽限不能回归：connection refused 仍要按 attempts
    /// 重试，避免刚启动还没监听 API 的 xray 被误判。
    #[cfg(unix)]
    #[test]
    fn startup_grace_health_check_still_retries_connection_refused() {
        let dir = TempDir::new();
        let log = dir.path().join("health.calls");
        let health = dir.path().join("health.sh");
        write_exec_script(
            &health,
            &format!(
                "#!/bin/sh\necho h >> \"{}\"\nprintf 'rpc error: dial tcp 127.0.0.1:10085: connect: connection refused\\n' >&2\nexit 1\n",
                log.display()
            ),
        );
        let policy = HealthPolicy {
            attempts: 3,
            interval: Duration::from_millis(1),
            command_timeout: Duration::from_secs(5),
            startup_grace: Duration::ZERO,
        };
        let failure = check_xray_health_with_mode(
            health.to_str().unwrap(),
            policy,
            HealthCheckMode::StartupGrace,
        )
        .unwrap_err();
        assert_eq!(failure.kind, HealthFailureKind::ConnectionRefused);
        assert_eq!(failure.attempts, 3, "启动宽限必须用满 attempts");
        assert_eq!(
            std::fs::read_to_string(&log)
                .unwrap_or_default()
                .lines()
                .count(),
            3
        );
    }

    /// timeout 不参与 refused 快速路径，即使在看门狗/恢复模式下也要按
    /// attempts 重试。
    #[cfg(unix)]
    #[test]
    fn recovery_health_check_still_retries_timeout() {
        let policy = HealthPolicy {
            attempts: 3,
            interval: Duration::from_millis(1),
            command_timeout: Duration::from_millis(500),
            startup_grace: Duration::ZERO,
        };
        let started = Instant::now();
        let failure =
            check_xray_health_with_mode("sleep 30", policy, HealthCheckMode::Recovery).unwrap_err();
        assert_eq!(failure.kind, HealthFailureKind::Timeout);
        assert_eq!(failure.attempts, 3, "timeout 必须仍按 attempts 重试");
        assert!(failure.detail.contains("超时"), "{}", failure.detail);
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "超时后必须杀掉探针子进程"
        );
    }

    /// 看门狗发现 connection refused（xray 已停）时只探一次就重启；重启后的
    /// 健康检查仍走启动宽限并能通过。
    #[cfg(unix)]
    #[test]
    fn watchdog_restarts_quickly_on_connection_refused() {
        let dir = TempDir::new();
        let healthy = dir.path().join("xray-alive");
        let restart_log = dir.path().join("restarts");
        let health_log = dir.path().join("health.calls");
        let restart = dir.path().join("restart.sh");
        write_exec_script(
            &restart,
            &format!(
                "#!/bin/sh\necho r >> \"{}\"\ntouch \"{}\"\nexit 0\n",
                restart_log.display(),
                healthy.display()
            ),
        );
        let health = dir.path().join("health.sh");
        write_exec_script(
            &health,
            &format!(
                "#!/bin/sh\necho h >> \"{}\"\nif [ -f \"{}\" ]; then exit 0; fi\nprintf 'rpc error: dial tcp 127.0.0.1:10085: connect: connection refused\\n' >&2\nexit 1\n",
                health_log.display(),
                healthy.display()
            ),
        );
        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             restart_command = \"{}\"\n\
             stats_query_command = \"sh {}\"\n\
             restart_timeout_secs = 30\n\
             health_check_attempts = 5\n\
             health_check_interval_ms = 500\n\
             health_check_timeout_ms = 5000\n\
             state_dir = \"{}\"\n",
            dir.path().join("config.json").display(),
            restart.display(),
            health.display(),
            dir.path().display(),
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        assert_eq!(
            xray_watchdog_check(&cfg),
            WatchdogCheck::RestartAttempted { recovered: true }
        );
        assert_eq!(
            std::fs::read_to_string(&health_log)
                .unwrap_or_default()
                .lines()
                .count(),
            2,
            "重启前只探一次（refused 立即失败），重启后再探一次成功"
        );
        assert_eq!(
            std::fs::read_to_string(&restart_log)
                .unwrap_or_default()
                .lines()
                .count(),
            1
        );
        assert!(healthy.exists());
    }

    fn health_test_closed_tcp_port() -> u16 {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        port
    }

    /// `failed to dial` 是真实 Xray 在 stats API 端口无人监听时的输出（不含
    /// connection refused），必须同样归为 unreachable。
    #[test]
    fn health_failure_classification_marks_failed_to_dial_unreachable() {
        assert_eq!(
            classify_health_failure("failed to dial 127.0.0.1:10085"),
            HealthFailureKind::Unreachable
        );
        assert_eq!(
            classify_health_failure("Failed to dial [::1]:10085: i/o timeout"),
            HealthFailureKind::Unreachable
        );
        assert_eq!(
            classify_health_failure("connection refused"),
            HealthFailureKind::ConnectionRefused
        );
        assert_eq!(
            classify_health_failure("i/o timeout"),
            HealthFailureKind::Other
        );
    }

    /// 支持 `--server=<host:port>` / `--server <host:port>`，以及 IPv6 字面量
    /// （带方括号与裸写）和带引号的参数；解析不到就返回 None。
    #[test]
    fn parses_stats_server_target_from_health_command() {
        assert_eq!(
            parse_health_server_target(
                "xray api statsquery --server=127.0.0.1:10085 -pattern \"user>>>\""
            ),
            Some(("127.0.0.1".to_string(), 10085))
        );
        assert_eq!(
            parse_health_server_target("xray api statsquery --server 127.0.0.1:10085"),
            Some(("127.0.0.1".to_string(), 10085))
        );
        assert_eq!(
            parse_health_server_target("xray api statsquery --server [::1]:10085"),
            Some(("::1".to_string(), 10085))
        );
        assert_eq!(
            parse_health_server_target("xray api statsquery --server=[::1]:10085"),
            Some(("::1".to_string(), 10085))
        );
        assert_eq!(
            parse_health_server_target("xray api statsquery --server=::1:10085"),
            Some(("::1".to_string(), 10085))
        );
        assert_eq!(
            parse_health_server_target("xray api statsquery --server=\"[2001:db8::1]:10085\""),
            Some(("2001:db8::1".to_string(), 10085))
        );
        assert_eq!(
            parse_health_server_target("xray api statsquery --server=localhost:10085"),
            Some(("localhost".to_string(), 10085))
        );
        assert_eq!(parse_health_server_target("xray api statsquery"), None);
        assert_eq!(
            parse_health_server_target("xray api statsquery --server"),
            None
        );
        assert_eq!(
            parse_health_server_target("xray api statsquery --server=127.0.0.1"),
            None
        );
        assert_eq!(
            parse_health_server_target("xray api statsquery --server=:10085"),
            None
        );
    }

    /// recovery 模式先用 300ms TCP 探测 stats API：closed port 立即失败，
    /// attempts=1、总耗时远小于 1s，而且原健康命令根本不执行。
    #[cfg(unix)]
    #[test]
    fn recovery_health_check_tcp_probe_fast_fails_on_closed_stats_port() {
        let dir = TempDir::new();
        let log = dir.path().join("health.ran");
        let port = health_test_closed_tcp_port();
        let command = format!(
            "echo ran >> \"{}\"; xray api statsquery --server=127.0.0.1:{port}",
            log.display()
        );
        let policy = HealthPolicy {
            attempts: 5,
            interval: Duration::from_secs(1),
            command_timeout: Duration::from_secs(5),
            startup_grace: Duration::ZERO,
        };
        let started = Instant::now();
        let failure =
            check_xray_health_with_mode(&command, policy, HealthCheckMode::Recovery).unwrap_err();
        let elapsed = started.elapsed();
        assert_eq!(failure.kind, HealthFailureKind::Unreachable);
        assert_eq!(failure.attempts, 1, "TCP 探测失败必须立即结束");
        assert!(
            failure.detail.contains("TCP 探测"),
            "应来自 Agent 自己的 TCP 探测：{}",
            failure.detail
        );
        assert!(!log.exists(), "TCP 探测失败后不能执行原健康命令");
        assert!(
            elapsed < Duration::from_secs(1),
            "不能等满 5×2s+4×1s，实际 {elapsed:?}"
        );

        let message = check_xray_health_recovery(&command, policy)
            .unwrap_err()
            .to_string();
        assert!(message.contains("1 次尝试 / attempts"), "{message}");
        assert!(message.contains("unreachable"), "{message}");
    }

    /// 端口能连上才继续运行原健康命令；`--server <host:port>` 同样生效。
    #[cfg(unix)]
    #[test]
    fn recovery_health_check_tcp_probe_runs_command_when_port_is_open() {
        let dir = TempDir::new();
        let log = dir.path().join("health.ran");
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let health = dir.path().join("health.sh");
        write_exec_script(
            &health,
            &format!("#!/bin/sh\necho ran >> \"{}\"\nexit 0\n", log.display()),
        );
        let command = format!("{} --server 127.0.0.1:{port}", health.display());
        let policy = HealthPolicy {
            attempts: 1,
            interval: Duration::ZERO,
            command_timeout: Duration::from_secs(30),
            startup_grace: Duration::ZERO,
        };
        check_xray_health_with_mode(&command, policy, HealthCheckMode::Recovery)
            .expect("端口连上后原健康命令通过");
        assert_eq!(
            std::fs::read_to_string(&log)
                .unwrap_or_default()
                .lines()
                .count(),
            1
        );
        drop(listener);
    }

    /// StartupGrace 也先做 TCP 探测：closed port 时不执行原命令，按 attempts /
    /// interval 重试满；关闭最小总宽限（startup_grace = 0）时保持旧行为，
    /// 最终 attempts=5、kind=Unreachable，耗时明显小于 5×command_timeout。
    #[cfg(unix)]
    #[test]
    fn startup_grace_tcp_probe_closed_stats_port_retries_without_running_command() {
        let dir = TempDir::new();
        let log = dir.path().join("health.ran");
        let port = health_test_closed_tcp_port();
        let health = dir.path().join("health.sh");
        write_exec_script(
            &health,
            &format!(
                "#!/bin/sh\necho ran >> \"{}\"\nsleep 30\nexit 0\n",
                log.display()
            ),
        );
        let command = format!("{} --server=127.0.0.1:{port}", health.display());
        let command_timeout = Duration::from_millis(200);
        let policy = HealthPolicy {
            attempts: 5,
            interval: Duration::from_millis(10),
            command_timeout,
            startup_grace: Duration::ZERO,
        };
        let started = Instant::now();
        let failure = check_xray_health_with_mode(&command, policy, HealthCheckMode::StartupGrace)
            .unwrap_err();
        let elapsed = started.elapsed();
        assert_eq!(failure.kind, HealthFailureKind::Unreachable);
        assert_eq!(failure.attempts, 5, "启动宽限必须用满 attempts");
        assert!(failure.detail.contains("TCP 探测"), "{}", failure.detail);
        assert!(!log.exists(), "TCP 探测失败后不能执行原健康命令");
        assert!(
            elapsed < command_timeout * 5,
            "必须明显小于 5×command_timeout，实际 {elapsed:?}"
        );
        let message = failure.into_anyhow(&command).to_string();
        assert!(message.contains("5 次尝试 / attempts"), "{message}");
        assert!(message.contains("unreachable"), "{message}");
    }

    /// StartupGrace 的最小总宽限窗口：attempts × interval 用完但还没到窗口时
    /// 仍继续每 interval 做 TCP 探测，到窗口才最终失败（默认 5s，测试用短窗口）。
    #[cfg(unix)]
    #[test]
    fn startup_grace_keeps_probing_until_minimum_window_ends() {
        let dir = TempDir::new();
        let log = dir.path().join("health.ran");
        let port = health_test_closed_tcp_port();
        let health = dir.path().join("health.sh");
        write_exec_script(
            &health,
            &format!(
                "#!/bin/sh\necho ran >> \"{}\"\nsleep 30\nexit 0\n",
                log.display()
            ),
        );
        let command = format!("{} --server=127.0.0.1:{port}", health.display());
        let grace = Duration::from_millis(250);
        let policy = HealthPolicy {
            attempts: 2,
            interval: Duration::from_millis(20),
            command_timeout: Duration::from_millis(200),
            startup_grace: grace,
        };
        let started = Instant::now();
        let failure = check_xray_health_with_mode(&command, policy, HealthCheckMode::StartupGrace)
            .unwrap_err();
        let elapsed = started.elapsed();
        assert_eq!(failure.kind, HealthFailureKind::Unreachable);
        assert!(
            failure.attempts > 2,
            "attempts 用完后必须继续探测到宽限窗口结束：attempts={}",
            failure.attempts
        );
        assert!(
            elapsed >= grace,
            "端口一直不可达时必须等满最小宽限窗口 {grace:?}，实际 {elapsed:?}"
        );
        assert!(
            elapsed < grace + Duration::from_secs(1),
            "宽限窗口不能明显超时，实际 {elapsed:?}"
        );
        assert!(failure.detail.contains("TCP 探测"), "{}", failure.detail);
        assert!(!log.exists(), "宽限窗口内端口不可达时不能执行原健康命令");
    }

    /// 端口在最小宽限窗口内打开：继续探测成功，随后仍按原命令检查成功。
    #[cfg(unix)]
    #[test]
    fn startup_grace_succeeds_when_port_opens_within_minimum_window() {
        let dir = TempDir::new();
        let log = dir.path().join("health.ran");
        let reserve = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = reserve.local_addr().unwrap().port();
        drop(reserve);
        let health = dir.path().join("health.sh");
        write_exec_script(
            &health,
            &format!("#!/bin/sh\necho ran >> \"{}\"\nexit 0\n", log.display()),
        );
        let command = format!("{} --server=127.0.0.1:{port}", health.display());
        let (tx, rx) = std::sync::mpsc::channel();
        let opener = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(120));
            let listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
            let _ = tx.send(listener);
            std::thread::sleep(Duration::from_millis(300));
        });
        // 并行测试 / CI 负载下 shell 启动可能明显超过 2s；放宽本测试的预算，
        // 仍用「没有等满 startup_grace」验证端口打开后立即成功。
        let policy = HealthPolicy {
            attempts: 1,
            interval: Duration::from_millis(20),
            command_timeout: Duration::from_secs(10),
            startup_grace: Duration::from_secs(10),
        };
        let started = Instant::now();
        check_xray_health_with_mode(&command, policy, HealthCheckMode::StartupGrace)
            .expect("端口在宽限窗口内打开后必须成功");
        let elapsed = started.elapsed();
        let listener = rx.recv().unwrap();
        assert!(
            elapsed >= Duration::from_millis(100),
            "必须等到端口真正打开，不能跳过宽限：{elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(10),
            "端口打开后应立即成功：{elapsed:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&log)
                .unwrap_or_default()
                .lines()
                .count(),
            1
        );
        drop(listener);
        let _ = opener.join();
    }

    /// 端口晚开不能吃掉健康命令的 attempts：探测阶段快速重试，
    /// 端口可达后命令仍有完整 attempts 预算（本例第 2 次命令才成功）。
    #[cfg(unix)]
    #[test]
    fn startup_grace_late_port_keeps_the_full_command_attempt_budget() {
        let dir = TempDir::new();
        let counter = dir.path().join("health.calls");
        let reserve = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = reserve.local_addr().unwrap().port();
        drop(reserve);
        let health = dir.path().join("health.sh");
        write_exec_script(
            &health,
            &format!(
                "#!/bin/sh\ncount=$(cat \"{counter}\" 2>/dev/null || echo 0)\ncount=$((count+1))\necho \"$count\" > \"{counter}\"\n[ \"$count\" -ge 2 ] || exit 1\nexit 0\n",
                counter = counter.display()
            ),
        );
        let command = format!("{} --server=127.0.0.1:{port}", health.display());
        let (tx, rx) = std::sync::mpsc::channel();
        let opener = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            let listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
            let _ = tx.send(listener);
            std::thread::sleep(Duration::from_millis(500));
        });
        let policy = HealthPolicy {
            attempts: 2,
            interval: Duration::from_millis(20),
            command_timeout: Duration::from_secs(10),
            startup_grace: Duration::from_secs(10),
        };
        let started = Instant::now();
        check_xray_health_with_mode(&command, policy, HealthCheckMode::StartupGrace)
            .expect("端口可达后命令必须能用满 attempts 并成功");
        let elapsed = started.elapsed();
        let listener = rx.recv().unwrap();
        assert!(
            elapsed >= Duration::from_millis(80),
            "必须等端口真正打开：{elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(10),
            "端口打开后立即按命令预算完成：{elapsed:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&counter).unwrap_or_default().trim(),
            "2",
            "探测不能消耗命令 attempts，必须给命令完整的 2 次机会"
        );
        drop(listener);
        let _ = opener.join();
    }

    /// StartupGrace 端口可达时仍运行原命令；成功退出按成功处理。
    #[cfg(unix)]
    #[test]
    fn startup_grace_tcp_probe_runs_command_when_port_is_open() {
        let dir = TempDir::new();
        let log = dir.path().join("health.ran");
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let health = dir.path().join("health.sh");
        write_exec_script(
            &health,
            &format!("#!/bin/sh\necho ran >> \"{}\"\nexit 0\n", log.display()),
        );
        let command = format!("{} --server 127.0.0.1:{port}", health.display());
        let policy = HealthPolicy {
            attempts: 1,
            interval: Duration::ZERO,
            command_timeout: Duration::from_secs(30),
            startup_grace: Duration::ZERO,
        };
        check_xray_health_with_mode(&command, policy, HealthCheckMode::StartupGrace)
            .expect("端口连上后原健康命令通过");
        assert_eq!(
            std::fs::read_to_string(&log)
                .unwrap_or_default()
                .lines()
                .count(),
            1
        );
        drop(listener);
    }

    /// StartupGrace 端口可达但原命令超时仍按 Timeout 重试 attempts 次，不会
    /// 把「可达但 gRPC 卡住」误判成 Unreachable。
    #[cfg(unix)]
    #[test]
    fn startup_grace_tcp_probe_retries_command_timeout_when_port_is_open() {
        let dir = TempDir::new();
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let health = dir.path().join("health.sh");
        write_exec_script(&health, "#!/bin/sh\nsleep 30\n");
        let command = format!("{} --server=127.0.0.1:{port}", health.display());
        let policy = HealthPolicy {
            attempts: 2,
            interval: Duration::from_millis(1),
            command_timeout: Duration::from_millis(500),
            startup_grace: Duration::ZERO,
        };
        let started = Instant::now();
        let failure = check_xray_health_with_mode(&command, policy, HealthCheckMode::StartupGrace)
            .unwrap_err();
        assert_eq!(failure.kind, HealthFailureKind::Timeout);
        assert_eq!(failure.attempts, 2, "命令超时必须按原逻辑重试");
        assert!(failure.detail.contains("超时"), "{}", failure.detail);
        assert!(started.elapsed() < Duration::from_secs(10));
        drop(listener);
    }

    /// 命令被覆盖 / 解析不到 server 地址时保留原路径：输出中的 failed to dial
    /// 在 recovery 模式立即失败（attempts=1），不再等统计命令超时重试。
    #[cfg(unix)]
    #[test]
    fn recovery_health_check_fast_fails_on_failed_to_dial_output() {
        let dir = TempDir::new();
        let log = dir.path().join("health.calls");
        let health = dir.path().join("health.sh");
        write_exec_script(
            &health,
            &format!(
                "#!/bin/sh\necho h >> \"{}\"\nprintf 'failed to dial 127.0.0.1:10085\\n' >&2\nexit 1\n",
                log.display()
            ),
        );
        let policy = HealthPolicy {
            attempts: 5,
            interval: Duration::from_secs(3),
            command_timeout: Duration::from_secs(5),
            startup_grace: Duration::ZERO,
        };
        let started = Instant::now();
        let failure = check_xray_health_with_mode(
            health.to_str().unwrap(),
            policy,
            HealthCheckMode::Recovery,
        )
        .unwrap_err();
        assert_eq!(failure.kind, HealthFailureKind::Unreachable);
        // 首次 spawn 在 CI 资源紧张时偶发非分类错误，最多多花一次
        // interval 后拿到真正的 failed to dial；仍必须远少于 attempts=5。
        assert!(
            failure.attempts < policy.attempts,
            "failed to dial 应快速终态：{failure:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "failed to dial 必须立即失败（不得等满 5 次间隔）"
        );
        assert_eq!(
            std::fs::read_to_string(&log)
                .unwrap_or_default()
                .lines()
                .count(),
            1
        );
    }

    /// StartupGrace 遇到 failed to dial 仍按 attempts 重试。
    #[cfg(unix)]
    #[test]
    fn startup_grace_health_check_still_retries_failed_to_dial() {
        let dir = TempDir::new();
        let log = dir.path().join("health.calls");
        let health = dir.path().join("health.sh");
        write_exec_script(
            &health,
            &format!(
                "#!/bin/sh\necho h >> \"{}\"\nprintf 'failed to dial 127.0.0.1:10085\\n' >&2\nexit 1\n",
                log.display()
            ),
        );
        let policy = HealthPolicy {
            attempts: 3,
            interval: Duration::from_millis(1),
            command_timeout: Duration::from_secs(5),
            startup_grace: Duration::ZERO,
        };
        let failure = check_xray_health_with_mode(
            health.to_str().unwrap(),
            policy,
            HealthCheckMode::StartupGrace,
        )
        .unwrap_err();
        assert_eq!(failure.kind, HealthFailureKind::Unreachable);
        assert_eq!(failure.attempts, 3, "启动宽限必须用满 attempts");
        assert_eq!(
            std::fs::read_to_string(&log)
                .unwrap_or_default()
                .lines()
                .count(),
            3
        );
    }

    /// 看门狗的前置恢复探测同样先 TCP 探测：closed port 时 1 次就结束，
    /// 不执行（更不等待）原健康命令。
    #[cfg(unix)]
    #[test]
    fn watchdog_fast_fails_closed_stats_api_without_running_health_command() {
        let dir = TempDir::new();
        let log = dir.path().join("health.calls");
        let port = health_test_closed_tcp_port();
        let health = dir.path().join("health.sh");
        write_exec_script(
            &health,
            &format!(
                "#!/bin/sh\necho h >> \"{}\"\nsleep 30\nexit 1\n",
                log.display()
            ),
        );
        let toml = format!(
            "master_url = \"http://127.0.0.1:8787\"\n\
             token = \"t\"\n\
             xray_config_path = \"{}\"\n\
             restart_command = \"\"\n\
             stats_query_command = \"sh {} --server=127.0.0.1:{}\"\n\
             health_check_attempts = 5\n\
             health_check_interval_ms = 1000\n\
             health_check_timeout_ms = 5000\n\
             state_dir = \"{}\"\n",
            dir.path().join("config.json").display(),
            health.display(),
            port,
            dir.path().display()
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let started = Instant::now();
        assert_eq!(xray_watchdog_check(&cfg), WatchdogCheck::RestartSkipped);
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(1),
            "看门狗必须快速失败，实际 {elapsed:?}"
        );
        assert!(!log.exists(), "TCP 探测失败后不能执行原健康命令");
    }

    /// restart_command 为空时只写配置、不重启；不能把旧进程健康当成重启成功。
    /// 缓存必须标记 restart_pending，下一次有重启命令时强制补重启。
    #[cfg(unix)]
    #[tokio::test]
    async fn empty_restart_command_marks_pending_and_retries_with_restart() {
        let dir = TempDir::new();
        let counter = dir.path().join("restarts");
        let restart = dir.path().join("restart.sh");
        write_exec_script(
            &restart,
            &format!("#!/bin/sh\necho x >> \"{}\"\nexit 0\n", counter.display()),
        );
        let toml = |restart_command: &str| {
            format!(
                "master_url = \"http://127.0.0.1:8787\"\n\
                 token = \"t\"\n\
                 xray_config_path = \"{}\"\n\
                 xray_test_command = \"true\"\n\
                 restart_command = \"{}\"\n\
                 stats_query_command = \"true\"\n\
                 health_check_attempts = 1\n\
                 health_check_interval_ms = 0\n\
                 health_check_timeout_ms = 1000\n\
                 state_dir = \"{}\"\n",
                dir.path().join("config.json").display(),
                restart_command,
                dir.path().display(),
            )
        };
        let cfg: Config = toml::from_str(&toml("")).unwrap();
        let state = desired_with_xray(7, serde_json::json!({"inbounds": [{"port": 443}]}));
        let restarts = || {
            std::fs::read_to_string(&counter)
                .unwrap_or_default()
                .lines()
                .count()
        };

        let local = test_local(dir.path());
        let mut engines = test_engines(dir.path());
        let outcome = apply_state(&state, &cfg, &mut engines, &local, false).await;
        assert!(outcome.result.ok, "{:?}", outcome.result.error);
        assert_eq!(restarts(), 0, "空 restart_command 不能执行重启");
        assert!(
            local.applied_needs_restart(),
            "只写配置时必须标记待重启，不能当成重启成功"
        );
        assert!(
            desired_needs_apply(&state, &local, Path::new(&cfg.xray_config_path)),
            "待重启状态必须让下一轮收敛继续执行"
        );

        // 运维补上重启命令后，即使版本/指纹没变也必须真正重启一次。
        let cfg_with_restart: Config = toml::from_str(&toml(restart.to_str().unwrap())).unwrap();
        let mut engines = test_engines(dir.path());
        let outcome = apply_state(&state, &cfg_with_restart, &mut engines, &local, false).await;
        assert!(outcome.result.ok, "{:?}", outcome.result.error);
        assert_eq!(restarts(), 1, "restart_pending 必须触发一次真正的重启");
        assert!(!local.applied_needs_restart(), "重启成功后清除待重启标记");
    }

    /// 空 restart_command + 旧进程也不健康：不能报成功，必须回滚。
    #[test]
    fn empty_restart_command_cannot_use_old_process_health_as_success() {
        let dir = TempDir::new();
        let live = dir.path().join("config.json");
        std::fs::write(&live, "old-config").unwrap();
        let policy = XrayApplyPolicy {
            test_command: "true",
            backup_suffix: ".bak",
            restart_command: "",
            health_command: "false",
            xray_unit: "xray",
            log_command: "",
            restart_timeout: Duration::from_millis(100),
            health: HealthPolicy {
                attempts: 1,
                interval: Duration::ZERO,
                command_timeout: Duration::from_millis(100),
                startup_grace: Duration::ZERO,
            },
            generation_probe: None,
        };

        let err = apply_xray_atomic_with_policy(&live, b"new-config", &policy).unwrap_err();
        let message = err.to_string();
        assert!(message.contains("restart_command 为空"), "{message}");
        assert!(message.contains("健康检查"), "{message}");
        assert_eq!(read(&live), "old-config", "旧进程不可用时必须回滚配置");
    }

    /// 换 token 后不能恢复上一个部署的转发规则。
    #[tokio::test]
    async fn cache_from_another_token_is_not_restored() {
        let dir = TempDir::new();
        let cfg = cfg_with_state_dir(dir.path());
        state::save_desired(
            dir.path(),
            &state::DesiredLocalState {
                version: 9,
                forwards: vec![test_forward("stale-token")],
                nodes: Vec::new(),
                server_id: "srv-a".into(),
                token_fingerprint: state::token_fingerprint("old-token"),
            },
        )
        .unwrap();

        let local = LocalState::load(&cfg);
        assert!(
            local.desired_snapshot().is_none(),
            "token 不匹配的缓存必须在加载时丢弃"
        );

        let mut engines = test_engines(dir.path());
        let tc_manager = Arc::new(Mutex::new(tc::TcManager::new(
            None,
            dir.path().join("tc-originals.json"),
        )));
        restore_cached_local_rules(&local, &mut engines, &tc_manager).await;
        assert!(
            engines.status_snapshot().is_empty(),
            "换 token 后不能恢复旧转发"
        );
    }

    /// 同 token 但 Ack 返回了另一台服务器：同样丢弃缓存并清掉离线恢复的规则。
    #[test]
    fn cache_from_another_server_is_discarded_on_ack() {
        let dir = TempDir::new();
        let cfg = cfg_with_state_dir(dir.path());
        state::save_desired(
            dir.path(),
            &state::DesiredLocalState {
                version: 9,
                forwards: vec![test_forward("stale-server")],
                nodes: Vec::new(),
                server_id: "srv-old".into(),
                token_fingerprint: state::token_fingerprint("t"),
            },
        )
        .unwrap();

        let local = LocalState::load(&cfg);
        assert!(local.desired_snapshot().is_some(), "token 相同先允许恢复");

        assert!(!local.confirm_server("srv-old"), "同一台服务器不能丢弃缓存");
        assert!(local.desired_snapshot().is_some());

        assert!(
            local.confirm_server("srv-new"),
            "服务器身份变化必须丢弃缓存"
        );
        assert!(local.desired_snapshot().is_none());
        assert!(
            !state::desired_path(dir.path()).exists(),
            "身份不匹配时缓存文件必须删除"
        );
    }

    /// 第 4 轮 P2：统一的有界命令执行必须整组终止（shell + 孙进程），
    /// 不能在超时后只杀直接子进程、留下 sleep 继续占资源。
    #[cfg(unix)]
    #[test]
    fn bounded_command_timeout_kills_the_whole_process_group() {
        let dir = TempDir::new();
        let script = dir.path().join("hang-with-child.sh");
        let pids = dir.path().join("pids");
        write_exec_script(
            &script,
            &format!(
                "#!/bin/sh\n\
                 echo $$ > \"{pids}\"\n\
                 sleep 30 &\n\
                 echo $! >> \"{pids}\"\n\
                 wait\n",
                pids = pids.display()
            ),
        );
        let started = Instant::now();
        // 给脚本启动并写出 pid 留足时间（高负载 CI 上 fork + shell 启动可能明显变慢）。
        let error = run_program_bounded(
            &script.display().to_string(),
            None,
            Duration::from_millis(2000),
        )
        .expect_err("挂住的脚本必须超时");
        assert!(error.to_string().contains("超时"), "{error}");
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "超时后必须快速返回，实际 {:?}",
            started.elapsed()
        );
        // 脚本先写 shell pid 再写 sleep pid；两者都必须被终止。
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let raw = std::fs::read_to_string(&pids).unwrap_or_default();
            let mut all_dead = !raw.trim().is_empty();
            for line in raw.lines() {
                if let Ok(pid) = line.trim().parse::<i32>() {
                    // SAFETY: kill(pid, 0) 只探测进程是否存在，不发送信号。
                    if unsafe { libc::kill(pid, 0) } == 0 {
                        all_dead = false;
                    }
                }
            }
            if all_dead {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "超时后 shell / sleep 仍有进程存活：{raw}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn heartbeat_with_forwards(forwards: Vec<ForwardStatus>) -> Heartbeat {
        sample_heartbeat(
            sample(1, 1, None),
            forwards,
            &system_info::SystemInfo::default(),
            Vec::new(),
            caps(Path::new(realm::DEFAULT_BIN), None, false),
            "xray",
        )
    }

    /// 第 4 轮 P2：心跳超过单帧预算时先裁剪非关键诊断字段（逐目标探测数组与
    /// 错误详情），保留规则 id / listening / target_ok；裁剪后仍超预算则跳过
    /// 本轮发送（绝不发必被主控断开的帧）。正常大小的心跳原样发送。
    #[test]
    fn oversized_heartbeat_is_trimmed_or_skipped_without_sending_a_fatal_frame() {
        // 正常心跳原样返回。
        let normal = heartbeat_frame(heartbeat_with_forwards(vec![ForwardStatus {
            id: "f1".into(),
            listening: true,
            ..ForwardStatus::default()
        }]))
        .expect("正常心跳必须可发送");
        assert!(normal.len() < 64 * 1024);

        // 错误详情巨大：裁剪 error / target_error 与 targets，但保留规则状态。
        let mut noisy = ForwardStatus {
            id: "f1".into(),
            listening: true,
            target_ok: Some(true),
            error: "e".repeat(8 * 1024 * 1024),
            target_error: Some("t".repeat(1024 * 1024)),
            targets: vec![pierwave_proto::TargetProbe {
                server_id: "srv-1".into(),
                ok: true,
                latency_ms: Some(12),
                active: Some(true),
            }],
            ..ForwardStatus::default()
        };
        noisy.probe_attempts = Some(5);
        let text = heartbeat_frame(heartbeat_with_forwards(vec![noisy]))
            .expect("裁剪后必须回到预算内并可发送");
        assert!(
            text.len() <= HEARTBEAT_MAX_FRAME_BYTES,
            "裁剪后的心跳不能超过预算：{}",
            text.len()
        );
        let AgentMessage::Heartbeat(hb) = serde_json::from_str::<AgentMessage>(&text).unwrap()
        else {
            panic!("必须是心跳帧");
        };
        assert_eq!(hb.forwards.len(), 1, "不能丢弃规则状态本身");
        assert_eq!(hb.forwards[0].id, "f1");
        assert!(hb.forwards[0].listening);
        assert_eq!(hb.forwards[0].target_ok, Some(true));
        assert_eq!(hb.forwards[0].probe_attempts, Some(5));
        assert!(
            hb.forwards[0].error.chars().count() <= HEARTBEAT_ERROR_DETAIL_LIMIT + 1,
            "error 详情必须截断：{}",
            hb.forwards[0].error.len()
        );
        assert!(hb.forwards[0].targets.is_empty(), "逐目标数组必须裁剪");
        assert!(hb.forwards[0]
            .target_error
            .as_deref()
            .is_some_and(|value| value.chars().count() <= HEARTBEAT_ERROR_DETAIL_LIMIT + 1));

        // 海量 targets：裁剪后仍可发送，规则本身保留。
        let heavy_targets = ForwardStatus {
            id: "f2".into(),
            listening: true,
            targets: (0..120_000)
                .map(|index| pierwave_proto::TargetProbe {
                    server_id: format!("server-{index:07}-{}", "x".repeat(32)),
                    ok: true,
                    latency_ms: Some(1),
                    active: None,
                })
                .collect(),
            ..ForwardStatus::default()
        };
        let full = serde_json::to_string(&AgentMessage::Heartbeat(heartbeat_with_forwards(vec![
            heavy_targets.clone(),
        ])))
        .unwrap();
        assert!(
            full.len() > HEARTBEAT_MAX_FRAME_BYTES,
            "夹具心跳必须超过预算，实际 {}",
            full.len()
        );
        let text = heartbeat_frame(heartbeat_with_forwards(vec![heavy_targets]))
            .expect("裁剪 targets 后必须可发送");
        let AgentMessage::Heartbeat(hb) = serde_json::from_str::<AgentMessage>(&text).unwrap()
        else {
            panic!("必须是心跳帧");
        };
        assert_eq!(hb.forwards.len(), 1);
        assert!(hb.forwards[0].targets.is_empty());
        assert!(text.len() <= HEARTBEAT_MAX_FRAME_BYTES);

        // 裁剪后仍超预算（例如超长规则 id）：必须跳过本轮，不能发送必断帧。
        let huge_id = ForwardStatus {
            id: "i".repeat(8 * 1024 * 1024),
            listening: true,
            ..ForwardStatus::default()
        };
        assert!(
            heartbeat_frame(heartbeat_with_forwards(vec![huge_id])).is_none(),
            "裁剪后仍超预算时必须跳过发送"
        );
    }
}
