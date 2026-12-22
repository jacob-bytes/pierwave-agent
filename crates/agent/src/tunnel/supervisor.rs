//! P16 隧道的收敛器（与 native / realm / nftables 同层）。
//!
//! 主控把一条 2 跳链推导成两条 [`DesiredForward`]：
//!
//! * 入口服务器：`engine = tunnel` + `TunnelSpec.role = dialer`；
//! * 出口服务器：`engine = tunnel` + `TunnelSpec.role = listener`。
//!
//! 本模块让实际运行的监听集合收敛到期望列表：
//!
//! * 新建 → 绑定端口、加载证书/CA、spawn accept（Listener）或
//!   spawn 转发循环（Dialer）；
//! * 参数变化 → 先关旧任务释放端口，再起新的；
//! * 删除 → abort 任务并等它 drop listener；
//! * 幂等 → 同一份 `TunnelSpec` 重复下发只做 diff。
//!
//! 单条规则失败只写进它自己的 `ForwardStatus`，不影响其它规则；失败项在
//! 下一次 `apply` 时重试（例如证书文件刚由 `apply_files` 落盘）。
//!
//! # 周期对账
//!
//! [`TunnelSupervisor::reconcile`] 由心跳每 15 秒调用一次，与 realm 的
//! `ensure_running` 同级自愈：
//!
//! * 任务已退出 → 按**已保存的期望 spec** 重建，不依赖主控重发；
//! * 规则已不在期望集合 → 关闭并清理；
//! * 重建失败只写自己的状态，并按 15s → 30s → 60s … 上限 5 分钟退避，
//!   成功后清零——避免端口/证书一直坏着时每 15 秒刷一样的一行日志。

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use pierwave_proto::{
    DesiredForward, ForwardEngine, ForwardStatus, TunnelDownstream, TunnelRole, TunnelSecurity,
    TunnelSpec, TunnelTargetRule,
};
use rustls::pki_types::ServerName;
use sha2::{Digest, Sha256};
use tokio::net::{lookup_host, TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::quic::QuicUdpStatsHandle;
use super::udp_dialer::{self, DialerUdp, DialerUdpConfig};
use crate::forward::ForwardStatusHandle;
use crate::tunnel::framing::TargetAddr;
use crate::tunnel::whitelist::{self, TargetRule};
use crate::tunnel::{
    DownstreamDialer, TargetPin, TunnelClient, TunnelServer, TunnelServerConfig, TunnelStatsHandle,
};

/// 与 native / realm 一致的搬运缓冲；TLS record 16 KiB，32 KiB 覆盖两条。
const COPY_BUF_SIZE: usize = 32 * 1024;
/// 关闭时等 accept 循环退出的上限；超时强制 abort。
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
/// 解析 `remote` 域名的预算；域名黑洞时不能拖住整个 apply。
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
/// 心跳对账重建失败后的首次退避；等于默认心跳周期。
const RECONCILE_BASE_DELAY: Duration = Duration::from_secs(15);
/// 连续失败的退避上限：再慢就会让「证书刚补回来」等太久。
const RECONCILE_MAX_DELAY: Duration = Duration::from_secs(300);

/// UDP 中继的计数句柄：Listener 是 QUIC 服务端，Dialer 是本地的 QUIC 会话表。
///
/// 两侧类型不同，但对运维关心的字段（收/发/拒绝/会话数）语义一致；关闭时
/// 统一打进一行日志，也保证这些计数在生产构建里真的被读取。
#[derive(Clone)]
pub(crate) enum UdpStats {
    Listener(QuicUdpStatsHandle),
    Dialer(udp_dialer::StatsHandle),
}

impl UdpStats {
    /// 成功转发的 UDP payload 字节 `(uplink, downlink)`，与 TCP `TunnelStats`
    /// 同一方向口径：uplink = 客户端 → 目标，downlink = 目标 → 客户端。
    fn traffic(&self) -> (u64, u64) {
        match self {
            Self::Listener(stats) => {
                let snapshot = stats.snapshot();
                (snapshot.uplink, snapshot.downlink)
            }
            Self::Dialer(stats) => {
                let snapshot = stats.snapshot();
                (snapshot.uplink, snapshot.downlink)
            }
        }
    }

    /// 关闭时记录 UDP 中继计数；`datagrams_in == 0` 表示这条链没有跑过 UDP。
    fn log_close(&self, id: &str) {
        match self {
            Self::Listener(stats) => {
                let snapshot = stats.snapshot();
                tracing::info!(
                    %id,
                    role = "listener",
                    datagrams_in = snapshot.datagrams_in,
                    datagrams_out = snapshot.datagrams_out,
                    denied = snapshot.denied,
                    malformed = snapshot.malformed,
                    hop_mismatch = snapshot.hop_mismatch,
                    sessions_rejected = snapshot.sessions_rejected,
                    forward_errors = snapshot.forward_errors,
                    send_errors = snapshot.send_errors,
                    sessions = snapshot.sessions,
                    "隧道 UDP 中继已停止 / tunnel UDP relay stopped"
                );
            }
            Self::Dialer(stats) => {
                let snapshot = stats.snapshot();
                tracing::info!(
                    %id,
                    role = "dialer",
                    datagrams_in = snapshot.datagrams_in,
                    datagrams_out = snapshot.datagrams_out,
                    sessions_rejected = snapshot.sessions_rejected,
                    connect_errors = snapshot.connect_errors,
                    send_errors = snapshot.send_errors,
                    sessions = snapshot.sessions,
                    "隧道 UDP 入口已停止 / tunnel UDP dialer stopped"
                );
            }
        }
    }

    #[cfg(test)]
    fn listener_snapshot(&self) -> Option<super::quic::QuicUdpStats> {
        match self {
            Self::Listener(stats) => Some(stats.snapshot()),
            Self::Dialer(_) => None,
        }
    }

    #[cfg(test)]
    fn dialer_snapshot(&self) -> Option<udp_dialer::Stats> {
        match self {
            Self::Listener(_) => None,
            Self::Dialer(stats) => Some(stats.snapshot()),
        }
    }
}

/// 一个正在运行的 tunnel 端点。
struct RunningTunnel {
    spec: TunnelSpec,
    /// 启动时凭据文件（Listener 证书/私钥、Dialer CA、downstream CA）的
    /// 内容指纹。文件被主控重签（内容变化）时 `sync` 会重建端点，让新的
    /// TLS/QUIC 握手用上新证书，而不是继续使用启动时加载的旧证书。
    credentials: CredentialFingerprint,
    task: JoinHandle<()>,
    /// Listener 才有；心跳/测试用。
    stats: Option<TunnelStatsHandle>,
    /// UDP 中继计数；`udp = false` 时为 `None`。
    udp_stats: Option<UdpStats>,
    /// 实际绑定地址（`listen` 写端口 0 时由内核分配）。
    bound_addr: SocketAddr,
    /// 启动时刻；停止日志与「reconcile 没有重建」的测试断言用。
    started_at: Instant,
}

/// 凭据文件内容指纹：`(路径, Option<SHA-256>)`。读取失败记为 `None`，
/// 这样文件被删除/暂不可读也会触发一次重建尝试，而不是悄悄沿用旧证书。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct CredentialFingerprint(Vec<(String, Option<[u8; 32]>)>);

/// 与给定 TLS 隧道配置相关的凭据文件：Listener 的 cert/key、Dialer 的 CA，
/// 以及中间跳 downstream 的 CA。Noise 模式不读证书文件，返回空指纹。
fn tunnel_credential_files(tunnel: &TunnelSpec) -> Vec<String> {
    if tunnel.security != TunnelSecurity::Tls {
        return Vec::new();
    }
    let mut files: Vec<String> = Vec::new();
    match tunnel.role {
        TunnelRole::Listener => {
            if !tunnel.cert_pem_path.trim().is_empty() {
                files.push(tunnel.cert_pem_path.clone());
            }
            if !tunnel.key_pem_path.trim().is_empty() {
                files.push(tunnel.key_pem_path.clone());
            }
        }
        TunnelRole::Dialer => {
            if !tunnel.ca_pem_path.trim().is_empty() {
                files.push(tunnel.ca_pem_path.clone());
            }
        }
    }
    if let Some(downstream) = tunnel.downstream.as_deref() {
        if !downstream.ca_pem_path.trim().is_empty() {
            files.push(downstream.ca_pem_path.clone());
        }
    }
    files.sort_unstable();
    files.dedup();
    files
}

/// 读取凭据文件内容并算 SHA-256。用内容而不是只看 mtime：同一秒内重签
/// （mtime 精度不够）也能被发现，且不会因 touch 改动误判。
fn credential_fingerprint(tunnel: &TunnelSpec) -> CredentialFingerprint {
    CredentialFingerprint(
        tunnel_credential_files(tunnel)
            .into_iter()
            .map(|path| {
                let digest = std::fs::read(&path).ok().map(|bytes| {
                    let mut hasher = Sha256::new();
                    hasher.update(&bytes);
                    hasher.finalize().into()
                });
                (path, digest)
            })
            .collect(),
    )
}

impl RunningTunnel {
    async fn close(self, id: &str) {
        self.task.abort();
        let _ = timeout(SHUTDOWN_TIMEOUT, self.task).await;
        if let Some(udp) = &self.udp_stats {
            udp.log_close(id);
        }
        if let Some(stats) = self.stats {
            let snapshot = stats.snapshot();
            tracing::info!(
                %id,
                bound_addr = %self.bound_addr,
                uptime_secs = self.started_at.elapsed().as_secs(),
                total = snapshot.total,
                rejected = snapshot.rejected,
                denied = snapshot.denied,
                "隧道端点已停止 / tunnel endpoint stopped"
            );
        }
    }
}

/// 一条规则连续启动失败时的退避状态；启动成功即删除。
#[derive(Debug, Clone)]
struct RetryState {
    /// 连续失败次数（`apply` 与心跳对账共用同一计数）。
    failures: u32,
    /// 早于这个时刻，心跳对账不再尝试重建。
    next_retry_at: Instant,
}

/// 连续失败 n 次后的退避：15s → 30s → 60s → …，上限 5 分钟。
fn retry_delay(consecutive_failures: u32) -> Duration {
    let exponent = consecutive_failures.saturating_sub(1).min(8);
    RECONCILE_BASE_DELAY
        .saturating_mul(1u32 << exponent)
        .min(RECONCILE_MAX_DELAY)
}

/// 把启动失败翻译成可读的状态文案。
///
/// 运维最先要区分的是「证书/配置文件缺失」和「端口绑定失败」：前者等文件
/// 重新落盘就会自愈，后者要查端口被谁占了。两者都必须留在
/// [`ForwardStatus::error`] 里，而不是只写日志。
fn describe_start_failure(error: &anyhow::Error) -> String {
    // 文件缺失时 `read_to_string` 的 source 是 `io::Error(NotFound)`；
    // 用错误链判定，比匹配文案可靠。
    if error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
        .any(|io_error| io_error.kind() == std::io::ErrorKind::NotFound)
    {
        return format!("证书或配置文件缺失 / certificate or config file missing: {error:#}");
    }
    let text = format!("{error:#}");
    // TLS 规格缺路径时由 validate_spec 直接给出「证书缺失」，没有 io 错误链。
    if text.contains("证书缺失") || text.contains("certificate missing") {
        return format!("证书或配置文件缺失 / certificate or config file missing: {text}");
    }
    if text.contains("failed to bind") || text.contains("绑定隧道") {
        return format!("绑定失败 / bind failed: {text}");
    }
    if text.contains("certificate") || text.contains("证书") || text.contains("私钥") {
        return format!("证书或配置无效 / certificate or config is invalid: {text}");
    }
    text
}

/// 隧道收敛器。
pub struct TunnelSupervisor {
    running: HashMap<String, RunningTunnel>,
    failed: HashMap<String, String>,
    /// 最近一次期望态（只含 tunnel 规则，按原始顺序）；`reconcile` 用它
    /// 重建，不依赖主控重发。
    desired: Vec<DesiredForward>,
    /// 连续启动失败的重试时刻；成功启动后删除。
    backoff: HashMap<String, RetryState>,
    order: Vec<String>,
    status: ForwardStatusHandle,
}

impl Default for TunnelSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl TunnelSupervisor {
    pub fn new() -> Self {
        Self {
            running: HashMap::new(),
            failed: HashMap::new(),
            desired: Vec::new(),
            backoff: HashMap::new(),
            order: Vec::new(),
            status: ForwardStatusHandle::default(),
        }
    }

    pub fn status_handle(&self) -> ForwardStatusHandle {
        self.status.clone()
    }

    /// 测试辅助：读回内核实际分配的监听端口。
    #[cfg(test)]
    pub(crate) fn bound_addr(&self, id: &str) -> Option<SocketAddr> {
        self.running.get(id).map(|running| running.bound_addr)
    }

    /// 测试辅助：读 UDP 中继计数。
    #[cfg(test)]
    pub(crate) fn udp_stats(&self, id: &str) -> Option<UdpStats> {
        self.running
            .get(id)
            .and_then(|running| running.udp_stats.clone())
    }

    /// 收敛到期望列表。只处理 `engine = tunnel` 的规则。
    ///
    /// `apply` 是主控的明确信号：失败项立即重试，不受心跳退避限制；
    /// 同一份列表重复下发仍然只做 diff。
    pub async fn apply(&mut self, desired: &[DesiredForward]) {
        let mut wanted: Vec<DesiredForward> = Vec::with_capacity(desired.len());
        let mut seen: HashSet<&str> = HashSet::new();
        for spec in desired {
            if spec.engine != ForwardEngine::Tunnel {
                continue;
            }
            if !seen.insert(spec.id.as_str()) {
                tracing::warn!(id = %spec.id, "期望态里有重复的 tunnel id，忽略后一条");
                continue;
            }
            wanted.push(spec.clone());
        }
        self.desired = wanted;
        self.sync(true).await;
    }

    /// 心跳周期对账（与 realm 的 `ensure_running` 同级）。
    ///
    /// 监听/拨号任务意外退出后，按**已保存的期望 spec** 重建，不依赖主控
    /// 重发；已从期望集合移除的规则关闭并释放端口。任务都活着时只做一次
    /// diff：不重建、不重置状态，因此可以安全地高频调用。
    ///
    /// 单条规则重建失败只写进它自己的 [`ForwardStatus`]（`error` 可读），
    /// 不影响其它规则；同一规则连续失败时按 [`retry_delay`] 退避，
    /// 成功后清零。
    pub async fn reconcile(&mut self) {
        self.sync(false).await;
    }

    /// 实际收敛逻辑。`from_apply = false` 时遵守每规则的重建退避。
    async fn sync(&mut self, from_apply: bool) {
        // spec 里只有小字符串（证书路径、hop_secret），每 15 秒 clone 一次
        // 远比重建/加锁便宜；这样循环里可以同时借用 `self` 的其它字段。
        let wanted = self.desired.clone();
        // 凭据文件内容变化（主控重签证书/轮换 CA）时也要重建对应端点：
        // `TunnelSpec` 里的路径不变，仅靠 spec 比较发现不了。
        let wanted_credentials: HashMap<String, CredentialFingerprint> = wanted
            .iter()
            .filter_map(|spec| {
                spec.tunnel
                    .as_ref()
                    .map(|tunnel| (spec.id.clone(), credential_fingerprint(tunnel)))
            })
            .collect();

        // 1. 关掉已删除 / 参数变化 / 任务已退出的端点。先释放端口，再绑新端口。
        let stale: Vec<String> = self
            .running
            .iter()
            .filter(|(id, running)| {
                !wanted.iter().any(|spec| {
                    spec.id == **id
                        && spec.tunnel.as_ref() == Some(&running.spec)
                        && wanted_credentials.get(*id) == Some(&running.credentials)
                        && !running.task.is_finished()
                })
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in stale {
            if let Some(running) = self.running.remove(&id) {
                running.close(&id).await;
            }
        }
        // 期望集合里已经没有的规则，失败原因与退避状态一并清掉。
        let wanted_ids: HashSet<&str> = wanted.iter().map(|spec| spec.id.as_str()).collect();
        self.failed.retain(|id, _| wanted_ids.contains(id.as_str()));
        self.backoff
            .retain(|id, _| wanted_ids.contains(id.as_str()));

        // 2. 启动缺失的端点。失败只记录自己的状态，不影响其它规则。
        for spec in &wanted {
            if self.running.contains_key(&spec.id) {
                continue;
            }
            // 心跳对账：连续失败时不要每 15 秒重试刷屏。`apply` 不受此限。
            let blocked = !from_apply
                && self
                    .backoff
                    .get(&spec.id)
                    .is_some_and(|retry| Instant::now() < retry.next_retry_at);
            if blocked {
                continue;
            }
            match start_endpoint(spec).await {
                Ok(StartedEndpoint {
                    spec: spec_tunnel,
                    task,
                    stats,
                    udp_stats,
                    bound_addr,
                }) => {
                    tracing::info!(
                        id = %spec.id,
                        role = ?spec_tunnel.role,
                        listen = %spec_tunnel.listen,
                        remote = %spec_tunnel.remote,
                        reconciled = !from_apply,
                        "隧道端点已启动 / tunnel endpoint started"
                    );
                    self.failed.remove(&spec.id);
                    // 启动成功即清零连续失败计数。
                    self.backoff.remove(&spec.id);
                    self.running.insert(
                        spec.id.clone(),
                        RunningTunnel {
                            spec: spec_tunnel,
                            credentials: wanted_credentials
                                .get(&spec.id)
                                .cloned()
                                .unwrap_or_default(),
                            task,
                            stats,
                            udp_stats,
                            bound_addr,
                            started_at: Instant::now(),
                        },
                    );
                }
                Err(error) => {
                    let reason = describe_start_failure(&error);
                    let failures = self
                        .backoff
                        .get(&spec.id)
                        .map_or(1, |retry| retry.failures.saturating_add(1));
                    let delay = retry_delay(failures);
                    tracing::warn!(
                        id = %spec.id,
                        failures,
                        retry_in_secs = delay.as_secs(),
                        %reason,
                        "隧道端点启动失败 / tunnel endpoint failed to start"
                    );
                    self.failed.insert(spec.id.clone(), reason);
                    self.backoff.insert(
                        spec.id.clone(),
                        RetryState {
                            failures,
                            next_retry_at: Instant::now() + delay,
                        },
                    );
                }
            }
        }

        // 3. 发布心跳状态（顺序 = 期望列表顺序）。
        self.order = wanted.iter().map(|spec| spec.id.clone()).collect();
        self.publish_status();
    }

    fn publish_status(&self) {
        let statuses = self
            .order
            .iter()
            .map(|id| match self.running.get(id) {
                Some(running) => {
                    // 流量是累计值：端点还活着就一直有数据源，哪怕当前没有
                    // 连接 / 目标已经断开，累计字节也不能被清掉。UDP/QUIC
                    // 中继与 TCP 共用同一组 traffic_in/out（方向一致），每跳
                    // 端点只汇总自己本端的计数，不重复计链上其它跳。
                    let traffic = running.stats.as_ref().map(|stats| stats.snapshot());
                    let udp = running.udp_stats.as_ref().map(UdpStats::traffic);
                    let (traffic_in, traffic_out) = match (traffic, udp) {
                        (None, None) => (None, None),
                        (Some(tcp), None) => (Some(tcp.uplink), Some(tcp.downlink)),
                        (None, Some((up, down))) => (Some(up), Some(down)),
                        (Some(tcp), Some((up, down))) => (
                            Some(tcp.uplink.saturating_add(up)),
                            Some(tcp.downlink.saturating_add(down)),
                        ),
                    };
                    ForwardStatus {
                        id: id.clone(),
                        listening: true,
                        error: String::new(),
                        target_ok: None,
                        target_error: None,
                        targets: Vec::new(),
                        traffic_in,
                        traffic_out,
                        probe_attempts: None,
                        probe_failures: None,
                    }
                }
                None => ForwardStatus {
                    id: id.clone(),
                    listening: false,
                    error: self.failed.get(id).cloned().unwrap_or_else(|| {
                        "隧道端点未启动 / tunnel endpoint is not running".into()
                    }),
                    target_ok: None,
                    target_error: None,
                    targets: Vec::new(),
                    traffic_in: None,
                    traffic_out: None,
                    probe_attempts: None,
                    probe_failures: None,
                },
            })
            .collect();
        self.status.store(statuses);
    }
}

/// 一个端点启动后的产物：期望 spec、任务、两侧计数、实际绑定地址。
struct StartedEndpoint {
    spec: TunnelSpec,
    task: JoinHandle<()>,
    stats: Option<TunnelStatsHandle>,
    udp_stats: Option<UdpStats>,
    bound_addr: SocketAddr,
}

async fn start_endpoint(spec: &DesiredForward) -> Result<StartedEndpoint> {
    let tunnel = spec
        .tunnel
        .clone()
        .ok_or_else(|| anyhow!("engine=tunnel 但缺少 tunnel 段 / missing tunnel spec"))?;
    validate_spec(&tunnel)?;
    let secret = base64::engine::general_purpose::STANDARD
        .decode(&tunnel.hop_secret)
        .context("hop_secret 不是合法 base64 / hop_secret is not valid base64")?;
    if secret.len() != 32 {
        bail!(
            "hop_secret 必须是 32 字节（base64 解码后 {} 字节）/ hop_secret must be 32 bytes, got {}",
            secret.len(),
            secret.len()
        );
    }

    match tunnel.role {
        TunnelRole::Listener => {
            let bind: SocketAddr = tunnel.listen.parse().with_context(|| {
                format!("监听地址非法 / invalid listen address: {}", tunnel.listen)
            })?;
            let mut hops = HashMap::new();
            hops.insert(tunnel.hop_id.clone(), secret);
            let allowed_targets = target_rules(&tunnel);
            if allowed_targets.is_empty() {
                // 不是错误：空白名单表示拒绝一切，但显式记一条 warn 便于排障。
                tracing::warn!(
                    id = %spec.id,
                    "tunnel Listener 的白名单为空，将拒绝所有目标 / empty allowlist: all targets denied"
                );
            }
            let mut config = match tunnel.security {
                // TLS：证书/私钥路径由主控下发，缺失时在 bind 前失败。
                TunnelSecurity::Tls => TunnelServerConfig::new(
                    bind,
                    tunnel.cert_pem_path.clone(),
                    tunnel.key_pem_path.clone(),
                    hops,
                ),
                // Noise：完全不读证书路径，只认 hop_secret。
                TunnelSecurity::Noise => TunnelServerConfig::noise(bind, hops),
            };
            config.max_connections = crate::tunnel::DEFAULT_MAX_CONNECTIONS;
            // 出口 Listener 连接首帧目标时使用 pin；只在原 host:port 完全匹配
            // 时生效，白名单仍按原域名匹配。
            let endpoint_pin = TargetPin::from_forward(spec);
            config.target_pin = endpoint_pin.clone();
            // UDP 中继的白名单**只含链目标**（`dial_target` = 白名单最后一条）。
            // 不能把整份 allowed_targets 传进去：那是 TCP 首帧的语义，可能含
            // 其它条目；UDP 出口只允许把数据报发给链目标。
            let udp_targets = if tunnel.udp {
                match tunnel.allowed_targets.last() {
                    Some(_) => vec![dial_target_rule(&tunnel)?],
                    // 空白名单 = 拒绝一切 UDP（与 TCP 首帧同一语义），不是错误。
                    None => Vec::new(),
                }
            } else {
                Vec::new()
            };
            config.allowed_targets = allowed_targets;
            // 中间跳：构建内嵌 dialer（下一跳地址、独立 hop_secret、CA 信任根）。
            // 任何一步失败都让端点启动失败，绝不退化成「直连链目标」。
            config.downstream = match tunnel.downstream.as_ref() {
                Some(downstream) => {
                    Some(build_downstream(&tunnel, downstream, endpoint_pin.as_ref()).await.map_err(
                        |error| {
                            error.context(
                                "隧道中间跳的 downstream 启动失败 / failed to start the middle-hop downstream",
                            )
                        },
                    )?)
                }
                None => None,
            };
            let (server, listener) = TunnelServer::bind(config).await?;
            let bound_addr = listener.local_addr().context("读取隧道监听地址失败")?;
            // `udp = true` 时在同一个端口号上起 QUIC endpoint；绑定/证书失败
            // 直接让整个端点启动失败（listening = false），不能只跑一半。
            let server = if tunnel.udp {
                server.with_udp(udp_targets).await.map_err(|error| {
                    error.context(
                        "隧道 Listener 的 UDP 中继启动失败 / failed to start the tunnel UDP relay",
                    )
                })?
            } else {
                server
            };
            let stats = server.stats_handle();
            let udp_stats = server.udp_stats_handle().map(UdpStats::Listener);
            let task = tokio::spawn(async move {
                if let Err(error) = server.serve(listener).await {
                    tracing::error!(error = %error, "隧道 Listener 退出 / tunnel listener exited");
                }
            });
            Ok(StartedEndpoint {
                spec: tunnel,
                task,
                stats: Some(stats),
                udp_stats,
                bound_addr,
            })
        }
        TunnelRole::Dialer => {
            let bind: SocketAddr = tunnel.listen.parse().with_context(|| {
                format!("监听地址非法 / invalid listen address: {}", tunnel.listen)
            })?;
            // 入口 Dialer 与中间跳的 downstream 共用同一套构建逻辑：
            // 解析 remote、校验白名单、加载 CA、算出每连接请求的目标。
            let remote_pin = TargetPin::from_forward(spec);
            let built = build_dialer(
                &tunnel.hop_id,
                DialerRemote {
                    remote: &tunnel.remote,
                    pin: remote_pin.as_ref(),
                    resolved_ip: tunnel.resolved_ip.as_deref(),
                },
                secret,
                tunnel.security,
                &tunnel.ca_pem_path,
                &tunnel.allowed_targets,
                "Dialer",
            )
            .await?;
            let client = built.client;
            let target = built.target;
            let listener = TcpListener::bind(bind).await.with_context(|| {
                format!("绑定隧道入口 {bind} 失败 / failed to bind tunnel dialer")
            })?;
            let bound_addr = listener.local_addr().context("读取隧道入口地址失败")?;
            // UDP 入口与 TCP 入口同 IP、同端口号。候选目标**只传链目标那一条**：
            // 把含下一跳的整份白名单传进去，一致性哈希可能把 Listener 当后端。
            let udp = if tunnel.udp {
                let target_rule = dial_target_rule(&tunnel)?;
                Some(
                    DialerUdp::bind(DialerUdpConfig {
                        bind: bound_addr,
                        client: Arc::clone(&client),
                        target_rules: vec![target_rule],
                        limits: udp_dialer::Limits::default(),
                    })
                    .await
                    .map_err(|error| {
                        error.context(
                            "隧道 Dialer 的 UDP 入口启动失败 / failed to start the tunnel UDP dialer",
                        )
                    })?,
                )
            } else {
                None
            };
            let udp_stats = udp.as_ref().map(|udp| UdpStats::Dialer(udp.stats_handle()));
            let id = spec.id.clone();
            // Dialer 没有 TunnelServer，但同样要上报本端点的累计字节；
            // 每个端点独立一份，避免多条 tunnel 规则串账。
            let stats = TunnelStatsHandle::new();
            let dialer_stats = stats.clone();
            let task = tokio::spawn(async move {
                match udp {
                    // 两个循环放在同一个任务里：abort 时 UDP socket 随 future 一起
                    // drop，端口立即释放，不会留下脱离监管的后台任务。
                    Some(udp) => {
                        let tcp = dialer_accept_loop(
                            id,
                            listener,
                            client,
                            target,
                            bound_addr,
                            dialer_stats,
                        );
                        tokio::pin!(tcp);
                        tokio::select! {
                            () = &mut tcp => {}
                            () = udp.serve() => {}
                        }
                    }
                    None => {
                        dialer_accept_loop(id, listener, client, target, bound_addr, dialer_stats)
                            .await
                    }
                }
            });
            Ok(StartedEndpoint {
                spec: tunnel,
                task,
                stats: Some(stats),
                udp_stats,
                bound_addr,
            })
        }
    }
}

fn validate_spec(spec: &TunnelSpec) -> Result<()> {
    validate_hop_id(&spec.hop_id)?;
    // Noise + UDP 是合法组合：QUIC 走 TLS 1.3，证书由 hop_secret 确定性派生，
    // 客户端固定其指纹（见 `tunnel/pinned.rs`）。这里不再按安全模式拒绝。
    match spec.role {
        TunnelRole::Listener => {
            // Noise 模式不读证书路径：空串 / 不存在的路径都是合法状态。
            if spec.security == TunnelSecurity::Tls
                && (spec.cert_pem_path.trim().is_empty() || spec.key_pem_path.trim().is_empty())
            {
                bail!(
                    "Listener 缺少证书/私钥路径（证书缺失）/ listener is missing certificate/key paths (certificate missing)"
                );
            }
            if let Some(downstream) = spec.downstream.as_ref() {
                // 中间跳的 QUIC 出口只会把数据报发给链目标；3+ 跳会绕过后续跳。
                if spec.udp {
                    bail!("UDP 中继不支持多跳中间跳 / the UDP relay does not support middle hops");
                }
                validate_downstream(spec, downstream)?;
            }
        }
        TunnelRole::Dialer => {
            if spec.downstream.is_some() {
                bail!("Dialer 不能带 downstream / a dialer must not carry downstream");
            }
            if spec.remote.trim().is_empty() {
                bail!("Dialer 缺少 remote / dialer is missing remote address");
            }
            // Noise 模式不需要 CA 文件。
            if spec.security == TunnelSecurity::Tls && spec.ca_pem_path.trim().is_empty() {
                bail!("Dialer 缺少 ca_pem_path / dialer is missing CA path");
            }
        }
    }
    Ok(())
}

fn validate_hop_id(hop_id: &str) -> Result<()> {
    if hop_id.trim().is_empty() || hop_id.len() > 255 {
        bail!("hop_id 长度非法（1..=255）/ invalid hop_id length (1..=255)");
    }
    Ok(())
}

/// 中间跳的 downstream 必须在启动前完整：地址、独立密钥、CA、目标白名单。
///
/// 相邻两段共用 `hop_id` / `hop_secret` 意味着整条链实际上只加密了一次
/// （同一对 PSK、同一段握手），与「每一跳独立加密」的需求冲突——直接拒绝。
fn validate_downstream(spec: &TunnelSpec, downstream: &TunnelDownstream) -> Result<()> {
    validate_hop_id(&downstream.hop_id)?;
    if downstream.remote.trim().is_empty() {
        bail!("downstream 缺少 remote / downstream is missing the remote address");
    }
    if downstream.allowed_targets.is_empty() {
        bail!(
            "downstream 的 allowed_targets 为空，无法确定目标 / downstream has no allowed target"
        );
    }
    if downstream.hop_id == spec.hop_id {
        bail!(
            "中间跳的两段必须使用不同的 hop_id / adjacent segments of a middle hop must use different hop_ids"
        );
    }
    if downstream.hop_secret == spec.hop_secret {
        bail!(
            "中间跳的 hop_secret 必须按段独立派生 / adjacent segments of a middle hop must derive independent hop_secrets"
        );
    }
    if spec.security == TunnelSecurity::Tls && downstream.ca_pem_path.trim().is_empty() {
        bail!("downstream 缺少 ca_pem_path / downstream is missing the CA path");
    }
    Ok(())
}

/// 构建一个 dialer：解析对端、校验白名单、加载信任根、算出每连接目标。
///
/// 入口 Dialer（`label = "Dialer"`）与中间跳的 `downstream`（`label =
/// "downstream"`）共用这一份逻辑，两边的白名单语义必须完全一致。
struct DialerRemote<'a> {
    remote: &'a str,
    pin: Option<&'a TargetPin>,
    /// 协议 37 的专用 pin（`TunnelSpec.resolved_ip` / `TunnelDownstream.resolved_ip`）。
    /// 只替换拨号地址；为空/非法时先回退协议 36 的 `TargetPin`，再本地解析 `remote`。
    resolved_ip: Option<&'a str>,
}

async fn build_dialer(
    hop_id: &str,
    remote: DialerRemote<'_>,
    secret: Vec<u8>,
    security: TunnelSecurity,
    ca_pem_path: &str,
    allowed_targets: &[TunnelTargetRule],
    label: &str,
) -> Result<BuiltDialer> {
    validate_hop_id(hop_id)?;
    let remote_pin = remote.pin;
    let resolved_ip = remote.resolved_ip;
    let remote = remote.remote;
    if remote.trim().is_empty() {
        bail!("{label} 缺少 remote / {label} is missing the remote address");
    }
    let (addr, server_name) = resolve_remote(remote, remote_pin, resolved_ip).await?;
    // Dialer 只允许连「本链下一跳」：remote 必须命中 allowed_targets。
    // 最后一条规则是每连接请求的目标（链目标），前面的规则用于约束 remote。
    let allowed = target_rules_from(allowed_targets);
    let remote_target = remote_as_target(remote)?;
    if !whitelist::allows(&allowed, &remote_target) {
        bail!(
            "{label} 的 remote {remote} 不在允许的目标列表内 / {label} remote is not allowlisted"
        );
    }
    let target = dial_target_from(allowed_targets, label)?;
    let client = match security {
        // TLS：CA 文件必须存在且可读。
        TunnelSecurity::Tls => {
            if ca_pem_path.trim().is_empty() {
                bail!("{label} 缺少 ca_pem_path / {label} is missing the CA path");
            }
            TunnelClient::trusting_ca_file(
                addr,
                server_name,
                hop_id.to_string(),
                secret,
                std::path::Path::new(ca_pem_path),
            )?
        }
        // Noise：不需要 CA/SNI，只共享 hop_secret。
        TunnelSecurity::Noise => TunnelClient::noise(addr, hop_id.to_string(), secret),
    };
    Ok(BuiltDialer {
        client: Arc::new(client),
        target,
    })
}

/// 一个已构建好的 dialer。
struct BuiltDialer {
    client: Arc<TunnelClient>,
    target: TargetAddr,
}

/// 中间跳的内嵌 dialer：用**下一段**的 hop_id/hop_secret/CA 连下一跳。
async fn build_downstream(
    spec: &TunnelSpec,
    downstream: &TunnelDownstream,
    remote_pin: Option<&TargetPin>,
) -> Result<DownstreamDialer> {
    let secret = base64::engine::general_purpose::STANDARD
        .decode(&downstream.hop_secret)
        .context(
            "downstream.hop_secret 不是合法 base64 / downstream.hop_secret is not valid base64",
        )?;
    if secret.len() != 32 {
        bail!(
            "downstream.hop_secret 必须是 32 字节（base64 解码后 {} 字节）/ downstream.hop_secret must be 32 bytes, got {}",
            secret.len(),
            secret.len()
        );
    }
    let built = build_dialer(
        &downstream.hop_id,
        DialerRemote {
            remote: &downstream.remote,
            pin: remote_pin,
            resolved_ip: downstream.resolved_ip.as_deref(),
        },
        secret,
        spec.security,
        &downstream.ca_pem_path,
        &downstream.allowed_targets,
        "downstream",
    )
    .await?;
    Ok(DownstreamDialer::new(built.client, built.target))
}

/// 把 proto 里的白名单规则转成 Agent 侧的匹配器。
fn target_rules(spec: &TunnelSpec) -> Vec<TargetRule> {
    target_rules_from(&spec.allowed_targets)
}

fn target_rules_from(rules: &[TunnelTargetRule]) -> Vec<TargetRule> {
    rules
        .iter()
        .map(|rule| TargetRule::new(rule.host.clone(), rule.ports))
        .collect()
}

/// Dialer 每连接请求的目标：白名单的**最后一条**。
///
/// 主控为多跳链的每个 dialer 生成两条规则：第一条是下一跳 Listener
/// （约束 `remote`），最后一条是链目标（真正请求给 Listener 的地址）。
/// 多条时取最后一条，且必须有确定端口。
fn dial_target(spec: &TunnelSpec) -> Result<TargetAddr> {
    dial_target_from(&spec.allowed_targets, "Dialer")
}

fn dial_target_from(rules: &[TunnelTargetRule], label: &str) -> Result<TargetAddr> {
    let Some(rule) = rules.last() else {
        bail!("{label} 的 allowed_targets 为空，无法确定隧道目标 / {label} has no allowed target");
    };
    let Some((port, _)) = rule.ports else {
        bail!(
            "{label} 的目标规则必须指定端口 / {label} target rule must specify a port: {}",
            rule.host
        );
    };
    if let Ok(ip) = rule.host.trim().parse::<IpAddr>() {
        return Ok(TargetAddr::Ip(SocketAddr::new(ip, port)));
    }
    let host = rule.host.trim().to_string();
    if host.is_empty() {
        bail!("{label} 的目标域名为空 / {label} target host is empty");
    }
    Ok(TargetAddr::Domain { host, port })
}

/// Dialer 的 UDP 候选目标：只取链目标那一条（与 [`dial_target`] 完全一致）。
///
/// **不能**把整份 `allowed_targets` 传给 UDP 选路：那份列表的第一条是下一跳
/// Listener，一致性哈希会把它当成一个 UDP 后端。这里把目标规范化成
/// [`TargetRule`]（IP 用精确地址、域名用后缀规则 + 闭区间端口）。
fn dial_target_rule(spec: &TunnelSpec) -> Result<TargetRule> {
    Ok(match dial_target(spec)? {
        TargetAddr::Ip(addr) => {
            TargetRule::new(addr.ip().to_string(), Some((addr.port(), addr.port())))
        }
        TargetAddr::Domain { host, port } => TargetRule::new(host, Some((port, port))),
    })
}

/// `remote` 字符串对应的目标地址，用于让 Dialer 用同一套白名单规则校验它。
fn remote_as_target(remote: &str) -> Result<TargetAddr> {
    let trimmed = remote.trim();
    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        return Ok(TargetAddr::Ip(addr));
    }
    let (host, port) = trimmed
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("remote 必须带端口 / remote must include a port: {remote}"))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port: u16 = port
        .parse()
        .with_context(|| format!("remote 端口非法 / invalid remote port: {remote}"))?;
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(TargetAddr::Ip(SocketAddr::new(ip, port)));
    }
    Ok(TargetAddr::Domain {
        host: host.to_string(),
        port,
    })
}

/// 解析 `remote`（`host:port`），并给出 TLS 校验用的 ServerName。
///
/// 优先协议 37 的专用 pin（严格 `IpAddr`，空/非法视为缺失），其次协议 36
/// 合法且匹配原 host:port 的 `TargetPin`，两者都不可用时本地解析原 host。
/// `ServerName` 始终按原 host 计算（域名→DnsName，IP 字面量→IpAddress），
/// pin IP 绝不能改掉 TLS SNI / 证书校验目标。
async fn resolve_remote(
    remote: &str,
    pin: Option<&TargetPin>,
    resolved_ip: Option<&str>,
) -> Result<(SocketAddr, ServerName<'static>)> {
    let trimmed = remote.trim();
    let resolved_ip = crate::dns_pin::pinned_ip(resolved_ip);
    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        let server_name = server_name_for(addr.ip())?;
        let addr = resolved_ip
            .map(|ip| SocketAddr::new(ip, addr.port()))
            .unwrap_or(addr);
        return Ok((addr, server_name));
    }

    // 域名 + 端口；IPv6 字面量在上面的 SocketAddr 分支已经处理。
    let (host, port) = trimmed
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("remote 必须带端口 / remote must include a port: {remote}"))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port: u16 = port
        .parse()
        .with_context(|| format!("remote 端口非法 / invalid remote port: {remote}"))?;
    if host.is_empty() {
        bail!("remote 主机名为空 / remote host is empty");
    }

    // 无方括号的 IPv6 字面量会走到这里（lookup_host 能解析），SNI 仍必须是
    // IP，而不是一个永远匹配不上 IP SAN 的 DnsName。
    let server_name = match host.parse::<IpAddr>() {
        Ok(ip) => server_name_for(ip)?,
        Err(_) => ServerName::try_from(host.to_string())?,
    };
    if let Some(ip) = resolved_ip {
        return Ok((SocketAddr::new(ip, port), server_name));
    }
    if let Some(pin) = pin.filter(|pin| pin.covers(host, port)) {
        return Ok((SocketAddr::new(pin.ip(), port), server_name));
    }

    let addrs: Vec<SocketAddr> = timeout(RESOLVE_TIMEOUT, lookup_host((host, port)))
        .await
        .context("解析 remote 超时 / resolving remote timed out")?
        .with_context(|| format!("解析 remote 失败 / failed to resolve remote: {host}:{port}"))?
        .collect();
    let addr = addrs
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("remote 解析不到地址 / remote did not resolve: {host}"))?;
    Ok((addr, server_name))
}

fn server_name_for(ip: IpAddr) -> Result<ServerName<'static>> {
    Ok(ServerName::IpAddress(ip.into()))
}

async fn dialer_accept_loop(
    id: String,
    listener: TcpListener,
    client: Arc<TunnelClient>,
    target: TargetAddr,
    bound_addr: SocketAddr,
    stats: TunnelStatsHandle,
) {
    tracing::info!(%id, %bound_addr, ?target, "隧道 Dialer 开始监听 / tunnel dialer listening");
    // 已建立连接归当前端点所有：端点任务 abort（规则删除/更新）时 JoinSet
    // 被 drop，所有连接 task 一并 abort，客户端 TCP 与上行隧道连接立即关闭。
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        tracing::warn!(%id, %error, "隧道 Dialer accept 失败 / tunnel dialer accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let client = Arc::clone(&client);
                let target = target.clone();
                let id = id.clone();
                let stats = stats.clone();
                connections.spawn(async move {
                    if let Err(error) = dialer_connection(&id, client, target, stream, peer, stats).await {
                        tracing::debug!(%id, %peer, "隧道 Dialer 连接结束 / tunnel dialer connection ended: {error:#}");
                    }
                });
            }
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if let Err(error) = result {
                    tracing::debug!(%id, "隧道 Dialer 连接任务退出异常 / tunnel dialer connection task failed: {error}");
                }
            }
        }
    }
}

async fn dialer_connection(
    id: &str,
    client: Arc<TunnelClient>,
    target: TargetAddr,
    stream: TcpStream,
    peer: SocketAddr,
    stats: TunnelStatsHandle,
) -> Result<()> {
    let _ = stream.set_nodelay(true);
    // 包住客户端 TCP：从客户端读到 = 上行，写到客户端 = 下行。
    let mut stream = super::CountingStream::new(stream, stats, true);
    let tunnel = client.connect(&target).await?;
    let mut framed = tunnel.into_frame_io();
    let close = framed.close_notify();
    let already_closed = framed.saw_close();
    let copy = tokio::io::copy_bidirectional_with_sizes(
        &mut stream,
        &mut framed,
        COPY_BUF_SIZE,
        COPY_BUF_SIZE,
    );
    tokio::pin!(copy);
    tokio::select! {
        biased;
        _ = async {
            if !already_closed {
                close.notified().await;
            }
        } => {
            tracing::debug!(%id, %peer, "隧道服务端 CLOSE，立即断开 / tunnel server sent CLOSE");
        }
        result = &mut copy => {
            let (up, down) = result?;
            tracing::debug!(%id, %peer, up, down, "隧道 Dialer 双向搬运结束 / tunnel dialer copy finished");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    use std::sync::atomic::{AtomicUsize, Ordering};

    use pierwave_proto::TunnelTargetRule;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UdpSocket;
    use tokio::time::timeout;

    const CA_PEM: &str = include_str!("../../tests/fixtures/tunnel-ca.pem");
    const SERVER_CERT_PEM: &str = include_str!("../../tests/fixtures/tunnel-server.pem");
    const SERVER_KEY_PEM: &str = include_str!("../../tests/fixtures/tunnel-server-key.pem");
    const ROTATED_CERT_PEM: &str = include_str!("../../tests/fixtures/tunnel-server-rotated.pem");
    const ROTATED_KEY_PEM: &str =
        include_str!("../../tests/fixtures/tunnel-server-rotated-key.pem");
    const HOP_ID: &str = "hop-1";
    const HOP_SECRET: &[u8] = b"test-hop-secret-32-bytes-long!!!";

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!(
                "pierwave-tunnel-supervisor-test-{}",
                uuid::Uuid::new_v4()
            ));
            std::fs::create_dir_all(&dir).expect("创建测试临时目录");
            Self(dir)
        }

        fn write(&self, name: &str, contents: &str) -> PathBuf {
            let path = self.0.join(name);
            std::fs::write(&path, contents).expect("写测试文件失败");
            path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// pin 只替换拨号地址：remote 仍是原域名，TLS ServerName（SNI/证书
    /// 校验目标）也必须保持原域名，不能被 pin IP 替换。
    #[tokio::test]
    async fn resolve_remote_uses_pin_ip_but_keeps_domain_server_name() {
        let pin = TargetPin::new("tunnel.test", 443, "127.0.0.1".parse().unwrap());
        let (addr, server_name) = resolve_remote("tunnel.test:443", Some(&pin), None)
            .await
            .expect("匹配的 pin 应直接给出地址，不解析 DNS");
        assert_eq!(addr, "127.0.0.1:443".parse::<SocketAddr>().unwrap());
        assert_eq!(
            server_name.to_str().as_ref(),
            "tunnel.test",
            "TLS SNI 必须是原域名"
        );
    }

    /// 协议 37 的隧道 pin 优先于协议 36 的转发目标 pin，且同样只替换拨号地址：
    /// ServerName/SNI 必须继续由 `remote` 原域名派生。
    #[tokio::test]
    async fn resolve_remote_prefers_tunnel_pin_and_keeps_domain_server_name() {
        // 协议 36 的 pin 故意指向另一个地址，确保协议 37 的 pin 优先级更高。
        let legacy_pin = TargetPin::new("tunnel.test", 443, "192.0.2.55".parse().unwrap());
        let (addr, server_name) =
            resolve_remote("tunnel.test:443", Some(&legacy_pin), Some("127.0.0.1"))
                .await
                .expect("协议 37 的合法 pin 应直接给出地址，不解析 DNS");
        assert_eq!(addr, "127.0.0.1:443".parse::<SocketAddr>().unwrap());
        assert_eq!(
            server_name.to_str().as_ref(),
            "tunnel.test",
            "TLS SNI 不能变成 pin IP"
        );

        let (addr, server_name) = resolve_remote("tunnel.test:443", None, Some("2001:db8::37"))
            .await
            .expect("合法 IPv6 pin 应直接给出地址");
        assert_eq!(addr, "[2001:db8::37]:443".parse::<SocketAddr>().unwrap());
        assert_eq!(server_name.to_str().as_ref(), "tunnel.test");

        // `remote` 本身是 IP 字面量时也优先专用 pin，但 ServerName 仍由原
        // `remote` 的地址派生，不能变成 pin IP。
        let (addr, server_name) = resolve_remote("192.0.2.10:443", None, Some("127.0.0.1"))
            .await
            .expect("IP 字面量 remote 也接受合法专用 pin");
        assert_eq!(addr, "127.0.0.1:443".parse::<SocketAddr>().unwrap());
        assert_eq!(server_name.to_str().as_ref(), "192.0.2.10");
    }

    /// 协议 37 pin 为空/空白/非法 IP 字面量时回退原 host 的本地解析；
    /// 非法值不能让连接去拨一个奇怪的“地址”，也不能越过协议 36 的既有 pin。
    #[tokio::test]
    async fn resolve_remote_falls_back_to_local_host_for_missing_or_invalid_tunnel_pin() {
        const PORT: u16 = 19443;
        let remote = format!("localhost:{PORT}");
        for invalid in [
            None,
            Some(""),
            Some("   "),
            Some("not-an-ip"),
            Some("[2001:db8::37]"),
            Some("127.0.0.1:443"),
            Some("tunnel.test"),
        ] {
            let (addr, server_name) =
                resolve_remote(&remote, None, invalid)
                    .await
                    .unwrap_or_else(|error| {
                        panic!("pin {invalid:?} 应回退 localhost 的本地解析：{error:#}")
                    });
            assert!(
                addr.ip().is_loopback(),
                "pin {invalid:?} 应回退到 localhost 的本地解析结果，而不是 pin 值：{addr}"
            );
            assert_eq!(addr.port(), PORT);
            assert_eq!(server_name.to_str().as_ref(), "localhost");
        }

        // None/非法 pin 不改变协议 36 的逻辑：匹配原 host:port 的旧 pin 仍生效。
        let legacy_pin = TargetPin::new("tunnel.test", 443, "127.0.0.1".parse().unwrap());
        for invalid in [None, Some("bad-ip")] {
            let (addr, server_name) = resolve_remote("tunnel.test:443", Some(&legacy_pin), invalid)
                .await
                .expect("回退时协议 36 的匹配 pin 仍应生效");
            assert_eq!(addr, "127.0.0.1:443".parse::<SocketAddr>().unwrap());
            assert_eq!(server_name.to_str().as_ref(), "tunnel.test");
        }
    }

    fn free_port() -> u16 {
        // 隧道会**同时**在这个端口上绑 TCP 和 UDP。只探测 TCP 的话，并行用例
        // 频繁建/拆端口的窗口里可能撞上别人的 UDP socket：端口检查通过，真正
        // bind 时才是别人的监听端口。这里要求两个协议都空闲再返回。
        for _ in 0..100 {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("探测空闲端口");
            let port = listener.local_addr().expect("读取空闲端口").port();
            match std::net::UdpSocket::bind(("127.0.0.1", port)) {
                Ok(udp) => {
                    drop(udp);
                    drop(listener);
                    return port;
                }
                Err(_) => continue,
            }
        }
        panic!("找不到同时空闲的 TCP/UDP 端口");
    }

    fn base64_secret(secret: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(secret)
    }

    /// 一个端点的三类证书路径；空串 = 该角色不需要。
    struct SpecPaths<'a> {
        cert: &'a str,
        key: &'a str,
        ca: &'a str,
    }

    fn forward_with_paths(
        id: &str,
        role: TunnelRole,
        listen_port: u16,
        remote: &str,
        paths: SpecPaths<'_>,
        allowed: &[SocketAddr],
    ) -> DesiredForward {
        DesiredForward {
            id: id.into(),
            listen_port: i64::from(listen_port),
            target_host: String::new(),
            target_port: 0,
            resolved_ip: None,
            targets: Vec::new(),
            strategy: Default::default(),
            engine: ForwardEngine::Tunnel,
            protocol: Default::default(),
            udp: false,
            listen_transport: None,
            remote_transport: None,
            disable_udp: false,
            proxy_protocol: false,
            listen_host: None,
            tunnel: Some(TunnelSpec {
                role,
                hop_id: HOP_ID.into(),
                listen: format!("127.0.0.1:{listen_port}"),
                remote: remote.into(),
                security: TunnelSecurity::Tls,
                cert_pem_path: paths.cert.into(),
                key_pem_path: paths.key.into(),
                ca_pem_path: paths.ca.into(),
                hop_secret: base64_secret(HOP_SECRET),
                allowed_targets: allowed
                    .iter()
                    .map(|addr| TunnelTargetRule {
                        host: addr.ip().to_string(),
                        ports: Some((addr.port(), addr.port())),
                    })
                    .collect(),
                udp: false,
                downstream: None,
                resolved_ip: None,
            }),
        }
    }

    fn listener_spec(id: &str, port: u16, cert: &Path, key: &Path) -> DesiredForward {
        listener_spec_paths(
            id,
            port,
            &cert.display().to_string(),
            &key.display().to_string(),
        )
    }

    fn listener_spec_allowed(
        id: &str,
        port: u16,
        cert: &Path,
        key: &Path,
        allowed: &[SocketAddr],
    ) -> DesiredForward {
        let cert = cert.display().to_string();
        let key = key.display().to_string();
        forward_with_paths(
            id,
            TunnelRole::Listener,
            port,
            "",
            SpecPaths {
                cert: &cert,
                key: &key,
                ca: "",
            },
            allowed,
        )
    }

    fn listener_spec_paths(id: &str, port: u16, cert: &str, key: &str) -> DesiredForward {
        forward_with_paths(
            id,
            TunnelRole::Listener,
            port,
            "",
            SpecPaths { cert, key, ca: "" },
            &[],
        )
    }

    fn dialer_spec(
        id: &str,
        port: u16,
        remote_port: u16,
        ca: &Path,
        allowed: &[SocketAddr],
    ) -> DesiredForward {
        let remote = format!("127.0.0.1:{remote_port}");
        let ca = ca.display().to_string();
        forward_with_paths(
            id,
            TunnelRole::Dialer,
            port,
            &remote,
            SpecPaths {
                cert: "",
                key: "",
                ca: &ca,
            },
            allowed,
        )
    }

    /// Noise 规格：三个证书路径都是空串，Agent 不能因此报错。
    fn noise_spec(
        id: &str,
        role: TunnelRole,
        port: u16,
        remote: &str,
        allowed: &[SocketAddr],
    ) -> DesiredForward {
        let mut forward = forward_with_paths(
            id,
            role,
            port,
            remote,
            SpecPaths {
                cert: "",
                key: "",
                ca: "",
            },
            allowed,
        );
        forward.tunnel.as_mut().expect("必须带 tunnel 段").security = TunnelSecurity::Noise;
        forward
    }

    fn status_of(supervisor: &TunnelSupervisor, id: &str) -> ForwardStatus {
        supervisor
            .status_handle()
            .snapshot()
            .into_iter()
            .find(|status| status.id == id)
            .unwrap_or_else(|| panic!("缺少 {id} 的状态"))
    }

    async fn wait_until_finished(supervisor: &TunnelSupervisor, id: &str) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if supervisor
                .running
                .get(id)
                .is_some_and(|running| running.task.is_finished())
            {
                return;
            }
            assert!(Instant::now() < deadline, "等待 {id} 任务退出超时");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// 等某个 tunnel 端点的累计字节达到下界（`uplink`/`downlink` 都是精确 payload）。
    async fn wait_for_tunnel_traffic(
        supervisor: &TunnelSupervisor,
        id: &str,
        min_in: u64,
        min_out: u64,
    ) -> crate::tunnel::TunnelStats {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let snapshot = supervisor
                .running
                .get(id)
                .and_then(|running| running.stats.as_ref())
                .unwrap_or_else(|| panic!("{id} 缺少流量计数句柄"))
                .snapshot();
            if snapshot.uplink >= min_in && snapshot.downlink >= min_out {
                return snapshot;
            }
            assert!(
                Instant::now() < deadline,
                "等待 {id} 的累计流量超时：{snapshot:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// 等某个端点当前占用连接数回到期望值（确认连接任务已收尾）。
    async fn wait_for_tunnel_active(supervisor: &TunnelSupervisor, id: &str, expected: usize) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let active = supervisor
                .running
                .get(id)
                .and_then(|running| running.stats.as_ref())
                .unwrap_or_else(|| panic!("{id} 缺少统计句柄"))
                .snapshot()
                .active;
            if active == expected {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "等待 {id} active={expected} 超时（当前 {active}）"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// 回环 echo：读到多少原样写回，读到 EOF 就退出。
    async fn spawn_echo() -> (SocketAddr, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("echo 监听必须能绑定");
        let addr = listener.local_addr().expect("读取 echo 地址");
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(read) => {
                                if stream.write_all(&buf[..read]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        (addr, task)
    }

    /// 带 accept 计数的目标服务：用于断言「downstream 不可达时绝不直连目标」。
    async fn spawn_counted_echo() -> (SocketAddr, Arc<AtomicUsize>, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&accepted);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(read) => {
                                if stream.write_all(&buf[..read]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        (addr, accepted, task)
    }

    async fn roundtrip(port: u16, payload: &[u8]) -> Vec<u8> {
        let mut client = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("连接 Dialer 失败");
        client.write_all(payload).await.expect("写入 Dialer 失败");
        let mut echoed = vec![0u8; payload.len()];
        timeout(Duration::from_secs(5), client.read_exact(&mut echoed))
            .await
            .expect("读回显超时")
            .expect("读回显失败");
        echoed
    }

    /// 本地 UDP echo；`received` 是「真的收到了几个包」的证据。
    struct UdpEcho {
        addr: SocketAddr,
        received: Arc<AtomicUsize>,
        /// 收到的载荷（按到达顺序）。
        ///
        /// 「某个包绝不能到目标」这类负向断言看载荷而不是只看计数：同进程里
        /// 并行跑的其它隧道用例会频繁创建/释放临时 UDP 端口，一个不属于本
        /// 用例的包落进来只会污染计数，不代表本用例的数据报被转发了。
        payloads: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
        task: JoinHandle<()>,
    }

    impl UdpEcho {
        fn received(&self) -> usize {
            self.received.load(Ordering::Relaxed)
        }

        fn payloads(&self) -> Vec<Vec<u8>> {
            self.payloads
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone()
        }

        fn assert_never_received(&self, payload: &[u8], what: &str) {
            let got = self.payloads();
            assert!(
                !got.iter().any(|received| received == payload),
                "{what}：目标收到了不该被转发的载荷（载荷：{got:?}）"
            );
        }
    }

    impl Drop for UdpEcho {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn spawn_udp_echo() -> UdpEcho {
        let socket = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("UDP echo 必须能绑定");
        let addr = socket.local_addr().expect("读取 UDP echo 地址");
        let received = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&received);
        let payloads = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorder = Arc::clone(&payloads);
        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                let Ok((size, peer)) = socket.recv_from(&mut buf).await else {
                    break;
                };
                // 先记载荷再自增计数：看到计数就一定能看到对应的载荷。
                recorder
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(buf[..size].to_vec());
                counter.fetch_add(1, Ordering::Relaxed);
                if socket.send_to(&buf[..size], peer).await.is_err() {
                    break;
                }
            }
        });
        UdpEcho {
            addr,
            received,
            payloads,
            task,
        }
    }

    /// 通过入口 UDP 端口发一个包并等回包。
    ///
    /// UDP 没有重传：QUIC 握手期间与首个会话建立前的数据报仍可能丢失
    /// （入口只缓存有限个），握手在少核 CI 上也可能超过 5s。旧实现
    /// 「发一次 + 固定等 5s」正是 flaky 的根因。这里改成在
    /// [`TEST_WAIT_TIMEOUT`] 内轮询重发，并且每次探测都带**唯一序号**：
    ///
    /// * 只接受与本次探针完全一致的回包，迟到的旧回包不会被误认成本次成功；
    /// * `foreign` 里的载荷属于别的客户端，收到就是真正的串包，立即失败。
    async fn udp_roundtrip(
        client: &UdpSocket,
        dialer: SocketAddr,
        payload: &[u8],
        foreign: &[&[u8]],
    ) -> Vec<u8> {
        let deadline = Instant::now() + TEST_WAIT_TIMEOUT;
        let mut attempts = 0u32;
        loop {
            let mut probe = payload.to_vec();
            probe.push(b'#');
            probe.extend_from_slice(attempts.to_string().as_bytes());
            attempts += 1;
            client
                .send_to(&probe, dialer)
                .await
                .expect("发送 UDP 数据报失败");

            // 单个探测窗口不设太长：握手没完成时包会丢，早一点重发比干等有效；
            // 握手完成后，下一个窗口就能收到回包。
            let window = Instant::now() + Duration::from_millis(300);
            loop {
                let remaining = window.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let mut reply = [0u8; 2048];
                match timeout(remaining, client.recv_from(&mut reply)).await {
                    Ok(Ok((size, from))) => {
                        assert_eq!(from, dialer, "回包必须来自入口的 UDP 端口");
                        let got = &reply[..size];
                        for other in foreign {
                            let mut foreign_probe = other.to_vec();
                            foreign_probe.push(b'#');
                            assert!(
                                !got.starts_with(&foreign_probe),
                                "串包：收到了别的客户端的回包（载荷 {got:?}）"
                            );
                        }
                        if got == probe.as_slice() {
                            return payload.to_vec();
                        }
                        // 本客户端早先探针的迟到回包：忽略，继续等本次的。
                    }
                    Ok(Err(error)) => panic!("读取 UDP 回包失败：{error}"),
                    Err(_) => break,
                }
            }
            assert!(
                Instant::now() < deadline,
                "{}s 内没有收到载荷 {payload:?} 的回包（已重发 {attempts} 次，入口 {dialer}）",
                TEST_WAIT_TIMEOUT.as_secs(),
            );
        }
    }

    /// 轮询等待的预算：CI（少核、较慢）上一条 QUIC 链的首个数据报可能要等
    /// 握手完成、排队处理。固定 sleep / 5s 超时本身就是抖动源；这里给 15s
    /// 预算，正常路径仍然在毫秒级返回（轮询不是无条件等满）。
    const TEST_WAIT_TIMEOUT: Duration = Duration::from_secs(15);
    /// 轮询间隔。
    const TEST_POLL_INTERVAL: Duration = Duration::from_millis(20);
    /// 「不该有回包」的负向观察窗口。这不是等待某个事件发生，而是给「绝不会
    /// 发生」留出迟到包的余地。
    const NO_REPLY_WINDOW: Duration = Duration::from_millis(500);

    /// 轮询等待 `condition` 成立；超时时把调用方给的「失败现场」一起打进
    /// panic，CI 日志里能直接看到当时的 QUIC 计数。
    async fn wait_until_with<F, D>(what: &str, condition: F, diagnostics: D)
    where
        F: Fn() -> bool,
        D: FnOnce() -> String,
    {
        let deadline = Instant::now() + TEST_WAIT_TIMEOUT;
        loop {
            if condition() {
                return;
            }
            if Instant::now() >= deadline {
                let diagnostics = diagnostics();
                if diagnostics.is_empty() {
                    panic!("等待超时：{what}");
                }
                panic!("等待超时：{what}\n{diagnostics}");
            }
            tokio::time::sleep(TEST_POLL_INTERVAL).await;
        }
    }

    /// 只打开 TunnelSpec.udp，其余字段保持不变（tcp-only 用例完全不受影响）。
    fn with_tunnel_udp(mut forward: DesiredForward) -> DesiredForward {
        forward.tunnel.as_mut().expect("必须带 tunnel 段").udp = true;
        forward
    }

    fn certs() -> (TempDir, PathBuf, PathBuf, PathBuf) {
        let dir = TempDir::new();
        let cert = dir.write("server.pem", SERVER_CERT_PEM);
        let key = dir.write("server-key.pem", SERVER_KEY_PEM);
        let ca = dir.write("ca.pem", CA_PEM);
        (dir, cert, key, ca)
    }

    /// 杀掉拨号任务后，心跳对账必须按已保存的 spec 重建，且端口仍可连通；
    /// 同机的 Listener 不能被一起重建。
    #[tokio::test]
    async fn reconcile_rebuilds_a_killed_endpoint_and_keeps_the_port_connectable() {
        let (echo_addr, echo_task) = spawn_echo().await;
        let (_dir, cert, key, ca) = certs();
        let listener_port = free_port();
        let dialer_port = free_port();
        let allowed = [
            format!("127.0.0.1:{listener_port}").parse().unwrap(),
            echo_addr,
        ];

        let listener =
            listener_spec_allowed("tunnel-listener", listener_port, &cert, &key, &[echo_addr]);
        let dialer = dialer_spec("tunnel-dialer", dialer_port, listener_port, &ca, &allowed);

        let mut supervisor = TunnelSupervisor::new();
        supervisor.apply(&[listener, dialer]).await;
        assert!(status_of(&supervisor, "tunnel-dialer").listening);
        assert_eq!(roundtrip(dialer_port, b"before").await, b"before");
        let dialer_started = supervisor.running["tunnel-dialer"].started_at;
        let listener_started = supervisor.running["tunnel-listener"].started_at;

        // 模拟拨号任务意外退出：abort 后 JoinHandle 变成 finished。
        supervisor.running["tunnel-dialer"].task.abort();
        wait_until_finished(&supervisor, "tunnel-dialer").await;

        supervisor.reconcile().await;

        let dialer_status = status_of(&supervisor, "tunnel-dialer");
        assert!(dialer_status.listening, "{dialer_status:?}");
        assert!(dialer_status.error.is_empty(), "{dialer_status:?}");
        assert!(
            supervisor.running["tunnel-dialer"].started_at > dialer_started,
            "被杀掉的端点必须重建"
        );
        assert_eq!(
            supervisor.running["tunnel-listener"].started_at, listener_started,
            "其它端点不能被一起重建"
        );
        // 隧道握手默认 v2：每次拨号带随机 nonce，同一秒重连不再撞重放缓存。
        // v1 回退路径仍保留跨秒重试，这里不再需要手动 sleep 1.1s。
        // 端口仍可连，且数据仍能穿过重建后的隧道。
        assert_eq!(roundtrip(dialer_port, b"after").await, b"after");

        supervisor.apply(&[]).await;
        echo_task.abort();
    }

    /// Tunnel 引擎的 DNS pin：Dialer 拨下一跳 remote 用
    /// `DesiredForward.resolved_ip`，出口 Listener 连首帧目标也用 pin；
    /// `TunnelSpec.remote` / `allowed_targets` 仍保留原域名，白名单按原域名
    /// 匹配，TLS SNI 仍为原域名。两处 host 都用 `.invalid`/`.test` 域名，
    /// 只要错误地走本地 DNS 就会失败。
    #[tokio::test]
    async fn tunnel_dial_and_listener_target_use_pins_without_dns() {
        let (echo_addr, echo_task) = spawn_echo().await;
        let (_dir, cert, key, ca) = certs();
        let listener_port = free_port();
        let dialer_port = free_port();
        let cert_str = cert.display().to_string();
        let key_str = key.display().to_string();
        let ca_str = ca.display().to_string();

        let final_rule = TunnelTargetRule {
            host: "final.pin.invalid".into(),
            ports: Some((echo_addr.port(), echo_addr.port())),
        };
        let next_rule = TunnelTargetRule {
            host: "tunnel.test".into(),
            ports: Some((listener_port, listener_port)),
        };

        let mut listener = forward_with_paths(
            "pinned-listener",
            TunnelRole::Listener,
            listener_port,
            "",
            SpecPaths {
                cert: &cert_str,
                key: &key_str,
                ca: "",
            },
            &[],
        );
        listener.target_host = "final.pin.invalid".into();
        listener.target_port = i64::from(echo_addr.port());
        listener.resolved_ip = Some("127.0.0.1".into());
        listener
            .tunnel
            .as_mut()
            .expect("listener 必须带 tunnel 段")
            .allowed_targets = vec![final_rule.clone()];

        let mut dialer = forward_with_paths(
            "pinned-dialer",
            TunnelRole::Dialer,
            dialer_port,
            &format!("tunnel.test:{listener_port}"),
            SpecPaths {
                cert: "",
                key: "",
                ca: &ca_str,
            },
            &[],
        );
        dialer.target_host = "tunnel.test".into();
        dialer.target_port = i64::from(listener_port);
        dialer.resolved_ip = Some("127.0.0.1".into());
        dialer
            .tunnel
            .as_mut()
            .expect("dialer 必须带 tunnel 段")
            .allowed_targets = vec![next_rule, final_rule];

        let mut supervisor = TunnelSupervisor::new();
        supervisor.apply(&[listener, dialer]).await;
        let listener_status = status_of(&supervisor, "pinned-listener");
        let dialer_status = status_of(&supervisor, "pinned-dialer");
        assert!(listener_status.listening, "{listener_status:?}");
        assert!(dialer_status.listening, "{dialer_status:?}");
        assert!(
            listener_status.error.is_empty() && dialer_status.error.is_empty(),
            "{listener_status:?} {dialer_status:?}"
        );
        assert_eq!(
            roundtrip(dialer_port, b"pinned-tunnel").await,
            b"pinned-tunnel",
            "Dialer remote 与 Listener 目标都必须按 pin IP 实际连通"
        );

        supervisor.apply(&[]).await;
        echo_task.abort();
    }

    /// 协议 37：入口 Dialer 用 `TunnelSpec.resolved_ip` 直连 `.test` 保留域名
    /// 的 remote（不走本地 DNS），`remote`/白名单/SNI 仍是原域名。
    #[tokio::test]
    async fn protocol_37_dialer_uses_tunnel_resolved_ip_without_dns() {
        let (echo_addr, echo_task) = spawn_echo().await;
        let (_dir, cert, key, ca) = certs();
        let listener_port = free_port();
        let dialer_port = free_port();
        let cert = cert.display().to_string();
        let key = key.display().to_string();
        let ca = ca.display().to_string();
        let final_rule = proto_rule(echo_addr);
        let next_rule = TunnelTargetRule {
            host: "tunnel.test".into(),
            ports: Some((listener_port, listener_port)),
        };

        let listener = tunnel_forward(
            "v37-listener",
            TunnelRole::Listener,
            listener_port,
            "chain-37:1",
            &SEG_1,
            "",
            &cert,
            &key,
            "",
            std::slice::from_ref(&final_rule),
            None,
        );
        let mut dialer = tunnel_forward(
            "v37-dialer",
            TunnelRole::Dialer,
            dialer_port,
            "chain-37:1",
            &SEG_1,
            &format!("tunnel.test:{listener_port}"),
            "",
            "",
            &ca,
            &[next_rule, final_rule],
            None,
        );
        let tunnel = dialer.tunnel.as_mut().expect("dialer 必须带 tunnel 段");
        assert_eq!(tunnel.remote, format!("tunnel.test:{listener_port}"));
        tunnel.resolved_ip = Some("127.0.0.1".into());

        let mut supervisor = TunnelSupervisor::new();
        supervisor.apply(&[listener, dialer]).await;
        for id in ["v37-listener", "v37-dialer"] {
            let status = status_of(&supervisor, id);
            assert!(status.listening, "{id}: {status:?}");
            assert!(status.error.is_empty(), "{id}: {status:?}");
        }
        assert_eq!(roundtrip(dialer_port, b"v37-pin").await, b"v37-pin");

        supervisor.apply(&[]).await;
        echo_task.abort();
    }

    /// 协议 37：3 跳链的入口 remote 与中间跳 `downstream.remote` 都用 `.test`
    /// 保留域名 + 回环 pin，两段都不得走本地 DNS，数据必须真实穿过两段隧道。
    #[tokio::test]
    async fn protocol_37_three_hop_tunnel_pins_entry_and_downstream_remotes() {
        let (echo_addr, echo_task) = spawn_echo().await;
        let (_dir, cert, key, ca) = certs();
        let cert = cert.display().to_string();
        let key = key.display().to_string();
        let ca = ca.display().to_string();
        let entry_port = free_port();
        let middle_port = free_port();
        let exit_port = free_port();
        let target_rule = proto_rule(echo_addr);
        let next_middle = TunnelTargetRule {
            host: "tunnel.test".into(),
            ports: Some((middle_port, middle_port)),
        };
        let next_exit = TunnelTargetRule {
            host: "tunnel.test".into(),
            ports: Some((exit_port, exit_port)),
        };

        let mut entry = tunnel_forward(
            "v37-three-entry",
            TunnelRole::Dialer,
            entry_port,
            "chain-37-3:1",
            &SEG_1,
            &format!("tunnel.test:{middle_port}"),
            "",
            "",
            &ca,
            &[next_middle, target_rule.clone()],
            None,
        );
        entry
            .tunnel
            .as_mut()
            .expect("entry 必须带 tunnel 段")
            .resolved_ip = Some("127.0.0.1".into());
        let middle = tunnel_forward(
            "v37-three-middle",
            TunnelRole::Listener,
            middle_port,
            "chain-37-3:1",
            &SEG_1,
            "",
            &cert,
            &key,
            "",
            std::slice::from_ref(&target_rule),
            Some(TunnelDownstream {
                hop_id: "chain-37-3:2".into(),
                remote: format!("tunnel.test:{exit_port}"),
                hop_secret: base64_secret(&SEG_2),
                ca_pem_path: ca.clone(),
                allowed_targets: vec![next_exit, target_rule.clone()],
                resolved_ip: Some("127.0.0.1".into()),
            }),
        );
        let exit = tunnel_forward(
            "v37-three-exit",
            TunnelRole::Listener,
            exit_port,
            "chain-37-3:2",
            &SEG_2,
            "",
            &cert,
            &key,
            "",
            &[target_rule],
            None,
        );

        let mut supervisor = TunnelSupervisor::new();
        supervisor.apply(&[entry, middle, exit]).await;
        for id in ["v37-three-entry", "v37-three-middle", "v37-three-exit"] {
            let status = status_of(&supervisor, id);
            assert!(status.listening, "{id}: {status:?}");
            assert!(status.error.is_empty(), "{id}: {status:?}");
        }

        let payload = b"v37-three-hop-payload";
        assert_eq!(roundtrip(entry_port, payload).await, payload.as_slice());
        let expected = payload.len() as u64;
        for id in ["v37-three-entry", "v37-three-middle", "v37-three-exit"] {
            wait_for_tunnel_traffic(&supervisor, id, expected, expected).await;
        }

        supervisor.apply(&[]).await;
        echo_task.abort();
    }

    /// 协议 37 的 pin 只替换拨号地址：白名单仍按 `remote` 原域名匹配，
    /// 不能因为 pin 是 127.0.0.1 就放行未列入白名单的域名；状态仍用原域名。
    #[tokio::test]
    async fn protocol_37_downstream_pin_does_not_bypass_domain_allowlist() {
        let (_dir, cert, key, ca) = certs();
        let cert = cert.display().to_string();
        let key = key.display().to_string();
        let ca = ca.display().to_string();
        let port = free_port();
        let target = proto_rule("127.0.0.1:1".parse().unwrap());

        let middle = tunnel_forward(
            "v37-downstream-deny",
            TunnelRole::Listener,
            port,
            "chain-37-deny:1",
            &SEG_1,
            "",
            &cert,
            &key,
            "",
            std::slice::from_ref(&target),
            Some(TunnelDownstream {
                hop_id: "chain-37-deny:2".into(),
                remote: "tunnel.test:19403".into(),
                hop_secret: base64_secret(&SEG_2),
                ca_pem_path: ca,
                // 只含 pin IP 的规则不足以放行原域名 remote。
                allowed_targets: vec![
                    TunnelTargetRule {
                        host: "127.0.0.1".into(),
                        ports: Some((19403, 19403)),
                    },
                    target.clone(),
                ],
                resolved_ip: Some("127.0.0.1".into()),
            }),
        );

        let mut supervisor = TunnelSupervisor::new();
        supervisor.apply(&[middle]).await;
        let status = status_of(&supervisor, "v37-downstream-deny");
        assert!(!status.listening, "{status:?}");
        assert!(
            status.error.contains("tunnel.test")
                && status.error.contains("不在允许的目标列表内")
                && status.error.contains("not allowlisted"),
            "白名单必须按 remote 原域名匹配并保留原字符串：{}",
            status.error
        );
        assert!(
            !status.error.contains("127.0.0.1"),
            "错误状态仍应使用原域名，而不是 pin IP：{}",
            status.error
        );
        supervisor.apply(&[]).await;
    }

    /// 规则从期望集合移除后，reconcile 必须关掉监听并真正释放端口。
    #[tokio::test]
    async fn reconcile_closes_endpoints_removed_from_the_expected_set() {
        let (_dir, cert, key, _ca) = certs();
        let port = free_port();
        let mut supervisor = TunnelSupervisor::new();
        supervisor
            .apply(&[listener_spec("removed", port, &cert, &key)])
            .await;
        assert!(status_of(&supervisor, "removed").listening);
        assert!(
            TcpStream::connect(("127.0.0.1", port)).await.is_ok(),
            "监听中的端口必须可连"
        );

        // 模拟期望集合缩小：生产中由 apply 更新，这里直接改已保存的期望态，
        // 验证 reconcile 自己的清理分支（不依赖 apply 已经关过一遍）。
        supervisor.desired.clear();
        supervisor.reconcile().await;

        assert!(
            supervisor.running.is_empty(),
            "reconcile 必须关闭不在期望集合里的端点"
        );
        assert!(
            supervisor.status_handle().snapshot().is_empty(),
            "已移除的规则不能继续上报状态"
        );
        // 端口真正释放：同端口重新 bind 必须成功。
        let rebound = TcpListener::bind(("127.0.0.1", port))
            .await
            .expect("reconcile 后端口必须已释放");
        drop(rebound);
    }

    /// 已建立的隧道 TCP 连接属于当前规则：删除/更新规则必须把它们关掉，
    /// 不能留下继续转发旧目标的脱离任务。
    #[tokio::test]
    async fn removing_or_updating_a_rule_closes_established_tcp_connections() {
        let (echo_addr, echo_task) = spawn_echo().await;
        let (_dir, cert, key, ca) = certs();
        let listener_port = free_port();
        let dialer_port = free_port();
        let allowed = [
            format!("127.0.0.1:{listener_port}").parse().unwrap(),
            echo_addr,
        ];
        let listener = listener_spec_allowed("listener", listener_port, &cert, &key, &[echo_addr]);
        let dialer = dialer_spec("dialer", dialer_port, listener_port, &ca, &allowed);
        let mut supervisor = TunnelSupervisor::new();
        supervisor.apply(&[listener.clone(), dialer.clone()]).await;

        async fn open(port: u16) -> TcpStream {
            let mut stream = timeout(
                Duration::from_secs(5),
                TcpStream::connect(("127.0.0.1", port)),
            )
            .await
            .expect("连接 Dialer 超时")
            .expect("连接 Dialer 失败");
            stream.write_all(b"alive").await.unwrap();
            let mut echoed = [0u8; 5];
            timeout(Duration::from_secs(5), stream.read_exact(&mut echoed))
                .await
                .expect("读回显超时")
                .expect("读回显失败");
            assert_eq!(&echoed, b"alive");
            stream
        }

        async fn assert_closed(stream: &mut TcpStream, what: &str) {
            let mut buf = [0u8; 16];
            match timeout(Duration::from_secs(2), stream.read(&mut buf)).await {
                Ok(Ok(0)) => {}
                Ok(Err(_)) => {}
                Ok(Ok(n)) => panic!("{what}：连接仍能读到 {n} 字节"),
                Err(_) => panic!("{what}：规则已删除/更新但连接仍保持打开"),
            }
        }

        // 1) 删除 Dialer 规则：入口连接必须关闭。
        let mut via_dialer = open(dialer_port).await;
        supervisor.apply(std::slice::from_ref(&listener)).await;
        assert_closed(&mut via_dialer, "删除 Dialer 规则").await;

        // 2) 删除 Listener 规则：经入口转发的已建立连接同样必须关闭。
        supervisor.apply(&[listener.clone(), dialer.clone()]).await;
        let mut via_listener = open(dialer_port).await;
        supervisor.apply(std::slice::from_ref(&dialer)).await;
        assert_closed(&mut via_listener, "删除 Listener 规则").await;

        // 3) 参数变化（更新）走同一关闭旧端点的路径。
        supervisor.apply(&[listener.clone(), dialer.clone()]).await;
        let mut before_update = open(dialer_port).await;
        let mut updated = dialer.clone();
        updated.tunnel.as_mut().unwrap().allowed_targets.insert(
            0,
            TunnelTargetRule {
                host: "127.0.0.2".into(),
                ports: Some((1, 1)),
            },
        );
        supervisor.apply(&[listener, updated]).await;
        assert_closed(&mut before_update, "更新 Dialer 规则").await;

        // 新规则仍能正常建连、转发（关闭旧连接不能弄坏新端点）。
        assert_eq!(
            roundtrip(dialer_port, b"after-update").await,
            b"after-update"
        );
        supervisor.apply(&[]).await;
        echo_task.abort();
    }

    /// 主控重签证书（文件内容变化、spec 路径不变）后，heartbeat/apply 的对账
    /// 必须重载 TLS 配置：新握手用新证书，旧连接随端点重建被关闭。
    #[tokio::test]
    async fn rotating_certificate_files_reloads_tls_for_new_handshakes() {
        use crate::tunnel::{FrameKind, TunnelConnection};
        use rustls::pki_types::ServerName;

        let (echo_addr, echo_task) = spawn_echo().await;
        let dir = TempDir::new();
        let cert = dir.write("server.pem", SERVER_CERT_PEM);
        let key = dir.write("server-key.pem", SERVER_KEY_PEM);
        let ca = dir.write("ca.pem", CA_PEM);
        let listener_port = free_port();
        let listener = listener_spec_allowed("listener", listener_port, &cert, &key, &[echo_addr]);
        let mut supervisor = TunnelSupervisor::new();
        supervisor.apply(std::slice::from_ref(&listener)).await;
        assert!(status_of(&supervisor, "listener").listening);

        async fn client_for(ca: &Path, sni: &str, port: u16) -> TunnelClient {
            TunnelClient::trusting_ca_file(
                format!("127.0.0.1:{port}").parse().unwrap(),
                ServerName::try_from(sni.to_string()).expect("SNI 必须合法"),
                HOP_ID,
                HOP_SECRET.to_vec(),
                ca,
            )
            .expect("CA 夹具必须能加载")
        }

        async fn echo_once(connection: &mut TunnelConnection, payload: &[u8]) {
            connection.send_data(payload).await.expect("发送数据帧失败");
            let frame = timeout(Duration::from_secs(5), connection.recv())
                .await
                .expect("等待隧道回包超时")
                .expect("读取隧道回包失败")
                .expect("隧道连接在回包前被关闭");
            assert_eq!(frame.kind, FrameKind::Data);
            assert_eq!(frame.payload, payload);
        }

        // 旧证书：SNI = tunnel.test。
        let original = client_for(&ca, "tunnel.test", listener_port).await;
        let mut old_connection = original
            .connect(&TargetAddr::Ip(echo_addr))
            .await
            .expect("旧证书必须能完成握手");
        echo_once(&mut old_connection, b"before-rotation").await;

        // 模拟主控重签：把同一路径的 cert/key 换成新证书（SAN 改为
        // rotated.tunnel.test），spec 完全没有变化。
        std::fs::write(&cert, ROTATED_CERT_PEM).unwrap();
        std::fs::write(&key, ROTATED_KEY_PEM).unwrap();

        supervisor.reconcile().await;
        let status = status_of(&supervisor, "listener");
        assert!(status.listening, "重签后端点应自动重建成功：{status:?}");

        // 旧连接随端点重建被关闭（不再继续用旧证书的 TLS 会话转发）。
        let old_closed = timeout(Duration::from_secs(2), old_connection.recv()).await;
        match old_closed {
            Err(_) => panic!("证书重载后旧连接仍保持打开"),
            Ok(Ok(Some(frame))) => {
                panic!("旧连接在规则重建后仍收到帧：{frame:?}");
            }
            Ok(_) => {}
        }

        // 新握手必须使用新证书：SNI = rotated.tunnel.test 成功，而旧 SNI 失败。
        let rotated = client_for(&ca, "rotated.tunnel.test", listener_port).await;
        let mut new_connection = rotated
            .connect(&TargetAddr::Ip(echo_addr))
            .await
            .expect("重签后的新证书必须对新握手生效");
        echo_once(&mut new_connection, b"after-rotation").await;
        let stale = client_for(&ca, "tunnel.test", listener_port).await;
        assert!(
            stale.connect(&TargetAddr::Ip(echo_addr)).await.is_err(),
            "端点不应继续使用旧证书（旧 SNI 应握手失败）"
        );

        supervisor.apply(&[]).await;
        echo_task.abort();
    }

    /// 一条规则绑定失败时：状态有可读 error，其它规则照常监听且不被重建。
    #[tokio::test]
    async fn reconcile_records_a_bind_failure_without_affecting_other_rules() {
        let (_dir, cert, key, _ca) = certs();
        let occupied = TcpListener::bind("127.0.0.1:0").await.expect("占用端口");
        let occupied_port = occupied.local_addr().expect("读取占用端口").port();
        let good_port = free_port();
        let bad = listener_spec("bad", occupied_port, &cert, &key);
        let good = listener_spec("good", good_port, &cert, &key);

        let mut supervisor = TunnelSupervisor::new();
        supervisor.apply(&[bad, good]).await;

        let bad_status = status_of(&supervisor, "bad");
        assert!(!bad_status.listening, "{bad_status:?}");
        assert!(
            bad_status.error.contains("绑定失败") && bad_status.error.contains("bind failed"),
            "绑定失败的状态必须可读：{}",
            bad_status.error
        );
        assert!(status_of(&supervisor, "good").listening);

        let good_started = supervisor.running["good"].started_at;
        supervisor.reconcile().await;

        assert!(
            status_of(&supervisor, "good").listening,
            "坏规则不能影响其它规则"
        );
        assert_eq!(
            supervisor.running["good"].started_at, good_started,
            "对账不能重建已经健康的规则"
        );
        assert!(
            TcpStream::connect(("127.0.0.1", good_port)).await.is_ok(),
            "其它规则的端口必须仍可连"
        );
        assert!(
            status_of(&supervisor, "bad").error.contains("绑定失败"),
            "失败原因必须一直可读"
        );

        drop(occupied);
        supervisor.apply(&[]).await;
    }

    /// 「证书/配置文件缺失」与「绑定失败」必须在状态文案里可区分。
    #[tokio::test]
    async fn status_distinguishes_a_missing_certificate_from_a_bind_failure() {
        let (_dir, cert, key, _ca) = certs();
        let occupied = TcpListener::bind("127.0.0.1:0").await.expect("占用端口");
        let occupied_port = occupied.local_addr().expect("读取占用端口").port();

        let missing_cert = listener_spec_paths(
            "missing-cert",
            free_port(),
            "/nonexistent/tunnel-cert.pem",
            "/nonexistent/tunnel-key.pem",
        );
        let bad_bind = listener_spec("bad-bind", occupied_port, &cert, &key);

        let mut supervisor = TunnelSupervisor::new();
        supervisor.apply(&[missing_cert, bad_bind]).await;

        let missing = status_of(&supervisor, "missing-cert");
        assert!(!missing.listening, "{missing:?}");
        assert!(
            missing.error.contains("证书") && missing.error.contains("missing"),
            "证书缺失必须写明：{}",
            missing.error
        );
        assert!(
            !missing.error.contains("绑定失败") && !missing.error.contains("bind failed"),
            "证书缺失不能被报成绑定失败：{}",
            missing.error
        );

        let bind = status_of(&supervisor, "bad-bind");
        assert!(
            bind.error.contains("绑定失败") && bind.error.contains("bind failed"),
            "绑定失败必须写明：{}",
            bind.error
        );
        assert!(
            !bind.error.contains("证书") && !bind.error.contains("certificate"),
            "绑定失败不能被报成证书问题：{}",
            bind.error
        );

        drop(occupied);
        supervisor.apply(&[]).await;
    }

    /// TLS 规格缺证书路径：必须报「证书缺失」，不能悄悄退化成 Noise/明文。
    #[tokio::test]
    async fn tls_spec_with_empty_certificate_paths_reports_missing_certificate() {
        let mut spec = listener_spec_paths("tls-missing", free_port(), "", "");
        spec.tunnel.as_mut().expect("必须带 tunnel 段").security = TunnelSecurity::Tls;

        let mut supervisor = TunnelSupervisor::new();
        supervisor.apply(&[spec]).await;

        let status = status_of(&supervisor, "tls-missing");
        assert!(!status.listening, "{status:?}");
        assert!(
            status.error.contains("证书") && status.error.contains("missing"),
            "TLS 缺证书必须写明：{}",
            status.error
        );
        supervisor.apply(&[]).await;
    }

    /// Noise 规格：证书路径全空是合法状态，监听与回环都必须工作。
    #[tokio::test]
    async fn noise_specs_run_without_reading_certificate_paths() {
        let (echo_addr, echo_task) = spawn_echo().await;
        let listener_port = free_port();
        let dialer_port = free_port();
        let listener_addr: SocketAddr = format!("127.0.0.1:{listener_port}").parse().unwrap();
        let remote = format!("127.0.0.1:{listener_port}");
        let allowed = [listener_addr, echo_addr];

        let listener = noise_spec(
            "noise-listener",
            TunnelRole::Listener,
            listener_port,
            "",
            &[echo_addr],
        );
        let dialer = noise_spec(
            "noise-dialer",
            TunnelRole::Dialer,
            dialer_port,
            &remote,
            &allowed,
        );

        let mut supervisor = TunnelSupervisor::new();
        supervisor.apply(&[listener, dialer]).await;

        assert!(status_of(&supervisor, "noise-listener").listening);
        assert!(status_of(&supervisor, "noise-dialer").listening);
        assert_eq!(
            roundtrip(dialer_port, b"noise-payload").await,
            b"noise-payload",
            "Noise 模式必须能穿过隧道回环"
        );

        supervisor.apply(&[]).await;
        echo_task.abort();
    }

    /// Noise + UDP：两端都不读证书，QUIC 用 hop_secret 派生的自签证书 +
    /// 指纹固定；3 个数据报必须完整回显。
    #[tokio::test]
    async fn noise_udp_tunnel_echoes_three_datagrams_without_certificates() {
        let echo = spawn_udp_echo().await;
        let listener_port = free_port();
        let dialer_port = free_port();
        let listener_addr: SocketAddr = format!("127.0.0.1:{listener_port}").parse().unwrap();
        let remote = format!("127.0.0.1:{listener_port}");
        let allowed = [listener_addr, echo.addr];

        let listener = with_tunnel_udp(noise_spec(
            "noise-udp-listener",
            TunnelRole::Listener,
            listener_port,
            "",
            &[echo.addr],
        ));
        let dialer = with_tunnel_udp(noise_spec(
            "noise-udp-dialer",
            TunnelRole::Dialer,
            dialer_port,
            &remote,
            &allowed,
        ));

        let mut supervisor = TunnelSupervisor::new();
        supervisor.apply(&[listener, dialer]).await;
        assert!(status_of(&supervisor, "noise-udp-listener").listening);
        assert!(status_of(&supervisor, "noise-udp-dialer").listening);

        let client = UdpSocket::bind("127.0.0.1:0").await.expect("客户端绑定");
        let dialer_addr: SocketAddr = format!("127.0.0.1:{dialer_port}").parse().unwrap();
        for payload in [b"noise-first".as_slice(), b"noise-second", b"noise-third"] {
            assert_eq!(
                udp_roundtrip(&client, dialer_addr, payload, &[]).await,
                payload,
                "Noise 模式的 UDP 回显内容必须与发送一致"
            );
        }
        assert!(
            echo.received() >= 3,
            "echo 至少收到 3 个包（实际 {}）",
            echo.received()
        );

        wait_until_with(
            "Noise 出口 QUIC 计数到 3",
            || {
                supervisor
                    .udp_stats("noise-udp-listener")
                    .and_then(|stats| stats.listener_snapshot())
                    .is_some_and(|stats| stats.datagrams_in >= 3 && stats.sessions >= 1)
            },
            || {
                format!(
                    "listener={:?} dialer={:?}",
                    supervisor
                        .udp_stats("noise-udp-listener")
                        .and_then(|stats| stats.listener_snapshot()),
                    supervisor
                        .udp_stats("noise-udp-dialer")
                        .and_then(|stats| stats.dialer_snapshot()),
                )
            },
        )
        .await;

        let server = supervisor
            .udp_stats("noise-udp-listener")
            .expect("UDP Listener 必须有计数句柄")
            .listener_snapshot()
            .expect("Listener 侧必须是 QUIC 计数");
        assert_eq!(server.sessions, 1, "{server:?}");
        assert_eq!(server.denied, 0, "{server:?}");
        println!("[noise udp tunnel] server={server:?}");

        supervisor.apply(&[]).await;
    }

    /// 退避：连续失败时下一次允许重建的时间按 15s→30s→60s… 递增；
    /// 端口释放后到期重试成功，计数清零。
    #[tokio::test]
    async fn reconcile_backs_off_repeated_start_failures_and_resets_after_success() {
        let (_dir, cert, key, _ca) = certs();
        let occupied = TcpListener::bind("127.0.0.1:0").await.expect("占用端口");
        let port = occupied.local_addr().expect("读取占用端口").port();
        let rule = listener_spec("flaky", port, &cert, &key);

        let mut supervisor = TunnelSupervisor::new();
        supervisor.apply(&[rule]).await;

        let retry = supervisor
            .backoff
            .get("flaky")
            .expect("失败后必须有退避记录");
        assert_eq!(retry.failures, 1);
        let first_delay = retry
            .next_retry_at
            .saturating_duration_since(Instant::now());
        assert!(
            first_delay > Duration::from_secs(10) && first_delay <= RECONCILE_BASE_DELAY,
            "首次退避应是 15s，实际 {first_delay:?}"
        );

        // 退避未到期：再过一次心跳也不应重试（失败次数不累加）。
        supervisor.reconcile().await;
        assert_eq!(
            supervisor.backoff["flaky"].failures, 1,
            "退避未到期时不能每 15 秒重试一次"
        );

        // 模拟时间推进到退避到期：下一次失败的间隔必须递增。
        for (index, expected) in [30u64, 60, 120, 240, 300].into_iter().enumerate() {
            supervisor
                .backoff
                .get_mut("flaky")
                .expect("退避记录存在")
                .next_retry_at = Instant::now() - Duration::from_secs(1);
            supervisor.reconcile().await;
            let retry = &supervisor.backoff["flaky"];
            assert_eq!(
                retry.failures,
                index as u32 + 2,
                "每次到期重试失败都要累加连续失败次数"
            );
            let delay = retry
                .next_retry_at
                .saturating_duration_since(Instant::now());
            assert!(
                delay <= Duration::from_secs(expected) && delay > Duration::from_secs(expected - 2),
                "第 {} 次失败后退避应为 {expected}s，实际 {delay:?}",
                index + 2
            );
        }

        // 端口释放后，退避到期重试成功：端点重建、计数清零。
        drop(occupied);
        supervisor
            .backoff
            .get_mut("flaky")
            .expect("退避记录存在")
            .next_retry_at = Instant::now() - Duration::from_secs(1);
        supervisor.reconcile().await;
        assert!(
            supervisor.running.contains_key("flaky"),
            "端口释放后必须自愈"
        );
        assert!(
            !supervisor.backoff.contains_key("flaky"),
            "启动成功后必须重置退避"
        );
        assert!(status_of(&supervisor, "flaky").listening);

        supervisor.apply(&[]).await;
    }

    /// 幂等：任务都活着时，连续 reconcile / 重复 apply 都不重建、不泄漏任务。
    #[tokio::test]
    async fn reconcile_is_idempotent_and_does_not_duplicate_tasks() {
        let (_dir, cert, key, _ca) = certs();
        let port = free_port();
        let rule = listener_spec("idem", port, &cert, &key);

        let mut supervisor = TunnelSupervisor::new();
        supervisor.apply(std::slice::from_ref(&rule)).await;
        let bound = supervisor.bound_addr("idem").expect("监听必须成功");
        let started = supervisor.running["idem"].started_at;

        supervisor.reconcile().await;
        supervisor.reconcile().await;

        assert_eq!(supervisor.running.len(), 1, "不能泄漏重复任务");
        assert_eq!(
            supervisor.running["idem"].started_at, started,
            "reconcile 不能重建活着的任务"
        );
        assert_eq!(supervisor.running["idem"].bound_addr, bound);
        assert_eq!(supervisor.status_handle().snapshot().len(), 1);

        // 同一份期望态重复下发也必须是空 diff。
        supervisor.apply(std::slice::from_ref(&rule)).await;
        assert_eq!(supervisor.running.len(), 1);
        assert_eq!(
            supervisor.running["idem"].started_at, started,
            "重复 apply 不能重建监听"
        );
        assert!(status_of(&supervisor, "idem").listening);

        supervisor.apply(&[]).await;
        assert!(supervisor.running.is_empty());
    }

    /// 两端 tunnel + 本地 UDP echo：3 个数据报全部回显，出口 QUIC 计数对上。
    #[tokio::test]
    async fn udp_tunnel_echoes_three_datagrams_and_reports_quic_stats() {
        let echo = spawn_udp_echo().await;
        let (_dir, cert, key, ca) = certs();
        let listener_port = free_port();
        let dialer_port = free_port();
        let listener_addr: SocketAddr = format!("127.0.0.1:{listener_port}").parse().unwrap();
        let allowed = [listener_addr, echo.addr];

        let listener = with_tunnel_udp(listener_spec_allowed(
            "udp-listener",
            listener_port,
            &cert,
            &key,
            &[echo.addr],
        ));
        let dialer = with_tunnel_udp(dialer_spec(
            "udp-dialer",
            dialer_port,
            listener_port,
            &ca,
            &allowed,
        ));

        let mut supervisor = TunnelSupervisor::new();
        supervisor.apply(&[listener, dialer]).await;
        assert!(status_of(&supervisor, "udp-listener").listening);
        assert!(status_of(&supervisor, "udp-dialer").listening);

        let client = UdpSocket::bind("127.0.0.1:0").await.expect("客户端绑定");
        let dialer_addr: SocketAddr = format!("127.0.0.1:{dialer_port}").parse().unwrap();
        for payload in [b"first".as_slice(), b"second", b"third"] {
            assert_eq!(
                udp_roundtrip(&client, dialer_addr, payload, &[]).await,
                payload,
                "UDP 回显内容必须与发送一致"
            );
        }
        // 3 个回包已经证明 3 个包都被转发；计数只要求「最终至少 3」。
        assert!(
            echo.received() >= 3,
            "echo 至少收到 3 个包（实际 {}）",
            echo.received()
        );

        wait_until_with(
            "出口 QUIC 计数到 3",
            || {
                supervisor
                    .udp_stats("udp-listener")
                    .and_then(|stats| stats.listener_snapshot())
                    .is_some_and(|stats| stats.datagrams_in >= 3 && stats.sessions >= 1)
            },
            || {
                format!(
                    "listener={:?} dialer={:?}",
                    supervisor
                        .udp_stats("udp-listener")
                        .and_then(|stats| stats.listener_snapshot()),
                    supervisor
                        .udp_stats("udp-dialer")
                        .and_then(|stats| stats.dialer_snapshot()),
                )
            },
        )
        .await;

        let server = supervisor
            .udp_stats("udp-listener")
            .expect("UDP Listener 必须有计数句柄")
            .listener_snapshot()
            .expect("Listener 侧必须是 QUIC 计数");
        assert!(server.datagrams_in >= 3, "{server:?}");
        assert!(server.datagrams_out >= 3, "{server:?}");
        assert_eq!(server.sessions, 1, "一个本地客户端只能有一个服务端会话");
        assert_eq!(server.denied, 0, "{server:?}");

        let dialer_stats = supervisor
            .udp_stats("udp-dialer")
            .expect("UDP Dialer 必须有计数句柄")
            .dialer_snapshot()
            .expect("Dialer 侧必须是本地会话计数");
        assert!(dialer_stats.datagrams_in >= 3, "{dialer_stats:?}");
        assert!(dialer_stats.datagrams_out >= 3, "{dialer_stats:?}");
        assert_eq!(dialer_stats.sessions, 1, "{dialer_stats:?}");
        println!("[udp tunnel] server={server:?} dialer={dialer_stats:?}");

        // UDP/QUIC 数据报也计入心跳的 traffic_in/out：只计 payload 字节（不含
        // QUIC/UDP/隧道封装），方向与 TCP 一致（in=客户端→目标，out=目标→客户端）。
        // 每条端点只汇总本端，一个数据报在同一条链的入口/出口各记一次，
        // 主控按链入口规则计费，不会重复。
        supervisor.reconcile().await;
        let minimal: u64 = 5 + 6 + 5;
        for id in ["udp-listener", "udp-dialer"] {
            let status = status_of(&supervisor, id);
            let inbound = status.traffic_in.expect("UDP 字节必须上报 traffic_in");
            let outbound = status.traffic_out.expect("UDP 字节必须上报 traffic_out");
            assert!(inbound >= minimal, "{id} 上行字节不足：{status:?}");
            assert!(outbound >= minimal, "{id} 下行字节不足：{status:?}");
        }

        supervisor.apply(&[]).await;
        echo.task.abort();
    }

    /// UDP/QUIC 计费方向：上行 = 客户端 → 目标 payload，下行 = 目标 → 客户端
    /// payload；出口端只计本端一次，reconcile 后正确合并进 traffic_in/out。
    #[tokio::test]
    async fn udp_tunnel_traffic_is_billed_in_the_right_direction() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = socket.local_addr().unwrap();
        let received = Arc::new(AtomicUsize::new(0));
        let sent = Arc::new(AtomicUsize::new(0));
        let (recv_echo, sent_echo) = (Arc::clone(&received), Arc::clone(&sent));
        let echo_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                let Ok((size, peer)) = socket.recv_from(&mut buf).await else {
                    break;
                };
                recv_echo.fetch_add(size, Ordering::Relaxed);
                let reply = vec![b'R'; size * 3];
                if socket.send_to(&reply, peer).await.is_ok() {
                    sent_echo.fetch_add(reply.len(), Ordering::Relaxed);
                }
            }
        });

        let (_dir, cert, key, ca) = certs();
        let listener_port = free_port();
        let dialer_port = free_port();
        let listener_addr = listen_addr(listener_port);
        let allowed = [listener_addr, echo_addr];
        let listener = with_tunnel_udp(listener_spec_allowed(
            "udp-bill-listener",
            listener_port,
            &cert,
            &key,
            &[echo_addr],
        ));
        let dialer = with_tunnel_udp(dialer_spec(
            "udp-bill-dialer",
            dialer_port,
            listener_port,
            &ca,
            &allowed,
        ));
        let mut supervisor = TunnelSupervisor::new();
        supervisor.apply(&[listener, dialer]).await;
        assert!(status_of(&supervisor, "udp-bill-listener").listening);
        assert!(status_of(&supervisor, "udp-bill-dialer").listening);

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dialer_addr = listen_addr(dialer_port);
        let payload = vec![b'q'; 20];
        let deadline = Instant::now() + TEST_WAIT_TIMEOUT;
        let mut reply = [0u8; 2048];
        loop {
            client.send_to(&payload, dialer_addr).await.unwrap();
            match timeout(Duration::from_millis(300), client.recv_from(&mut reply)).await {
                Ok(Ok((size, _))) => {
                    assert_eq!(size, payload.len() * 3, "echo 应回 3 倍长度的载荷");
                    break;
                }
                _ => assert!(Instant::now() < deadline, "等待 UDP 会话建立超时"),
            }
        }

        // 等的过程中可能还有握手期的探测包在计数：等到「echo 实际收/发」与
        // 出口端计数一致且稳定后再读心跳状态。
        let mut stable = (0usize, 0usize);
        for _ in 0..250 {
            let now = (
                received.load(Ordering::Relaxed),
                sent.load(Ordering::Relaxed),
            );
            let stats = supervisor
                .udp_stats("udp-bill-listener")
                .and_then(|stats| stats.listener_snapshot())
                .unwrap();
            if now == stable
                && now.0 > 0
                && stats.uplink == now.0 as u64
                && stats.downlink == now.1 as u64
            {
                break;
            }
            stable = now;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let received_total = received.load(Ordering::Relaxed) as u64;
        let sent_total = sent.load(Ordering::Relaxed) as u64;
        assert!(received_total > 0 && sent_total > 0);
        assert_eq!(sent_total, received_total * 3, "测试 echo 必须非对称");

        supervisor.reconcile().await;
        let listener_status = status_of(&supervisor, "udp-bill-listener");
        assert_eq!(
            listener_status.traffic_in,
            Some(received_total),
            "上行必须是客户端 → 目标的 payload：{listener_status:?}"
        );
        assert_eq!(
            listener_status.traffic_out,
            Some(sent_total),
            "下行必须是目标 → 客户端的 payload：{listener_status:?}"
        );

        let dialer_stats = supervisor
            .udp_stats("udp-bill-dialer")
            .and_then(|stats| stats.dialer_snapshot())
            .unwrap();
        let dialer_status = status_of(&supervisor, "udp-bill-dialer");
        assert_eq!(dialer_status.traffic_in, Some(dialer_stats.uplink));
        assert_eq!(dialer_status.traffic_out, Some(dialer_stats.downlink));
        assert!(
            dialer_stats.uplink >= received_total,
            "入口上行至少覆盖送达目标的字节：{dialer_stats:?}"
        );

        supervisor.apply(&[]).await;
        echo_task.abort();
    }

    /// 两个不同源地址的本地客户端各自一条 QUIC 连接、各自一个会话，互不串包。
    #[tokio::test]
    async fn two_udp_clients_get_separate_sessions_and_replies() {
        let echo = spawn_udp_echo().await;
        let (_dir, cert, key, ca) = certs();
        let listener_port = free_port();
        let dialer_port = free_port();
        let listener_addr: SocketAddr = format!("127.0.0.1:{listener_port}").parse().unwrap();
        let allowed = [listener_addr, echo.addr];

        let listener = with_tunnel_udp(listener_spec_allowed(
            "udp2-listener",
            listener_port,
            &cert,
            &key,
            &[echo.addr],
        ));
        let dialer = with_tunnel_udp(dialer_spec(
            "udp2-dialer",
            dialer_port,
            listener_port,
            &ca,
            &allowed,
        ));

        let mut supervisor = TunnelSupervisor::new();
        supervisor.apply(&[listener, dialer]).await;

        let client_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dialer_addr: SocketAddr = format!("127.0.0.1:{dialer_port}").parse().unwrap();

        // 先各发一个包（两个 QUIC 连接），再各自收；回包必须回到各自的 socket。
        // 收发都用会重发的 udp_roundtrip：首个数据报可能在 QUIC 握手完成前
        // 被丢弃，固定 5s 等待在慢速 CI 上会直接超时。
        client_a.send_to(b"alpha-1", dialer_addr).await.unwrap();
        client_b.send_to(b"beta-1", dialer_addr).await.unwrap();
        assert_eq!(
            udp_roundtrip(
                &client_a,
                dialer_addr,
                b"alpha-1",
                &[b"beta-1".as_slice(), b"beta-2"],
            )
            .await,
            b"alpha-1",
            "客户端 A 不能收到 B 的回包"
        );
        assert_eq!(
            udp_roundtrip(
                &client_b,
                dialer_addr,
                b"beta-1",
                &[b"alpha-1".as_slice(), b"alpha-2"],
            )
            .await,
            b"beta-1",
            "客户端 B 不能收到 A 的回包"
        );

        // 各自继续发包，仍然回到自己。
        assert_eq!(
            udp_roundtrip(
                &client_a,
                dialer_addr,
                b"alpha-2",
                &[b"beta-1".as_slice(), b"beta-2"],
            )
            .await,
            b"alpha-2"
        );
        assert_eq!(
            udp_roundtrip(
                &client_b,
                dialer_addr,
                b"beta-2",
                &[b"alpha-1".as_slice(), b"alpha-2"],
            )
            .await,
            b"beta-2"
        );

        wait_until_with(
            "两个客户端各自一个会话",
            || {
                let server = supervisor
                    .udp_stats("udp2-listener")
                    .and_then(|stats| stats.listener_snapshot());
                let dialer = supervisor
                    .udp_stats("udp2-dialer")
                    .and_then(|stats| stats.dialer_snapshot());
                server.is_some_and(|stats| stats.sessions >= 2)
                    && dialer.is_some_and(|stats| stats.sessions >= 2)
            },
            || {
                format!(
                    "listener={:?} dialer={:?}",
                    supervisor
                        .udp_stats("udp2-listener")
                        .and_then(|stats| stats.listener_snapshot()),
                    supervisor
                        .udp_stats("udp2-dialer")
                        .and_then(|stats| stats.dialer_snapshot()),
                )
            },
        )
        .await;

        let server = supervisor
            .udp_stats("udp2-listener")
            .unwrap()
            .listener_snapshot()
            .unwrap();
        let dialer_stats = supervisor
            .udp_stats("udp2-dialer")
            .unwrap()
            .dialer_snapshot()
            .unwrap();
        assert_eq!(
            server.sessions, 2,
            "两个本地客户端 → 两条 QUIC 连接：{server:?}"
        );
        assert!(server.datagrams_in >= 4, "{server:?}");
        assert!(server.datagrams_out >= 4, "{server:?}");
        assert_eq!(
            dialer_stats.sessions, 2,
            "入口侧也必须各有一个会话：{dialer_stats:?}"
        );
        println!("[udp two clients] server={server:?} dialer={dialer_stats:?}");

        supervisor.apply(&[]).await;
    }

    /// 白名单外的目标：出口 `denied` 增加、echo 收包为 0、客户端拿不到回包。
    #[tokio::test]
    async fn udp_tunnel_denies_targets_outside_the_chain_whitelist() {
        let allowed_echo = spawn_udp_echo().await;
        let denied_echo = spawn_udp_echo().await;
        let (_dir, cert, key, ca) = certs();
        let listener_port = free_port();
        let dialer_port = free_port();
        let listener_addr: SocketAddr = format!("127.0.0.1:{listener_port}").parse().unwrap();
        // Dialer 的链目标是 denied_echo；Listener 只允许 allowed_echo。
        let allowed = [listener_addr, denied_echo.addr];

        let listener = with_tunnel_udp(listener_spec_allowed(
            "deny-listener",
            listener_port,
            &cert,
            &key,
            &[allowed_echo.addr],
        ));
        let dialer = with_tunnel_udp(dialer_spec(
            "deny-dialer",
            dialer_port,
            listener_port,
            &ca,
            &allowed,
        ));

        let mut supervisor = TunnelSupervisor::new();
        supervisor.apply(&[listener, dialer]).await;

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dialer_addr: SocketAddr = format!("127.0.0.1:{dialer_port}").parse().unwrap();
        // 唯一载荷：负向断言按载荷匹配，不会把别的用例（或复用了端口的并行
        // 用例）误投的包当成「白名单外的数据报被转发了」。
        let payload = format!("must-not-arrive-{}", uuid::Uuid::new_v4());
        let payload = payload.as_bytes();

        // 入口 → 出口是一条真实 QUIC 链：首个数据报会顺带触发建连，包可能
        // 丢在建连期间（入口侧缓存一旦超限就丢），出口也可能还没轮到处理它。
        // 因此重发到「出口拒绝计数 ≥ 1」为止，而不是发一次就等固定窗口。
        let deadline = Instant::now() + TEST_WAIT_TIMEOUT;
        loop {
            let stats = supervisor
                .udp_stats("deny-listener")
                .and_then(|stats| stats.listener_snapshot());
            if stats.is_some_and(|stats| stats.denied >= 1) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "等待超时：出口拒绝计数到 1（listener: {stats:?}, dialer: {:?}, echo 载荷: {:?}）",
                supervisor
                    .udp_stats("deny-dialer")
                    .and_then(|stats| stats.dialer_snapshot()),
                denied_echo.payloads(),
            );
            client.send_to(payload, dialer_addr).await.unwrap();
            tokio::time::sleep(TEST_POLL_INTERVAL).await;
        }

        // 被拒绝的目标不能产生回包：负向窗口，兜住迟到的包。
        let mut buf = [0u8; 256];
        let no_reply = timeout(NO_REPLY_WINDOW, client.recv_from(&mut buf)).await;
        assert!(no_reply.is_err(), "白名单外的目标不能有回包");

        let server = supervisor
            .udp_stats("deny-listener")
            .unwrap()
            .listener_snapshot()
            .unwrap();
        // 重发次数不固定（UDP 无重传），只要求「至少拒绝过一次」，且拒绝分支
        // 不能建会话、不能发回包。
        assert!(server.denied >= 1, "每个被拒绝的数据报都要计数：{server:?}");
        assert_eq!(server.sessions, 0, "拒绝时不能建服务端会话：{server:?}");
        assert_eq!(server.datagrams_out, 0, "{server:?}");
        // 语义核心：这个载荷从未被转发到任何一个目标（按载荷断言而不是只看
        // 计数，避免同进程并行用例复用临时端口带来的误报）。
        allowed_echo.assert_never_received(payload, "白名单内的 echo 不能收到载荷");
        denied_echo.assert_never_received(payload, "白名单外的 echo 不能收到载荷");
        println!(
            "[udp deny] denied={} sessions={} denied_echo_payloads={:?}",
            server.denied,
            server.sessions,
            denied_echo.payloads()
        );

        supervisor.apply(&[]).await;
    }

    #[test]
    fn retry_delay_doubles_from_15s_and_caps_at_5_minutes() {
        let delays: Vec<u64> = (1..=8)
            .map(|failures| retry_delay(failures).as_secs())
            .collect();
        assert_eq!(delays, [15, 30, 60, 120, 240, 300, 300, 300]);
    }

    // ---------------------------------------------------------------
    // 3–6 跳：中间跳既是 Listener 又是 Dialer
    // ---------------------------------------------------------------

    /// proto 白名单规则：精确 IP + 单端口（测试拓扑都是回环地址）。
    fn proto_rule(addr: SocketAddr) -> TunnelTargetRule {
        TunnelTargetRule {
            host: addr.ip().to_string(),
            ports: Some((addr.port(), addr.port())),
        }
    }

    /// 构造一条 hop 的期望态：每个字段显式给出，避免多跳测试里串用默认值。
    #[allow(clippy::too_many_arguments)]
    fn tunnel_forward(
        id: &str,
        role: TunnelRole,
        listen_port: u16,
        hop_id: &str,
        secret: &[u8],
        remote: &str,
        cert: &str,
        key: &str,
        ca: &str,
        allowed: &[TunnelTargetRule],
        downstream: Option<TunnelDownstream>,
    ) -> DesiredForward {
        DesiredForward {
            id: id.into(),
            listen_port: i64::from(listen_port),
            target_host: String::new(),
            target_port: 0,
            resolved_ip: None,
            targets: Vec::new(),
            strategy: Default::default(),
            engine: ForwardEngine::Tunnel,
            protocol: Default::default(),
            udp: false,
            listen_transport: None,
            remote_transport: None,
            disable_udp: false,
            proxy_protocol: false,
            listen_host: None,
            tunnel: Some(TunnelSpec {
                role,
                hop_id: hop_id.into(),
                listen: format!("127.0.0.1:{listen_port}"),
                remote: remote.into(),
                security: TunnelSecurity::Tls,
                cert_pem_path: cert.into(),
                key_pem_path: key.into(),
                ca_pem_path: ca.into(),
                hop_secret: base64_secret(secret),
                allowed_targets: allowed.to_vec(),
                udp: false,
                downstream: downstream.map(Box::new),
                resolved_ip: None,
            }),
        }
    }

    fn listen_addr(port: u16) -> SocketAddr {
        format!("127.0.0.1:{port}").parse().unwrap()
    }

    /// 两段不同的 32 字节密钥：中间跳的两段必须独立。
    const SEG_1: [u8; 32] = [0x11; 32];
    const SEG_2: [u8; 32] = [0x22; 32];
    const SEG_3: [u8; 32] = [0x33; 32];

    /// 3 跳：入口 Dialer → 中间跳（Listener + downstream）→ 出口 Listener。
    /// 数据必须穿过**两段**独立加密隧道到达目标并回显。
    #[tokio::test]
    async fn three_hop_tunnel_relays_through_two_encrypted_segments() {
        let (echo_addr, echo_task) = spawn_echo().await;
        let (_dir, cert, key, ca) = certs();
        let cert = cert.display().to_string();
        let key = key.display().to_string();
        let ca = ca.display().to_string();

        let entry_port = free_port();
        let middle_port = free_port();
        let exit_port = free_port();
        let next1 = listen_addr(middle_port);
        let next2 = listen_addr(exit_port);
        let target = proto_rule(echo_addr);

        let entry = tunnel_forward(
            "three-entry",
            TunnelRole::Dialer,
            entry_port,
            "chain-3:1",
            &SEG_1,
            &format!("127.0.0.1:{middle_port}"),
            "",
            "",
            &ca,
            &[proto_rule(next1), target.clone()],
            None,
        );
        let middle = tunnel_forward(
            "three-middle",
            TunnelRole::Listener,
            middle_port,
            "chain-3:1",
            &SEG_1,
            "",
            &cert,
            &key,
            "",
            std::slice::from_ref(&target),
            Some(TunnelDownstream {
                hop_id: "chain-3:2".into(),
                remote: format!("127.0.0.1:{exit_port}"),
                hop_secret: base64_secret(&SEG_2),
                ca_pem_path: ca.clone(),
                allowed_targets: vec![proto_rule(next2), target.clone()],
                resolved_ip: None,
            }),
        );
        let exit = tunnel_forward(
            "three-exit",
            TunnelRole::Listener,
            exit_port,
            "chain-3:2",
            &SEG_2,
            "",
            &cert,
            &key,
            "",
            &[target],
            None,
        );

        let mut supervisor = TunnelSupervisor::new();
        supervisor.apply(&[entry, middle, exit]).await;
        for id in ["three-entry", "three-middle", "three-exit"] {
            let status = status_of(&supervisor, id);
            assert!(status.listening, "{id}: {status:?}");
            assert!(status.error.is_empty(), "{id}: {status:?}");
        }

        let payload = b"three-hop-payload";
        assert_eq!(
            roundtrip(entry_port, payload).await,
            payload.as_slice(),
            "数据必须经两段加密隧道到达目标并回显"
        );
        // 多跳链路都在同一个 Agent 时，每条规则只统计自己那一段：入口/中间/
        // 出口都必须是 1× payload。若把中间跳的内嵌 downstream 和 inbound
        // 各计一次，这里会看到 2×；主控链计费又只采样入口 forward id，
        // 因此同一字节既不会在 Agent 内重复，也不会在账单上重复。
        let expected = payload.len() as u64;
        for id in ["three-entry", "three-middle", "three-exit"] {
            wait_for_tunnel_traffic(&supervisor, id, expected, expected).await;
        }
        supervisor.reconcile().await;
        for id in ["three-entry", "three-middle", "three-exit"] {
            let status = status_of(&supervisor, id);
            assert_eq!(
                status.traffic_in,
                Some(expected),
                "{id} 上行必须正好是本端点的 payload：{status:?}"
            );
            assert_eq!(
                status.traffic_out,
                Some(expected),
                "{id} 下行必须正好是本端点的 payload：{status:?}"
            );
        }
        // 中间跳真的接受了一条隧道连接（不是绕过去直连目标）。
        let middle_stats = supervisor.running["three-middle"]
            .stats
            .as_ref()
            .expect("Listener 必须有 stats")
            .snapshot();
        assert!(
            middle_stats.total >= 1,
            "中间跳必须真的接受过连接：{middle_stats:?}"
        );
        let exit_stats = supervisor.running["three-exit"]
            .stats
            .as_ref()
            .expect("Listener 必须有 stats")
            .snapshot();
        assert!(
            exit_stats.total >= 1,
            "出口跳必须真的接受过连接：{exit_stats:?}"
        );
        println!("[3-hop] roundtrip ok; middle={middle_stats:?} exit={exit_stats:?}");

        supervisor.apply(&[]).await;
        echo_task.abort();
    }

    /// 同一 Agent 上两条 Dialer 规则指向同一个 Listener：各规则只能报自己的
    /// 字节数，不能全局共用一个计数器把两份流量串在一起。
    #[tokio::test]
    async fn tunnel_traffic_is_accounted_per_endpoint_without_cross_talk() {
        let (echo_addr, echo_task) = spawn_echo().await;
        let (_dir, cert, key, ca) = certs();
        let listener_port = free_port();
        let first_port = free_port();
        let second_port = free_port();
        let listener_addr = listen_addr(listener_port);
        let allowed = [listener_addr, echo_addr];

        let listener =
            listener_spec_allowed("traffic-listener", listener_port, &cert, &key, &[echo_addr]);
        let first = dialer_spec("traffic-first", first_port, listener_port, &ca, &allowed);
        let second = dialer_spec("traffic-second", second_port, listener_port, &ca, &allowed);

        let mut supervisor = TunnelSupervisor::new();
        supervisor.apply(&[listener, first, second]).await;
        for id in ["traffic-listener", "traffic-first", "traffic-second"] {
            let status = status_of(&supervisor, id);
            assert!(status.listening, "{id}: {status:?}");
            assert_eq!(status.traffic_in, Some(0), "{id}: {status:?}");
            assert_eq!(status.traffic_out, Some(0), "{id}: {status:?}");
        }

        let first_payload = b"alpha";
        let second_payload = b"bravobravo";
        assert_eq!(
            roundtrip(first_port, first_payload).await,
            first_payload.as_slice()
        );
        assert_eq!(
            roundtrip(second_port, second_payload).await,
            second_payload.as_slice()
        );

        let first_len = first_payload.len() as u64;
        let second_len = second_payload.len() as u64;
        wait_for_tunnel_traffic(&supervisor, "traffic-first", first_len, first_len).await;
        wait_for_tunnel_traffic(&supervisor, "traffic-second", second_len, second_len).await;
        wait_for_tunnel_traffic(
            &supervisor,
            "traffic-listener",
            first_len + second_len,
            first_len + second_len,
        )
        .await;

        supervisor.reconcile().await;
        let first_status = status_of(&supervisor, "traffic-first");
        assert_eq!(first_status.traffic_in, Some(first_len), "{first_status:?}");
        assert_eq!(
            first_status.traffic_out,
            Some(first_len),
            "{first_status:?}"
        );
        let second_status = status_of(&supervisor, "traffic-second");
        assert_eq!(
            second_status.traffic_in,
            Some(second_len),
            "{second_status:?}"
        );
        assert_eq!(
            second_status.traffic_out,
            Some(second_len),
            "{second_status:?}"
        );
        let listener_status = status_of(&supervisor, "traffic-listener");
        assert_eq!(
            listener_status.traffic_in,
            Some(first_len + second_len),
            "{listener_status:?}"
        );
        assert_eq!(
            listener_status.traffic_out,
            Some(first_len + second_len),
            "{listener_status:?}"
        );

        supervisor.apply(&[]).await;
        echo_task.abort();
    }

    /// 目标主动断开后，累计字节必须保留到下一次采样，而不是随连接任务结束而归零。
    #[tokio::test]
    async fn tunnel_traffic_survives_target_disconnect_until_next_sample() {
        let target = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("目标监听必须能绑定");
        let target_addr = target.local_addr().expect("读取目标地址");
        let target_task = tokio::spawn(async move {
            let (mut stream, _) = target.accept().await.expect("目标接受连接");
            let mut request = [0u8; 4];
            stream.read_exact(&mut request).await.expect("目标读取请求");
            stream.write_all(b"12345678").await.expect("目标写回");
            let _ = stream.shutdown().await;
        });

        let (_dir, cert, key, ca) = certs();
        let listener_port = free_port();
        let dialer_port = free_port();
        let listener = listener_spec_allowed(
            "disconnect-listener",
            listener_port,
            &cert,
            &key,
            &[target_addr],
        );
        let allowed = [listen_addr(listener_port), target_addr];
        let dialer = dialer_spec(
            "disconnect-dialer",
            dialer_port,
            listener_port,
            &ca,
            &allowed,
        );

        let mut supervisor = TunnelSupervisor::new();
        supervisor.apply(&[listener, dialer]).await;

        let mut client = TcpStream::connect(("127.0.0.1", dialer_port))
            .await
            .expect("连接 Dialer");
        client.write_all(b"ping").await.expect("写入 Dialer");
        let mut reply = [0u8; 8];
        timeout(Duration::from_secs(5), client.read_exact(&mut reply))
            .await
            .expect("读回包超时")
            .expect("读回包失败");
        assert_eq!(&reply, b"12345678");
        // 目标关闭后，隧道搬运应把 EOF 传到客户端，连接任务随之结束。
        let mut tail = [0u8; 1];
        let read = timeout(Duration::from_secs(5), client.read(&mut tail))
            .await
            .expect("等待 EOF 超时")
            .expect("读取 EOF 失败");
        assert_eq!(read, 0, "目标断开后客户端应看到 EOF");
        target_task.await.expect("目标任务应正常结束");
        drop(client);
        wait_for_tunnel_active(&supervisor, "disconnect-listener", 0).await;

        wait_for_tunnel_traffic(&supervisor, "disconnect-listener", 4, 8).await;
        wait_for_tunnel_traffic(&supervisor, "disconnect-dialer", 4, 8).await;
        supervisor.reconcile().await;
        for id in ["disconnect-listener", "disconnect-dialer"] {
            let status = status_of(&supervisor, id);
            assert_eq!(
                status.traffic_in,
                Some(4),
                "{id} 目标断开后累计上行必须保留：{status:?}"
            );
            assert_eq!(
                status.traffic_out,
                Some(8),
                "{id} 目标断开后累计下行必须保留：{status:?}"
            );
        }

        // 再采样一次（没有新流量）也不能把累计值清零。
        supervisor.reconcile().await;
        for id in ["disconnect-listener", "disconnect-dialer"] {
            let status = status_of(&supervisor, id);
            assert_eq!(status.traffic_in, Some(4), "{id}: {status:?}");
            assert_eq!(status.traffic_out, Some(8), "{id}: {status:?}");
        }

        supervisor.apply(&[]).await;
    }

    /// 4 跳：入口 → 中间 1 → 中间 2 → 出口，三段独立隧道全部跑通。
    #[tokio::test]
    async fn four_hop_tunnel_relays_through_three_encrypted_segments() {
        let (echo_addr, echo_task) = spawn_echo().await;
        let (_dir, cert, key, ca) = certs();
        let cert = cert.display().to_string();
        let key = key.display().to_string();
        let ca = ca.display().to_string();

        let entry_port = free_port();
        let hop1_port = free_port();
        let hop2_port = free_port();
        let exit_port = free_port();
        let next1 = listen_addr(hop1_port);
        let next2 = listen_addr(hop2_port);
        let next3 = listen_addr(exit_port);
        let target = proto_rule(echo_addr);

        let entry = tunnel_forward(
            "four-entry",
            TunnelRole::Dialer,
            entry_port,
            "chain-4:1",
            &SEG_1,
            &format!("127.0.0.1:{hop1_port}"),
            "",
            "",
            &ca,
            &[proto_rule(next1), target.clone()],
            None,
        );
        let hop1 = tunnel_forward(
            "four-hop1",
            TunnelRole::Listener,
            hop1_port,
            "chain-4:1",
            &SEG_1,
            "",
            &cert,
            &key,
            "",
            std::slice::from_ref(&target),
            Some(TunnelDownstream {
                hop_id: "chain-4:2".into(),
                remote: format!("127.0.0.1:{hop2_port}"),
                hop_secret: base64_secret(&SEG_2),
                ca_pem_path: ca.clone(),
                allowed_targets: vec![proto_rule(next2), target.clone()],
                resolved_ip: None,
            }),
        );
        let hop2 = tunnel_forward(
            "four-hop2",
            TunnelRole::Listener,
            hop2_port,
            "chain-4:2",
            &SEG_2,
            "",
            &cert,
            &key,
            "",
            std::slice::from_ref(&target),
            Some(TunnelDownstream {
                hop_id: "chain-4:3".into(),
                remote: format!("127.0.0.1:{exit_port}"),
                hop_secret: base64_secret(&SEG_3),
                ca_pem_path: ca.clone(),
                allowed_targets: vec![proto_rule(next3), target.clone()],
                resolved_ip: None,
            }),
        );
        let exit = tunnel_forward(
            "four-exit",
            TunnelRole::Listener,
            exit_port,
            "chain-4:3",
            &SEG_3,
            "",
            &cert,
            &key,
            "",
            &[target],
            None,
        );

        let mut supervisor = TunnelSupervisor::new();
        supervisor.apply(&[entry, hop1, hop2, exit]).await;
        for id in ["four-entry", "four-hop1", "four-hop2", "four-exit"] {
            assert!(status_of(&supervisor, id).listening, "{id}: {id}");
        }
        assert_eq!(
            roundtrip(entry_port, b"four-hop-payload").await,
            b"four-hop-payload",
            "数据必须经三段加密隧道到达目标并回显"
        );
        for id in ["four-hop1", "four-hop2", "four-exit"] {
            let stats = supervisor.running[id]
                .stats
                .as_ref()
                .expect("Listener 必须有 stats")
                .snapshot();
            assert!(stats.total >= 1, "{id} 必须真的接受过连接：{stats:?}");
        }
        println!("[4-hop] roundtrip ok");

        supervisor.apply(&[]).await;
        echo_task.abort();
    }

    /// 中间跳的下一跳不可达：连接必须 fail closed（回 CLOSE，客户端拿不到
    /// 任何回显），绝不能退回直连链目标或明文。
    #[tokio::test]
    async fn unreachable_downstream_fails_closed_without_dialing_the_chain_target() {
        let (echo_addr, accepted, echo_task) = spawn_counted_echo().await;
        let (_dir, cert, key, ca) = certs();
        let cert = cert.display().to_string();
        let key = key.display().to_string();
        let ca = ca.display().to_string();

        let entry_port = free_port();
        let middle_port = free_port();
        // 拿一个刚释放的空闲端口：没有监听者，TCP connect 会立刻被拒。
        let closed_port = free_port();
        let next1 = listen_addr(middle_port);
        let target = proto_rule(echo_addr);

        let entry = tunnel_forward(
            "dead-entry",
            TunnelRole::Dialer,
            entry_port,
            "chain-dead:1",
            &SEG_1,
            &format!("127.0.0.1:{middle_port}"),
            "",
            "",
            &ca,
            &[proto_rule(next1), target.clone()],
            None,
        );
        let middle = tunnel_forward(
            "dead-middle",
            TunnelRole::Listener,
            middle_port,
            "chain-dead:1",
            &SEG_1,
            "",
            &cert,
            &key,
            "",
            std::slice::from_ref(&target),
            Some(TunnelDownstream {
                hop_id: "chain-dead:2".into(),
                remote: format!("127.0.0.1:{closed_port}"),
                hop_secret: base64_secret(&SEG_2),
                ca_pem_path: ca.clone(),
                allowed_targets: vec![
                    TunnelTargetRule {
                        host: "127.0.0.1".into(),
                        ports: Some((closed_port, closed_port)),
                    },
                    target.clone(),
                ],
                resolved_ip: None,
            }),
        );

        let mut supervisor = TunnelSupervisor::new();
        supervisor.apply(&[entry, middle]).await;
        // 对端不可达是运行期事件：端点本身能起来，但每条连接都必须失败。
        assert!(status_of(&supervisor, "dead-entry").listening);
        assert!(status_of(&supervisor, "dead-middle").listening);

        let mut client = TcpStream::connect(("127.0.0.1", entry_port))
            .await
            .expect("入口必须可连");
        client
            .write_all(b"must-not-reach-target")
            .await
            .expect("写入入口失败");
        let mut echoed = [0u8; 32];
        let read = timeout(Duration::from_secs(5), client.read(&mut echoed))
            .await
            .expect("等待失败返回超时");
        match read {
            Ok(0) | Err(_) => {}
            Ok(read) => panic!("下一跳不可达时不能有回显，实际读到 {read} 字节"),
        }
        // 给「可能迟到的连接」留一点时间；目标一次都不能被连。
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            0,
            "downstream 不可达时绝不能直连链目标"
        );

        supervisor.apply(&[]).await;
        echo_task.abort();
    }

    /// 中间跳两段共用 hop_id / hop_secret 时端点必须拒绝启动（fail closed）：
    /// 那等于整条链只加密了一次。
    #[tokio::test]
    async fn middleware_rejects_shared_hop_identity_between_segments() {
        let (_dir, cert, key, ca) = certs();
        let cert = cert.display().to_string();
        let key = key.display().to_string();
        let ca = ca.display().to_string();
        let port = free_port();
        let target = proto_rule("127.0.0.1:1".parse().unwrap());

        let middle = tunnel_forward(
            "shared-secret",
            TunnelRole::Listener,
            port,
            "chain-shared:1",
            &SEG_1,
            "",
            &cert,
            &key,
            "",
            std::slice::from_ref(&target),
            Some(TunnelDownstream {
                // 与上一段相同：必须被拒绝。
                hop_id: "chain-shared:1".into(),
                remote: "127.0.0.1:1".into(),
                hop_secret: base64_secret(&SEG_1),
                ca_pem_path: ca,
                allowed_targets: vec![
                    TunnelTargetRule {
                        host: "127.0.0.1".into(),
                        ports: Some((1, 1)),
                    },
                    target.clone(),
                ],
                resolved_ip: None,
            }),
        );

        let mut supervisor = TunnelSupervisor::new();
        supervisor.apply(&[middle]).await;
        let status = status_of(&supervisor, "shared-secret");
        assert!(!status.listening, "{status:?}");
        assert!(
            status.error.contains("hop_id"),
            "必须说清是 hop_id 冲突：{}",
            status.error
        );
        supervisor.apply(&[]).await;
    }

    /// downstream 的对端解析不到（不可达的配置错误）：端点启动失败并给出原因，
    /// 不能起一个「永远连不到下一跳」的假监听。
    #[tokio::test]
    async fn unresolvable_downstream_fails_to_start_with_a_reason() {
        let (_dir, cert, key, ca) = certs();
        let cert = cert.display().to_string();
        let key = key.display().to_string();
        let ca = ca.display().to_string();
        let port = free_port();
        let target = proto_rule("127.0.0.1:1".parse().unwrap());

        let middle = tunnel_forward(
            "downstream-unresolvable",
            TunnelRole::Listener,
            port,
            "chain-unresolvable:1",
            &SEG_1,
            "",
            &cert,
            &key,
            "",
            std::slice::from_ref(&target),
            Some(TunnelDownstream {
                hop_id: "chain-unresolvable:2".into(),
                // `.invalid` 是保留 TLD，DNS 必须解析失败。
                remote: "tunnel-next-hop.invalid:19403".into(),
                hop_secret: base64_secret(&SEG_2),
                ca_pem_path: ca,
                allowed_targets: vec![
                    TunnelTargetRule {
                        host: "tunnel-next-hop.invalid".into(),
                        ports: Some((19403, 19403)),
                    },
                    target.clone(),
                ],
                resolved_ip: None,
            }),
        );

        let mut supervisor = TunnelSupervisor::new();
        supervisor.apply(&[middle]).await;
        let status = status_of(&supervisor, "downstream-unresolvable");
        assert!(!status.listening, "{status:?}");
        assert!(
            status.error.contains("解析 remote") || status.error.contains("resolving remote"),
            "必须说明下一跳解析失败：{}",
            status.error
        );
        supervisor.apply(&[]).await;
    }

    /// downstream 的 remote 不在它自己的白名单里：启动失败并给出可读原因。
    #[tokio::test]
    async fn downstream_remote_must_be_allowlisted() {
        let (_dir, cert, key, ca) = certs();
        let cert = cert.display().to_string();
        let key = key.display().to_string();
        let ca = ca.display().to_string();
        let port = free_port();
        let target = proto_rule("127.0.0.1:1".parse().unwrap());

        let middle = tunnel_forward(
            "downstream-deny",
            TunnelRole::Listener,
            port,
            "chain-deny:1",
            &SEG_1,
            "",
            &cert,
            &key,
            "",
            std::slice::from_ref(&target),
            Some(TunnelDownstream {
                hop_id: "chain-deny:2".into(),
                remote: "127.0.0.1:2".into(),
                hop_secret: base64_secret(&SEG_2),
                ca_pem_path: ca,
                // 白名单只含链目标，不含下一跳 127.0.0.1:2。
                allowed_targets: vec![target.clone()],
                resolved_ip: None,
            }),
        );

        let mut supervisor = TunnelSupervisor::new();
        supervisor.apply(&[middle]).await;
        let status = status_of(&supervisor, "downstream-deny");
        assert!(!status.listening, "{status:?}");
        assert!(
            status.error.contains("不在允许的目标列表内")
                && status.error.contains("not allowlisted"),
            "必须说明 downstream 的 remote 未被白名单允许：{}",
            status.error
        );
        supervisor.apply(&[]).await;
    }
}
