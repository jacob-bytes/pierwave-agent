use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[allow(dead_code)] // 部分字段留待 P1 使用
pub struct Config {
    #[serde(default = "default_mode")]
    pub mode: String,
    pub master_url: String,
    pub token: String,
    #[serde(default = "default_connection")]
    pub connection_mode: String,
    #[serde(default = "default_xray_mode")]
    pub xray_mode: String,
    /// xray 的 systemd unit 名；心跳 `xray_running`、健康回退 / 看门狗与
    /// stop / restart 相关的单元判断都使用它。默认 `xray`，空值回落 `xray`。
    ///
    /// `restart_command` / `xray_stop_command` 是完整的命令行，自定义 unit
    /// 时也要一起改（默认命令里写死了 `xray`），否则重启 / 停服仍会操作
    /// 默认 unit。
    #[serde(
        default = "default_xray_unit",
        deserialize_with = "deserialize_xray_unit"
    )]
    pub xray_unit: String,
    #[serde(default = "default_listen_port")]
    pub listen_port: String,
    #[serde(default)]
    pub master_public_key: Option<String>,
    /// xray 配置落盘位置；测试时可指向临时目录
    #[serde(default = "default_xray_config")]
    pub xray_config_path: String,
    /// 重启命令；测试里给 `true` 就能跳过真实 systemd
    #[serde(default = "default_restart_command")]
    pub restart_command: String,
    /// 主控撤销此服务器（删除服务器 / 重置 token）时停止自己管理的 xray 的命令。
    ///
    /// 默认 `systemctl stop xray`，与默认的 `restart_command` 配套；自定义了
    /// service 名/管理方式时改这里。留空 = 不执行停止命令（仍会停掉转发/隧道并清缓存）。
    #[serde(default = "default_xray_stop_command")]
    pub xray_stop_command: String,
    /// xray 配置校验命令；配置路径会作为独立 argv 追加，不经过 shell
    #[serde(default = "default_xray_test_command")]
    pub xray_test_command: String,
    /// 重启 / 健康检查失败时采集最近 xray 日志的命令；留空 = 关闭。
    ///
    /// `systemctl restart xray` 的 stderr 通常只有一句「Job for xray.service failed」，
    /// 端口占用、证书解析失败等真实原因只在 unit 日志里。默认取该 unit 最近 30 行；
    /// 命令失败或不存在时静默跳过，不能影响原有的失败 / 回滚语义。
    #[serde(default = "default_xray_log_command")]
    pub xray_log_command: String,
    /// 线上配置的备份后缀；省略时用 `.bak`
    #[serde(default = "default_backup_suffix")]
    pub backup_suffix: Option<String>,
    /// 采样 Xray 计数器的命令；测试/本地可指向假脚本
    #[serde(default = "default_stats_query_command")]
    pub stats_query_command: String,
    /// `restart_command` / 配置校验命令的超时（秒）；0 按默认 60s 处理。
    ///
    /// systemd 卡住时不能让收敛线程无限等待：超时视为重启失败并走回滚。
    #[serde(default = "default_restart_timeout_secs")]
    pub restart_timeout_secs: u64,
    /// 重启后健康检查的最大尝试次数；至少 1 次。
    ///
    /// 启动宽限下 stats API 端口不可达时每次只做 300ms TCP 探测、不运行
    /// `stats_query_command`。启用了 `health_check_startup_grace_ms`（默认 5s）
    /// 时，attempts × interval 用完后仍会继续每 `health_check_interval_ms`
    /// 重试一次，直到最小总宽限窗口结束才失败。
    #[serde(default = "default_health_check_attempts")]
    pub health_check_attempts: u32,
    /// 两次健康检查之间的间隔（毫秒）；也是端口不可达时启动宽限的重试间隔。
    #[serde(default = "default_health_check_interval_ms")]
    pub health_check_interval_ms: u64,
    /// 单次健康检查命令的超时（毫秒）。慢启动时每次命令都可能耗尽这个预算，
    /// 所以总窗口是「次数 × 单次超时 + 间隔」，不是只有间隔之和。
    /// 端口不可达的启动宽限不走命令，只有端口可达但 gRPC 卡住时才会等满。
    /// 0 按默认 2000ms 处理。
    #[serde(default = "default_health_check_timeout_ms")]
    pub health_check_timeout_ms: u64,
    /// 启动宽限的最小总时长（毫秒）；默认 5000，0 = 关闭最小窗口。
    ///
    /// StartupGrace（重启 / 应用后的健康检查）下，即使
    /// `health_check_attempts × health_check_interval_ms` 已经用完，
    /// stats API 端口仍不可达时也会每 `health_check_interval_ms` 重试 TCP
    /// 探测，直到这个最小总窗口结束才判定失败，避免慢 VPS 上 Xray 启动
    /// 2–3s 被误判回滚。端口一旦打开就按原命令的 attempts / timeout 检查。
    /// Recovery（看门狗 / 配置未变时的恢复探测）不受这个窗口影响，仍立即
    /// 快速失败。0 表示只按 attempts × interval 失败（旧行为）。
    #[serde(default = "default_health_check_startup_grace_ms")]
    pub health_check_startup_grace_ms: u64,
    /// xray 周期健康检查间隔（毫秒）；默认 5s，0 = 关闭看门狗。
    ///
    /// 与配置变更无关：即使没有新的期望态，进程被外部杀掉后也会在下一个
    /// 周期重新执行 `restart_command` 拉起。测试可调到很短模拟自愈。
    #[serde(default = "default_xray_watchdog_interval_ms")]
    pub xray_watchdog_interval_ms: u64,
    /// 是否允许周期看门狗把 xray 拉起来；默认 true。
    ///
    /// 看门狗在首次成功应用配置前不会生效；显式关闭后即使 xray 被外部
    /// 杀掉/手动 `systemctl stop` 也不会被重启（用于维护窗口）。
    #[serde(default = "default_xray_watchdog_enabled")]
    pub xray_watchdog_enabled: bool,
    /// 节点限速 tc 的出口网卡；空 = 自动探测默认路由所在网卡。
    #[serde(default)]
    pub tc_interface: Option<String>,
    /// tc 原始根队列快照文件；应用限速前记录、清理时恢复。
    #[serde(default = "default_tc_state_path")]
    pub tc_state_path: String,
    /// 流量采样间隔（秒）；生产默认 60，e2e 会调到 1
    #[serde(default = "default_stats_interval_secs")]
    pub stats_interval_secs: u64,
    /// 单次流量统计命令（`xray api statsquery`）的超时（毫秒）；默认 2000，
    /// 0 按默认 2000ms 处理。超时按采样失败处理，不推进基线、不丢 pending；
    /// 命令带 `--server` 时执行前还会做 300ms 短超时 TCP 探测，端口不可达
    /// 立即跳过。
    #[serde(default = "default_stats_query_timeout_ms")]
    pub stats_query_timeout_ms: u64,
    /// 等待主控 `TrafficAck` 的超时（毫秒）；默认 10000，0 按默认处理。
    ///
    /// 超时不推进基线、不丢 pending，而是重发**同一个 `seq`** 的同一份
    /// 报告（主控按 `(server_id, boot_id, seq)` 幂等去重）。主控一次落库
    /// 失败不回 Ack 时，当前连接不会永久停报，心跳照常。
    #[serde(default = "default_traffic_ack_timeout_ms")]
    pub traffic_ack_timeout_ms: u64,
    /// 与主控 WebSocket 的应用层 Ping 间隔（毫秒）；默认 30000，0 按默认处理。
    ///
    /// Ping 用空 payload 的标准 WebSocket 控制帧发送；任何入站帧（Text /
    /// 二进制 / Ping / Pong）都算链路存活。间隔不能太短，避免给主控和日志
    /// 制造无谓流量。
    #[serde(default = "default_ws_ping_interval_ms")]
    pub ws_ping_interval_ms: u64,
    /// WebSocket 读空闲超时（毫秒）：超过这么久没有收到任何帧（包括 Pong）
    /// 就判定连接已死并重连。默认 90000，0 按默认处理；实际生效值不小于
    /// Ping 间隔的 2 倍，避免 Ping 还没发出去就误判。
    #[serde(default = "default_ws_idle_timeout_ms")]
    pub ws_idle_timeout_ms: u64,
    /// WebSocket 建连（TCP + TLS + HTTP upgrade）超时（毫秒）；默认 12000，0 按默认处理。
    ///
    /// 对端吸收连接后不完成握手（半开 / 黑洞链路）时，`connect_async` 会永远等下去；
    /// 这个预算同时用于建连后的 Hello 发送，超时直接返回错误走外层重连退避。
    #[serde(default = "default_ws_connect_timeout_ms")]
    pub ws_connect_timeout_ms: u64,
    /// native TCP 转发全局限额（所有规则合计的活跃连接数）；默认 8192，0 按默认处理。
    ///
    /// 与 unit 的 `LimitNOFILE` 配套：子进程 fd 上限 65535，留出监听 / 隧道 / UDP
    /// 与进程自身的余量后给 native TCP 8192。
    #[serde(default = "default_forward_tcp_max_connections")]
    pub forward_tcp_max_connections: usize,
    /// native TCP 转发单条规则的活跃连接上限；默认 2048，0 按默认处理。
    #[serde(default = "default_forward_tcp_max_connections_per_rule")]
    pub forward_tcp_max_connections_per_rule: usize,
    /// native TCP 转发连接空闲超时（秒）；默认 600，0 按默认处理（不是关闭）。
    ///
    /// 两个方向在这么长时间内都没有转发出任何字节即关闭连接，避免半开连接长期
    /// 占用 fd / 连接名额。
    #[serde(default = "default_forward_tcp_idle_timeout_secs")]
    pub forward_tcp_idle_timeout_secs: u64,
    /// native TCP 转发连接最长存活时间（秒）；默认 0 = 不限制。
    ///
    /// 非 0 时即使连接一直有流量，超过该时长也会被关闭（生命周期硬上限）。
    #[serde(default = "default_forward_tcp_max_lifetime_secs")]
    pub forward_tcp_max_lifetime_secs: u64,
    /// 端口转发的监听地址；默认监听所有网卡。
    /// 只对内网开放转发时改成内网 IP（例如 `192.168.1.10` 或 `10.0.0.5`）。
    #[serde(default = "default_forward_bind")]
    pub forward_bind: String,
    /// realm 引擎的可执行文件。文件不存在时 realm 规则报「realm 未安装」，
    /// native 规则完全不受影响。
    #[serde(default = "default_realm_bin")]
    pub realm_bin: String,
    /// realm 配置里的 `[log].level`。只对带 transport 的端点生成 `[log]`；
    /// 排障时可临时改成 `debug`（单连接握手失败在 debug 级）。
    #[serde(default = "default_realm_log_level")]
    pub realm_log_level: String,
    /// realm 子进程模型：`per_rule`（默认，每条规则一个独立 worker/配置/退避）
    /// 或 `legacy`（显式回退：一份配置一个进程）。缺省/空值按 `per_rule`；
    /// 非法值告警后同样回落 `per_rule`。
    #[serde(default)]
    pub realm_process_mode: crate::realm::RealmProcessMode,
    /// `per_rule` 模式允许的最大 worker 数；默认 32，0 按 1 处理。
    #[serde(default = "default_realm_max_workers")]
    pub realm_max_workers: usize,
    /// nftables 引擎的 `nft` 可执行文件；默认从 PATH 取。
    #[serde(default = "default_nft_bin")]
    pub nft_bin: String,
    /// nftables 旧连接的 `conntrack` 可执行文件；默认从 PATH 取，缺失只告警。
    #[serde(default = "default_conntrack_bin")]
    pub conntrack_bin: String,
    /// Agent 的持久状态目录（realm.toml、本地规则与已应用指纹缓存）；不存在会自动创建。
    #[serde(default = "default_state_dir")]
    pub state_dir: String,
    /// 网络质量探测目标（TCP）。默认公共 DNS 的 443，握手即可测 RTT。
    #[serde(default = "default_probe_target")]
    pub probe_target: String,
    /// 单次 TCP 握手超时（毫秒）；超时按「没有数据」处理，不写 0。
    #[serde(default = "default_probe_timeout_ms")]
    pub probe_timeout_ms: u64,
    /// 探测间隔（秒）；结果缓存在内存里，心跳只读缓存。
    #[serde(default = "default_probe_interval_secs")]
    pub probe_interval_secs: u64,
    /// 自升级的标记/回滚 helper 目录；必须可写，升级失败时靠它判断是否回滚
    #[serde(default = "default_upgrade_state_dir")]
    pub upgrade_state_dir: String,
    /// 升级后重启自身；容器/测试可改成 `true`
    #[serde(default = "default_upgrade_restart_command")]
    pub upgrade_restart_command: String,
    /// 看门狗延迟（秒）；0 = 显式关闭（容器/测试）
    #[serde(default = "default_upgrade_watchdog_secs")]
    pub upgrade_watchdog_secs: u64,
    /// 升级确认前的稳定运行窗口（秒）；0 = 使用默认值。
    ///
    /// 新版本连上主控并收到 Ack 后还要稳定运行这么久才写 `upgrade-ok`
    /// 并停掉看门狗；窗口必须小于看门狗延迟（默认 120s / 60s），否则会被
    /// 自动收窄并告警，避免看门狗提前回滚。
    #[serde(default = "default_upgrade_confirm_stable_secs")]
    pub upgrade_confirm_stable_secs: u64,
    /// systemd-run 程序名；空 = 关闭看门狗
    #[serde(default = "default_upgrade_systemd_run")]
    pub upgrade_systemd_run: String,
    /// 受管的 systemd unit 路径；Agent 自升级后只刷新「已知默认模板」，
    /// 手改过的 unit 保留并提示。
    #[serde(default = "default_unit_path")]
    pub unit_path: String,
}

fn default_mode() -> String {
    "remote".into()
}
fn default_connection() -> String {
    "websocket".into()
}
fn default_xray_mode() -> String {
    "external".into()
}
/// xray systemd unit 的默认名；`xray_unit` 为空时也回落到它。
const DEFAULT_XRAY_UNIT: &str = "xray";
fn default_xray_unit() -> String {
    DEFAULT_XRAY_UNIT.into()
}
/// 解析 `xray_unit`：去首尾空白，空值回落默认 `xray`，保证配置始终有 unit 名。
fn deserialize_xray_unit<'de, D>(deserializer: D) -> std::result::Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    let value = value.trim();
    Ok(if value.is_empty() {
        DEFAULT_XRAY_UNIT
    } else {
        value
    }
    .to_string())
}
fn default_listen_port() -> String {
    "23889".into()
}
fn default_xray_config() -> String {
    "/usr/local/etc/xray/config.json".into()
}
fn default_restart_command() -> String {
    "systemctl restart xray".into()
}
fn default_xray_stop_command() -> String {
    "systemctl stop xray".into()
}
fn default_xray_test_command() -> String {
    "xray run -test -config".into()
}
fn default_xray_log_command() -> String {
    "journalctl -u xray -n 30 --no-pager -o cat".into()
}
fn default_backup_suffix() -> Option<String> {
    Some(".bak".into())
}
fn default_stats_query_command() -> String {
    // 不传 `-pattern`：解析层本来就按 `user>>>` 前缀过滤，全量取回再由 Rust 过滤，
    // 不依赖 CLI 的 pattern 匹配语义（不同版本行为可能有差异，少一个变量）。
    "xray api statsquery --server=127.0.0.1:10085".into()
}
fn default_stats_interval_secs() -> u64 {
    60
}
fn default_stats_query_timeout_ms() -> u64 {
    crate::traffic::DEFAULT_STATS_QUERY_TIMEOUT_MS
}
fn default_traffic_ack_timeout_ms() -> u64 {
    10_000
}
pub const DEFAULT_WS_PING_INTERVAL_MS: u64 = 30_000;
pub const DEFAULT_WS_IDLE_TIMEOUT_MS: u64 = 90_000;
pub const DEFAULT_WS_CONNECT_TIMEOUT_MS: u64 = 12_000;
pub const DEFAULT_FORWARD_TCP_MAX_CONNECTIONS: usize = 8192;
pub const DEFAULT_FORWARD_TCP_MAX_CONNECTIONS_PER_RULE: usize = 2048;
pub const DEFAULT_FORWARD_TCP_IDLE_TIMEOUT_SECS: u64 = 600;
fn default_ws_ping_interval_ms() -> u64 {
    DEFAULT_WS_PING_INTERVAL_MS
}
fn default_ws_idle_timeout_ms() -> u64 {
    DEFAULT_WS_IDLE_TIMEOUT_MS
}
fn default_ws_connect_timeout_ms() -> u64 {
    DEFAULT_WS_CONNECT_TIMEOUT_MS
}
fn default_forward_tcp_max_connections() -> usize {
    DEFAULT_FORWARD_TCP_MAX_CONNECTIONS
}
fn default_forward_tcp_max_connections_per_rule() -> usize {
    DEFAULT_FORWARD_TCP_MAX_CONNECTIONS_PER_RULE
}
fn default_forward_tcp_idle_timeout_secs() -> u64 {
    DEFAULT_FORWARD_TCP_IDLE_TIMEOUT_SECS
}
fn default_forward_tcp_max_lifetime_secs() -> u64 {
    0
}
fn default_restart_timeout_secs() -> u64 {
    60
}
fn default_health_check_attempts() -> u32 {
    5
}
fn default_health_check_interval_ms() -> u64 {
    300
}
fn default_health_check_timeout_ms() -> u64 {
    2000
}
fn default_health_check_startup_grace_ms() -> u64 {
    5_000
}
fn default_xray_watchdog_interval_ms() -> u64 {
    5_000
}
fn default_xray_watchdog_enabled() -> bool {
    true
}
fn default_tc_state_path() -> String {
    "/var/lib/pierwave-agent/tc-originals.json".into()
}
fn default_forward_bind() -> String {
    "0.0.0.0".into()
}
fn default_realm_bin() -> String {
    crate::realm::DEFAULT_BIN.into()
}
fn default_realm_log_level() -> String {
    "warn".into()
}
fn default_realm_max_workers() -> usize {
    crate::realm::DEFAULT_MAX_WORKERS
}
fn default_nft_bin() -> String {
    crate::nftables::DEFAULT_BIN.into()
}
fn default_conntrack_bin() -> String {
    crate::nftables::DEFAULT_CONNTRACK_BIN.into()
}
/// Agent 的状态目录默认值；受管文件白名单在配置为空时回退到这里。
pub(crate) const DEFAULT_STATE_DIR: &str = "/var/lib/pierwave-agent";

fn default_state_dir() -> String {
    DEFAULT_STATE_DIR.into()
}
fn default_probe_target() -> String {
    "1.1.1.1:443".into()
}
fn default_probe_timeout_ms() -> u64 {
    1000
}
fn default_probe_interval_secs() -> u64 {
    60
}
fn default_upgrade_state_dir() -> String {
    "/var/lib/pierwave-agent".into()
}
fn default_upgrade_restart_command() -> String {
    "systemctl restart pierwave-agent".into()
}
fn default_upgrade_watchdog_secs() -> u64 {
    120
}
fn default_upgrade_confirm_stable_secs() -> u64 {
    crate::upgrade::DEFAULT_UPGRADE_CONFIRM_STABLE_SECS
}
fn default_upgrade_systemd_run() -> String {
    "systemd-run".into()
}
fn default_unit_path() -> String {
    "/etc/systemd/system/pierwave-agent.service".into()
}

impl Config {
    /// 生效的 xray systemd unit 名；直接构造出的空值也回落默认 `xray`。
    pub fn xray_unit_name(&self) -> &str {
        let unit = self.xray_unit.trim();
        if unit.is_empty() {
            DEFAULT_XRAY_UNIT
        } else {
            unit
        }
    }

    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("读取配置失败: {}", path.display()))?;
        Ok(toml::from_str(&raw)?)
    }

    /// master_url 可能是 https://panel.example.com/，
    /// 这里统一拼成 wss://panel.example.com/api/agent/ws。
    pub fn ws_url(&self) -> String {
        let base = self.master_url.trim_end_matches('/');
        let base = if let Some(rest) = base.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = base.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            base.to_string()
        };
        format!("{base}/api/agent/ws")
    }

    /// 拒绝「明文 ws:// 连非回环主控」；`PIERWAVE_AGENT_ALLOW_INSECURE=1` 可显式覆盖。
    ///
    /// 回环（127.0.0.1 / ::1 / localhost）是本机/端口转发场景，明文不会出网卡；
    /// 其余主机名或 IP 都按「公网」处理：ws:// 会把 Agent token 与全部业务流量
    /// 以明文发出去，默认直接拒绝启动，必须由运维显式承担风险。
    pub fn check_transport_security(&self, allow_insecure: bool) -> Result<()> {
        let ws_url = self.ws_url();
        let Some(host) = insecure_ws_host(&ws_url) else {
            return Ok(());
        };
        if allow_insecure || is_loopback_host(&host) {
            return Ok(());
        }
        bail!(
            "拒绝以明文 ws:// 连接非回环主控 {host}：Agent Token 与全部流量都可能被中间人窃取。\
             如确需在受信任网络中使用，请显式设置 {ALLOW_INSECURE_ENV}=1。\
             / Refusing to connect to non-loopback master {host} over plaintext ws://: \
             the agent token and all traffic can be intercepted. \
             Set {ALLOW_INSECURE_ENV}=1 to override."
        )
    }
}

/// 覆盖明文 ws:// 限制的环境变量；只认显式的 `1`。
pub const ALLOW_INSECURE_ENV: &str = "PIERWAVE_AGENT_ALLOW_INSECURE";

pub fn allow_insecure_from_env() -> bool {
    insecure_override(std::env::var(ALLOW_INSECURE_ENV).ok().as_deref())
}

fn insecure_override(value: Option<&str>) -> bool {
    value == Some("1")
}

/// `ws://` URL 的主机部分（已转小写）；`wss://` 或其它 scheme 返回 `None`。
fn insecure_ws_host(url: &str) -> Option<String> {
    let rest = url.strip_prefix("ws://")?;
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default()
        .rsplit('@')
        .next()
        .unwrap_or_default();
    if let Some(rest) = authority.strip_prefix('[') {
        // IPv6 字面量：ws://[::1]:8787
        return rest.split(']').next().map(str::to_ascii_lowercase);
    }
    Some(
        authority
            .split(':')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase(),
    )
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(url: &str) -> Config {
        Config {
            mode: "remote".into(),
            master_url: url.into(),
            token: "t".into(),
            connection_mode: "websocket".into(),
            xray_mode: "external".into(),
            xray_unit: default_xray_unit(),
            listen_port: "23889".into(),
            master_public_key: None,
            xray_config_path: default_xray_config(),
            restart_command: default_restart_command(),
            xray_stop_command: default_xray_stop_command(),
            xray_test_command: default_xray_test_command(),
            xray_log_command: default_xray_log_command(),
            backup_suffix: default_backup_suffix(),
            stats_query_command: default_stats_query_command(),
            restart_timeout_secs: default_restart_timeout_secs(),
            health_check_attempts: default_health_check_attempts(),
            health_check_interval_ms: default_health_check_interval_ms(),
            health_check_timeout_ms: default_health_check_timeout_ms(),
            health_check_startup_grace_ms: default_health_check_startup_grace_ms(),
            xray_watchdog_interval_ms: default_xray_watchdog_interval_ms(),
            xray_watchdog_enabled: default_xray_watchdog_enabled(),
            tc_interface: None,
            tc_state_path: default_tc_state_path(),
            stats_interval_secs: default_stats_interval_secs(),
            stats_query_timeout_ms: default_stats_query_timeout_ms(),
            traffic_ack_timeout_ms: default_traffic_ack_timeout_ms(),
            ws_ping_interval_ms: default_ws_ping_interval_ms(),
            ws_idle_timeout_ms: default_ws_idle_timeout_ms(),
            ws_connect_timeout_ms: default_ws_connect_timeout_ms(),
            forward_tcp_max_connections: default_forward_tcp_max_connections(),
            forward_tcp_max_connections_per_rule: default_forward_tcp_max_connections_per_rule(),
            forward_tcp_idle_timeout_secs: default_forward_tcp_idle_timeout_secs(),
            forward_tcp_max_lifetime_secs: default_forward_tcp_max_lifetime_secs(),
            forward_bind: default_forward_bind(),
            realm_bin: default_realm_bin(),
            realm_log_level: default_realm_log_level(),
            realm_process_mode: crate::realm::RealmProcessMode::default(),
            realm_max_workers: default_realm_max_workers(),
            nft_bin: default_nft_bin(),
            conntrack_bin: default_conntrack_bin(),
            state_dir: default_state_dir(),
            probe_target: default_probe_target(),
            probe_timeout_ms: default_probe_timeout_ms(),
            probe_interval_secs: default_probe_interval_secs(),
            upgrade_state_dir: default_upgrade_state_dir(),
            upgrade_restart_command: default_upgrade_restart_command(),
            upgrade_watchdog_secs: default_upgrade_watchdog_secs(),
            upgrade_confirm_stable_secs: default_upgrade_confirm_stable_secs(),
            upgrade_systemd_run: default_upgrade_systemd_run(),
            unit_path: default_unit_path(),
        }
    }

    #[test]
    fn builds_ws_url() {
        assert_eq!(
            cfg("https://panel.example.com/").ws_url(),
            "wss://panel.example.com/api/agent/ws"
        );
        assert_eq!(
            cfg("http://127.0.0.1:8787").ws_url(),
            "ws://127.0.0.1:8787/api/agent/ws"
        );
    }

    #[test]
    fn xray_test_and_backup_defaults() {
        let parsed: Config =
            toml::from_str("master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n").unwrap();
        assert_eq!(parsed.xray_test_command, "xray run -test -config");
        assert_eq!(parsed.backup_suffix.as_deref(), Some(".bak"));
    }

    #[test]
    fn xray_unit_defaults_custom_and_empty_falls_back() {
        let parsed: Config =
            toml::from_str("master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n").unwrap();
        assert_eq!(parsed.xray_unit, "xray");
        assert_eq!(parsed.xray_unit_name(), "xray");
        // 默认行为不变：默认命令仍然操作默认的 `xray` unit。
        assert_eq!(parsed.restart_command, "systemctl restart xray");
        assert_eq!(parsed.xray_stop_command, "systemctl stop xray");

        let custom: Config = toml::from_str(
            "master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n\
             xray_unit = \"xray@node\"\n",
        )
        .unwrap();
        assert_eq!(custom.xray_unit, "xray@node");
        assert_eq!(custom.xray_unit_name(), "xray@node");

        let empty: Config = toml::from_str(
            "master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n\
             xray_unit = \"\"\n",
        )
        .unwrap();
        assert_eq!(empty.xray_unit, "xray", "空值必须回落默认 xray");
        assert_eq!(empty.xray_unit_name(), "xray");

        let blank: Config = toml::from_str(
            "master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n\
             xray_unit = \"  \\t \"\n",
        )
        .unwrap();
        assert_eq!(blank.xray_unit, "xray", "纯空白也按空值回落");

        let mut direct = cfg("http://127.0.0.1:8787");
        direct.xray_unit = "  ".into();
        assert_eq!(
            direct.xray_unit_name(),
            "xray",
            "直接构造出的空值在读取点也要回落默认"
        );
    }

    #[test]
    fn xray_stop_command_defaults_and_can_be_overridden() {
        let parsed: Config =
            toml::from_str("master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n").unwrap();
        assert_eq!(parsed.xray_stop_command, "systemctl stop xray");
        let parsed: Config = toml::from_str(
            "master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n\
             xray_stop_command = \"/usr/bin/systemctl stop xray@node\"\n",
        )
        .unwrap();
        assert_eq!(
            parsed.xray_stop_command,
            "/usr/bin/systemctl stop xray@node"
        );
    }

    #[test]
    fn xray_test_and_backup_can_be_overridden() {
        let parsed: Config = toml::from_str(
            "master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n\
             xray_test_command = \"/usr/local/bin/xray run -test -config\"\n\
             backup_suffix = \".old\"\n",
        )
        .unwrap();
        assert_eq!(
            parsed.xray_test_command,
            "/usr/local/bin/xray run -test -config"
        );
        assert_eq!(parsed.backup_suffix.as_deref(), Some(".old"));
    }

    #[test]
    fn conntrack_bin_defaults_and_can_be_overridden() {
        let parsed: Config =
            toml::from_str("master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n").unwrap();
        assert_eq!(parsed.conntrack_bin, "conntrack");

        let parsed: Config = toml::from_str(
            "master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n\
             conntrack_bin = \"/opt/conntrack/sbin/conntrack\"\n",
        )
        .unwrap();
        assert_eq!(parsed.conntrack_bin, "/opt/conntrack/sbin/conntrack");
    }

    #[test]
    fn xray_log_command_defaults_and_can_be_overridden() {
        let parsed: Config =
            toml::from_str("master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n").unwrap();
        assert_eq!(
            parsed.xray_log_command,
            "journalctl -u xray -n 30 --no-pager -o cat"
        );

        let parsed: Config = toml::from_str(
            "master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n\
             xray_log_command = \"journalctl -u xray@node -n 10 --no-pager -o cat\"\n",
        )
        .unwrap();
        assert_eq!(
            parsed.xray_log_command,
            "journalctl -u xray@node -n 10 --no-pager -o cat"
        );

        let parsed: Config = toml::from_str(
            "master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n\
             xray_log_command = \"\"\n",
        )
        .unwrap();
        assert!(
            parsed.xray_log_command.is_empty(),
            "留空 = 显式关闭日志采集"
        );
    }

    #[test]
    fn stats_settings_have_sane_defaults() {
        let parsed: Config =
            toml::from_str("master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n").unwrap();
        assert_eq!(
            parsed.stats_query_command,
            "xray api statsquery --server=127.0.0.1:10085"
        );
        assert!(
            !parsed.stats_query_command.contains("-pattern"),
            "不要依赖 statsquery 的 pattern 语义，过滤交给 Rust 侧"
        );
        assert_eq!(parsed.stats_interval_secs, 60);
        assert_eq!(parsed.stats_query_timeout_ms, 2_000);
        assert_eq!(parsed.traffic_ack_timeout_ms, 10_000);
    }

    #[test]
    fn websocket_keepalive_defaults_are_reasonable_and_configurable() {
        let parsed: Config =
            toml::from_str("master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n").unwrap();
        assert_eq!(parsed.ws_ping_interval_ms, 30_000);
        assert_eq!(parsed.ws_idle_timeout_ms, 90_000);
        assert_eq!(parsed.ws_connect_timeout_ms, 12_000);

        let parsed: Config = toml::from_str(
            "master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n\
             ws_ping_interval_ms = 0\nws_idle_timeout_ms = 0\n",
        )
        .unwrap();
        // 0 按默认处理发生在使用点（与 stats_query_timeout_ms 等字段一致）。
        let (ping, idle) = crate::ws_keepalive_intervals(&parsed);
        assert_eq!(ping, std::time::Duration::from_secs(30));
        assert_eq!(idle, std::time::Duration::from_secs(90));

        let parsed: Config = toml::from_str(
            "master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n\
             ws_ping_interval_ms = 20\nws_idle_timeout_ms = 100\n",
        )
        .unwrap();
        assert_eq!(parsed.ws_ping_interval_ms, 20);
        assert_eq!(parsed.ws_idle_timeout_ms, 100);
    }

    #[test]
    fn websocket_connect_timeout_defaults_and_can_be_overridden() {
        let parsed: Config =
            toml::from_str("master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n").unwrap();
        assert_eq!(
            crate::ws_connect_timeout(&parsed),
            std::time::Duration::from_millis(12_000)
        );
        let parsed: Config = toml::from_str(
            "master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n\
             ws_connect_timeout_ms = 0\n",
        )
        .unwrap();
        assert_eq!(
            crate::ws_connect_timeout(&parsed),
            std::time::Duration::from_millis(12_000),
            "0 必须按默认 12s 处理"
        );
        let parsed: Config = toml::from_str(
            "master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n\
             ws_connect_timeout_ms = 250\n",
        )
        .unwrap();
        assert_eq!(
            crate::ws_connect_timeout(&parsed),
            std::time::Duration::from_millis(250)
        );
    }

    #[test]
    fn forward_tcp_limit_defaults_and_can_be_overridden() {
        let parsed: Config =
            toml::from_str("master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n").unwrap();
        assert_eq!(parsed.forward_tcp_max_connections, 8192);
        assert_eq!(parsed.forward_tcp_max_connections_per_rule, 2048);
        assert_eq!(parsed.forward_tcp_idle_timeout_secs, 600);
        assert_eq!(parsed.forward_tcp_max_lifetime_secs, 0);
        assert_eq!(
            crate::tcp_forward_limits(&parsed).max_connections,
            8192,
            "0 / 旧配置必须回落到默认限额"
        );
        let parsed: Config = toml::from_str(
            "master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n\
             forward_tcp_max_connections = 3\n\
             forward_tcp_max_connections_per_rule = 2\n\
             forward_tcp_idle_timeout_secs = 7\n\
             forward_tcp_max_lifetime_secs = 9\n",
        )
        .unwrap();
        let limits = crate::tcp_forward_limits(&parsed);
        assert_eq!(limits.max_connections, 3);
        assert_eq!(limits.max_connections_per_rule, 2);
        assert_eq!(limits.idle_timeout, std::time::Duration::from_secs(7));
        assert_eq!(limits.max_lifetime, Some(std::time::Duration::from_secs(9)));
        let zero: Config = toml::from_str(
            "master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n\
             forward_tcp_max_connections = 0\n\
             forward_tcp_max_connections_per_rule = 0\n\
             forward_tcp_idle_timeout_secs = 0\n",
        )
        .unwrap();
        let limits = crate::tcp_forward_limits(&zero);
        assert_eq!(limits.max_connections, 8192);
        assert_eq!(limits.max_connections_per_rule, 2048);
        assert_eq!(limits.idle_timeout, std::time::Duration::from_secs(600));
    }

    /// 重启/健康检查必须有有限预算：默认单次 2s × 5 次，而不是旧的总共 1.2s；
    /// 所有值都可配，慢启动的机器可以继续放大。
    #[test]
    fn restart_and_health_timeouts_have_sane_defaults() {
        let parsed: Config =
            toml::from_str("master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n").unwrap();
        assert_eq!(parsed.restart_timeout_secs, 60);
        assert_eq!(parsed.health_check_attempts, 5);
        assert_eq!(parsed.health_check_interval_ms, 300);
        assert_eq!(parsed.health_check_timeout_ms, 2000);
        assert_eq!(parsed.health_check_startup_grace_ms, 5000);
        assert_eq!(parsed.xray_watchdog_interval_ms, 5_000);
        assert!(parsed.xray_watchdog_enabled);
    }

    #[test]
    fn restart_and_health_timeouts_can_be_overridden() {
        let parsed: Config = toml::from_str(
            "master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n\
             restart_timeout_secs = 20\n\
             health_check_attempts = 8\n\
             health_check_interval_ms = 500\n\
             health_check_timeout_ms = 3000\n\
             health_check_startup_grace_ms = 7000\n\
             xray_watchdog_interval_ms = 250\n\
             xray_watchdog_enabled = false\n\
             stats_query_timeout_ms = 1200\n",
        )
        .unwrap();
        assert_eq!(parsed.restart_timeout_secs, 20);
        assert_eq!(parsed.health_check_attempts, 8);
        assert_eq!(parsed.health_check_interval_ms, 500);
        assert_eq!(parsed.health_check_timeout_ms, 3000);
        assert_eq!(parsed.health_check_startup_grace_ms, 7000);
        assert_eq!(parsed.xray_watchdog_interval_ms, 250);
        assert!(!parsed.xray_watchdog_enabled);
        assert_eq!(parsed.stats_query_timeout_ms, 1200);
    }

    #[test]
    fn upgrade_settings_have_sane_defaults() {
        let parsed: Config =
            toml::from_str("master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n").unwrap();
        assert_eq!(parsed.upgrade_state_dir, "/var/lib/pierwave-agent");
        assert_eq!(
            parsed.upgrade_restart_command,
            "systemctl restart pierwave-agent"
        );
        assert_eq!(parsed.upgrade_watchdog_secs, 120);
        assert_eq!(parsed.upgrade_confirm_stable_secs, 60);
        assert_eq!(parsed.upgrade_systemd_run, "systemd-run");
    }

    #[test]
    fn upgrade_settings_can_be_overridden() {
        let parsed: Config = toml::from_str(
            "master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n\
             upgrade_state_dir = \"/tmp/pierwave-state\"\n\
             upgrade_restart_command = \"true\"\n\
             upgrade_watchdog_secs = 0\n\
             upgrade_confirm_stable_secs = 45\n\
             upgrade_systemd_run = \"\"\n",
        )
        .unwrap();
        assert_eq!(parsed.upgrade_state_dir, "/tmp/pierwave-state");
        assert_eq!(parsed.upgrade_restart_command, "true");
        assert_eq!(parsed.upgrade_watchdog_secs, 0);
        assert_eq!(parsed.upgrade_confirm_stable_secs, 45);
        assert!(parsed.upgrade_systemd_run.is_empty());
    }

    #[test]
    fn stats_settings_can_be_overridden() {
        let parsed: Config = toml::from_str(
            "master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n\
             stats_query_command = \"/tmp/fake-stats.sh\"\n\
             stats_interval_secs = 5\n\
             traffic_ack_timeout_ms = 2500\n",
        )
        .unwrap();
        assert_eq!(parsed.stats_query_command, "/tmp/fake-stats.sh");
        assert_eq!(parsed.stats_interval_secs, 5);
        assert_eq!(parsed.traffic_ack_timeout_ms, 2500);
    }

    #[test]
    fn tc_interface_defaults_to_auto_detect_and_can_be_overridden() {
        let parsed: Config =
            toml::from_str("master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n").unwrap();
        assert!(
            parsed.tc_interface.is_none(),
            "默认必须自动探测默认路由网卡"
        );
        assert_eq!(
            parsed.tc_state_path,
            "/var/lib/pierwave-agent/tc-originals.json"
        );

        let parsed: Config = toml::from_str(
            "master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n\
             tc_interface = \"eth1\"\n\
             tc_state_path = \"/tmp/tc-originals.json\"\n",
        )
        .unwrap();
        assert_eq!(parsed.tc_interface.as_deref(), Some("eth1"));
        assert_eq!(parsed.tc_state_path, "/tmp/tc-originals.json");
    }

    #[test]
    fn forward_bind_defaults_to_all_interfaces_and_can_be_overridden() {
        let parsed: Config =
            toml::from_str("master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n").unwrap();
        assert_eq!(
            parsed.forward_bind, "0.0.0.0",
            "默认监听所有网卡，行为与旧版本一致"
        );

        let parsed: Config = toml::from_str(
            "master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n\
             forward_bind = \"10.0.0.5\"\n",
        )
        .unwrap();
        assert_eq!(parsed.forward_bind, "10.0.0.5", "允许只监听内网地址");
    }

    #[test]
    fn realm_settings_have_sane_defaults() {
        let parsed: Config =
            toml::from_str("master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n").unwrap();
        assert_eq!(
            parsed.realm_bin, "/usr/lib/pierwave/bin/realm",
            "默认安装路径由打包脚本决定"
        );
        assert_eq!(parsed.state_dir, "/var/lib/pierwave-agent");
        assert_eq!(parsed.realm_log_level, "warn", "默认 warn，不开 debug");
    }

    #[test]
    fn realm_settings_can_be_overridden() {
        let parsed: Config = toml::from_str(
            "master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n\
             realm_bin = \"/opt/realm/bin/realm\"\n\
             realm_log_level = \"debug\"\n\
             state_dir = \"/tmp/pierwave-state\"\n",
        )
        .unwrap();
        assert_eq!(parsed.realm_bin, "/opt/realm/bin/realm");
        assert_eq!(parsed.realm_log_level, "debug");
        assert_eq!(parsed.state_dir, "/tmp/pierwave-state");
    }

    #[test]
    fn realm_process_mode_defaults_to_per_rule_and_accepts_legacy_fallback() {
        use crate::realm::RealmProcessMode;

        assert_eq!(RealmProcessMode::default(), RealmProcessMode::PerRule);

        // 缺字段：默认 per_rule，worker 上限仍是 32。
        let parsed: Config =
            toml::from_str("master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n").unwrap();
        assert_eq!(parsed.realm_process_mode, RealmProcessMode::PerRule);
        assert_eq!(parsed.realm_max_workers, 32);

        // 空值（含只有空白）等同于未配置，也是 per_rule。
        for empty in ["", "   "] {
            let parsed: Config = toml::from_str(&format!(
                "master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n\
                 realm_process_mode = \"{empty}\"\n"
            ))
            .unwrap();
            assert_eq!(parsed.realm_process_mode, RealmProcessMode::PerRule);
        }

        let per_rule: Config = toml::from_str(
            "master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n\
             realm_process_mode = \"per_rule\"\n\
             realm_max_workers = 4\n",
        )
        .unwrap();
        assert_eq!(per_rule.realm_process_mode, RealmProcessMode::PerRule);
        assert_eq!(per_rule.realm_max_workers, 4);

        // 显式 legacy 作为回退始终保留。
        let legacy: Config = toml::from_str(
            "master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n\
             realm_process_mode = \"legacy\"\n",
        )
        .unwrap();
        assert_eq!(legacy.realm_process_mode, RealmProcessMode::Legacy);
        assert_eq!(legacy.realm_max_workers, 32);

        // 拼写错误告警后回落默认 per_rule（告警本身在下面的测试断言）。
        let invalid: Config = toml::from_str(
            "master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n\
             realm_process_mode = \"per-rule\"\n",
        )
        .unwrap();
        assert_eq!(invalid.realm_process_mode, RealmProcessMode::PerRule);
    }

    #[test]
    fn invalid_realm_process_mode_warns_and_falls_back_to_per_rule() {
        use crate::realm::RealmProcessMode;
        use std::io;
        use std::sync::{Arc, Mutex};

        struct SharedWriter(Arc<Mutex<Vec<u8>>>);
        impl io::Write for SharedWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> io::Result<()> {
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
        let parsed: Config = {
            let _guard = tracing::subscriber::set_default(subscriber);
            toml::from_str(
                "master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n\
                 realm_process_mode = \"per-rule\"\n",
            )
            .unwrap()
        };
        let logs = String::from_utf8_lossy(&buffer.lock().unwrap()).into_owned();

        assert_eq!(parsed.realm_process_mode, RealmProcessMode::PerRule);
        assert!(
            logs.contains("非法的 realm_process_mode"),
            "非法值必须 warn：{logs}"
        );
        assert!(logs.contains("per_rule"), "告警要写明回落 per_rule：{logs}");
    }

    /// 三种回环写法与 wss 都允许；公网明文 ws:// 默认拒绝。
    #[test]
    fn plaintext_ws_is_only_allowed_for_loopback_by_default() {
        for url in [
            "http://127.0.0.1:8787",
            "http://localhost:8787",
            "http://[::1]:8787",
        ] {
            assert!(
                cfg(url).check_transport_security(false).is_ok(),
                "回环地址应通过：{url}"
            );
        }
        assert!(cfg("https://panel.example.com")
            .check_transport_security(false)
            .is_ok());
        assert!(cfg("wss://panel.example.com")
            .check_transport_security(false)
            .is_ok());

        for url in ["http://panel.example.com", "http://192.0.2.10:8787"] {
            let error = cfg(url)
                .check_transport_security(false)
                .expect_err("公网明文 ws:// 必须拒绝启动");
            let message = format!("{error:#}");
            assert!(message.contains("明文"), "{message}");
            assert!(message.contains("plaintext"), "错误要中英双语：{message}");
            assert!(
                message.contains(ALLOW_INSECURE_ENV),
                "错误要告诉运维开关名：{message}"
            );
        }
    }

    #[test]
    fn insecure_override_allows_public_plaintext_ws() {
        assert!(cfg("http://panel.example.com")
            .check_transport_security(true)
            .is_ok());
    }

    #[test]
    fn only_explicit_one_enables_the_insecure_override() {
        assert!(insecure_override(Some("1")));
        for value in [None, Some(""), Some("0"), Some("true"), Some("yes")] {
            assert!(!insecure_override(value), "只有 1 才算显式打开：{value:?}");
        }
    }

    #[test]
    fn probe_settings_have_sane_defaults() {
        let parsed: Config =
            toml::from_str("master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n").unwrap();
        assert_eq!(parsed.probe_target, "1.1.1.1:443");
        assert_eq!(parsed.probe_timeout_ms, 1000);
        assert_eq!(parsed.probe_interval_secs, 60);
    }

    #[test]
    fn probe_settings_can_be_overridden() {
        let parsed: Config = toml::from_str(
            "master_url = \"http://127.0.0.1:8787\"\ntoken = \"t\"\n\
             probe_target = \"8.8.8.8:53\"\n\
             probe_timeout_ms = 250\n\
             probe_interval_secs = 15\n",
        )
        .unwrap();
        assert_eq!(parsed.probe_target, "8.8.8.8:53");
        assert_eq!(parsed.probe_timeout_ms, 250);
        assert_eq!(parsed.probe_interval_secs, 15);
    }
}
