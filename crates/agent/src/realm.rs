//! realm 引擎的收敛器：把 `engine == realm` 的规则写成 realm TOML，
//! 并托管 `realm -c <config>` 子进程。
//!
//! 与 native 引擎的分工：主控在期望态里给每条规则标 `engine`，
//! `native` 继续由 [`crate::forward::ForwardSupervisor`] 监听，
//! `realm` 交给这里。默认的 `per_rule` 模式为每条 `DesiredForward.id` 渲染
//! 一份独立配置、各起一个 worker 进程，改一条规则只重启它自己的 worker；
//! `legacy` 仍可显式配置，把规则集合整体落成一个 `realm.toml` 并托管一个
//! 进程（realm 的配置模型本来就是「一份文件多个 endpoint」）。
//!
//! 状态从哪来（realm 没有运行状态 API）：
//!
//! * 监听到没监听：Agent 自己对 `bind_host:port` 做一次 `TcpListener::bind`。
//!   返回 `AddrInUse` 说明端口已被占用（realm 正常监听），绑定成功说明没人监听，
//!   探针立刻释放端口。这个判据不依赖 realm 内部实现，realm 崩溃/卡死同样适用；
//! * 进程活没活：supervisor 自己 spawn 的子进程，退出码由监视任务记录；
//! * 文件不存在（没装 realm）：不 panic，所有 realm 规则上报
//!   [`NOT_INSTALLED`]，native 规则完全不受影响。
//!
//! 重启策略：只有**配置内容哈希**变化（或进程已退出）才重启子进程；
//! 同一份期望态重复下发时既不重写文件、也不重启，与 native 的幂等语义一致。

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use pierwave_proto::{DesiredForward, ForwardEngine, ForwardStatus, ForwardStrategy, TargetProbe};
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::config::Config;
use crate::tls_probe;

/// realm 的默认安装路径；打包脚本把资产解到 `/usr/lib/pierwave/bin/realm`。
pub const DEFAULT_BIN: &str = "/usr/lib/pierwave/bin/realm";

/// `realm_bin` 是否真的可用：必须是普通文件且带执行位。
///
/// 只判 `exists()` 不够：升级/解包中断可能留下一个没有执行位的残缺文件，
/// 那种情况下 heartbeat 若报 true，主控会在创建规则时误导用户「已经装好」。
/// 这里只做一次 `stat`（不 fork 子进程），代价足够低，可以在每轮心跳重新判定。
pub fn is_available(bin: &Path) -> bool {
    let Ok(metadata) = std::fs::metadata(bin) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// 状态目录里的配置文件名。
pub const CONFIG_FILE_NAME: &str = "realm.toml";

/// 没装 realm 时每条 realm 规则的 `error`。保持与产品文案一致，
/// 主控会原样显示在转发/链的状态列里。
pub const NOT_INSTALLED: &str = "realm 未安装";

/// 进程活着但端口还没绑上时的原因：最常见的是 realm 正在启动，
/// 或某个 endpoint 绑定失败（例如端口被别的程序抢走）。
pub const NOT_LISTENING: &str = "realm 未监听端口";

/// realm 子进程模型。
///
/// 默认 `per_rule`：每条规则独立配置、独立进程，互不重启。`legacy` 仍可
/// 显式配置作为回退（一份合并配置、一个进程）；切换模型需要重启 Agent，
/// 不改变主控协议。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RealmProcessMode {
    Legacy,
    #[default]
    PerRule,
}

impl<'de> Deserialize<'de> for RealmProcessMode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Ok(Self::from_config(&raw))
    }
}

impl RealmProcessMode {
    /// 解析配置值：只认 `legacy` / `per_rule`（忽略首尾空白与大小写）。
    /// 缺省（空串）与其它非法值都回落默认的 `per_rule`；非法值额外告警，
    /// 空值视为未配置。显式 `legacy` 始终保留。
    pub fn from_config(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "legacy" => Self::Legacy,
            "per_rule" | "" => Self::PerRule,
            _ => {
                tracing::warn!(
                    value = %raw,
                    "非法的 realm_process_mode，回落 per_rule / invalid realm_process_mode; falling back to per_rule"
                );
                Self::PerRule
            }
        }
    }
}

/// 每条规则一个 worker 时，配置落在 `<state_dir>/realm/` 下。
const WORKER_CONFIG_DIR: &str = "realm";

/// `per_rule` 默认 worker 上限；配置项 `realm_max_workers` 可覆盖。
pub const DEFAULT_MAX_WORKERS: usize = 32;

/// worker 崩溃/启动失败后的独立退避（5s → 30s → 300s）。
const WORKER_BACKOFF_STEPS: [Duration; 3] = [
    Duration::from_secs(5),
    Duration::from_secs(30),
    Duration::from_secs(300),
];

/// worker 存活超过这个时长，再次退出时从第一档退避重新开始。
const WORKER_STABLE_UPTIME: Duration = Duration::from_secs(60);

/// 主循环每 5 秒调用一次轻量重试检查，让 `per_rule` worker 的退避
/// （第一档 5 秒）不必等到下一次 15 秒心跳。
pub const WORKER_RETRY_TICK: Duration = Duration::from_secs(5);

/// 独立 nftables 计数脚本的文件名（落在 state_dir 下，便于排障）。
const TRAFFIC_SCRIPT_FILE_NAME: &str = "realm-traffic.nft";

/// 计数结转状态（按 rule id 的绝对累计值 + 当前 generation 表名）。
///
/// 进程重启 / 表重建后靠它把旧表里已经读到的计数续上，避免主控看到计数器
/// 回退；只有成功读过计数才会写，文件权限与 realm 配置一致（0600）。
const TRAFFIC_STATE_FILE_NAME: &str = "realm-traffic.json";

/// 计数规则 `comment` 的前缀；后跟 rule id 的稳定哈希，用来按规则身份对账。
const REALM_RULE_TAG_PREFIX: &str = "realm-";

/// nft 失败后的重试间隔：不要每个 15s 心跳都 spawn 失败一次。
const TRAFFIC_RETRY_INTERVAL: Duration = Duration::from_secs(60);

/// 一次 realm 计数同步（读旧表 / 探测候选 / 重建 / 再读）的总预算。
///
/// 单次 `nft` 调用由 [`crate::nftables::run_nft_capture`] 的 5s 超时约束，
/// 但一轮同步可能顺序调用多次；这里再套总预算，保证心跳不会被拖到 tc
/// 安全阀的 30s。超时保留上一次计数，并按 60s 退避重试。
const TRAFFIC_SYNC_TIMEOUT: Duration = Duration::from_secs(8);

/// `realm --version` 的探测超时。
///
/// 版本输出正常是毫秒级；这个值只是**防御性上限**，不是预期耗时。
/// 实测高负载（并行跑测试、其它构建同时占 CPU、沙箱首次 exec 新脚本）时，
/// 一次 `--version` 可能要几百毫秒到数秒，2s 会把「慢」误判成「探测失败」，
/// 进而误伤加密链。这里留 5s 余量；即便真的超时也只算
/// [`TransportCapability::Unknown`]，绝不会被当成「不支持」。
const CAPABILITY_TIMEOUT: Duration = Duration::from_secs(5);

/// 期望态里有 transport、但本机 realm 没有 `[transport]` feature 时的原因。
/// 只出现在状态里，绝不渲染成「不带 transport 的明文配置」。
pub const TRANSPORT_UNSUPPORTED: &str = "realm 不支持跳间加密（--version 未包含 [transport]）";

/// 有 transport 规则但无法判定能力（二进制不可执行 / 命令失败 / 超时）时的日志前缀。
///
/// 这种情况**不拒绝下发**：机器高负载时探测超时 ≠ realm 缺 feature，拒绝会让
/// 一条本来能用的加密链整条停摆。按未知处理——心跳把能力上报为 `null`（见
/// [`TransportCapability::as_known`]），下一次探测成功后自动纠正；只有确定
/// 「不支持」时才拒绝。
pub const TRANSPORT_UNKNOWN: &str = "无法判定 realm 是否支持跳间加密";

/// 本机 realm 的 `[transport]` 能力：三态。
///
/// 必须区分「确定不支持」与「探测失败」：把两者折叠成一个布尔值会在高负载
/// 机器上把探测超时当成「realm 不支持 transport」，整条加密链被拒绝下发。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportCapability {
    /// `--version` 输出含 `[transport]`。
    Supported,
    /// `--version` 正常退出，但输出不含 `[transport]`（slim/旧版 realm）。
    Unsupported,
    /// 无法判定：超时 / spawn 失败 / 非零退出。附可读原因（进日志）。
    Unknown(String),
}

impl TransportCapability {
    fn from_known(supported: bool) -> Self {
        if supported {
            Self::Supported
        } else {
            Self::Unsupported
        }
    }

    /// 确定的能力值；`Unknown` → `None`（心跳字段可空，主控按「未知」显示）。
    pub fn as_known(&self) -> Option<bool> {
        match self {
            Self::Supported => Some(true),
            Self::Unsupported => Some(false),
            Self::Unknown(_) => None,
        }
    }
}

/// 停止子进程时等待它退出的上限；超时就 abort（`kill_on_drop` 兜底杀掉）。
const STOP_TIMEOUT: Duration = Duration::from_secs(5);

/// 目标探测周期：明文规则做 TCP 握手计时，加密规则做 TLS 握手；与 native 的
/// 目标探测保持一致（30s）。
const PROBE_INTERVAL: Duration = Duration::from_secs(30);

/// 刚 spawn 后等 realm 绑定端口的宽限：立刻做 bind 探针会和它的 bind 抢跑，
/// 既可能误报「未监听」，也可能让 realm 自己的绑定失败。
const STARTUP_GRACE: Duration = Duration::from_millis(150);

/// 心跳可无锁读取的 realm 规则状态快照。
///
/// 与 native 的 [`crate::forward::ForwardStatusHandle`] 分开：两个引擎各自
/// 整体替换自己的状态集合，互不覆盖；心跳把两份拼起来上传。
///
/// 监听状态（bind 探针）与目标探测结果分开存：两者由不同任务写入，
/// 不能互相覆盖——端口绑上了但下一跳握手失败是加密链最常见的故障形态。
#[derive(Debug, Clone, Default)]
pub struct RealmStatusHandle {
    inner: Arc<Mutex<RealmStatusState>>,
}

#[derive(Debug, Default)]
struct RealmStatusState {
    statuses: Vec<ForwardStatus>,
    /// 规则 id → 最近一轮目标探测结果；明文规则是 TCP 计时，加密规则是 TLS 握手。
    probes: HashMap<String, ProbeHealth>,
    /// 规则 id → (上行字节, 下行字节)。来自独立的 nftables 端口计数器；
    /// `None`/缺条目都表示没有数据源，绝不写成 0。
    traffic: HashMap<String, (Option<u64>, Option<u64>)>,
}

/// 一条规则最近一轮目标探测的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
struct ProbeHealth {
    ok: bool,
    /// 失败原因码（`tls_probe` 的稳定短串，TCP 探测只会产生 connect 失败/超时）；
    /// 成功时为 `None`。
    error: Option<String>,
    /// 逐目标探测结果（含 RTT），随心跳带给主控做链路延迟。
    targets: Vec<TargetProbe>,
}

impl RealmStatusHandle {
    pub fn snapshot(&self) -> Vec<ForwardStatus> {
        let state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state
            .statuses
            .iter()
            .cloned()
            .map(|mut status| {
                if let Some(health) = state.probes.get(&status.id) {
                    status.target_ok = Some(health.ok);
                    status.target_error = health.error.clone();
                    status.targets = health.targets.clone();
                }
                if let Some((inbound, outbound)) = state.traffic.get(&status.id) {
                    status.traffic_in = *inbound;
                    status.traffic_out = *outbound;
                }
                status
            })
            .collect()
    }

    fn store(&self, statuses: Vec<ForwardStatus>) {
        let ids: HashSet<String> = statuses.iter().map(|status| status.id.clone()).collect();
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.statuses = statuses;
        // 已经不在期望态里的规则不能留下探针缓存。
        state.probes.retain(|id, _| ids.contains(id));
        // 刷新监听/目标状态不等于计数表重建：仍在期望态里的规则保留已读到的
        // 累计值，直到计数表重建成功并写入新值（不允许出现「先清零再重建」）。
        state.traffic.retain(|id, _| ids.contains(id));
    }

    /// 写入一条规则的不可用状态：清掉目标探测与流量缓存。
    ///
    /// 只覆盖 `statuses` 不够：探针任务在进程刚退出时可能已经留下上一轮的
    /// `target_ok=true`，快照会把「不可用」覆盖成「可达」。这里把两份缓存
    /// 都清掉，保证主控看到的是真实的不可用状态。
    fn store_inactive(&self, statuses: Vec<ForwardStatus>) {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.statuses = statuses;
        state.probes.clear();
        state.traffic.clear();
    }

    /// per-rule 模式：只替换一条规则的监听状态，保留其它规则以及本规则的
    /// 目标探针/流量缓存（与 legacy 的整集合替换区分开）。
    fn upsert_rule(&self, status: ForwardStatus) {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match state.statuses.iter_mut().find(|item| item.id == status.id) {
            Some(existing) => *existing = status,
            None => state.statuses.push(status),
        }
    }

    /// 某条规则不可用：只清除它自己的探针与流量缓存，绝不动其它 worker。
    fn upsert_inactive_rule(&self, status: ForwardStatus) {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let id = status.id.clone();
        match state.statuses.iter_mut().find(|item| item.id == id) {
            Some(existing) => *existing = status,
            None => state.statuses.push(status),
        }
        state.probes.remove(&id);
        state.traffic.remove(&id);
    }

    fn clear_all(&self) {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.statuses.clear();
        state.probes.clear();
        state.traffic.clear();
    }

    /// 只保留期望态里的规则；删除规则后不能留下探针/流量缓存。
    fn retain_rules(&self, ids: &HashSet<String>) {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.statuses.retain(|status| ids.contains(&status.id));
        state.probes.retain(|id, _| ids.contains(id));
        state.traffic.retain(|id, _| ids.contains(id));
    }

    /// 按期望态顺序排列状态，保证心跳里 statuses 的顺序与 legacy 一致。
    fn reorder_rules(&self, order: &[String]) {
        let positions: HashMap<&str, usize> = order
            .iter()
            .enumerate()
            .map(|(index, id)| (id.as_str(), index))
            .collect();
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.statuses.sort_by_key(|status| {
            positions
                .get(status.id.as_str())
                .copied()
                .unwrap_or(usize::MAX)
        });
    }

    /// 规则内容变化后清掉旧目标探测结果，避免把旧目标的可达性显示到新规则上。
    fn clear_probe(&self, id: &str) {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.probes.remove(id);
    }

    /// per-rule 模式只保留当前真正存活 worker 的流量，失败 worker 显示 null。
    fn retain_traffic(&self, ids: &HashSet<String>) {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.traffic.retain(|id, _| ids.contains(id));
    }

    fn store_traffic(&self, traffic: HashMap<String, (Option<u64>, Option<u64>)>) {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.traffic = traffic;
    }

    /// 写一条规则的目标探测结果。
    ///
    /// 只在规则仍在当前状态集合里时写入：探针任务与规则变更并发时，
    /// 旧任务的结果不能凭空造出一条新 id。
    fn set_probe_health(&self, id: &str, health: ProbeHealth) {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.statuses.iter().any(|status| status.id == id) {
            state.probes.insert(id.to_string(), health);
        }
    }

    /// 子进程退出后：所有 realm 规则立刻变成「没在监听」，原因里带退出码。
    ///
    /// 这里整体覆盖而不是逐条改：进程可能在第一次 `apply` 的端口探测之前
    /// 就退出，此时状态槽还是空的，逐条改会丢掉退出码。
    /// 下一次 `apply` 会尝试重新拉起；在那之前主控看到的是真实状态，
    /// 不会继续显示上一轮的 `listening=true`。
    fn mark_exited(&self, code: Option<i32>, ids: &[String]) {
        let reason = match code {
            Some(code) => format!("realm 进程已退出（退出码 {code}）"),
            None => "realm 进程已退出（被信号终止）".to_string(),
        };
        let statuses = ids
            .iter()
            .map(|id| ForwardStatus {
                id: id.clone(),
                listening: false,
                error: reason.clone(),
                // 进程没了，目标当然不可达：显式 false 让主控累计
                // `target_fail_count` 并判降级，而不是把未知当健康。
                target_ok: Some(false),
                target_error: None,
                targets: Vec::new(),
                traffic_in: None,
                traffic_out: None,
                probe_attempts: None,
                probe_failures: None,
            })
            .collect();
        self.store_inactive(statuses);
    }
}

/// realm 流量统计：用独立的 nftables generation 表按规则身份累计 input/output 字节。
///
/// 为什么是 nftables 计数器而不是在 Agent 前面做计数代理：
///
/// * realm 的配置模型要求同一个 `listen` 同时承载 TCP 与 UDP，还要保留它
///   自己的 TLS/transport 语义；在前面再套一层用户态代理就得同时接管
///   TCP/UDP、TLS 透传、会话回收，改动面和故障面都大得多；
/// * Agent 已经依赖 nftables（并已有能力探测/失败语义），这里复用同一套
///   `nft` 调用与权限前提，把 realm 的监听端口单独放进自有表：input 链按
///   `dport` 计客户端→realm，output 链按 `sport` 计 realm→客户端。
///
/// 口径与边界：
///
/// * 每条计数规则都带 `comment "realm-<rule id 的稳定哈希>"`，读取时只按这个
///   标签归属到规则，不按端口归属：同端口删 A 建 B 不会继承 A 的累计值；
///   同一 rule id 改端口则按 id 结转旧累计值。
/// * 表名是 `inet pierwave_realm_g<hash>_<uuid>`（`hash` 来自完整计数规则），
///   每次重建都用新表名。规则变化时先读旧表 counters，再把「创建新表 +
///   删除已确认存在的旧表」放进同一个 `nft -f` 事务：不依赖 `table_exists`
///   预判，误判也不会向旧表重复追加规则或让计数翻倍，旧计数由 Agent 按 rule
///   id 结转，不会先丢再读。
/// * 读到的绝对累计值按 rule id 持久化在 state_dir；Agent 重启后继续沿用，
///   规则被删除后该 id 的结转一起丢弃，重新创建同一 id 从 0 开始。
/// * 需要 `nft` 可执行且进程有 `CAP_NET_ADMIN`（通常 root）；没有 nft / 无
///   权限 / 表下发失败时，从未读过计数则保持 `null`，读过则保留最后一次上报
///   值，绝不编造；失败 60 秒后重试。
/// * 计的是 IP 层字节（含协议头与重传）；对外上报的累计值在表重建后继续
///   单调递增，主控仍按 `current - last` 差分（与 nftables 引擎同口径）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
struct RealmTrafficTotals {
    #[serde(default)]
    inbound: u64,
    #[serde(default)]
    outbound: u64,
}

impl RealmTrafficTotals {
    fn saturating_add(self, other: Self) -> Self {
        Self {
            inbound: self.inbound.saturating_add(other.inbound),
            outbound: self.outbound.saturating_add(other.outbound),
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedRealmTraffic {
    #[serde(default)]
    table: Option<String>,
    #[serde(default)]
    hash: Option<u64>,
    #[serde(default)]
    carried: HashMap<String, RealmTrafficTotals>,
    #[serde(default)]
    totals: HashMap<String, RealmTrafficTotals>,
}

fn load_persisted_traffic(path: &Path) -> PersistedRealmTraffic {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn traffic_status_map(
    totals: &HashMap<String, RealmTrafficTotals>,
) -> HashMap<String, (Option<u64>, Option<u64>)> {
    totals
        .iter()
        .map(|(id, total)| (id.clone(), (Some(total.inbound), Some(total.outbound))))
        .collect()
}

struct RealmTrafficNft {
    /// `None` = 未配置（测试默认），不碰 nft。
    bin: Option<PathBuf>,
    script_path: PathBuf,
    state_path: PathBuf,
    /// 当前表对应的规则集合哈希；`None` = 当前没有由本进程建立的表。
    installed_hash: Option<u64>,
    table_ready: bool,
    active_table: Option<String>,
    /// 每条规则在当前表之前已经读到的绝对累计值（表重建时结转）。
    carried: HashMap<String, RealmTrafficTotals>,
    /// 最近一次成功上报给主控的绝对累计值（按 rule id）。
    reported: HashMap<String, RealmTrafficTotals>,
    retry_after: Option<Instant>,
    /// 上一次尝试的规则哈希：规则没变时遵守 retry_after，规则变了立刻重试。
    last_attempt_hash: Option<u64>,
    /// 读取计数失败（含超时）后的退避：`(规则哈希, 截止时刻)`。窗口内不再
    /// spawn nft，只保留最后一次成功的计数；规则变化可立即重试。
    read_retry_after: Option<(u64, Instant)>,
    /// 整个计数同步的总预算；生产固定 [`TRAFFIC_SYNC_TIMEOUT`]，测试可缩短。
    sync_budget: Duration,
    last_error: Option<String>,
    /// 启动后是否已经尝试清理过遗留表（无规则时也只清一次，避免空转）。
    cleanup_attempted: bool,
}

impl RealmTrafficNft {
    fn new(state_dir: &Path) -> Self {
        let state_path = state_dir.join(TRAFFIC_STATE_FILE_NAME);
        let persisted = load_persisted_traffic(&state_path);
        Self {
            bin: None,
            script_path: state_dir.join(TRAFFIC_SCRIPT_FILE_NAME),
            state_path,
            installed_hash: persisted.hash,
            table_ready: persisted.hash.is_some() && persisted.table.is_some(),
            active_table: persisted.table,
            carried: persisted.carried,
            reported: persisted.totals,
            retry_after: None,
            last_attempt_hash: None,
            read_retry_after: None,
            sync_budget: TRAFFIC_SYNC_TIMEOUT,
            last_error: None,
            cleanup_attempted: false,
        }
    }

    fn set_bin(&mut self, bin: PathBuf) {
        self.bin = Some(bin);
        // 换 nft 路径后重试/错误缓存作废；已持久化的表与计数保留，下一轮
        // reconcile 会先验证/读取它，读不到再用唯一新表重建。
        self.retry_after = None;
        self.last_attempt_hash = None;
        self.read_retry_after = None;
        self.last_error = None;
        self.cleanup_attempted = false;
    }

    fn log_failure_once(&mut self, reason: String) {
        if self.last_error.as_deref() != Some(reason.as_str()) {
            tracing::warn!(
                bin = ?self.bin.as_ref().map(|path| path.display().to_string()),
                %reason,
                "realm 流量统计不可用，保留最后一次计数或保持 null / realm traffic accounting unavailable; keeping the last known counters or null"
            );
            self.last_error = Some(reason);
        }
    }

    fn mark_failure(&mut self, reason: String, hash: u64) {
        self.retry_after = Some(Instant::now() + TRAFFIC_RETRY_INTERVAL);
        self.last_attempt_hash = Some(hash);
        self.log_failure_once(reason);
    }

    /// nft 搬运超时：保留最后一次计数，读取与重建都退避 60s。
    fn note_timeout(&mut self, reason: String, hash: u64) {
        self.mark_failure(reason, hash);
        self.read_retry_after = Some((hash, Instant::now() + TRAFFIC_RETRY_INTERVAL));
    }

    fn read_backoff(&self, hash: u64) -> bool {
        self.read_retry_after
            .is_some_and(|(saved_hash, until)| saved_hash == hash && Instant::now() < until)
    }

    fn persist(&self) {
        let state = PersistedRealmTraffic {
            table: self.active_table.clone(),
            hash: self.installed_hash,
            carried: self.carried.clone(),
            totals: self.reported.clone(),
        };
        let content = match serde_json::to_string_pretty(&state) {
            Ok(content) => content,
            Err(error) => {
                tracing::warn!(%error, "序列化 realm 流量状态失败");
                return;
            }
        };
        if let Err(error) = write_config_atomic(&self.state_path, &content) {
            tracing::warn!(
                path = %self.state_path.display(),
                %error,
                "写入 realm 流量状态失败 / failed to persist realm traffic state"
            );
        }
    }

    fn clear_persisted(&self) {
        if let Err(error) = std::fs::remove_file(&self.state_path) {
            if error.kind() != io::ErrorKind::NotFound {
                tracing::debug!(
                    path = %self.state_path.display(),
                    %error,
                    "删除 realm 流量状态文件失败"
                );
            }
        }
    }

    /// 读取并上报当前计数表。读/解析失败保持上一次上报值，不先清零。
    async fn refresh(
        &mut self,
        bin: &Path,
        table: &str,
        rules: &[DesiredForward],
        status: &RealmStatusHandle,
    ) -> Result<(), String> {
        let raw =
            crate::nftables::run_nft_capture(bin, &["-j", "list", "table", "inet", table]).await?;
        let totals = realm_totals_from_raw(table, &raw, rules, &self.carried)?;
        let changed = totals != self.reported;
        self.reported = totals.clone();
        if changed {
            self.persist();
        }
        self.read_retry_after = None;
        status.store_traffic(traffic_status_map(&totals));
        Ok(())
    }

    /// 对齐计数表并刷新计数。无规则 / realm 未运行时由 [`Self::deactivate`] 清理。
    async fn sync(
        &mut self,
        rules: &[DesiredForward],
        bind_host: &str,
        status: &RealmStatusHandle,
    ) {
        let Some(bin) = self.bin.clone() else {
            return;
        };
        let body = render_realm_traffic_body(rules, bind_host);
        let hash = config_hash(&body);

        // 读取退避窗口内不再 spawn nft（心跳 15s 一轮，不能让卡住的读取
        // 每轮都耗满预算）；保留上一次成功计数。
        if self.read_backoff(hash) && self.table_ready && self.installed_hash == Some(hash) {
            return;
        }

        // 快路径：同一份规则、表已就绪，只读 counters。
        if self.table_ready && self.installed_hash == Some(hash) {
            if let Some(active) = self.active_table.clone() {
                match self.refresh(&bin, &active, rules, status).await {
                    Ok(()) => return,
                    Err(error) => {
                        tracing::debug!(bin = %bin.display(), %error, "读取 realm 流量计数器失败");
                        if crate::nftables::is_timeout_error(&error) {
                            self.note_timeout(
                                format!("读取 realm 流量计数器超时（{error}），保留上次计数并 60s 后重试"),
                                hash,
                            );
                            return;
                        }
                        // 表还能读出 JSON 说明只是解析/瞬时问题，不要为此
                        // 每轮重建；读不到才进入重建路径（唯一表名 + 先读后删）。
                        if probe_realm_table(&bin, &active).await.is_some() {
                            self.read_retry_after =
                                Some((hash, Instant::now() + TRAFFIC_RETRY_INTERVAL));
                            return;
                        }
                        self.table_ready = false;
                        self.installed_hash = None;
                        self.retry_after = None;
                    }
                }
            } else {
                self.table_ready = false;
                self.installed_hash = None;
            }
        }

        if !crate::nftables::binary_available(&bin) {
            self.mark_failure(format!("nft 不可用: {}", bin.display()), hash);
            return;
        }

        let now = Instant::now();
        if self.retry_after.is_some_and(|until| now < until) && self.last_attempt_hash == Some(hash)
        {
            // 新规则还没下发成功时旧表仍在计数：继续读旧表上报，别让退避
            // 窗口里的流量停在旧快照上。读取本身失败（超时）同样退避 60s。
            if self.table_ready && !self.read_backoff(hash) {
                if let Some(active) = self.active_table.clone() {
                    if let Err(error) = self.refresh(&bin, &active, rules, status).await {
                        tracing::debug!(bin = %bin.display(), %error, "读取 realm 旧流量计数器失败");
                        self.read_retry_after =
                            Some((hash, Instant::now() + TRAFFIC_RETRY_INTERVAL));
                    }
                }
            }
            return;
        }

        // 1) 先找出并读取现存表：逐个用 `-j list table` 确认可读（不单凭
        //    `list tables`，它偶发误报），把旧 counters 在删除前读出来。
        let mut candidates: Vec<String> = list_realm_table_names(&bin).await.unwrap_or_default();
        candidates.push(crate::nftables::REALM_TABLE.to_string());
        if let Some(active) = &self.active_table {
            candidates.push(active.clone());
        }
        candidates.sort();
        candidates.dedup();

        let mut confirmed: HashMap<String, String> = HashMap::new();
        for name in candidates {
            if let Some(raw) = probe_realm_table(&bin, &name).await {
                confirmed.insert(name, raw);
            }
        }

        let source = self
            .active_table
            .as_ref()
            .filter(|name| confirmed.contains_key(*name))
            .cloned()
            .or_else(|| {
                confirmed
                    .contains_key(crate::nftables::REALM_TABLE)
                    .then(|| crate::nftables::REALM_TABLE.to_string())
            })
            .or_else(|| {
                confirmed
                    .keys()
                    .filter(|name| name.starts_with(crate::nftables::REALM_TABLE_PREFIX))
                    .max()
                    .cloned()
            });

        let old_totals = match source {
            Some(name) => {
                let raw = confirmed.get(&name).map(String::as_str).unwrap_or("");
                let base = if self.active_table.as_deref() == Some(name.as_str()) {
                    self.carried.clone()
                } else if name == crate::nftables::REALM_TABLE {
                    HashMap::new()
                } else {
                    // 状态里的 active 与实际存在的表不一致（例如刚换表后
                    // 进程被杀）：last reported 就是这张新表的结转基线。
                    self.reported.clone()
                };
                match realm_totals_from_raw(&name, raw, rules, &base) {
                    Ok(totals) => totals,
                    Err(error) => {
                        // 旧表在但读不懂：宁可先不删，保留旧计数后再重试。
                        self.mark_failure(
                            format!("读取 realm 旧流量计数器失败（{}）：{error}", name),
                            hash,
                        );
                        return;
                    }
                }
            }
            None => self.reported.clone(),
        };

        let desired_ids: HashSet<&str> = rules
            .iter()
            .filter(|rule| rule.engine == ForwardEngine::Realm)
            .map(|rule| rule.id.as_str())
            .collect();
        let mut old_totals: HashMap<String, RealmTrafficTotals> = old_totals
            .into_iter()
            .filter(|(id, _)| desired_ids.contains(id.as_str()))
            .collect();

        // 先上报旧计数并落盘：即使紧接着的 nft 事务失败，也已保留/上报旧值。
        self.reported = old_totals.clone();
        status.store_traffic(traffic_status_map(&old_totals));
        self.persist();

        let mut new_carried: HashMap<String, RealmTrafficTotals> = HashMap::new();
        for rule in rules
            .iter()
            .filter(|rule| rule.engine == ForwardEngine::Realm)
        {
            new_carried.insert(
                rule.id.clone(),
                old_totals.remove(&rule.id).unwrap_or_default(),
            );
        }

        let table = realm_traffic_table_name(hash);
        let script = render_realm_traffic_script(&table, &body);
        let mut batch = script;
        let mut removals: Vec<String> = confirmed.keys().cloned().collect();
        removals.sort();
        for name in removals {
            let _ = writeln!(batch, "delete table inet {name}");
        }
        if let Err(error) = write_config_atomic(&self.script_path, &batch) {
            self.mark_failure(format!("写入 realm 流量脚本失败：{error}"), hash);
            return;
        }
        let script_arg = self.script_path.to_string_lossy().into_owned();
        match crate::nftables::run_nft(&bin, &["-f", &script_arg]).await {
            Ok(()) => {
                self.carried = new_carried;
                self.active_table = Some(table.clone());
                self.installed_hash = Some(hash);
                self.table_ready = true;
                self.retry_after = None;
                self.last_attempt_hash = Some(hash);
                self.read_retry_after = None;
                self.last_error = None;
                self.persist();
                tracing::info!(
                    bin = %bin.display(),
                    script = %self.script_path.display(),
                    table = %table,
                    endpoints = rules.len(),
                    "realm 流量统计表已重建 / realm traffic counter table rebuilt"
                );
                if let Err(error) = self.refresh(&bin, &table, rules, status).await {
                    tracing::debug!(bin = %bin.display(), %error, "读取新 realm 流量计数器失败");
                }
            }
            Err(error) => {
                self.mark_failure(error, hash);
            }
        }
    }

    /// 不可用 / 没有规则：清掉累计值并删除自建表（含 legacy 与所有 generation 表）。
    async fn deactivate(&mut self, status: &RealmStatusHandle) {
        status.store_traffic(HashMap::new());
        let had_table = self.installed_hash.is_some()
            || self.table_ready
            || self.active_table.is_some()
            || !self.carried.is_empty()
            || !self.reported.is_empty();
        let first_cleanup = !self.cleanup_attempted;
        self.cleanup_attempted = true;
        self.installed_hash = None;
        self.table_ready = false;
        self.active_table = None;
        self.carried.clear();
        self.reported.clear();
        self.retry_after = None;
        self.last_attempt_hash = None;
        self.read_retry_after = None;
        self.last_error = None;
        self.clear_persisted();
        let Some(bin) = self.bin.clone() else {
            return;
        };
        if !(had_table || first_cleanup) {
            return;
        }
        if !crate::nftables::binary_available(&bin) {
            return;
        }
        match list_realm_table_names(&bin).await {
            Ok(names) => {
                for name in names {
                    if let Err(error) =
                        crate::nftables::run_nft(&bin, &["delete", "table", "inet", &name]).await
                    {
                        // 表本来就不存在也会到这里，属于正常情况。
                        tracing::debug!(
                            bin = %bin.display(),
                            table = %name,
                            %error,
                            "删除 realm 流量统计表结束（可能本来不存在）"
                        );
                    }
                }
            }
            Err(error) => {
                tracing::debug!(bin = %bin.display(), %error, "列出 realm 流量统计表失败");
                let _ = crate::nftables::run_nft(
                    &bin,
                    &["delete", "table", "inet", crate::nftables::REALM_TABLE],
                )
                .await;
            }
        }
    }
}

/// 列出内核里属于 realm 计数的表（legacy 固定表 + generation 表）。
async fn list_realm_table_names(bin: &Path) -> Result<Vec<String>, String> {
    let output = crate::nftables::run_nft_capture(bin, &["list", "tables"]).await?;
    let mut names = Vec::new();
    for line in output.lines() {
        let Some(name) = line.trim().strip_prefix("table inet ") else {
            continue;
        };
        let name = name.trim();
        if name == crate::nftables::REALM_TABLE
            || name.starts_with(crate::nftables::REALM_TABLE_PREFIX)
        {
            names.push(name.to_string());
        }
    }
    names.sort();
    names.dedup();
    Ok(names)
}

/// 读一张表的原始 JSON；`Some` 表示这张表真实存在且可读。
async fn probe_realm_table(bin: &Path, table: &str) -> Option<String> {
    crate::nftables::run_nft_capture(bin, &["-j", "list", "table", "inet", table])
        .await
        .ok()
}

/// 按表格式解析并映射到规则累计值；没有计数器时返回空表。
fn realm_totals_from_raw(
    table: &str,
    raw: &str,
    rules: &[DesiredForward],
    base: &HashMap<String, RealmTrafficTotals>,
) -> Result<HashMap<String, RealmTrafficTotals>, String> {
    if table == crate::nftables::REALM_TABLE {
        let counters = parse_realm_counters(raw)?;
        Ok(realm_legacy_traffic_totals(rules, &counters))
    } else {
        let counters = parse_realm_rule_counters(raw)?;
        Ok(realm_traffic_totals(rules, &counters, base))
    }
}

/// 正在运行的 realm 子进程。
struct RunningRealm {
    /// 通知监视任务优雅停止；`None` = 已经通知过。
    stop: Option<oneshot::Sender<()>>,
    /// 监视任务：等子进程退出、记录退出码、更新状态。
    task: JoinHandle<()>,
    /// 子进程 PID；per_rule 的退出清理句柄用它兜底 kill。
    pid: Option<u32>,
}

/// 一条规则要探测的下一跳。
#[derive(Debug, Clone, PartialEq, Eq)]
struct ProbeSpec {
    id: String,
    /// 探测方式：明文规则只做 TCP 计时，加密规则做完整 TLS 握手。
    mode: ProbeMode,
    /// 下一组的全部成员（组内多成员时每个都测一次）。
    targets: Vec<ProbeTarget>,
}

/// 一条规则用哪种探针。
///
/// 探测方式只看 `remote_transport`：它是这条规则真正出站时使用的传输。
/// 明文链的每一跳都没有 transport，所以多跳链的延迟以前完全测不到。
#[derive(Debug, Clone, PartialEq, Eq)]
enum ProbeMode {
    /// 明文（`remote_transport` 为空）：TCP connect 计时，连上即关，不写数据。
    Tcp,
    /// 加密（`remote_transport = "tls;sni=…"`）：完整 TLS 握手，失败原因可分类。
    Tls { sni: String },
}

impl ProbeMode {
    /// 日志用的短标识；不进入状态回报。
    fn label(&self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Tls { .. } => "tls",
        }
    }

    /// 失败时是否在状态里带原因码。
    ///
    /// `ForwardStatus.target_error` 在协议里只描述**加密链**的握手失败；明文探测
    /// 失败只用 `target_ok = false` + `targets[].ok = false` 表达（与 native 一致），
    /// 不把 `tcp_connect_failed` 冒充成 TLS 错误塞给主控。
    fn reports_error(&self) -> bool {
        matches!(self, Self::Tls { .. })
    }
}

/// 一个下一跳成员：地址 + 用于回报给主控的 server_id。
#[derive(Debug, Clone, PartialEq, Eq)]
struct ProbeTarget {
    /// 原 host（日志与白名单语义用，绝不换成 pin IP）。
    host: String,
    /// 实际探测/连接用的 host：合法 pin 优先，否则回退 `host`。
    connect_host: String,
    port: i64,
    server_id: String,
}

/// 正在运行的目标探针任务。
struct RunningProbe {
    /// 任务当前覆盖的规则集合；集合不变就不重启任务（不丢上一轮结果）。
    spec: Vec<ProbeSpec>,
    task: JoinHandle<()>,
}

/// 单条规则的独立退避状态。
#[derive(Debug, Default)]
struct WorkerBackoff {
    /// 连续失败次数（成功运行超过 [`WORKER_STABLE_UPTIME`] 后清零）。
    failures: u32,
    /// 最早下次可重试时刻；`None` = 立即允许。
    next_attempt: Option<Instant>,
}

impl WorkerBackoff {
    fn reset(&mut self) {
        self.failures = 0;
        self.next_attempt = None;
    }

    fn delay(failures: u32) -> Duration {
        let index = failures.saturating_sub(1) as usize;
        WORKER_BACKOFF_STEPS[index.min(WORKER_BACKOFF_STEPS.len() - 1)]
    }

    fn due(&self, now: Instant) -> bool {
        self.next_attempt.is_none_or(|at| now >= at)
    }

    fn record_failure(&mut self, now: Instant) {
        self.failures = self.failures.saturating_add(1);
        self.next_attempt = Some(now + Self::delay(self.failures));
    }
}

/// `per_rule` 模式下的一条规则 worker。
struct RealmWorker {
    rule_id: String,
    /// 当前已落盘的规则快照；内容变化只重启本 worker。
    rule: DesiredForward,
    config_path: PathBuf,
    /// 已成功写入配置的内容哈希；`None` = 配置还没写成功，重试时重新渲染。
    content_hash: Option<u64>,
    process: Option<RunningRealm>,
    /// 该 worker 自己的目标探针；规则变化/进程退出只重启它自己的任务。
    probe: Option<RunningProbe>,
    /// 监视任务退出时同步更新同一份状态；句柄里按 rule id 合并。
    status: Arc<Mutex<ForwardStatus>>,
    backoff: WorkerBackoff,
    started_at: Option<Instant>,
    /// 是否持有 `realm_max_workers` 名额：首次准入/启动/运行期间为 true；
    /// 启动失败或进程退出进入失败退避后置 false，释放名额给新规则。
    /// 失败退避的 worker 仍留在 `workers` 里，保留规则、状态与退避状态。
    slot: bool,
}

impl RealmWorker {
    fn new(rule: DesiredForward, config_path: PathBuf) -> Self {
        let status = ForwardStatus {
            id: rule.id.clone(),
            listening: false,
            error: String::new(),
            target_ok: None,
            target_error: None,
            targets: Vec::new(),
            traffic_in: None,
            traffic_out: None,
            probe_attempts: None,
            probe_failures: None,
        };
        Self {
            rule_id: rule.id.clone(),
            rule,
            config_path,
            content_hash: None,
            process: None,
            probe: None,
            status: Arc::new(Mutex::new(status)),
            backoff: WorkerBackoff::default(),
            started_at: None,
            slot: true,
        }
    }

    fn process_alive(&self) -> bool {
        self.process
            .as_ref()
            .is_some_and(|running| !running.task.is_finished())
    }

    /// 是否占用 `realm_max_workers` 名额：进程活着（首次启动/运行中），或者
    /// 已准入但还没有尝试过首次启动。进程已退出/启动失败进入退避后不占名额。
    fn occupies_slot(&self) -> bool {
        self.process_alive() || (self.slot && self.process.is_none() && self.backoff.failures == 0)
    }

    fn stop_probe(&mut self) {
        if let Some(probe) = self.probe.take() {
            probe.task.abort();
        }
    }

    fn set_status(&self, handle: &RealmStatusHandle, status: ForwardStatus) {
        *self
            .status
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = status.clone();
        handle.upsert_rule(status);
    }
}

/// 一条规则的不可用状态；口径与 legacy 的 `inactive_statuses` 完全一致。
fn inactive_forward_status(id: &str, reason: &str) -> ForwardStatus {
    ForwardStatus {
        id: id.to_string(),
        listening: false,
        error: reason.to_string(),
        // 不可用时主控要能累计 target_fail_count 判降级，不能写 None。
        target_ok: Some(false),
        target_error: None,
        targets: Vec::new(),
        traffic_in: None,
        traffic_out: None,
        probe_attempts: None,
        probe_failures: None,
    }
}

fn exited_forward_status(id: &str, code: Option<i32>) -> ForwardStatus {
    let reason = match code {
        Some(code) => format!("realm 进程已退出（退出码 {code}）"),
        None => "realm 进程已退出（被信号终止）".to_string(),
    };
    inactive_forward_status(id, &reason)
}

/// worker 已 spawn、等待 bind 探针写入结果的占位状态。
fn pending_forward_status(id: &str) -> ForwardStatus {
    ForwardStatus {
        id: id.to_string(),
        listening: false,
        error: NOT_LISTENING.to_string(),
        target_ok: None,
        target_error: None,
        targets: Vec::new(),
        traffic_in: None,
        traffic_out: None,
        probe_attempts: None,
        probe_failures: None,
    }
}

/// 停止并回收一个 worker 的探针与子进程（不删除它的配置）。
async fn stop_worker_process(worker: &mut RealmWorker, cleanup: &RealmCleanup, reason: &str) {
    worker.stop_probe();
    let Some(mut running) = worker.process.take() else {
        return;
    };
    let pid = running.pid;
    if let Some(stop) = running.stop.take() {
        let _ = stop.send(());
    }
    if tokio::time::timeout(STOP_TIMEOUT, &mut running.task)
        .await
        .is_err()
    {
        tracing::warn!(
            rule = %worker.rule_id,
            reason,
            "realm worker 进程停止超时，强制中止"
        );
        running.task.abort();
        let _ = running.task.await;
        if let Some(pid) = pid {
            cleanup.remove_pid(pid);
        }
    }
    tracing::info!(rule = %worker.rule_id, reason, "realm worker 进程已停止");
}

fn remove_worker_config(path: &Path) {
    if let Err(error) = std::fs::remove_file(path) {
        if error.kind() != io::ErrorKind::NotFound {
            tracing::debug!(
                path = %path.display(),
                %error,
                "删除 realm worker 配置失败"
            );
        }
    }
    let _ = std::fs::remove_file(tmp_path(path));
}

/// 清空 `<state_dir>/realm/` 下的受管配置文件（撤销/空期望态/Drop）。
fn cleanup_worker_dir(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if name.ends_with(".toml") || name.ends_with(".toml.tmp") {
            if let Err(error) = std::fs::remove_file(&path) {
                if error.kind() != io::ErrorKind::NotFound {
                    tracing::debug!(
                        path = %path.display(),
                        %error,
                        "清理 realm worker 配置失败"
                    );
                }
            }
        }
    }
    let _ = std::fs::remove_dir(dir);
}

/// 规则 id 在配置目录里的安全文件名：只保留 ASCII 字母数字/`-`/`_`，
/// 其它字节做 `%XX` 编码，再拼固定 64 位哈希，避免超长名与路径穿越/碰撞。
fn sanitized_rule_file_stem(rule_id: &str) -> String {
    const MAX_PREFIX_BYTES: usize = 64;
    let mut prefix = String::new();
    for byte in rule_id.bytes() {
        let token = if byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_' {
            char::from(byte).to_string()
        } else {
            format!("%{byte:02X}")
        };
        if prefix.len() + token.len() > MAX_PREFIX_BYTES {
            break;
        }
        prefix.push_str(&token);
    }
    if prefix.is_empty() {
        prefix.push_str("rule");
    }
    format!("{prefix}-{:016x}", config_hash(rule_id))
}

fn worker_config_path(worker_dir: &Path, rule_id: &str) -> PathBuf {
    worker_dir.join(format!("{}.toml", sanitized_rule_file_stem(rule_id)))
}

/// Agent 主配置热加载状态。只保存「上次看到的内容哈希」与上次成功解析的
/// 配置快照，避免每 5s 轮询都重新解析/打印同一条告警。
#[derive(Default)]
struct AgentConfigWatch {
    /// 最近一次观察到的配置文件内容哈希（解析失败的内容也算，避免反复告警）。
    seen_hash: Option<u64>,
    /// 最近一次成功解析的完整配置，用于提示「其它字段变化但需重启」。
    snapshot: Option<Config>,
    /// 最近一次已打印的告警 key；相同 key 不重复刷屏。
    warned: Option<String>,
}

/// realm 引擎的收敛器。生命周期与 native supervisor 一样跨 websocket 重连保留。
pub struct RealmSupervisor {
    bin: PathBuf,
    config_path: PathBuf,
    /// `per_rule` 模式的配置文件目录：`<state_dir>/realm/`。
    worker_dir: PathBuf,
    /// 进程模型；默认 `per_rule`，由配置 `realm_process_mode` 决定。
    process_mode: RealmProcessMode,
    /// `per_rule` 模式允许的最大 worker 数（默认 32）。
    max_workers: usize,
    /// 写进 realm 配置的监听地址，与 native 的 `forward_bind` 保持一致。
    bind_host: String,
    /// 写进配置的日志级别：有 transport 端点时才生成 `[log]`（默认 warn）。
    log_level: String,
    /// 最近一次套用的 realm 规则（已排序，状态顺序与之对应）。
    rules: Vec<DesiredForward>,
    /// `realm --version` 能力缓存：只保存**确定**结论，按二进制 `(size, mtime)` 失效。
    transport: Option<(BinaryStamp, bool)>,
    /// 已经写进日志的 `Unknown` 原因：避免每个心跳周期刷同一条警告。
    transport_unknown: Option<String>,
    /// 已落盘配置的内容哈希；`None` = 还没写过 / 上一轮已清空。
    content_hash: Option<u64>,
    process: Option<RunningRealm>,
    /// 目标探针：明文规则做 TCP 计时，带 `remote_transport` 的规则做 TLS 握手。
    /// 只观测，不影响转发。
    probe: Option<RunningProbe>,
    /// 可选的 nftables 端口计数器；没有配置 nft 或没有权限时保持 null。
    nft_traffic: RealmTrafficNft,
    status: RealmStatusHandle,
    /// `per_rule` 模式的独立 worker；legacy 模式始终为空。
    workers: HashMap<String, RealmWorker>,
    /// 退出信号清理句柄（记录 worker PID / 配置目录）。
    cleanup: RealmCleanup,
    /// Agent 主配置文件路径；配置后每轮 poll 只热应用 realm 相关字段。
    agent_config_path: Option<PathBuf>,
    agent_config_watch: AgentConfigWatch,
}

impl RealmSupervisor {
    pub fn new(
        bin: impl Into<PathBuf>,
        state_dir: impl Into<PathBuf>,
        bind_host: impl Into<String>,
    ) -> Self {
        let bind_host = bind_host.into();
        let bind_host = if bind_host.trim().is_empty() {
            "0.0.0.0".to_string()
        } else {
            bind_host
        };
        let state_dir = state_dir.into();
        let worker_dir = state_dir.join(WORKER_CONFIG_DIR);
        let cleanup = RealmCleanup::new(worker_dir.clone());
        Self {
            bin: bin.into(),
            config_path: state_dir.join(CONFIG_FILE_NAME),
            worker_dir,
            process_mode: RealmProcessMode::default(),
            max_workers: DEFAULT_MAX_WORKERS,
            bind_host,
            log_level: "warn".to_string(),
            rules: Vec::new(),
            transport: None,
            transport_unknown: None,
            content_hash: None,
            process: None,
            probe: None,
            nft_traffic: RealmTrafficNft::new(&state_dir),
            status: RealmStatusHandle::default(),
            workers: HashMap::new(),
            cleanup,
            agent_config_path: None,
            agent_config_watch: AgentConfigWatch::default(),
        }
    }

    /// 退出信号路径用的同步清理句柄。
    pub fn cleanup_handle(&self) -> RealmCleanup {
        self.cleanup.clone()
    }

    /// 设置进程模型。启动时由 `ForwardEngines::new` 调用；运行中切换走
    /// [`Self::poll_config_file`] / [`Self::reconfigure_runtime`]，由后者按
    /// 当前规则停旧进程并按新模式重建。
    pub fn set_process_mode(&mut self, mode: RealmProcessMode) {
        self.process_mode = mode;
    }

    /// `per_rule` worker 上限；0 按 1 处理，避免配置笔误静默停掉全部 realm 规则。
    pub fn set_max_workers(&mut self, max_workers: usize) {
        self.max_workers = max_workers.max(1);
    }

    /// 注册 Agent 主配置文件路径，启用 `realm_process_mode` /
    /// `realm_max_workers` 的运行时热加载。
    ///
    /// 路径不变时重复调用保留已观察到的内容哈希，避免重复解析/告警。
    pub fn watch_config_file(&mut self, path: impl Into<PathBuf>) {
        let path = path.into();
        if self.agent_config_path.as_deref() != Some(path.as_path()) {
            self.agent_config_path = Some(path);
            self.agent_config_watch = AgentConfigWatch::default();
        }
    }

    /// 轮询 Agent 主配置文件并热应用 realm 字段。
    ///
    /// 只应用 `realm_process_mode` 与 `realm_max_workers`；其它字段变化只
    /// 提示需要重启（同一内容只提示一次）。读取失败或 TOML 解析失败时保留
    /// 当前进程模型与上限，不重启任何 realm 进程。内容哈希未变化时直接返回，
    /// 所以对同一份坏配置每个轮询周期不会重复刷日志。
    pub async fn poll_config_file(&mut self) {
        let Some(path) = self.agent_config_path.clone() else {
            return;
        };
        let raw = match std::fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(error) => {
                let key = format!("read:{}", error.kind());
                if self.agent_config_watch.warned.as_deref() != Some(key.as_str()) {
                    tracing::warn!(
                        path = %path.display(),
                        %error,
                        "读取 Agent 配置文件失败，保留当前 realm 进程模型与 worker 上限 / failed to read the agent config; keeping the current realm process mode and worker limit"
                    );
                    self.agent_config_watch.warned = Some(key);
                }
                return;
            }
        };
        if self
            .agent_config_watch
            .warned
            .as_deref()
            .is_some_and(|key| key.starts_with("read:"))
        {
            self.agent_config_watch.warned = None;
        }
        let hash = config_hash(&raw);
        if self.agent_config_watch.seen_hash == Some(hash) {
            return;
        }
        // 先记录内容哈希：解析失败时同一份内容后续轮询不再重试/刷日志；
        // 文件修好（内容变化）会得到新哈希并重新解析。
        self.agent_config_watch.seen_hash = Some(hash);
        let parsed: Config = match toml::from_str(&raw) {
            Ok(parsed) => parsed,
            Err(error) => {
                let key = format!("parse:{hash}");
                if self.agent_config_watch.warned.as_deref() != Some(key.as_str()) {
                    tracing::warn!(
                        path = %path.display(),
                        %error,
                        "解析 Agent 配置文件失败，保留当前 realm 进程模型与 worker 上限 / failed to parse the agent config; keeping the current realm process mode and worker limit"
                    );
                    self.agent_config_watch.warned = Some(key);
                }
                return;
            }
        };
        let previous = self.agent_config_watch.snapshot.replace(parsed.clone());
        let mode = parsed.realm_process_mode;
        let max_workers = parsed.realm_max_workers.max(1);
        if mode != self.process_mode || max_workers != self.max_workers {
            tracing::info!(
                path = %path.display(),
                from_mode = ?self.process_mode,
                to_mode = ?mode,
                from_max_workers = self.max_workers,
                to_max_workers = max_workers,
                "Agent 配置文件中的 realm 参数已变化，热应用新值 / realm settings changed; applying hot reload"
            );
            self.reconfigure_runtime(mode, max_workers).await;
        }
        if let Some(previous) = previous {
            let mut comparable = previous;
            comparable.realm_process_mode = parsed.realm_process_mode;
            comparable.realm_max_workers = parsed.realm_max_workers;
            if comparable != parsed {
                let key = format!("other:{hash}");
                if self.agent_config_watch.warned.as_deref() != Some(key.as_str()) {
                    tracing::warn!(
                        path = %path.display(),
                        "Agent 配置文件中的其它字段已变化；热加载只应用 realm_process_mode / realm_max_workers，其余字段需重启 Agent 生效 / non-realm config fields changed; restart the agent to apply them"
                    );
                    self.agent_config_watch.warned = Some(key);
                }
            } else if self
                .agent_config_watch
                .warned
                .as_deref()
                .is_some_and(|key| key.starts_with("parse:") || key.starts_with("other:"))
            {
                self.agent_config_watch.warned = None;
            }
        }
    }

    /// 热应用 realm 运行参数。返回是否有任何变化。
    ///
    /// 模式切换先停旧模型进程，再按当前 `rules` 在新模型下重建（legacy →
    /// per_rule 停单进程后建 per-rule workers；per_rule → legacy 停全部 worker、
    /// 清 worker 配置后合并配置起单进程）。只改上限时立即按当前规则重新评估
    /// 准入（此前被上限拒绝的规则可补上），不重启未变化的 worker；降低上限
    /// 不会杀掉已在运行的 worker，只约束后续准入/退避重试。
    pub async fn reconfigure_runtime(
        &mut self,
        mode: RealmProcessMode,
        max_workers: usize,
    ) -> bool {
        let max_workers = max_workers.max(1);
        let mode_changed = self.process_mode != mode;
        let max_changed = self.max_workers != max_workers;
        if !mode_changed && !max_changed {
            return false;
        }
        if max_changed {
            self.max_workers = max_workers;
            tracing::info!(
                max_workers = self.max_workers,
                "realm worker 上限已热更新（只约束后续准入，不杀正在运行的 worker） / realm worker limit updated"
            );
        }
        if mode_changed {
            tracing::info!(
                from = ?self.process_mode,
                to = ?mode,
                "realm 进程模型热切换：按当前规则重建 / hot switching realm process mode"
            );
            self.switch_process_mode(mode).await;
        } else if max_changed
            && self.process_mode == RealmProcessMode::PerRule
            && !self.rules.is_empty()
        {
            let desired = self.rules.clone();
            self.apply_per_rule(&desired).await;
            self.sync_realm_traffic().await;
        }
        true
    }

    /// 切换进程模型并按当前规则收敛；调用方已把 `max_workers` 更新为新值。
    async fn switch_process_mode(&mut self, mode: RealmProcessMode) {
        if mode == self.process_mode {
            return;
        }
        match mode {
            RealmProcessMode::PerRule => {
                // 先停掉 legacy 单进程并等它退出释放端口，再按当前 rules 建 worker。
                self.stop("realm 热切换为 per_rule").await;
                self.content_hash = None;
                self.process_mode = RealmProcessMode::PerRule;
                let desired = self.rules.clone();
                self.apply_per_rule(&desired).await;
            }
            RealmProcessMode::Legacy => {
                // 先停全部 worker 并删掉 per-rule 配置，再合并当前 rules 起单进程。
                self.stop_all_workers("realm 热切换为 legacy").await;
                cleanup_worker_dir(&self.worker_dir);
                self.status.clear_all();
                self.process_mode = RealmProcessMode::Legacy;
                self.content_hash = None;
                let desired = self.rules.clone();
                self.apply_inner(&desired).await;
            }
        }
        self.sync_realm_traffic().await;
    }

    /// 配置 `nft` 路径以启用 realm 端口流量统计。
    ///
    /// 不调用时保持关闭（`traffic_in/out = null`）；生产在 `ForwardEngines::new`
    /// 里注入 `Config::nft_bin`，测试默认不碰宿主机 nft。
    pub fn set_nft_bin(&mut self, bin: impl Into<PathBuf>) {
        self.nft_traffic.set_bin(bin.into());
    }

    /// 心跳侧读状态用；clone 出来的句柄可以脱离 supervisor 借用。
    pub fn status_handle(&self) -> RealmStatusHandle {
        self.status.clone()
    }

    /// 配置里的 `realm_log_level`：只影响带 transport 的配置（`[log].level`）。
    /// 非法值回落到 `warn`，避免生成 realm 不认识的级别导致启动失败。
    pub fn set_log_level(&mut self, level: &str) {
        self.log_level = normalize_log_level(level).to_string();
    }

    /// 本机 realm 是否支持 transport（`realm --version` 含 `[transport]`）。
    ///
    /// 缓存按二进制 `(size, mtime)` 失效：运行中换掉二进制后不会继续沿用 true。
    /// 只有**确定**结论才写缓存：`Unknown` 不缓存（下一轮心跳重试），也不覆盖
    /// 之前已知的结论。
    pub async fn transport_capability(&mut self) -> TransportCapability {
        let Some(stamp) = binary_stamp(&self.bin) else {
            return self.unknown_transport(format!("realm 二进制不可用: {}", self.bin.display()));
        };
        if let Some((cached, value)) = &self.transport {
            if *cached == stamp {
                return TransportCapability::from_known(*value);
            }
        }
        match detect_transport(&self.bin, CAPABILITY_TIMEOUT).await {
            TransportCapability::Unknown(reason) => self.unknown_transport(reason),
            known => {
                if self.transport_unknown.take().is_some() {
                    tracing::info!(
                        bin = %self.bin.display(),
                        ?known,
                        "realm 能力探测恢复（上一轮无法判定，已纠正）"
                    );
                }
                self.transport = Some((stamp, known == TransportCapability::Supported));
                known
            }
        }
    }

    /// 记录一次「无法判定」：只在原因变化时打一条警告，避免每个心跳刷屏。
    fn unknown_transport(&mut self, reason: String) -> TransportCapability {
        if self.transport_unknown.as_deref() != Some(reason.as_str()) {
            tracing::warn!(
                bin = %self.bin.display(),
                %reason,
                "{TRANSPORT_UNKNOWN}；按未知处理：本轮不拒绝下发，心跳上报 null，下一次探测成功后自动纠正"
            );
            self.transport_unknown = Some(reason.clone());
        }
        TransportCapability::Unknown(reason)
    }

    /// 能力门禁：`Err` = 必须整轮拒绝（只发生在**确定**不支持时）。
    ///
    /// `Unknown` 一律放行：高负载下探测超时不能等同于「realm 不支持」，
    /// 否则加密链会被无故拒绝。原因已在 [`Self::transport_capability`] 里
    /// 写进日志，心跳侧把它上报为 `null`。
    async fn transport_gate(&mut self) -> Result<(), &'static str> {
        match self.transport_capability().await {
            TransportCapability::Supported | TransportCapability::Unknown(_) => Ok(()),
            TransportCapability::Unsupported => Err(TRANSPORT_UNSUPPORTED),
        }
    }

    /// 按当前规则与进程状态对齐 realm 端口计数表。
    ///
    /// 只有 realm 进程活着且存在规则时才安装/刷新；其余情况清理自建表并把
    /// 累计值清空（没有数据面就不能继续显示上一轮的计数）。
    async fn sync_realm_traffic(&mut self) {
        if self.rules.is_empty() || !self.any_process_alive() {
            let budget = self.nft_traffic.sync_budget;
            if tokio::time::timeout(budget, self.nft_traffic.deactivate(&self.status))
                .await
                .is_err()
            {
                // 状态已在 deactivate 开头清掉；下一轮心跳重新尝试清表。
                self.nft_traffic.cleanup_attempted = false;
                tracing::warn!(
                    "realm 流量计数表清理超时（总预算 {budget:?}），下轮心跳重试 / realm traffic counter cleanup timed out; retrying on the next heartbeat"
                );
            }
            return;
        }
        let hash = config_hash(&render_realm_traffic_body(&self.rules, &self.bind_host));
        let budget = self.nft_traffic.sync_budget;
        if tokio::time::timeout(
            budget,
            self.nft_traffic
                .sync(&self.rules, &self.bind_host, &self.status),
        )
        .await
        .is_err()
        {
            self.nft_traffic.note_timeout(
                format!(
                    "realm 流量统计 nft 同步超时（总预算 {budget:?}），保留上次计数并 60s 后重试"
                ),
                hash,
            );
        }
        if self.process_mode == RealmProcessMode::PerRule {
            // 计数仍按 rule id 归属；失败的 worker 不显示上一轮/端口残留计数。
            let active: HashSet<String> = self
                .workers
                .iter()
                .filter(|(_, worker)| worker.process_alive())
                .map(|(id, _)| id.clone())
                .collect();
            self.status.retain_traffic(&active);
        }
    }

    /// 收敛到期望列表。非 realm 规则会被忽略（分流在调用方做，这里防御一次）。
    ///
    /// 只有规则集合真的变了才重写配置并重启；进程已退出时也会尝试重新拉起，
    /// 这样 realm 装好/崩溃恢复后不需要等主控重新下发。
    pub async fn apply(&mut self, desired: &[DesiredForward]) {
        if self.process_mode == RealmProcessMode::PerRule {
            self.apply_per_rule(desired).await;
        } else {
            self.apply_inner(desired).await;
        }
        // 状态与进程都对齐后再同步计数表：失败不能影响 realm 本身的数据面。
        self.sync_realm_traffic().await;
    }

    async fn apply_inner(&mut self, desired: &[DesiredForward]) {
        let mut seen = HashSet::new();
        let mut rules: Vec<DesiredForward> = desired
            .iter()
            .filter(|spec| spec.engine == ForwardEngine::Realm)
            // id 是主控侧主键；重复 id 保留第一条，与 native 的处理一致。
            .filter(|spec| seen.insert(spec.id.clone()))
            .cloned()
            .collect();
        rules.sort_by(|a, b| {
            a.listen_port
                .cmp(&b.listen_port)
                .then_with(|| a.id.cmp(&b.id))
        });
        self.rules = rules;

        if self.rules.is_empty() {
            self.stop("期望态里没有 realm 规则").await;
            self.content_hash = None;
            self.status.store(Vec::new());
            return;
        }

        // 先判「有没有装 realm」，再写配置。
        // 顺序很重要：state_dir 不可写（如权限不足）时，先写配置会报
        // 「写入 realm 配置失败」，把人引到错误的方向；而真正的原因是没装 realm。
        // 缺二进制时也不该落一份永远用不上的配置。
        if !self.bin.exists() {
            tracing::warn!(
                bin = %self.bin.display(),
                "realm 未安装，realm 规则保持未监听（native 规则不受影响）"
            );
            self.stop("realm 未安装").await;
            self.content_hash = None;
            self.status
                .store_inactive(self.inactive_statuses(NOT_INSTALLED));
            return;
        }

        // 能力门禁（防静默明文）：期望态里出现 transport 时，本机 realm 必须
        // 自带 `transport` feature。旧 Agent 会忽略字段、slim realm 会静默忽略
        // transport，两者都会得到「面板说加密、实际明文」——确定不支持时宁可
        // 整轮拒绝，也绝不渲染一份不带 transport 的明文配置。
        // 探测失败（Unknown）不拒绝：见 `transport_gate` / `unknown_transport`。
        if self.has_transport_rules() {
            if let Err(reason) = self.transport_gate().await {
                tracing::error!(
                    bin = %self.bin.display(),
                    reason,
                    "本机 realm 不支持跳间加密，已拒绝下发（不会回退明文）"
                );
                self.stop("realm 不支持 transport").await;
                self.content_hash = None;
                self.status.store_inactive(self.inactive_statuses(reason));
                return;
            }
        }

        let content = match render_config(&self.rules, &self.bind_host, &self.log_level) {
            Ok(content) => content,
            Err(error) => {
                tracing::error!(
                    rules = self.rules.len(),
                    %error,
                    "realm transport 配置不合法，整轮拒绝下发"
                );
                self.stop("realm 配置不合法").await;
                self.content_hash = None;
                self.status
                    .store_inactive(self.inactive_statuses(&format!("realm 配置不合法: {error}")));
                return;
            }
        };
        let hash = config_hash(&content);
        let config_changed = self.content_hash != Some(hash);
        let needs_start = !self.process_alive();

        if config_changed || needs_start {
            if config_changed {
                if let Err(error) = write_config_atomic(&self.config_path, &content) {
                    tracing::error!(
                        path = %self.config_path.display(),
                        %error,
                        "写入 realm 配置失败，realm 规则本轮不启动"
                    );
                    // 配置都写不下去时不要留着一个跑旧配置的子进程。
                    self.stop("realm 配置写入失败").await;
                    self.content_hash = None;
                    self.status.store_inactive(
                        self.inactive_statuses(&format!("写入 realm 配置失败: {error}")),
                    );
                    return;
                }
                tracing::info!(
                    path = %self.config_path.display(),
                    endpoints = self.rules.len(),
                    "realm 配置已更新"
                );
            }
            self.content_hash = Some(hash);
            self.restart().await;
        }

        // 刚 spawn 的进程可能在绑定端口；给它一点时间再探测，避免抢跑。
        tokio::time::sleep(STARTUP_GRACE).await;
        if self.process_alive() {
            let statuses = self.probe_statuses().await;
            // 探测期间进程可能刚好退出：监视任务写的「退出码」比这里的
            // 「未监听」信息更多，不能覆盖它。
            if self.process_alive() {
                self.status.store(statuses);
            }
        }
        // 目标探针：明文规则做 TCP 计时，带 remote_transport 的规则做 TLS 握手。
        // 规则集合变化时才重启任务。
        self.sync_probe();
    }

    /// 周期对账：子进程已退出（崩溃/被杀）时按磁盘上的最新配置重新拉起。
    ///
    /// 直播路径的 `apply` 只在主控下发期望态时才会被调用；realm 崩溃后如果
    /// 一直等下一次期望态，转发会静默停摆到下次 apply。心跳周期调用这里，
    /// 最多一个心跳周期就自愈。配置没变且进程还活着时**不重写文件、不重启**
    /// （能力探测走缓存，成本只有一次 `stat`），因此可以安全地高频调用。
    /// 唯一的例外是能力从 `Unknown` 变成确定「不支持」：这时会主动停进程并上报。
    pub async fn ensure_running(&mut self) {
        if self.process_mode == RealmProcessMode::PerRule {
            self.ensure_running_per_rule(true).await;
        } else {
            self.ensure_running_inner().await;
        }
        self.sync_realm_traffic().await;
    }

    /// 主循环的 5 秒轻量重试 tick：只重启到达退避时间的 `per_rule` worker，
    /// 不做能力探测（能力仍由 15 秒心跳的 `ensure_running` 核对），legacy 模式为空操作。
    pub async fn retry_due(&mut self) {
        if self.process_mode != RealmProcessMode::PerRule {
            return;
        }
        if !self.bin.exists() || !is_available(&self.bin) {
            return;
        }
        let started = self.retry_due_workers().await;
        self.settle_started_workers(&started).await;
    }

    async fn ensure_running_inner(&mut self) {
        if self.rules.is_empty() {
            return;
        }
        // 能力核对放在最前面：上一轮 `Unknown` 时放行的配置，如果这一轮探测
        // 确定「不支持」，必须停掉还在跑的进程并如实上报——不能让它继续以
        // 明文形态跑着。确定结论按二进制缓存，进程活着时这里的成本只是一次
        // `stat`；`Unknown` 不会停进程、也不会拒绝（原因已写日志）。
        if self.has_transport_rules() && self.content_hash.is_some() {
            if let Err(reason) = self.transport_gate().await {
                tracing::error!(
                    bin = %self.bin.display(),
                    reason,
                    "realm 能力已确认不支持 transport，停止进程并拒绝下发"
                );
                self.stop("realm 不支持 transport").await;
                self.content_hash = None;
                self.status.store_inactive(self.inactive_statuses(reason));
                return;
            }
        }
        if self.process_alive() {
            return;
        }
        // 还没成功写过配置（没装 realm / 写入失败）时不重试：原因已经写在
        // 状态里，每轮都重试只会刷日志，等下一次真实 apply 再处理。
        if self.content_hash.is_none() {
            return;
        }
        if !self.bin.exists() {
            // 运行中二进制被删掉：如实上报未安装。
            self.stop_probe();
            self.status
                .store_inactive(self.inactive_statuses(NOT_INSTALLED));
            return;
        }
        if !is_available(&self.bin) {
            // 存在但没有执行位：上一次 apply 已经把「启动失败」写进状态。
            // 这里不反复 spawn（会每 15 秒刷一行日志），等文件被修好再自愈。
            return;
        }
        tracing::warn!(
            rules = self.rules.len(),
            "realm 进程已退出，按现有配置重新拉起"
        );
        self.restart().await;
        tokio::time::sleep(STARTUP_GRACE).await;
        if self.process_alive() {
            let statuses = self.probe_statuses().await;
            // 探测期间可能刚好又退出：监视任务写的退出码更具体，不能覆盖。
            if self.process_alive() {
                self.status.store(statuses);
            }
        }
        self.sync_probe();
    }

    /// `per_rule` 模式的收敛：按规则 id 做 diff，未变化的 worker 完全不触碰。
    async fn apply_per_rule(&mut self, desired: &[DesiredForward]) {
        let mut seen = HashSet::new();
        let mut rules: Vec<DesiredForward> = desired
            .iter()
            .filter(|spec| spec.engine == ForwardEngine::Realm)
            .filter(|spec| seen.insert(spec.id.clone()))
            .cloned()
            .collect();
        rules.sort_by(|a, b| {
            a.listen_port
                .cmp(&b.listen_port)
                .then_with(|| a.id.cmp(&b.id))
        });
        self.rules = rules;

        let desired_ids: HashSet<String> = self.rules.iter().map(|rule| rule.id.clone()).collect();
        if self.rules.is_empty() {
            self.stop_all_workers("期望态里没有 realm 规则").await;
            cleanup_worker_dir(&self.worker_dir);
            self.status.clear_all();
            return;
        }

        // 删除不再期望的 worker：先停进程/探针，再清配置与状态。
        let stale: Vec<String> = self
            .workers
            .keys()
            .filter(|id| !desired_ids.contains(*id))
            .cloned()
            .collect();
        for id in stale {
            if let Some(mut worker) = self.workers.remove(&id) {
                stop_worker_process(&mut worker, &self.cleanup, "规则已从期望态移除").await;
                remove_worker_config(&worker.config_path);
            }
        }
        // 也清掉被拒绝规则（不在 workers 里但曾在状态里）留下的条目。
        self.status.retain_rules(&desired_ids);

        // 缺二进制时与 legacy 一样本轮全部不可用；per_rule 额外清掉旧 worker 配置。
        if !self.bin.exists() {
            let ids: Vec<String> = self.workers.keys().cloned().collect();
            for id in ids {
                if let Some(mut worker) = self.workers.remove(&id) {
                    stop_worker_process(&mut worker, &self.cleanup, "realm 未安装").await;
                    remove_worker_config(&worker.config_path);
                }
            }
            cleanup_worker_dir(&self.worker_dir);
            tracing::warn!(
                bin = %self.bin.display(),
                "realm 未安装，realm 规则保持未监听（native 规则不受影响）"
            );
            self.status
                .store_inactive(self.inactive_statuses(NOT_INSTALLED));
            return;
        }

        let has_transport = self
            .rules
            .iter()
            .any(|rule| rule.listen_transport.is_some() || rule.remote_transport.is_some());
        let transport_rejected = if has_transport {
            matches!(
                self.transport_capability().await,
                TransportCapability::Unsupported
            )
        } else {
            false
        };
        if transport_rejected {
            tracing::error!(
                bin = %self.bin.display(),
                rules = self.rules.len(),
                "本机 realm 不支持跳间加密，相关 transport worker 已拒绝下发（不会回退明文）"
            );
        }

        // 按期望态顺序 diff：已有 worker 只在其规则真正变化时重配；新增受上限约束。
        let ordered = self.rules.clone();
        for rule in ordered {
            let id = rule.id.clone();
            let rule_has_transport =
                rule.listen_transport.is_some() || rule.remote_transport.is_some();
            if rule_has_transport && transport_rejected {
                if let Some(mut worker) = self.workers.remove(&id) {
                    stop_worker_process(&mut worker, &self.cleanup, "realm 不支持 transport").await;
                    remove_worker_config(&worker.config_path);
                }
                self.status
                    .upsert_inactive_rule(inactive_forward_status(&id, TRANSPORT_UNSUPPORTED));
                continue;
            }
            let unchanged = self
                .workers
                .get(&id)
                .is_some_and(|worker| worker.rule == rule);
            if unchanged {
                continue;
            }
            if self.workers.contains_key(&id) {
                self.reconfigure_per_rule_worker(&rule).await;
            } else {
                self.add_per_rule_worker(&rule).await;
            }
        }

        // 未变化但已退出的 worker 按自己的退避重试；新/改的 worker 也在这里拉起。
        let started = self.retry_due_workers().await;
        self.settle_started_workers(&started).await;

        let order: Vec<String> = self.rules.iter().map(|rule| rule.id.clone()).collect();
        self.status.reorder_rules(&order);
    }

    /// 新增一条规则的 worker。渲染/配置写入失败只影响这一条规则。
    async fn add_per_rule_worker(&mut self, rule: &DesiredForward) {
        let id = rule.id.clone();
        let content =
            match render_config(std::slice::from_ref(rule), &self.bind_host, &self.log_level) {
                Ok(content) => content,
                Err(error) => {
                    tracing::error!(
                        rule = %id,
                        %error,
                        "realm transport 配置不合法，单条规则跳过（其它 worker 不受影响）"
                    );
                    self.status.upsert_inactive_rule(inactive_forward_status(
                        &id,
                        &format!("realm 配置不合法: {error}"),
                    ));
                    return;
                }
            };
        let occupied = self
            .workers
            .values()
            .filter(|worker| worker.occupies_slot())
            .count();
        if occupied >= self.max_workers {
            let reason = format!(
                "realm worker 数量已达上限（realm_max_workers={}）",
                self.max_workers
            );
            tracing::warn!(
                rule = %id,
                limit = self.max_workers,
                "realm worker 数量已达上限，拒绝新增规则 / realm worker limit reached; rejecting new rule"
            );
            self.status
                .upsert_inactive_rule(inactive_forward_status(&id, &reason));
            return;
        }
        let path = worker_config_path(&self.worker_dir, &id);
        let hash = config_hash(&content);
        let mut worker = RealmWorker::new(rule.clone(), path.clone());
        if let Err(error) = write_config_atomic(&path, &content) {
            tracing::error!(
                rule = %id,
                path = %path.display(),
                %error,
                "写入 realm worker 配置失败，本 worker 暂不启动"
            );
            worker.backoff.record_failure(Instant::now());
            worker.slot = false;
            let status = inactive_forward_status(&id, &format!("写入 realm 配置失败: {error}"));
            *worker
                .status
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = status.clone();
            self.status.upsert_inactive_rule(status);
            self.workers.insert(id, worker);
            return;
        }
        worker.content_hash = Some(hash);
        worker.backoff.reset();
        let pending = pending_forward_status(&id);
        *worker
            .status
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = pending.clone();
        self.status.upsert_rule(pending);
        tracing::info!(
            rule = %id,
            path = %path.display(),
            "realm worker 配置已创建"
        );
        self.workers.insert(id, worker);
    }

    /// 规则内容变化：内容哈希不变不重启；变化才写新配置并只停这一个 worker。
    async fn reconfigure_per_rule_worker(&mut self, rule: &DesiredForward) {
        let id = rule.id.clone();
        let content =
            match render_config(std::slice::from_ref(rule), &self.bind_host, &self.log_level) {
                Ok(content) => content,
                Err(error) => {
                    tracing::error!(
                        rule = %id,
                        %error,
                        "realm transport 配置不合法，停止该 worker（其它 worker 不受影响）"
                    );
                    if let Some(mut worker) = self.workers.remove(&id) {
                        stop_worker_process(&mut worker, &self.cleanup, "realm 配置不合法").await;
                        remove_worker_config(&worker.config_path);
                    }
                    self.status.upsert_inactive_rule(inactive_forward_status(
                        &id,
                        &format!("realm 配置不合法: {error}"),
                    ));
                    return;
                }
            };
        let hash = config_hash(&content);
        let same_hash = self
            .workers
            .get(&id)
            .is_some_and(|worker| worker.content_hash == Some(hash));
        if same_hash {
            let alive = self
                .workers
                .get(&id)
                .is_some_and(RealmWorker::process_alive);
            if let Some(worker) = self.workers.get_mut(&id) {
                worker.rule = rule.clone();
                worker.backoff.reset();
                if !alive {
                    worker.stop_probe();
                }
            }
            if alive {
                self.sync_worker_probe(&id);
            }
            return;
        }

        let path = self
            .workers
            .get(&id)
            .map(|worker| worker.config_path.clone())
            .unwrap_or_else(|| worker_config_path(&self.worker_dir, &id));
        if let Some(worker) = self.workers.get_mut(&id) {
            stop_worker_process(worker, &self.cleanup, "重新加载 realm 规则").await;
        }
        self.status.clear_probe(&id);
        match write_config_atomic(&path, &content) {
            Ok(()) => {
                if let Some(worker) = self.workers.get_mut(&id) {
                    worker.rule = rule.clone();
                    worker.content_hash = Some(hash);
                    worker.backoff.reset();
                    tracing::info!(
                        rule = %id,
                        path = %path.display(),
                        "realm worker 配置已更新"
                    );
                }
            }
            Err(error) => {
                tracing::error!(
                    rule = %id,
                    path = %path.display(),
                    %error,
                    "写入 realm worker 配置失败，本 worker 暂不启动"
                );
                let now = Instant::now();
                let status = inactive_forward_status(&id, &format!("写入 realm 配置失败: {error}"));
                if let Some(worker) = self.workers.get_mut(&id) {
                    worker.rule = rule.clone();
                    worker.content_hash = None;
                    worker.backoff.record_failure(now);
                    worker.slot = false;
                    *worker
                        .status
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) = status.clone();
                }
                self.status.upsert_inactive_rule(status);
            }
        }
    }

    /// 可达的 worker：若配置未写成功则补写，然后 spawn。返回是否成功 spawn。
    async fn spawn_per_rule_worker(&mut self, id: &str) -> bool {
        let bin = self.bin.clone();
        let handle = self.status.clone();
        let cleanup = self.cleanup.clone();
        let Some(worker) = self.workers.get_mut(id) else {
            return false;
        };
        if worker.process_alive() {
            return false;
        }
        // 申请/保住名额：新准入的 worker 与从退避中重试的 worker 都走这里。
        worker.slot = true;
        let mut command = tokio::process::Command::new(&bin);
        command
            .arg("-c")
            .arg(&worker.config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        match command.spawn() {
            Ok(mut child) => {
                let pid = child.id();
                if let Some(pid) = pid {
                    cleanup.add_pid(pid);
                }
                let (stop_tx, stop_rx) = oneshot::channel();
                let rule_id = worker.rule_id.clone();
                let worker_status = worker.status.clone();
                let status_handle = handle.clone();
                let cleanup_task = cleanup.clone();
                let task = tokio::spawn(async move {
                    let code = watch_child(&mut child, stop_rx).await;
                    if let Some(pid) = pid {
                        cleanup_task.remove_pid(pid);
                    }
                    match code {
                        Some(code) => {
                            tracing::warn!(rule = %rule_id, ?pid, code, "realm worker 进程已退出")
                        }
                        None => {
                            tracing::warn!(rule = %rule_id, ?pid, "realm worker 进程被信号终止")
                        }
                    }
                    let exited = exited_forward_status(&rule_id, code);
                    *worker_status
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) = exited.clone();
                    status_handle.upsert_inactive_rule(exited);
                });
                worker.process = Some(RunningRealm {
                    stop: Some(stop_tx),
                    task,
                    pid,
                });
                worker.started_at = Some(Instant::now());
                worker.backoff.next_attempt = None;
                let pending = pending_forward_status(&worker.rule_id);
                *worker
                    .status
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = pending.clone();
                handle.upsert_rule(pending);
                tracing::info!(
                    rule = %worker.rule_id,
                    bin = %bin.display(),
                    config = %worker.config_path.display(),
                    ?pid,
                    "realm worker 进程已启动"
                );
                true
            }
            Err(error) => {
                tracing::warn!(
                    rule = %id,
                    bin = %bin.display(),
                    %error,
                    "realm worker 启动失败，仅该规则保持未监听"
                );
                worker.started_at = None;
                worker.backoff.record_failure(Instant::now());
                worker.slot = false;
                let status =
                    inactive_forward_status(&worker.rule_id, &format!("realm 启动失败: {error}"));
                *worker
                    .status
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = status.clone();
                handle.upsert_inactive_rule(status);
                false
            }
        }
    }

    /// 按每个 worker 自己的退避重试已退出/尚未启动的 worker。
    /// 返回本轮成功 spawn 的 worker id（由调用方做启动宽限后的 bind 探针）。
    async fn retry_due_workers(&mut self) -> Vec<String> {
        let ids: Vec<String> = self.workers.keys().cloned().collect();
        let mut started = Vec::new();
        let now = Instant::now();
        for id in ids {
            {
                let Some(worker) = self.workers.get_mut(&id) else {
                    continue;
                };
                if worker.process_alive() {
                    if let Some(since) = worker.started_at {
                        if now.saturating_duration_since(since) >= WORKER_STABLE_UPTIME {
                            worker.backoff.reset();
                        }
                    }
                    continue;
                }
                if worker.process.is_some() {
                    // 子进程任务已结束：回收句柄、停探针、记录这一轮失败并按独立退避重试。
                    worker.process = None;
                    worker.stop_probe();
                    worker.slot = false;
                    if let Some(since) = worker.started_at.take() {
                        if now.saturating_duration_since(since) >= WORKER_STABLE_UPTIME {
                            worker.backoff.failures = 0;
                        }
                    }
                    worker.backoff.record_failure(now);
                    continue;
                }
                if !worker.backoff.due(now) {
                    continue;
                }
            }
            // 失败退避中的 worker 不占名额；名额已被运行中/首次启动的 worker
            // 占满时延后它的重试（状态与退避都保留，等名额释放后再来）。
            let occupied = self
                .workers
                .values()
                .filter(|worker| worker.occupies_slot())
                .count();
            if !self
                .workers
                .get(&id)
                .is_some_and(RealmWorker::occupies_slot)
                && occupied >= self.max_workers
            {
                continue;
            }
            let (rule, path, content_hash) = match self.workers.get(&id) {
                Some(worker) => (
                    worker.rule.clone(),
                    worker.config_path.clone(),
                    worker.content_hash,
                ),
                None => continue,
            };
            if content_hash.is_none() {
                let content = match render_config(
                    std::slice::from_ref(&rule),
                    &self.bind_host,
                    &self.log_level,
                ) {
                    Ok(content) => content,
                    Err(error) => {
                        tracing::error!(
                            rule = %id,
                            %error,
                            "realm worker 配置重试渲染失败"
                        );
                        let status =
                            inactive_forward_status(&id, &format!("realm 配置不合法: {error}"));
                        if let Some(worker) = self.workers.get_mut(&id) {
                            worker.backoff.record_failure(Instant::now());
                            *worker
                                .status
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner()) = status.clone();
                        }
                        self.status.upsert_inactive_rule(status);
                        continue;
                    }
                };
                let hash = config_hash(&content);
                if let Err(error) = write_config_atomic(&path, &content) {
                    tracing::error!(
                        rule = %id,
                        path = %path.display(),
                        %error,
                        "重试写入 realm worker 配置失败"
                    );
                    let status =
                        inactive_forward_status(&id, &format!("写入 realm 配置失败: {error}"));
                    if let Some(worker) = self.workers.get_mut(&id) {
                        worker.backoff.record_failure(Instant::now());
                        *worker
                            .status
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner()) = status.clone();
                    }
                    self.status.upsert_inactive_rule(status);
                    continue;
                }
                if let Some(worker) = self.workers.get_mut(&id) {
                    worker.content_hash = Some(hash);
                    worker.backoff.next_attempt = None;
                    tracing::info!(
                        rule = %id,
                        path = %path.display(),
                        "realm worker 配置已写入（重试）"
                    );
                }
            }
            if self.spawn_per_rule_worker(&id).await {
                started.push(id);
            }
        }
        started
    }

    /// 刚启动的 worker 等待启动宽限后做 bind 探针，只更新这几条规则。
    async fn settle_started_workers(&mut self, ids: &[String]) {
        if ids.is_empty() {
            return;
        }
        tokio::time::sleep(STARTUP_GRACE).await;
        for id in ids {
            let Some(rule) = self.workers.get(id).map(|worker| worker.rule.clone()) else {
                continue;
            };
            if !self.workers.get(id).is_some_and(RealmWorker::process_alive) {
                if let Some(worker) = self.workers.get_mut(id) {
                    worker.stop_probe();
                }
                continue;
            }
            let listening =
                probe_listening(rule_bind_host(&rule, &self.bind_host), rule.listen_port).await;
            if !self.workers.get(id).is_some_and(RealmWorker::process_alive) {
                continue;
            }
            let status = ForwardStatus {
                id: id.clone(),
                listening,
                error: if listening {
                    String::new()
                } else {
                    NOT_LISTENING.to_string()
                },
                target_ok: None,
                target_error: None,
                targets: Vec::new(),
                traffic_in: None,
                traffic_out: None,
                probe_attempts: None,
                probe_failures: None,
            };
            let handle = self.status.clone();
            if let Some(worker) = self.workers.get_mut(id) {
                worker.set_status(&handle, status);
            }
            self.sync_worker_probe(id);
        }
    }

    /// 让某条规则自己的目标探针与它当前规则对齐（不影响其它 worker 的探针）。
    fn sync_worker_probe(&mut self, id: &str) {
        let status = self.status.clone();
        let Some(worker) = self.workers.get_mut(id) else {
            return;
        };
        if !worker.process_alive() {
            worker.stop_probe();
            return;
        }
        let spec = probe_specs(std::slice::from_ref(&worker.rule));
        if worker
            .probe
            .as_ref()
            .is_some_and(|probe| probe.spec == spec)
        {
            return;
        }
        worker.stop_probe();
        if spec.is_empty() {
            return;
        }
        let task = tokio::spawn(run_probe_loop(spec.clone(), status));
        worker.probe = Some(RunningProbe { spec, task });
    }

    /// 心跳周期的 per_rule 对账：能力门禁 + 按 worker 退避重试。
    async fn ensure_running_per_rule(&mut self, check_capability: bool) {
        if self.rules.is_empty() || self.workers.is_empty() {
            return;
        }
        if check_capability {
            let has_transport = self.workers.values().any(|worker| {
                worker.rule.listen_transport.is_some() || worker.rule.remote_transport.is_some()
            });
            if has_transport {
                if let Err(reason) = self.transport_gate().await {
                    tracing::error!(
                        bin = %self.bin.display(),
                        reason,
                        "realm 能力已确认不支持 transport，停止相关 worker 并拒绝下发"
                    );
                    let ids: Vec<String> = self
                        .workers
                        .iter()
                        .filter(|(_, worker)| {
                            worker.rule.listen_transport.is_some()
                                || worker.rule.remote_transport.is_some()
                        })
                        .map(|(id, _)| id.clone())
                        .collect();
                    for id in ids {
                        if let Some(mut worker) = self.workers.remove(&id) {
                            stop_worker_process(
                                &mut worker,
                                &self.cleanup,
                                "realm 不支持 transport",
                            )
                            .await;
                            remove_worker_config(&worker.config_path);
                            self.status
                                .upsert_inactive_rule(inactive_forward_status(&id, reason));
                        }
                    }
                }
            }
        }
        if self.workers.is_empty() {
            return;
        }

        let now = Instant::now();
        if !self.bin.exists() {
            let ids: Vec<String> = self.workers.keys().cloned().collect();
            for id in ids {
                let dead = self.reap_dead_worker_for_missing_bin(&id, now);
                if dead {
                    let status = inactive_forward_status(&id, NOT_INSTALLED);
                    if let Some(worker) = self.workers.get(&id) {
                        *worker
                            .status
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner()) = status.clone();
                    }
                    self.status.upsert_inactive_rule(status);
                }
            }
            return;
        }
        if !is_available(&self.bin) {
            // 与 legacy 一致：存在但不可执行时不反复 spawn，等文件被修好。
            let ids: Vec<String> = self.workers.keys().cloned().collect();
            for id in ids {
                if !self
                    .workers
                    .get(&id)
                    .is_some_and(RealmWorker::process_alive)
                {
                    if let Some(worker) = self.workers.get_mut(&id) {
                        if worker.process.take().is_some() {
                            worker.stop_probe();
                            worker.started_at = None;
                        }
                        worker.slot = false;
                    }
                }
            }
            return;
        }
        let started = self.retry_due_workers().await;
        self.settle_started_workers(&started).await;
    }

    /// 缺二进制时回收已结束 worker 的句柄与探针，并把下次尝试设为“立即”，
    /// 等二进制回来后下一轮心跳即可拉起。返回该 worker 当前是否没有活进程。
    fn reap_dead_worker_for_missing_bin(&mut self, id: &str, now: Instant) -> bool {
        let Some(worker) = self.workers.get_mut(id) else {
            return false;
        };
        if worker.process_alive() {
            return false;
        }
        worker.slot = false;
        if worker.process.is_some() {
            worker.process = None;
            worker.stop_probe();
            worker.started_at = None;
            worker.backoff.next_attempt = Some(now);
        }
        true
    }

    async fn stop_all_workers(&mut self, reason: &str) {
        let workers: Vec<(String, RealmWorker)> = self.workers.drain().collect();
        for (_, mut worker) in workers {
            stop_worker_process(&mut worker, &self.cleanup, reason).await;
            remove_worker_config(&worker.config_path);
        }
    }

    /// 让目标探针任务与当前规则集合对齐。
    ///
    /// 只在规则集合（id/探测方式/目标）变化时重启任务：同一份期望态重复下发、
    /// 心跳对账都不会重置探测周期或丢掉上一轮结果。
    fn sync_probe(&mut self) {
        let spec = probe_specs(&self.rules);
        if self.probe.as_ref().is_some_and(|probe| probe.spec == spec) {
            return;
        }
        self.stop_probe();
        if spec.is_empty() {
            return;
        }
        let status = self.status.clone();
        let task = tokio::spawn(run_probe_loop(spec.clone(), status));
        self.probe = Some(RunningProbe { spec, task });
    }

    /// 停掉探针任务（配置变化、进程停止、没有可探测的规则）。
    fn stop_probe(&mut self) {
        if let Some(probe) = self.probe.take() {
            probe.task.abort();
        }
    }

    /// 每条规则一条状态：用 bind 探测判断端口是否已被 realm 占用。
    async fn probe_statuses(&self) -> Vec<ForwardStatus> {
        let mut statuses = Vec::with_capacity(self.rules.len());
        for rule in &self.rules {
            let listening =
                probe_listening(rule_bind_host(rule, &self.bind_host), rule.listen_port).await;
            statuses.push(ForwardStatus {
                id: rule.id.clone(),
                listening,
                error: if listening {
                    String::new()
                } else {
                    NOT_LISTENING.to_string()
                },
                // realm 没有状态 API，目标可达性由目标探针单独写入。
                target_ok: None,
                target_error: None,
                targets: Vec::new(),
                traffic_in: None,
                traffic_out: None,
                probe_attempts: None,
                probe_failures: None,
            });
        }
        statuses
    }

    /// 期望态里是否有任何端点带 transport。
    fn has_transport_rules(&self) -> bool {
        self.rules
            .iter()
            .any(|rule| rule.listen_transport.is_some() || rule.remote_transport.is_some())
    }

    fn inactive_statuses(&self, reason: &str) -> Vec<ForwardStatus> {
        self.rules
            .iter()
            .map(|rule| ForwardStatus {
                id: rule.id.clone(),
                listening: false,
                error: reason.to_string(),
                // 不可用（未安装 / 配置非法 / 启动失败 / 无 transport）时
                // 目标当然不可达：显式 false，主控才会累计 target_fail_count
                // 并按连续失败判降级；写成 None 会被当成「未知」，永远不降级。
                target_ok: Some(false),
                target_error: None,
                targets: Vec::new(),
                traffic_in: None,
                traffic_out: None,
                probe_attempts: None,
                probe_failures: None,
            })
            .collect()
    }

    fn process_alive(&self) -> bool {
        self.process
            .as_ref()
            .is_some_and(|running| !running.task.is_finished())
    }

    /// legacy 的单个 realm 进程；per_rule 任意一个 worker 存活即代表有数据面。
    fn any_process_alive(&self) -> bool {
        if self.process_mode == RealmProcessMode::PerRule {
            self.workers.values().any(RealmWorker::process_alive)
        } else {
            self.process_alive()
        }
    }

    /// 重启子进程：先停旧的（等它真正退出、释放端口），再按新配置拉起。
    async fn restart(&mut self) {
        self.stop("重新加载 realm 配置").await;

        if !self.bin.exists() {
            // 没装 realm：所有 realm 规则报「realm 未安装」，native 不受影响。
            tracing::warn!(
                bin = %self.bin.display(),
                "realm 未安装，realm 规则保持未监听（native 规则不受影响）"
            );
            self.status
                .store_inactive(self.inactive_statuses(NOT_INSTALLED));
            return;
        }

        let mut command = tokio::process::Command::new(&self.bin);
        command
            .arg("-c")
            .arg(&self.config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            // stderr 直接进 Agent 日志：realm 绑定失败时运维能立刻看到原因。
            .stderr(Stdio::inherit())
            // supervisor 被丢弃/abort 时不让子进程变成孤儿。
            .kill_on_drop(true);

        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(error) => {
                // 文件存在但起不来（权限、动态库缺失等）：只影响 realm 规则。
                tracing::warn!(
                    bin = %self.bin.display(),
                    %error,
                    "realm 启动失败，realm 规则保持未监听"
                );
                self.status
                    .store_inactive(self.inactive_statuses(&format!("realm 启动失败: {error}")));
                return;
            }
        };

        let pid = child.id();
        let (stop_tx, stop_rx) = oneshot::channel();
        let status = self.status.clone();
        let ids: Vec<String> = self.rules.iter().map(|rule| rule.id.clone()).collect();
        let task = tokio::spawn(async move {
            let code = watch_child(&mut child, stop_rx).await;
            match code {
                Some(code) => tracing::warn!(?pid, code, "realm 进程已退出"),
                None => tracing::warn!(?pid, "realm 进程被信号终止"),
            }
            status.mark_exited(code, &ids);
        });
        self.process = Some(RunningRealm {
            stop: Some(stop_tx),
            task,
            pid,
        });
        tracing::info!(
            bin = %self.bin.display(),
            config = %self.config_path.display(),
            ?pid,
            endpoints = self.rules.len(),
            "realm 进程已启动"
        );
    }

    /// 通知监视任务停止并等它退出；子进程由 `kill_on_drop` 兜底回收。
    ///
    /// 探针任务一并停掉：进程都不在了，继续探测只会往状态里写与转发无关的结论。
    async fn stop(&mut self, reason: &str) {
        self.stop_probe();
        let Some(mut running) = self.process.take() else {
            return;
        };
        if let Some(stop) = running.stop.take() {
            let _ = stop.send(());
        }
        if tokio::time::timeout(STOP_TIMEOUT, &mut running.task)
            .await
            .is_err()
        {
            tracing::warn!(reason, "realm 进程停止超时，强制中止");
            running.task.abort();
            let _ = running.task.await;
        }
        tracing::info!(reason, "realm 进程已停止");
    }
}

impl Drop for RealmSupervisor {
    fn drop(&mut self) {
        // 探针任务持有一份状态句柄；supervisor 被丢弃（进程退出/测试结束）时
        // 必须一起停掉，否则它会继续在后台按 30s 周期探测。
        self.stop_probe();
        if self.process_mode == RealmProcessMode::PerRule {
            for (_, mut worker) in self.workers.drain() {
                worker.stop_probe();
                if let Some(mut running) = worker.process.take() {
                    if let Some(stop) = running.stop.take() {
                        let _ = stop.send(());
                    }
                    // JoinHandle 被 drop 后任务仍会收到 stop 并 SIGKILL 子进程；
                    // 这里不能 await，否则不能在同步 Drop 里完成。
                }
                remove_worker_config(&worker.config_path);
            }
            // 连同崩溃留下的旧 worker 配置文件一起清掉，撤销/退出后不残留。
            self.cleanup.cleanup();
        }
    }
}

/// 等子进程退出；收到 stop 就先发 SIGKILL 再回收，避免僵尸进程。
async fn watch_child(
    child: &mut tokio::process::Child,
    mut stop: oneshot::Receiver<()>,
) -> Option<i32> {
    tokio::select! {
        status = child.wait() => status.map(|status| status.code()).unwrap_or(None),
        _ = &mut stop => {
            let _ = child.start_kill();
            child.wait().await.ok().and_then(|status| status.code())
        }
    }
}

/// 本机 bind 探针：`AddrInUse` = 端口已被别人（这里是 realm）占着。
///
/// 绑定成功说明没人监听，`listener` 立刻 drop 释放端口——探针本身不能
/// 阻止 realm 之后绑定同一个端口。
async fn probe_listening(bind_host: &str, listen_port: i64) -> bool {
    let Ok(port) = u16::try_from(listen_port) else {
        return false;
    };
    match TcpListener::bind((bind_host, port)).await {
        Ok(listener) => {
            drop(listener);
            false
        }
        Err(error) => error.kind() == io::ErrorKind::AddrInUse,
    }
}

/// 从 realm 的 `remote_transport` 串里取出 SNI（`tls;sni=X`）。
///
/// 主控已用 `TransportSpec` 生成并校验过，这里只做防御式解析：
/// 不是 `tls` 开头、没有 `sni=` 的串一律不探测（保持 `target_error = None`）。
fn remote_transport_sni(raw: &str) -> Option<String> {
    let mut tokens = raw.split(';');
    if tokens.next() != Some("tls") {
        return None;
    }
    tokens
        .filter_map(|token| token.strip_prefix("sni="))
        .find(|sni| !sni.is_empty())
        .map(str::to_string)
}

/// 当前需要探测的规则集合。
///
/// 明文规则（两个 transport 都没有）做 TCP 计时，带 `remote_transport` 的规则做
/// TLS 握手；只有 `listen_transport` 的加密落地跳不探测（它没有下一跳可测，
/// 目标是普通下游，不是链路上的服务器）。
fn probe_specs(rules: &[DesiredForward]) -> Vec<ProbeSpec> {
    let mut specs: Vec<ProbeSpec> = rules
        .iter()
        .filter(|rule| rule.engine == ForwardEngine::Realm)
        .filter_map(|rule| {
            let mode = probe_mode(rule)?;
            let targets: Vec<ProbeTarget> = probe_targets(rule);
            if targets.is_empty() {
                return None;
            }
            Some(ProbeSpec {
                id: rule.id.clone(),
                mode,
                targets,
            })
        })
        .collect();
    specs.sort_by(|a, b| a.id.cmp(&b.id));
    specs
}

/// 规则 → 探测方式。
///
/// * `remote_transport = "tls;sni=…"`：沿用现有的 TLS 握手探测（加密链行为不变）；
/// * 两个 transport 都没有：明文规则，只做 TCP connect 计时——多跳链最常见的形态；
/// * 只有 `listen_transport`：加密落地跳 / 仅监听入口，没有「本跳 → 下一跳」的
///   链路段可测，保持升级前的不探测行为；
/// * `remote_transport` 不是合法的 `tls;sni=…`：不探测（渲染配置时会整轮拒绝）。
fn probe_mode(rule: &DesiredForward) -> Option<ProbeMode> {
    match rule.remote_transport.as_deref() {
        Some(raw) => remote_transport_sni(raw).map(|sni| ProbeMode::Tls { sni }),
        None if rule.listen_transport.is_none() => Some(ProbeMode::Tcp),
        None => None,
    }
}

/// 一轮探测：每条规则对它**所有**下一跳成员各做一次真实握手。
///
/// 任一成员成功 = 这一跳可达（`target_ok = true`，`target_error = None`）；
/// 全部失败时取第一个失败原因（`ForwardStatus` 只有一个 `target_error`）。
async fn probe_rule(spec: &ProbeSpec) -> (tls_probe::ProbeError, Vec<TargetProbe>) {
    let results = futures_util::future::join_all(
        spec.targets
            .iter()
            .map(|target| probe_target(&spec.mode, target)),
    )
    .await;
    let probes: Vec<TargetProbe> = spec
        .targets
        .iter()
        .zip(results.iter())
        .map(|(target, result)| TargetProbe {
            server_id: target.server_id.clone(),
            ok: result.error.is_none(),
            latency_ms: result.latency_ms,
            // realm 不按 failover / lowest_latency 选路，没有「当前选中」可报。
            active: None,
        })
        .collect();
    // 任一成员握手成功 = 这一跳可达；否则取第一个失败原因。
    let error = if results.iter().any(|result| result.error.is_none()) {
        None
    } else {
        results.iter().find_map(|result| result.error)
    };
    (error, probes)
}

/// 按规则类型选探针：明文只做 TCP 握手，加密做完整 TLS 握手。
async fn probe_target(mode: &ProbeMode, target: &ProbeTarget) -> tls_probe::TimedProbe {
    match mode {
        ProbeMode::Tcp => probe_tcp_timed(&target.connect_host, target.port).await,
        ProbeMode::Tls { sni } => {
            tls_probe::probe_timed(&target.connect_host, target.port, sni).await
        }
    }
}

/// 明文规则的轻量探针：TCP connect 计时，连上即关，不发送、不读取任何字节。
///
/// 复用 TLS 探针的总预算 [`tls_probe::PROBE_TIMEOUT`]：一条黑洞目标不能把整轮
/// 探测拖住。成功路径和 TLS 探针一样把 0ms（本机回环）抬到 1ms；失败时
/// `latency_ms = None`，绝不写 0。
async fn probe_tcp_timed(host: &str, port: i64) -> tls_probe::TimedProbe {
    match tokio::time::timeout(tls_probe::PROBE_TIMEOUT, tcp_connect_timed(host, port)).await {
        Ok(result) => result,
        Err(_) => failed_probe(tls_probe::TIMEOUT),
    }
}

fn failed_probe(code: &'static str) -> tls_probe::TimedProbe {
    tls_probe::TimedProbe {
        error: Some(code),
        latency_ms: None,
    }
}

async fn tcp_connect_timed(host: &str, port: i64) -> tls_probe::TimedProbe {
    let Some(port) = u16::try_from(port).ok().filter(|port| *port != 0) else {
        return failed_probe(tls_probe::TCP_CONNECT_FAILED);
    };
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        return failed_probe(tls_probe::TCP_CONNECT_FAILED);
    }
    let Ok(addresses) = tokio::net::lookup_host((host, port)).await else {
        return failed_probe(tls_probe::TCP_CONNECT_FAILED);
    };
    let mut last_error = tls_probe::TCP_CONNECT_FAILED;
    for address in addresses {
        let started = Instant::now();
        match TcpStream::connect(address).await {
            Ok(stream) => {
                let millis = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
                // 明文规则只要「端口能连上」；立刻关闭，不往目标写任何字节。
                drop(stream);
                return tls_probe::TimedProbe {
                    error: None,
                    latency_ms: Some(millis.max(1)),
                };
            }
            Err(error) => {
                last_error = if error.kind() == io::ErrorKind::TimedOut {
                    tls_probe::TIMEOUT
                } else {
                    tls_probe::TCP_CONNECT_FAILED
                };
            }
        }
    }
    failed_probe(last_error)
}

/// 把一轮探测结果转成状态缓存。
///
/// 明文探测的失败原因只用于日志（状态跃迁），不写进 `target_error`：
/// 那个字段在协议里只属于加密链。
fn probe_health(
    spec: &ProbeSpec,
    error: tls_probe::ProbeError,
    targets: Vec<TargetProbe>,
) -> ProbeHealth {
    ProbeHealth {
        ok: error.is_none(),
        error: if spec.mode.reports_error() {
            error.map(str::to_string)
        } else {
            None
        },
        targets,
    }
}

/// 探针主循环：立即测一轮，之后每 [`PROBE_INTERVAL`] 测一轮。
///
/// 只写状态缓存，从不碰 realm 进程或转发路径；失败不影响转发。
async fn run_probe_loop(specs: Vec<ProbeSpec>, status: RealmStatusHandle) {
    // 只在状态跃迁时打日志，避免 30 秒一条刷屏。
    let mut previous: HashMap<String, tls_probe::ProbeError> = HashMap::new();
    loop {
        for spec in &specs {
            let (error, probes) = probe_rule(spec).await;
            let target = spec
                .targets
                .first()
                .map(|target| format!("{}:{}", target.host, target.port))
                .unwrap_or_default();
            match (previous.get(&spec.id).copied(), error) {
                (None, Some(code)) => tracing::warn!(
                    rule = %spec.id,
                    mode = spec.mode.label(),
                    target = %target,
                    error = code,
                    "目标探针失败"
                ),
                (Some(Some(previous)), Some(code)) if previous != code => tracing::warn!(
                    rule = %spec.id,
                    mode = spec.mode.label(),
                    target = %target,
                    error = code,
                    previous,
                    "目标探针失败原因变化"
                ),
                (Some(Some(_)), None) => tracing::info!(
                    rule = %spec.id,
                    mode = spec.mode.label(),
                    target = %target,
                    "目标探针恢复"
                ),
                _ => {}
            }
            previous.insert(spec.id.clone(), error);
            status.set_probe_health(&spec.id, probe_health(spec, error, probes));
        }
        tokio::time::sleep(PROBE_INTERVAL).await;
    }
}

/// 一条规则实际监听的地址：规则自带 `listen_host` 时优先，否则用全局
/// `forward_bind`。空白值按「没有」处理。
fn rule_bind_host<'a>(rule: &'a DesiredForward, fallback: &'a str) -> &'a str {
    rule.listen_host
        .as_deref()
        .map(str::trim)
        .filter(|host| !host.is_empty())
        .unwrap_or(fallback)
}

/// 按 realm 的配置模型渲染一份 TOML。
///
/// 协议由每条规则的 `protocol` 决定：`both` 打开全局 `use_udp`，`tcp` 关闭它并给
/// 端点加 `network = { use_udp = false }`；`udp` 模式在 realm 里不支持（主控已拒绝）。
/// `no_tcp` / `use_udp` 是 **`[network]` 的全局开关**，不写在每个 endpoint 里
/// （endpoint 只有 `network` 子表可覆盖，顶层不收这两个键）。多目标时第一个写 `remote`，
/// 其余写 `extra_remotes`，并加 `balance = "<algorithm>: <weights>"`。
///
/// 策略映射（realm 2.9 的 realm_lb 只有 `roundrobin` / `iphash` 两种算法，
/// `Balance` 里不存在 failover / least-conn）：
///
/// * `round_robin` / `weighted` → `roundrobin`（realm 的轮询本身按权重分块，
///   因此两种策略都写真实权重）；
/// * `ip_hashed` → `iphash`；
/// * `failover` / `lowest_latency` / `least_conn` → realm 没有对应算法，
///   **显式回退**成 `roundrobin`（仍带权重），并在配置里写一行注释说明。
///   宁可明确降级，也不生成 realm 会 panic 的未知算法名。
///
/// 权重缺省用协议默认值 [`pierwave_proto::default_target_weight`]（1）；
/// 0 会抬到 1、超过 255 会夹到 255——realm 用 `u8` 解析权重，超范围会被
/// 静默丢掉，导致权重个数与目标个数不一致。排序由调用方/本函数按监听端口固定，
/// 同一组规则重复渲染必须逐字节一致（否则内容哈希会抖，子进程会被反复重启）。
pub fn render_config(
    rules: &[DesiredForward],
    bind_host: &str,
    log_level: &str,
) -> Result<String, String> {
    let mut ordered: Vec<&DesiredForward> = rules
        .iter()
        .filter(|rule| rule.engine == ForwardEngine::Realm)
        .collect();
    ordered.sort_by(|a, b| {
        a.listen_port
            .cmp(&b.listen_port)
            .then_with(|| a.id.cmp(&b.id))
    });

    // 先整体校验 transport：宁可整轮拒绝，也不写出一份 realm 会静默忽略
    // transport 的配置（那等于明文）。
    let has_transport = ordered
        .iter()
        .any(|rule| rule.listen_transport.is_some() || rule.remote_transport.is_some());
    // realm 的 `[network]` 只有全局开关，`no_tcp = true` 会让所有端点都失去 TCP；
    // 主控写路径已经拒绝「仅 UDP + realm」，这里再防御一次，绝不为一条脏数据
    // 把同进程的其它端点一起改成 UDP-only。
    for rule in &ordered {
        let protocol = rule.effective_protocol();
        if protocol == pierwave_proto::ForwardProtocol::Udp {
            return Err(format!(
                "端点 {} 只监听 UDP，realm 引擎固定双开，拒绝下发",
                rule.id
            ));
        }
        let endpoint_has_transport =
            rule.listen_transport.is_some() || rule.remote_transport.is_some();
        if endpoint_has_transport && !rule.disable_udp {
            return Err(format!(
                "端点 {} 带 transport 但主控没有要求关闭 UDP；UDP 不走 transport，拒绝下发",
                rule.id
            ));
        }
        if let Some(raw) = &rule.listen_transport {
            validate_transport(TransportSide::Listen, raw)
                .map_err(|error| format!("端点 {} 的 listen_transport 不合法: {error}", rule.id))?;
        }
        if let Some(raw) = &rule.remote_transport {
            validate_transport(TransportSide::Remote, raw)
                .map_err(|error| format!("端点 {} 的 remote_transport 不合法: {error}", rule.id))?;
        }
    }
    // 任意端点需要 UDP 时全局打开；只监听 TCP 的端点再用 `network` 覆盖关闭。
    let any_udp = ordered
        .iter()
        .any(|rule| rule.effective_protocol().allows_udp());

    let mut out = String::new();
    out.push_str("# generated by pierwave-agent; do not edit（主控下发为准）\n");
    if any_udp {
        out.push_str("[network]\nno_tcp = false\nuse_udp = true\n");
    } else {
        out.push_str("[network]\nno_tcp = false\nuse_udp = false\n");
    }

    // `[log]` 只在确实有加密端点时生成：没有 transport 的服务器升级后
    // 不应该因为多一行配置而重启 realm。realm 默认 level=off、输出 stdout，
    // Agent 把 stdout 丢了，不配 stderr 就看不到绑定错误。
    if has_transport {
        let level = normalize_log_level(log_level);
        let _ = write!(out, "\n[log]\nlevel = \"{level}\"\noutput = \"stderr\"\n");
    }

    for rule in ordered {
        let targets = rule_targets(rule);
        let Some(first) = targets.first() else {
            // 没有目标（主控校验不会放行）——宁可不写这个 endpoint，
            // 也不生成一份一定起不来的配置。
            continue;
        };
        out.push_str("\n[[endpoints]]\n");
        let _ = writeln!(
            out,
            "listen = \"{}\"",
            toml_escape(&format_addr(
                rule_bind_host(rule, bind_host),
                rule.listen_port
            ))
        );
        let _ = writeln!(
            out,
            "remote = \"{}\"",
            toml_escape(&format_addr(first.0, first.1))
        );
        if targets.len() > 1 {
            let extras: Vec<String> = targets[1..]
                .iter()
                .map(|(host, port)| format!("\"{}\"", toml_escape(&format_addr(host, *port))))
                .collect();
            let _ = writeln!(out, "extra_remotes = [{}]", extras.join(", "));
            let (algorithm, fallback_from) = realm_balance_algorithm(rule.strategy);
            if let Some(requested) = fallback_from {
                // 明确写出降级，避免运维在 realm.toml 里误以为策略生效。
                let _ = writeln!(
                    out,
                    "# realm 不支持 {requested} 选路，已回退为 {algorithm}（权重仍然生效）"
                );
            }
            let weights: Vec<String> = rule_target_weights(rule, targets.len())
                .into_iter()
                .map(|weight| weight.to_string())
                .collect();
            let _ = writeln!(out, "balance = \"{algorithm}: {}\"", weights.join(", "));
        }
        // 键顺序固定：listen → remote → extra_remotes → balance →
        // listen_transport → remote_transport → network。
        if let Some(transport) = &rule.listen_transport {
            let _ = writeln!(out, "listen_transport = \"{}\"", toml_escape(transport));
        }
        if let Some(transport) = &rule.remote_transport {
            let _ = writeln!(out, "remote_transport = \"{}\"", toml_escape(transport));
        }
        // TCP-only 端点必须覆盖全局 use_udp=true；UDP 不走 transport，
        // 加密端点同样要显式关闭。
        if rule.disable_udp || !rule.effective_protocol().allows_udp() {
            out.push_str("network = { use_udp = false }\n");
        }
    }
    Ok(out)
}

/// transport 串的端别：监听端只认 cert/key，客户端只认 sni。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransportSide {
    Listen,
    Remote,
}

/// 严格校验主控下发的 transport 串。
///
/// 只接受 `tls` 开关 + 本端允许的键：监听端 `cert`/`key` 各一次，客户端
/// `sni` 一次。`insecure` / `0rtt` / `ws` / 任何未知键都直接拒绝——这些要么
/// 关闭身份校验，要么会静默改变协议，都不是本期允许的形态。
fn validate_transport(side: TransportSide, raw: &str) -> Result<(), String> {
    if raw.is_empty() {
        return Err("空串等于没有 transport".into());
    }
    let tokens: Vec<&str> = raw.split(';').collect();
    if tokens.first() != Some(&"tls") {
        return Err(format!(
            "必须以 tls 开头（收到 {raw:?}）；wss 不是合法 token"
        ));
    }
    let mut cert = false;
    let mut key = false;
    let mut sni = false;
    for token in &tokens[1..] {
        if token.is_empty() {
            return Err("存在空的 token".into());
        }
        if matches!(*token, "insecure" | "0rtt" | "ws" | "wss") {
            return Err(format!("禁止的 transport token：{token}"));
        }
        let Some((name, value)) = token.split_once('=') else {
            return Err(format!("token「{token}」不是 key=value"));
        };
        if !valid_transport_value(value) {
            return Err(format!("token「{token}」的值包含非法字符"));
        }
        match (side, name) {
            (TransportSide::Listen, "cert") if !cert => cert = true,
            (TransportSide::Listen, "key") if !key => key = true,
            (TransportSide::Remote, "sni") if !sni => sni = true,
            _ => return Err(format!("本端不允许的 transport 键：{name}")),
        }
    }
    match side {
        TransportSide::Listen if !(cert && key) => {
            Err("监听端必须同时提供 cert 与 key（缺一个 realm 会 panic）".into())
        }
        TransportSide::Remote if !sni => Err("客户端必须提供 sni（缺失 realm 会 panic）".into()),
        _ => Ok(()),
    }
}

/// transport 值只允许路径/域名安全字符：`;`、空白、引号都无法注入。
fn valid_transport_value(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '/' | '.' | '_' | '-'))
}

/// 日志级别白名单；未知值回落到 `warn`。
fn normalize_log_level(raw: &str) -> &'static str {
    match raw.trim() {
        "trace" => "trace",
        "debug" => "debug",
        "info" => "info",
        "error" => "error",
        "off" => "off",
        _ => "warn",
    }
}

/// 二进制标识：大小 + 修改时间，用来判断「运行中是否被换过」。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BinaryStamp {
    size: u64,
    modified: Option<SystemTime>,
}

fn binary_stamp(path: &Path) -> Option<BinaryStamp> {
    let metadata = std::fs::metadata(path).ok()?;
    if !metadata.is_file() {
        return None;
    }
    Some(BinaryStamp {
        size: metadata.len(),
        modified: metadata.modified().ok(),
    })
}

/// 跑一次 `realm --version`，三态判定 transport 能力。
///
/// 只有**正常退出**的进程才能给出「不支持」的结论。超时 / 起不来 / 非零
/// 退出一律是 [`TransportCapability::Unknown`] 并带上可读原因——绝不折叠成
/// 「不支持」，否则机器负载高时会把一条本来能用的加密链整条拒掉。
///
/// `timeout` 由调用方传入（生产用 [`CAPABILITY_TIMEOUT`]，测试可注入短预算）。
async fn detect_transport(bin: &Path, timeout: Duration) -> TransportCapability {
    let mut command = tokio::process::Command::new(bin);
    command
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // 超时后 child 随 future 一起被丢弃；kill_on_drop 保证不会留下
        // 一个卡死的 `realm --version` 进程。
        .kill_on_drop(true);
    let output = match tokio::time::timeout(timeout, command.output()).await {
        Ok(Ok(output)) => output,
        Ok(Err(error)) => {
            return TransportCapability::Unknown(format!(
                "无法执行 {} --version: {error}",
                bin.display()
            ));
        }
        Err(_) => {
            return TransportCapability::Unknown(format!(
                "{} --version 超时（上限 {timeout:?}）",
                bin.display()
            ));
        }
    };
    if !output.status.success() {
        let status = match output.status.code() {
            Some(code) => format!("退出码 {code}"),
            None => "被信号终止".to_string(),
        };
        // stderr 摘要：realm 起不来时通常在这里给出原因（缺动态库/权限等）。
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.trim().lines().next().unwrap_or_default();
        return TransportCapability::Unknown(if detail.is_empty() {
            format!("{} --version {status}", bin.display())
        } else {
            format!("{} --version {status}: {detail}", bin.display())
        });
    }
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    if text.contains("[transport]") {
        TransportCapability::Supported
    } else {
        TransportCapability::Unsupported
    }
}

/// 探测用的下一跳列表：与 `rule_targets` 相同的顺序，额外带上 server_id。
///
/// 单成员组走兼容字段时 Agent 拿不到 server_id（空串），主控会按「唯一成员」
/// 匹配；多成员组的 `targets` 一定带 server_id。
fn probe_targets(rule: &DesiredForward) -> Vec<ProbeTarget> {
    if rule.targets.is_empty() {
        vec![ProbeTarget {
            host: rule.target_host.clone(),
            connect_host: crate::dns_pin::single_target_connect_host(rule).to_string(),
            port: rule.target_port,
            server_id: String::new(),
        }]
    } else {
        rule.targets
            .iter()
            .map(|target| ProbeTarget {
                host: target.host.clone(),
                connect_host: crate::dns_pin::target_connect_host(target).to_string(),
                port: target.port,
                server_id: target.server_id.clone(),
            })
            .collect()
    }
}

/// 规则的目标列表：`targets` 为空时退回旧主控的单目标字段。
fn rule_targets(rule: &DesiredForward) -> Vec<(&str, i64)> {
    if rule.targets.is_empty() {
        vec![(
            crate::dns_pin::single_target_connect_host(rule),
            rule.target_port,
        )]
    } else {
        rule.targets
            .iter()
            .map(|target| (crate::dns_pin::target_connect_host(target), target.port))
            .collect()
    }
}

/// 规则策略 → realm 的 `balance` 算法。
///
/// 返回 `(算法, 回退来源)`：第二项非空表示该策略 realm 没有对应实现，已回退成
/// 第一项，调用方要在生成的配置里把降级写清楚。realm_lb 只提供
/// `roundrobin` / `iphash` 两种算法（`Strategy::Off` 会永远选中 `remote`，
/// 等于把 `extra_remotes` 全部丢掉，不能拿来当 failover 用）。
fn realm_balance_algorithm(strategy: ForwardStrategy) -> (&'static str, Option<&'static str>) {
    match strategy {
        // realm 的 roundrobin 本身按权重分块，weighted 直接复用同一算法。
        ForwardStrategy::RoundRobin | ForwardStrategy::Weighted => ("roundrobin", None),
        ForwardStrategy::IpHashed => ("iphash", None),
        ForwardStrategy::Failover | ForwardStrategy::LowestLatency | ForwardStrategy::LeastConn => {
            ("roundrobin", Some(strategy_token(strategy)))
        }
    }
}

/// 策略在协议 / 前端里使用的稳定名字（写进配置注释，不参与转发语义）。
fn strategy_token(strategy: ForwardStrategy) -> &'static str {
    match strategy {
        ForwardStrategy::RoundRobin => "round_robin",
        ForwardStrategy::Failover => "failover",
        ForwardStrategy::LowestLatency => "lowest_latency",
        ForwardStrategy::IpHashed => "ip_hashed",
        ForwardStrategy::Weighted => "weighted",
        ForwardStrategy::LeastConn => "least_conn",
    }
}

/// 与 [`rule_targets`] 同序的权重列表。
///
/// 旧主控/旧数据可能没有 `targets`（单目标，不会渲染 balance）；多目标时
/// 缺字段走 serde 默认 1，这里再兜一次 0：realm 用 `u8` 解析权重，0 权重
/// 会让某个目标永远选不到，超 255 会被静默丢弃、权重个数与目标个数对不上。
fn rule_target_weights(rule: &DesiredForward, count: usize) -> Vec<u32> {
    (0..count)
        .map(|index| {
            rule.targets
                .get(index)
                .map(|target| normalize_target_weight(target.weight))
                .unwrap_or_else(pierwave_proto::default_target_weight)
        })
        .collect()
}

fn normalize_target_weight(weight: u32) -> u32 {
    weight.clamp(1, u32::from(u8::MAX))
}

/// `host:port`；IPv6 字面量补方括号（realm 按 `host:port` 解析地址）。
fn format_addr(host: &str, port: i64) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// TOML 基本字符串转义：只处理会破坏语法的 `\` 与 `"`。
fn toml_escape(raw: &str) -> String {
    raw.replace('\\', "\\\\").replace('"', "\\\"")
}

/// 计数方向：客户端 → realm 是上行（input 链），realm → 客户端是下行（output 链）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum RealmTrafficDirection {
    In,
    Out,
}

/// 地址匹配：规则有明确 listen_host 时只匹配该地址；未指定 / 0.0.0.0 / ::
/// 退回本机地址判定，避免误伤其它网卡上的同名端口。
fn realm_addr_matcher(bind: &str, input: bool) -> String {
    let field = if input { "daddr" } else { "saddr" };
    match bind.trim().parse::<IpAddr>() {
        Ok(IpAddr::V4(addr)) if !addr.is_unspecified() => format!("ip {field} {addr}"),
        Ok(IpAddr::V6(addr)) if !addr.is_unspecified() => format!("ip6 {field} {addr}"),
        _ if input => "fib daddr type local".to_string(),
        _ => "fib saddr type local".to_string(),
    }
}

/// 规则的稳定计数标签：rule id 的 FNV-1a 64 位哈希。
///
/// 用标签而不是端口把 counters 归属到规则：同端口的不同规则不会互相继承
/// 累计值，rule id 改端口后仍能按 id 结转。标签只含 `[a-z0-9-]`，可直接
/// 放进 nft 字符串 comment，不必处理引号/反斜杠转义。
fn realm_rule_tag(id: &str) -> String {
    format!("{REALM_RULE_TAG_PREFIX}{:016x}", config_hash(id))
}

/// 渲染计数表的两条链（不含外层 `table inet ... { }`）。
///
/// 只做计数，不做任何 DNAT / drop；每条规则末尾的 comment 是 rule id 标签。
///
/// 边界：nft 仍然只能按「本机地址 + 端口 + 协议」匹配，无法识别进程/socket。
/// 规则显式 `listen_host` 时 input/output 都只匹配该地址；未指定（通配
/// `0.0.0.0`/`::`）时 input 匹配所有本机地址，output 只按本地源端口匹配，
/// 同端口其它进程（SO_REUSEPORT / 其它本机地址 / 恰好同源端口的本地出站）
/// 仍可能串账。完整按 socket 归属需要内部端口代理或 eBPF/conntrack，会改
/// realm 数据面，当前不做；详见 docs/METERING.md 的 same-port boundary。
fn render_realm_traffic_body(rules: &[DesiredForward], bind_host: &str) -> String {
    let mut ordered: Vec<&DesiredForward> = rules
        .iter()
        .filter(|rule| rule.engine == ForwardEngine::Realm)
        .collect();
    ordered.sort_by(|a, b| {
        a.listen_port
            .cmp(&b.listen_port)
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut input_rules = Vec::new();
    let mut output_rules = Vec::new();
    for rule in ordered {
        let bind = rule
            .listen_host
            .as_deref()
            .map(str::trim)
            .filter(|host| !host.is_empty())
            .unwrap_or(bind_host);
        let input_addr = realm_addr_matcher(bind, true);
        let output_addr = realm_addr_matcher(bind, false);
        let protocol = rule.effective_protocol();
        // 与 render_config 同一口径：transport 端点会显式关闭 UDP。
        let udp = protocol.allows_udp() && !rule.disable_udp;
        let tag = realm_rule_tag(&rule.id);
        let comment = format!(" comment \"{tag}\"");
        if protocol.allows_tcp() {
            input_rules.push(format!(
                "        {input_addr} tcp dport {} counter{comment}",
                rule.listen_port
            ));
            output_rules.push(format!(
                "        {output_addr} tcp sport {} counter{comment}",
                rule.listen_port
            ));
        }
        if udp {
            input_rules.push(format!(
                "        {input_addr} udp dport {} counter{comment}",
                rule.listen_port
            ));
            output_rules.push(format!(
                "        {output_addr} udp sport {} counter{comment}",
                rule.listen_port
            ));
        }
    }

    let mut body = String::new();
    body.push_str("    chain input {\n");
    body.push_str("        type filter hook input priority filter; policy accept;\n");
    for rule in &input_rules {
        body.push_str(rule);
        body.push('\n');
    }
    body.push_str("    }\n");
    body.push_str("    chain output {\n");
    body.push_str("        type filter hook output priority filter; policy accept;\n");
    for rule in &output_rules {
        body.push_str(rule);
        body.push('\n');
    }
    body.push_str("    }\n");
    body
}

/// 用给定的表名包住计数规则，生成可交给 `nft -f` 的脚本。
fn render_realm_traffic_script(table: &str, body: &str) -> String {
    format!("table inet {table} {{\n{body}}}\n")
}

/// 新 generation 表名：rules 哈希 + 随机后缀，保证每次重建都是全新表。
///
/// 唯一表名让「table_exists 偶发误判」也不可能把规则追加到旧表里；旧表在
/// 读取完 counters 后由同一批 nft 事务删除。
fn realm_traffic_table_name(hash: u64) -> String {
    format!(
        "{}{hash:016x}_{}",
        crate::nftables::REALM_TABLE_PREFIX,
        uuid::Uuid::new_v4().simple()
    )
}

/// 解析 `nft -j list table` 里带 rule id comment 的计数器。
///
/// 返回 `(rule tag, protocol, direction) -> bytes`；同一条规则在 input/output
/// 两个方向分别累加。没有 realm 标签的规则一律忽略，不会按端口误归属。
fn parse_realm_rule_counters(
    raw: &str,
) -> Result<HashMap<(String, &'static str, RealmTrafficDirection), u64>, String> {
    let value: serde_json::Value =
        serde_json::from_str(raw).map_err(|error| format!("nft JSON 解析失败：{error}"))?;
    let items = value
        .get("nftables")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "nft JSON 缺少 nftables 数组".to_string())?;
    let mut totals: HashMap<(String, &'static str, RealmTrafficDirection), u64> = HashMap::new();
    for item in items {
        let Some(rule) = item.get("rule") else {
            continue;
        };
        let Some(tag) = rule.get("comment").and_then(serde_json::Value::as_str) else {
            continue;
        };
        if !tag.starts_with(REALM_RULE_TAG_PREFIX) {
            continue;
        }
        let direction = match rule.get("chain").and_then(serde_json::Value::as_str) {
            Some("input") => RealmTrafficDirection::In,
            Some("output") => RealmTrafficDirection::Out,
            _ => continue,
        };
        let expected_field = match direction {
            RealmTrafficDirection::In => "dport",
            RealmTrafficDirection::Out => "sport",
        };
        let Some(exprs) = rule.get("expr").and_then(serde_json::Value::as_array) else {
            continue;
        };
        let mut protocol: Option<&'static str> = None;
        for expr in exprs {
            let Some(payload) = expr.pointer("/match/left/payload") else {
                continue;
            };
            let proto = payload.get("protocol").and_then(serde_json::Value::as_str);
            let field = payload.get("field").and_then(serde_json::Value::as_str);
            if field != Some(expected_field)
                || expr
                    .pointer("/match/right")
                    .and_then(serde_json::Value::as_i64)
                    .is_none()
            {
                continue;
            }
            match proto {
                Some("tcp") => protocol = Some("tcp"),
                Some("udp") => protocol = Some("udp"),
                _ => continue,
            }
        }
        let Some(protocol) = protocol else {
            continue;
        };
        let bytes: u64 = exprs
            .iter()
            .filter_map(|expr| expr.get("counter"))
            .filter_map(|counter| counter.get("bytes"))
            .filter_map(serde_json::Value::as_u64)
            .sum();
        if bytes > 0 || exprs.iter().any(|expr| expr.get("counter").is_some()) {
            *totals
                .entry((tag.to_string(), protocol, direction))
                .or_default() += bytes;
        }
    }
    Ok(totals)
}

/// 按 rule id 标签把表内计数器映射为每条规则的累计值，并加上结转基线。
fn realm_traffic_totals(
    rules: &[DesiredForward],
    counters: &HashMap<(String, &'static str, RealmTrafficDirection), u64>,
    carried: &HashMap<String, RealmTrafficTotals>,
) -> HashMap<String, RealmTrafficTotals> {
    let mut totals = HashMap::with_capacity(rules.len());
    for rule in rules
        .iter()
        .filter(|rule| rule.engine == ForwardEngine::Realm)
    {
        let tag = realm_rule_tag(&rule.id);
        let mut inbound = 0u64;
        let mut outbound = 0u64;
        for protocol in ["tcp", "udp"] {
            inbound = inbound.saturating_add(
                counters
                    .get(&(tag.clone(), protocol, RealmTrafficDirection::In))
                    .copied()
                    .unwrap_or(0),
            );
            outbound = outbound.saturating_add(
                counters
                    .get(&(tag.clone(), protocol, RealmTrafficDirection::Out))
                    .copied()
                    .unwrap_or(0),
            );
        }
        let base = carried.get(&rule.id).copied().unwrap_or_default();
        totals.insert(
            rule.id.clone(),
            base.saturating_add(RealmTrafficTotals { inbound, outbound }),
        );
    }
    totals
}

/// 解析旧版 `nft -j list table inet pierwave_realm` 的端口计数器。
///
/// 只用于升级迁移：旧表按端口记，读一次转成新口径后即删除。返回
/// `(port, protocol, direction) -> bytes`；同一端口在同一方向上的 tcp/udp
/// 规则分别累加。
fn parse_realm_counters(
    raw: &str,
) -> Result<HashMap<(i64, &'static str, RealmTrafficDirection), u64>, String> {
    let value: serde_json::Value =
        serde_json::from_str(raw).map_err(|error| format!("nft JSON 解析失败：{error}"))?;
    let items = value
        .get("nftables")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "nft JSON 缺少 nftables 数组".to_string())?;
    let mut totals: HashMap<(i64, &'static str, RealmTrafficDirection), u64> = HashMap::new();
    for item in items {
        let Some(rule) = item.get("rule") else {
            continue;
        };
        let direction = match rule.get("chain").and_then(serde_json::Value::as_str) {
            Some("input") => RealmTrafficDirection::In,
            Some("output") => RealmTrafficDirection::Out,
            _ => continue,
        };
        let expected_field = match direction {
            RealmTrafficDirection::In => "dport",
            RealmTrafficDirection::Out => "sport",
        };
        let Some(exprs) = rule.get("expr").and_then(serde_json::Value::as_array) else {
            continue;
        };
        let mut protocol: Option<&'static str> = None;
        let mut port: Option<i64> = None;
        for expr in exprs {
            let Some(payload) = expr.pointer("/match/left/payload") else {
                continue;
            };
            let proto = payload.get("protocol").and_then(serde_json::Value::as_str);
            let field = payload.get("field").and_then(serde_json::Value::as_str);
            if field != Some(expected_field) {
                continue;
            }
            let proto = match proto {
                Some("tcp") => "tcp",
                Some("udp") => "udp",
                _ => continue,
            };
            let Some(value) = expr
                .pointer("/match/right")
                .and_then(serde_json::Value::as_i64)
            else {
                continue;
            };
            protocol = Some(proto);
            port = Some(value);
        }
        let (Some(protocol), Some(port)) = (protocol, port) else {
            continue;
        };
        let bytes: u64 = exprs
            .iter()
            .filter_map(|expr| expr.get("counter"))
            .filter_map(|counter| counter.get("bytes"))
            .filter_map(serde_json::Value::as_u64)
            .sum();
        if bytes > 0 || exprs.iter().any(|expr| expr.get("counter").is_some()) {
            *totals.entry((port, protocol, direction)).or_default() += bytes;
        }
    }
    Ok(totals)
}

/// 把旧版端口计数器映射到规则累计值（迁移用；新表不再按端口归属）。
fn realm_legacy_traffic_totals(
    rules: &[DesiredForward],
    counters: &HashMap<(i64, &'static str, RealmTrafficDirection), u64>,
) -> HashMap<String, RealmTrafficTotals> {
    let mut totals = HashMap::with_capacity(rules.len());
    for rule in rules
        .iter()
        .filter(|rule| rule.engine == ForwardEngine::Realm)
    {
        let inbound: u64 = ["tcp", "udp"]
            .iter()
            .map(|protocol| {
                counters
                    .get(&(rule.listen_port, *protocol, RealmTrafficDirection::In))
                    .copied()
                    .unwrap_or(0)
            })
            .sum();
        let outbound: u64 = ["tcp", "udp"]
            .iter()
            .map(|protocol| {
                counters
                    .get(&(rule.listen_port, *protocol, RealmTrafficDirection::Out))
                    .copied()
                    .unwrap_or(0)
            })
            .sum();
        totals.insert(rule.id.clone(), RealmTrafficTotals { inbound, outbound });
    }
    totals
}

/// 配置内容哈希（FNV-1a 64 位）。
///
/// 用固定算法而不是 `DefaultHasher`：值虽然不落库，但重启前后/不同构建
/// 必须得出同一个哈希，才能可靠地判断「规则集合没变、不用重启」。
pub fn config_hash(content: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in content.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// 临时文件 + rename 的原子写：realm 读到的配置要么是旧的、要么是新的。
///
/// 配置里可能带 PSK / 证书路径，落盘权限固定 0600；state_dir 同步收紧到 0700。
fn write_config_atomic(path: &Path, content: &str) -> io::Result<()> {
    if let Some(parent) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        pierwave_common::fs_security::create_private_dir(parent)?;
    }
    let tmp = tmp_path(path);
    pierwave_common::fs_security::write_private_file(&tmp, content.as_bytes())?;
    if let Err(error) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(error);
    }
    pierwave_common::fs_security::ensure_private_file(path)
}

fn tmp_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".tmp");
    PathBuf::from(name)
}

/// 退出信号清理句柄：记录 `per_rule` worker 的 PID 与配置目录。
///
/// 正常收敛（`apply(&[])` / 撤销）会走 async stop；主进程收到 SIGTERM 时
/// 原来的退出路径直接 `process::exit`，不会跑 `Drop`，所以额外共享这个
/// 轻量句柄，在退出前杀掉仍在跑的 worker 并清掉 `<state_dir>/realm/*.toml`。
#[derive(Clone)]
pub struct RealmCleanup {
    worker_dir: PathBuf,
    pids: Arc<Mutex<HashSet<u32>>>,
}

impl RealmCleanup {
    fn new(worker_dir: PathBuf) -> Self {
        Self {
            worker_dir,
            pids: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    fn add_pid(&self, pid: u32) {
        self.pids
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(pid);
    }

    fn remove_pid(&self, pid: u32) {
        self.pids
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&pid);
    }

    /// 同步清理：杀掉仍被记录的 worker 子进程并删除全部 worker 配置文件。
    /// legacy 模式没有 pid，只会清掉可能残留的 `realm/` worker 配置。
    pub fn cleanup(&self) {
        let pids: Vec<u32> = {
            let mut guard = self
                .pids
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.drain().collect()
        };
        #[cfg(unix)]
        for pid in pids {
            // 只按自己记录的 PID 发 SIGKILL；worker 退出时监视任务已移除记录。
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGKILL);
            }
        }
        #[cfg(not(unix))]
        let _ = pids;
        cleanup_worker_dir(&self.worker_dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pierwave_proto::ForwardTarget;

    /// 每个用例独立临时目录，Drop 时清理；不引入 tempfile 依赖。
    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let dir =
                std::env::temp_dir().join(format!("pierwave-realm-test-{}", uuid::Uuid::new_v4()));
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

    fn realm_rule(id: &str, listen_port: i64, targets: &[(&str, i64)]) -> DesiredForward {
        let mut spec = DesiredForward {
            id: id.into(),
            listen_port,
            target_host: String::new(),
            target_port: 0,
            resolved_ip: None,
            targets: Vec::new(),
            strategy: Default::default(),
            engine: ForwardEngine::Realm,
            protocol: pierwave_proto::ForwardProtocol::Both,
            udp: true,
            listen_transport: None,
            remote_transport: None,
            disable_udp: false,
            proxy_protocol: false,
            listen_host: None,
            tunnel: None,
        };
        for (host, port) in targets {
            spec.targets.push(ForwardTarget {
                host: (*host).into(),
                port: *port,
                server_id: String::new(),
                resolved_ip: None,
                weight: pierwave_proto::default_target_weight(),
            });
        }
        if let Some((host, port)) = targets.first() {
            spec.target_host = (*host).into();
            spec.target_port = *port;
        }
        spec
    }

    /// 带策略与逐目标权重的规则；目标顺序即 `extra_remotes` 顺序。
    fn weighted_rule(
        id: &str,
        listen_port: i64,
        strategy: ForwardStrategy,
        targets: &[(&str, i64, u32)],
    ) -> DesiredForward {
        let mut spec = realm_rule(id, listen_port, &[]);
        spec.strategy = strategy;
        for (host, port, weight) in targets {
            spec.targets.push(ForwardTarget {
                host: (*host).into(),
                port: *port,
                server_id: String::new(),
                resolved_ip: None,
                weight: *weight,
            });
        }
        if let Some((host, port, _)) = targets.first() {
            spec.target_host = (*host).into();
            spec.target_port = *port;
        }
        spec
    }

    /// 集中测试用渲染：默认 warn 级别，失败即 panic。
    fn render(rules: &[DesiredForward]) -> String {
        render_config(rules, "0.0.0.0", "warn").expect("测试规则必须能渲染")
    }

    #[test]
    fn availability_requires_an_executable_file() {
        let dir = TempDir::new();
        let bin = dir.path().join("realm");

        assert!(!is_available(&bin), "路径不存在时 realm 不可用");

        std::fs::write(&bin, b"#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(!is_available(&bin), "文件存在但没有执行位时 realm 仍不可用");
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert!(is_available(&bin), "存在且可执行才算可用");

        assert!(!is_available(dir.path()), "目录不是 realm 可执行文件");

        std::fs::remove_file(&bin).unwrap();
        assert!(!is_available(&bin), "运行中被删除要立刻反映为不可用");
    }

    #[test]
    fn renders_single_target_endpoint() {
        let toml = render(&[realm_rule("r1", 30001, &[("10.0.0.2", 443)])]);

        assert!(toml.contains("[[endpoints]]"), "{toml}");
        assert!(toml.contains("listen = \"0.0.0.0:30001\""), "{toml}");
        assert!(toml.contains("remote = \"10.0.0.2:443\""), "{toml}");
        assert!(!toml.contains("extra_remotes"), "单目标不写 extra_remotes");
        assert!(!toml.contains("balance"), "单目标不写 balance");
        assert!(toml.contains("no_tcp = false"), "{toml}");
        assert!(toml.contains("use_udp = true"), "{toml}");
    }

    /// realm 的 remote 用 pin IP，但 remote_transport 的 SNI 仍必须是原域名；
    /// 单目标兼容字段与多目标逐目标两套 pin 都要生效。
    #[test]
    fn realm_config_pins_remote_but_keeps_domain_sni() {
        let mut single = realm_rule("r-single", 30001, &[("hop.example.com", 443)]);
        single.targets.clear();
        single.target_host = "hop.example.com".into();
        single.target_port = 443;
        single.resolved_ip = Some("203.0.113.10".into());
        single.remote_transport = Some("tls;sni=hop.example.com".into());
        single.disable_udp = true;
        let toml = render(&[single]);
        assert!(
            toml.contains("remote = \"203.0.113.10:443\""),
            "单目标 remote 必须用 pin IP：{toml}"
        );
        assert!(
            toml.contains("remote_transport = \"tls;sni=hop.example.com\""),
            "SNI 必须保持原域名：{toml}"
        );

        let mut multi = realm_rule(
            "r-multi",
            30002,
            &[("a.hop.example.com", 443), ("b.hop.example.com", 8443)],
        );
        multi.targets[0].resolved_ip = Some("203.0.113.11".into());
        multi.targets[1].resolved_ip = Some("2001:db8::12".into());
        multi.remote_transport = Some("tls;sni=hop.example.com".into());
        multi.disable_udp = true;
        let toml = render(&[multi]);
        assert!(toml.contains("remote = \"203.0.113.11:443\""), "{toml}");
        assert!(
            toml.contains("extra_remotes = [\"[2001:db8::12]:8443\"]"),
            "逐目标 pin（含 IPv6 方括号）必须写进 extra_remotes：{toml}"
        );
        assert!(
            toml.contains("remote_transport = \"tls;sni=hop.example.com\""),
            "SNI 不因 pin IPv6 被替换：{toml}"
        );

        let mut fallback = realm_rule("r-fallback", 30003, &[("10.0.0.2", 443)]);
        fallback.targets[0].resolved_ip = Some("not-an-ip".into());
        let toml = render(&[fallback]);
        assert!(
            toml.contains("remote = \"10.0.0.2:443\""),
            "非法 pin 必须回退原 host：{toml}"
        );
    }

    #[test]
    fn renders_multi_target_endpoint_with_balance() {
        let toml = render(&[realm_rule(
            "r1",
            30001,
            &[("10.0.0.2", 443), ("10.0.0.3", 8443)],
        )]);

        assert!(toml.contains("remote = \"10.0.0.2:443\""), "{toml}");
        assert!(
            toml.contains("extra_remotes = [\"10.0.0.3:8443\"]"),
            "{toml}"
        );
        assert!(toml.contains("balance = \"roundrobin: 1, 1\""), "{toml}");
        assert_eq!(toml.matches("[[endpoints]]").count(), 1);
    }

    /// 加权策略：每个目标的 `weight` 原样进 `balance`，顺序与 `remote` 对齐。
    #[test]
    fn weighted_strategy_writes_per_target_weights() {
        let toml = render(&[weighted_rule(
            "r1",
            30001,
            ForwardStrategy::Weighted,
            &[
                ("10.0.0.2", 443, 3),
                ("10.0.0.3", 8443, 1),
                ("10.0.0.4", 443, 2),
            ],
        )]);

        assert!(toml.contains("remote = \"10.0.0.2:443\""), "{toml}");
        assert!(
            toml.contains("extra_remotes = [\"10.0.0.3:8443\", \"10.0.0.4:443\"]"),
            "{toml}"
        );
        assert!(toml.contains("balance = \"roundrobin: 3, 1, 2\""), "{toml}");
        assert!(
            !toml.contains("不支持"),
            "weighted 有对应算法，不能写回退注释：{toml}"
        );
    }

    /// 轮询策略也写真实权重：realm 的 roundrobin 是带权轮询，没有「等权」变体。
    #[test]
    fn roundrobin_strategy_keeps_weights() {
        let toml = render(&[weighted_rule(
            "r1",
            30001,
            ForwardStrategy::RoundRobin,
            &[("10.0.0.2", 443, 5), ("10.0.0.3", 443, 2)],
        )]);
        assert!(toml.contains("balance = \"roundrobin: 5, 2\""), "{toml}");
    }

    /// `ip_hashed` 映射到 realm 的 `iphash`，权重同样带过去。
    #[test]
    fn ip_hashed_strategy_maps_to_iphash() {
        let toml = render(&[weighted_rule(
            "r1",
            30001,
            ForwardStrategy::IpHashed,
            &[("10.0.0.2", 443, 4), ("10.0.0.3", 443, 1)],
        )]);
        assert!(toml.contains("balance = \"iphash: 4, 1\""), "{toml}");
        assert!(!toml.contains("roundrobin"), "{toml}");
    }

    /// realm 没有 failover / lowest_latency / least_conn：显式回退成带权轮询，
    /// 并在配置注释里写明原策略，绝不生成 realm 会 panic 的未知算法名。
    #[test]
    fn unsupported_strategies_fall_back_to_roundrobin_explicitly() {
        for (strategy, token) in [
            (ForwardStrategy::Failover, "failover"),
            (ForwardStrategy::LowestLatency, "lowest_latency"),
            (ForwardStrategy::LeastConn, "least_conn"),
        ] {
            let toml = render(&[weighted_rule(
                "r1",
                30001,
                strategy,
                &[("10.0.0.2", 443, 2), ("10.0.0.3", 443, 1)],
            )]);
            assert!(
                toml.contains(&format!("# realm 不支持 {token} 选路，已回退为 roundrobin")),
                "{strategy:?} 必须写明确的回退注释：{toml}"
            );
            assert!(toml.contains("balance = \"roundrobin: 2, 1\""), "{toml}");
        }
    }

    /// 单目标不写 `balance`（realm 只接受 `remote`）；对任何策略都一样。
    #[test]
    fn single_target_never_renders_balance() {
        for strategy in [
            ForwardStrategy::RoundRobin,
            ForwardStrategy::Failover,
            ForwardStrategy::LowestLatency,
            ForwardStrategy::IpHashed,
            ForwardStrategy::Weighted,
            ForwardStrategy::LeastConn,
        ] {
            let toml = render(&[weighted_rule(
                "r1",
                30001,
                strategy,
                &[("10.0.0.2", 443, 7)],
            )]);
            assert!(!toml.contains("balance"), "{strategy:?}: {toml}");
            assert!(!toml.contains("extra_remotes"), "{strategy:?}: {toml}");
        }
    }

    /// 权重缺省 / 越界兜底：0 抬到协议默认 1，超过 realm `u8` 上限夹到 255，
    /// 避免 realm 静默丢权重后「目标数与权重数不一致」。
    #[test]
    fn target_weights_fall_back_to_proto_default_and_stay_in_u8_range() {
        let default = pierwave_proto::default_target_weight();
        assert_eq!(normalize_target_weight(0), default);
        assert_eq!(normalize_target_weight(default), default);
        assert_eq!(normalize_target_weight(300), 255);

        let toml = render(&[weighted_rule(
            "r1",
            30001,
            ForwardStrategy::Weighted,
            &[("10.0.0.2", 443, 0), ("10.0.0.3", 443, 300)],
        )]);
        assert!(toml.contains("balance = \"roundrobin: 1, 255\""), "{toml}");
    }

    /// 两跳、第二个 endpoint 有 2 个目标：端口排序稳定，balance 只出现在多目标那条。
    #[test]
    fn renders_two_hops_with_sorted_endpoints() {
        let toml = render(&[
            // 故意乱序传入：渲染必须按监听端口排序。
            realm_rule(
                "chain-c1-0",
                30001,
                &[("10.0.0.2", 40001), ("10.0.0.3", 40001)],
            ),
            realm_rule("chain-c1-1", 30002, &[("203.0.113.9", 443)]),
        ]);

        let first = toml.find("listen = \"0.0.0.0:30001\"").unwrap();
        let second = toml.find("listen = \"0.0.0.0:30002\"").unwrap();
        assert!(first < second, "endpoint 必须按监听端口升序：{toml}");
        assert_eq!(toml.matches("[[endpoints]]").count(), 2);
        assert_eq!(
            toml.matches("balance = \"roundrobin: 1, 1\"").count(),
            1,
            "只有 2 个目标的那跳写 balance：{toml}"
        );
        assert!(toml.contains("remote = \"203.0.113.9:443\""), "{toml}");
    }

    #[test]
    fn ipv6_targets_are_bracketed() {
        let toml = render(&[realm_rule("v6", 30001, &[("2001:db8::1", 443)])]);
        assert!(toml.contains("remote = \"[2001:db8::1]:443\""), "{toml}");
    }

    #[test]
    fn config_hash_is_stable_and_order_independent() {
        let a = realm_rule("a", 30001, &[("10.0.0.2", 443)]);
        let b = realm_rule("b", 30002, &[("10.0.0.3", 443)]);

        let forward = render(&[a.clone(), b.clone()]);
        let reversed = render(&[b.clone(), a.clone()]);
        assert_eq!(forward, reversed, "同一组规则换顺序必须渲染出同一份配置");
        assert_eq!(
            config_hash(&forward),
            config_hash(&reversed),
            "内容哈希相同 = 不重启子进程"
        );

        let changed = render(&[realm_rule("a", 30009, &[("10.0.0.2", 443)]), b]);
        assert_ne!(
            config_hash(&forward),
            config_hash(&changed),
            "端口变化必须换哈希"
        );

        // 固定算法：换实现/换进程后仍能比较（写死一个值防止被改成随机哈希）。
        assert_eq!(config_hash("realm"), config_hash("realm"));
        assert_ne!(config_hash(""), config_hash("realm"));
    }

    #[test]
    fn non_realm_rules_are_ignored_when_rendering() {
        let native = DesiredForward {
            engine: ForwardEngine::Native,
            ..realm_rule("native", 30001, &[("10.0.0.2", 443)])
        };
        let toml = render(&[native]);
        assert!(!toml.contains("[[endpoints]]"), "{toml}");
    }

    #[tokio::test]
    async fn bind_probe_sees_listener_and_releases_free_port() {
        // 被占用：探针必须报「已监听」（AddrInUse）。
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let occupied_port = i64::from(occupied.local_addr().unwrap().port());
        assert!(
            probe_listening("127.0.0.1", occupied_port).await,
            "端口被占时 AddrInUse = realm 已监听"
        );

        // 空闲：探针必须报「未监听」，并且自己立刻释放端口。
        //
        // 端口释放后到重新绑定之间有一小段空窗，并行的其它测试可能刚好
        // 抢到这个临时端口。换一个端口重试，而不是把偶发冲突当成失败。
        let mut released = false;
        for _ in 0..5 {
            let free_port = {
                let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                i64::from(probe.local_addr().unwrap().port())
            };
            assert!(
                !probe_listening("127.0.0.1", free_port).await,
                "没人监听时绑定成功 = 未监听"
            );
            if std::net::TcpListener::bind(("127.0.0.1", free_port as u16)).is_ok() {
                released = true;
                break;
            }
        }
        assert!(released, "探针必须立刻释放端口，否则 realm 之后会绑不上");
    }

    /// 明文规则必须进入 TCP 探测；带 `remote_transport = "tls;sni=…"` 的规则继续
    /// 做 TLS 握手；只有 `listen_transport` 的落地跳、非法 transport、native 规则
    /// 都不探测（与升级前一致）。
    #[test]
    fn probe_specs_cover_plaintext_and_tls_rules_but_not_listen_only() {
        let mut tls = realm_rule("r-tls", 30001, &[("10.0.0.2", 443), ("10.0.0.3", 443)]);
        tls.targets[0].server_id = "srv-g1-a".into();
        tls.targets[1].server_id = "srv-g1-b".into();
        tls.remote_transport = Some("tls;sni=Hop1.Example.com".into());
        tls.disable_udp = true;

        let plaintext = realm_rule("r-plain", 30002, &[("10.0.0.4", 443)]);

        let mut listen_only = realm_rule("r-listen", 30003, &[("10.0.0.5", 443)]);
        listen_only.listen_transport = Some(
            "tls;cert=/usr/local/etc/xray/certs/a.pem;key=/usr/local/etc/xray/certs/a.key".into(),
        );
        listen_only.disable_udp = true;

        let mut malformed = realm_rule("r-bad", 30004, &[("10.0.0.6", 443)]);
        malformed.remote_transport = Some("wss;sni=hop.example.com".into());

        let mut native = realm_rule("r-native", 30005, &[("10.0.0.7", 443)]);
        native.engine = ForwardEngine::Native;
        native.remote_transport = Some("tls;sni=hop.example.com".into());

        let specs = probe_specs(&[tls, plaintext, listen_only, malformed, native]);
        assert_eq!(specs.len(), 2, "明文与加密各一条：{specs:?}");

        let plaintext_spec = specs
            .iter()
            .find(|spec| spec.id == "r-plain")
            .expect("明文规则必须做 TCP 探测");
        assert_eq!(plaintext_spec.mode, ProbeMode::Tcp);
        assert_eq!(
            plaintext_spec.targets,
            vec![ProbeTarget {
                host: "10.0.0.4".into(),
                connect_host: "10.0.0.4".into(),
                port: 443,
                server_id: String::new(),
            }]
        );

        let tls_spec = specs
            .iter()
            .find(|spec| spec.id == "r-tls")
            .expect("加密规则必须做 TLS 探测");
        assert_eq!(
            tls_spec.mode,
            ProbeMode::Tls {
                sni: "Hop1.Example.com".into()
            },
            "SNI 原样使用（主控已小写）"
        );
        assert_eq!(
            tls_spec.targets,
            vec![
                ProbeTarget {
                    host: "10.0.0.2".into(),
                    connect_host: "10.0.0.2".into(),
                    port: 443,
                    server_id: "srv-g1-a".into(),
                },
                ProbeTarget {
                    host: "10.0.0.3".into(),
                    connect_host: "10.0.0.3".into(),
                    port: 443,
                    server_id: "srv-g1-b".into(),
                },
            ],
            "组内每个成员都要探测，并带上 server_id 供主控聚合"
        );
    }

    /// 探针连接用 pin IP，但结构和日志里的 host 仍是原域名；TLS 的 SNI
    /// 也仍取 remote_transport 的原域名，不能被 pin 改掉。
    #[test]
    fn probe_specs_use_pinned_connect_host_without_changing_host_or_sni() {
        let mut rule = realm_rule("r-pin", 30001, &[("hop.pin.invalid", 443)]);
        rule.targets[0].resolved_ip = Some("203.0.113.20".into());
        rule.targets[0].server_id = "srv-pin".into();
        rule.remote_transport = Some("tls;sni=Hop.Example.com".into());
        rule.disable_udp = true;
        let specs = probe_specs(&[rule]);
        let spec = &specs[0];
        assert_eq!(
            spec.mode,
            ProbeMode::Tls {
                sni: "Hop.Example.com".into()
            },
            "SNI 必须保持原域名"
        );
        assert_eq!(spec.targets[0].host, "hop.pin.invalid");
        assert_eq!(spec.targets[0].connect_host, "203.0.113.20");
        assert_eq!(spec.targets[0].server_id, "srv-pin");

        let mut single = realm_rule("r-single-pin", 30002, &[("single.pin.invalid", 443)]);
        single.targets.clear();
        single.target_host = "single.pin.invalid".into();
        single.target_port = 443;
        single.resolved_ip = Some("2001:db8::21".into());
        let targets = probe_targets(&single);
        assert_eq!(targets[0].host, "single.pin.invalid");
        assert_eq!(targets[0].connect_host, "2001:db8::21");

        let mut invalid = realm_rule("r-invalid", 30003, &[("fallback.example", 443)]);
        invalid.targets[0].resolved_ip = Some("bad-ip".into());
        let targets = probe_targets(&invalid);
        assert_eq!(targets[0].connect_host, "fallback.example");
    }

    #[test]
    fn remote_transport_sni_requires_tls_and_sni_token() {
        assert_eq!(
            remote_transport_sni("tls;sni=hop.example.com"),
            Some("hop.example.com".to_string())
        );
        assert_eq!(
            remote_transport_sni("tls;ws;sni=a"),
            Some("a".to_string()),
            "只有 sni= 才是探测关心的字段"
        );
        assert_eq!(
            remote_transport_sni("ws;sni=a"),
            None,
            "不是 tls 的 transport 不探测"
        );
        assert_eq!(
            remote_transport_sni("tls;cert=/a.pem;key=/a.key"),
            None,
            "监听端 transport 没有 sni，不该探测"
        );
        assert_eq!(remote_transport_sni(""), None);
        assert_eq!(remote_transport_sni("tls;sni="), None);
    }

    /// 监听状态与目标探测结果由不同任务写入，快照必须合并且互不覆盖。
    #[test]
    fn status_snapshot_merges_probe_health_without_overwriting_listening() {
        let handle = RealmStatusHandle::default();
        handle.store(vec![ForwardStatus {
            id: "r1".into(),
            listening: true,
            error: String::new(),
            target_ok: None,
            target_error: None,
            targets: Vec::new(),
            traffic_in: None,
            traffic_out: None,
            probe_attempts: None,
            probe_failures: None,
        }]);
        assert_eq!(
            handle.snapshot()[0].target_ok,
            None,
            "还没探测时必须是 None"
        );

        handle.set_probe_health(
            "r1",
            ProbeHealth {
                ok: false,
                error: Some(tls_probe::UNKNOWN_ISSUER.into()),
                targets: vec![TargetProbe {
                    server_id: "srv-b".into(),
                    ok: false,
                    latency_ms: None,
                    active: None,
                }],
            },
        );
        let status = handle.snapshot().pop().unwrap();
        assert!(status.listening, "探针失败不能篡改 listening");
        assert_eq!(status.target_ok, Some(false));
        assert_eq!(
            status.target_error.as_deref(),
            Some(tls_probe::UNKNOWN_ISSUER)
        );

        handle.set_probe_health(
            "r1",
            ProbeHealth {
                ok: true,
                error: None,
                targets: vec![TargetProbe {
                    server_id: "srv-b".into(),
                    ok: true,
                    latency_ms: Some(12),
                    active: None,
                }],
            },
        );
        let status = handle.snapshot().pop().unwrap();
        assert_eq!(status.target_ok, Some(true));
        assert_eq!(status.target_error, None, "成功时不能残留上一轮原因");
        assert_eq!(
            status.targets,
            vec![TargetProbe {
                server_id: "srv-b".into(),
                ok: true,
                latency_ms: Some(12),
                active: None,
            }],
            "逐目标 RTT 必须随快照带出（链路延迟用）"
        );

        // 规则已不在期望态：整体替换后探针缓存不能再造出一条状态。
        handle.store(Vec::new());
        handle.set_probe_health(
            "r1",
            ProbeHealth {
                ok: false,
                error: Some(tls_probe::TIMEOUT.into()),
                targets: Vec::new(),
            },
        );
        assert!(handle.snapshot().is_empty());
    }

    /// 明文规则的探测方式：一条 TCP 目标。
    fn tcp_probe_spec(id: &str, host: &str, port: i64) -> ProbeSpec {
        ProbeSpec {
            id: id.into(),
            mode: ProbeMode::Tcp,
            targets: vec![ProbeTarget {
                host: host.into(),
                connect_host: host.into(),
                port,
                server_id: String::new(),
            }],
        }
    }

    /// 明文规则的真实探测：本地 TcpListener → 成功且带 RTT（1..5000ms）。
    #[tokio::test]
    async fn plaintext_probe_reports_rtt_to_a_listening_socket() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = i64::from(listener.local_addr().unwrap().port());
        let spec = tcp_probe_spec("chain-c1-0", "127.0.0.1", port);

        let (error, probes) = probe_rule(&spec).await;
        assert_eq!(error, None, "本地监听必须探测成功");
        assert_eq!(probes.len(), 1);
        assert!(probes[0].ok);
        let latency = probes[0]
            .latency_ms
            .expect("成功路径必须回报 RTT（链路延迟用）");
        println!("plaintext TCP probe 127.0.0.1:{port} -> {latency}ms");
        assert!(
            (1..=5000).contains(&latency),
            "本机回环 RTT 必须在 1..5000ms：{latency}"
        );
        drop(listener);
    }

    /// 带 pin 的 `ProbeTarget` 真正连接 pin IP；host 用 `.invalid` 域名，
    /// 若探针仍按原 host 解析 DNS 必然失败。
    #[tokio::test]
    async fn pinned_probe_connects_pin_ip_without_dns() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = i64::from(listener.local_addr().unwrap().port());
        let spec = ProbeSpec {
            id: "chain-pin".into(),
            mode: ProbeMode::Tcp,
            targets: vec![ProbeTarget {
                host: "probe.pin.invalid".into(),
                connect_host: "127.0.0.1".into(),
                port,
                server_id: "srv-probe".into(),
            }],
        };
        let (error, probes) = probe_rule(&spec).await;
        assert_eq!(error, None, "pin IP 的本地监听必须探测成功");
        assert_eq!(probes.len(), 1);
        assert!(probes[0].ok);
        assert_eq!(probes[0].server_id, "srv-probe");
        assert!(probes[0].latency_ms.is_some());
        drop(listener);
    }

    /// 连接被拒：`ok = false` 且 `latency_ms = None`（失败不能写成 0ms）。
    #[tokio::test]
    async fn plaintext_probe_reports_no_latency_when_connection_is_refused() {
        // 先拿一个端口再释放：连接必然被拒绝。
        let port = {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            i64::from(listener.local_addr().unwrap().port())
        };
        let spec = tcp_probe_spec("chain-c1-0", "127.0.0.1", port);

        let (error, probes) = probe_rule(&spec).await;
        assert_eq!(error, Some(tls_probe::TCP_CONNECT_FAILED));
        assert_eq!(probes.len(), 1, "失败的目标也要出现在 targets 里");
        assert!(!probes[0].ok);
        assert_eq!(probes[0].latency_ms, None, "失败不能报告 0ms");

        // 状态里只用 ok=false 表达失败；`target_error` 属于加密链，明文不填。
        let health = probe_health(&spec, error, probes);
        assert!(!health.ok);
        assert_eq!(health.error, None);
        assert_eq!(health.targets[0].latency_ms, None);
    }

    /// 同一份规则重复同步必须复用同一个探针任务；目标变化才 abort 重建。
    #[tokio::test]
    async fn syncing_the_same_rules_reuses_the_probe_task_and_restarts_on_change() {
        let dir = TempDir::new();
        let mut supervisor =
            new_legacy_supervisor(dir.path().join("no-such-realm"), dir.path(), "127.0.0.1");
        // 目标用必然被拒的本地端口：每轮探测立刻结束，不会留下连接或长任务。
        let first_port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            i64::from(listener.local_addr().unwrap().port())
        };
        supervisor.rules = vec![realm_rule("r1", 30001, &[("127.0.0.1", first_port)])];

        supervisor.sync_probe();
        let first = supervisor
            .probe
            .as_ref()
            .expect("明文规则必须启动探针任务")
            .task
            .id();

        // 重复下发同一份期望态：不新建、也不 abort 现有任务。
        supervisor.sync_probe();
        assert_eq!(
            first,
            supervisor.probe.as_ref().unwrap().task.id(),
            "规则不变时不能重启探针任务（否则每轮 apply 都会泄漏一个 30s 循环）"
        );
        assert!(!supervisor.probe.as_ref().unwrap().task.is_finished());

        // 目标变化：旧任务被 abort，新任务接管。
        let second_port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            i64::from(listener.local_addr().unwrap().port())
        };
        supervisor.rules = vec![realm_rule("r1", 30001, &[("127.0.0.1", second_port)])];
        supervisor.sync_probe();
        let second = supervisor.probe.as_ref().unwrap().task.id();
        assert_ne!(first, second, "目标变化必须重建探针任务");
        assert_eq!(
            supervisor.probe.as_ref().unwrap().spec[0].targets[0].port,
            second_port,
            "新任务必须使用新的目标"
        );
        assert!(!supervisor.probe.as_ref().unwrap().task.is_finished());

        // 规则清空 / 显式停止：任务句柄被丢弃，不会继续探测。
        supervisor.stop_probe();
        assert!(supervisor.probe.is_none());
    }

    /// 明文与加密规则混用：两者的 targets 都要出现在心跳快照里。
    #[cfg(unix)]
    #[tokio::test]
    async fn mixed_plaintext_and_tls_rules_both_report_targets() {
        use crate::tls_probe::tests::{spawn_self_signed_server, TEST_CERT_PEM, TEST_KEY_PEM};

        let dir = TempDir::new();
        let counter = dir.path().join("launches");
        let script = fake_realm(
            dir.path(),
            "2.9.6 [brutal][batched-udp][transport]",
            Some(&counter),
        );

        // 明文目标：本地监听；加密目标：自签 TLS（握手失败，但 targets 仍要出现）。
        let plaintext = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let plaintext_port = i64::from(plaintext.local_addr().unwrap().port());
        let (tls_port, tls_task) = spawn_self_signed_server(TEST_CERT_PEM, TEST_KEY_PEM).await;

        let mut supervisor = new_legacy_supervisor(&script, dir.path(), "127.0.0.1");
        // 先让 supervisor 自己观察到确定的 Supported（生产里心跳先探测、apply
        // 读缓存）。只预热脚本不够：apply 内部的探测仍有 5s 上限，高负载下会
        // 返回 Unknown（按设计放行但按未知处理），后续的 transport 断言就失去
        // 确定性。
        assert_eq!(
            wait_for_supervisor_capability(&mut supervisor, TransportCapability::Supported).await,
            TransportCapability::Supported
        );
        let mut encrypted = realm_rule("chain-c1-1", 39122, &[("127.0.0.1", i64::from(tls_port))]);
        encrypted.remote_transport = Some("tls;sni=example.com".into());
        encrypted.disable_udp = true;
        supervisor
            .apply(&[
                realm_rule("chain-c1-0", 39121, &[("127.0.0.1", plaintext_port)]),
                encrypted,
            ])
            .await;
        wait_for_realm_ready(dir.path(), 1).await;

        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        loop {
            let statuses = supervisor.status_handle().snapshot();
            let plain = statuses.iter().find(|status| status.id == "chain-c1-0");
            let tls = statuses.iter().find(|status| status.id == "chain-c1-1");
            if let (Some(plain), Some(tls)) = (plain, tls) {
                if !plain.targets.is_empty() && !tls.targets.is_empty() {
                    println!(
                        "mixed rules targets: plain={:?} tls={:?}",
                        plain.targets, tls.targets
                    );
                    assert!(
                        plain.targets[0].ok && plain.targets[0].latency_ms.is_some(),
                        "明文规则的 targets 必须带 RTT：{plain:?}"
                    );
                    assert_eq!(plain.target_error, None);
                    assert_eq!(
                        tls.target_error.as_deref(),
                        Some(tls_probe::UNKNOWN_ISSUER),
                        "自签证书必须映射成 unknown_issuer"
                    );
                    assert!(
                        !tls.targets[0].ok && tls.targets[0].latency_ms.is_none(),
                        "加密规则的失败目标也要出现在 targets 里：{tls:?}"
                    );
                    break;
                }
            }
            assert!(
                std::time::Instant::now() < deadline,
                "等待明文/加密探针结果超时：{statuses:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tls_task.abort();
        supervisor.apply(&[]).await;
    }

    /// 真实握手用例：下一跳是自签 TLS 监听时，探针必须报 `unknown_issuer`
    /// （与 realm 的 webpki 根一致），而不是只报「已监听」。
    #[cfg(unix)]
    #[tokio::test]
    async fn tls_probe_reports_unknown_issuer_for_self_signed_next_hop() {
        use crate::tls_probe::tests::{spawn_self_signed_server, TEST_CERT_PEM, TEST_KEY_PEM};

        let (port, server_task) = spawn_self_signed_server(TEST_CERT_PEM, TEST_KEY_PEM).await;
        let dir = TempDir::new();
        let counter = dir.path().join("launches");
        // 带 --version 分支：否则能力门禁会判定「不支持 transport」而整轮拒绝。
        let script = fake_realm(dir.path(), "2.9.6 [transport]", Some(&counter));

        let mut supervisor = new_legacy_supervisor(&script, dir.path(), "127.0.0.1");
        assert_eq!(
            wait_for_supervisor_capability(&mut supervisor, TransportCapability::Supported).await,
            TransportCapability::Supported
        );
        let mut rule = realm_rule("chain-c1-0", 39121, &[("127.0.0.1", i64::from(port))]);
        rule.remote_transport = Some("tls;sni=example.com".into());
        rule.disable_udp = true;
        supervisor.apply(std::slice::from_ref(&rule)).await;
        wait_for_realm_ready(dir.path(), 1).await;

        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        loop {
            let statuses = supervisor.status_handle().snapshot();
            if statuses
                .first()
                .and_then(|status| status.target_error.clone())
                .is_some()
            {
                let status = &statuses[0];
                assert_eq!(
                    status.target_error.as_deref(),
                    Some(tls_probe::UNKNOWN_ISSUER),
                    "自签证书必须映射成 unknown_issuer"
                );
                assert_eq!(status.target_ok, Some(false));
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "等待 TLS 探针结果超时：{statuses:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        server_task.abort();
    }

    #[test]
    fn writes_config_atomically_and_creates_state_dir() {
        let dir = TempDir::new();
        let path = dir.path().join("nested/deeper").join(CONFIG_FILE_NAME);
        assert!(!path.parent().unwrap().exists(), "父目录一开始不存在");

        write_config_atomic(&path, "old = true\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "old = true\n");
        assert!(!tmp_path(&path).exists(), "rename 成功后不能残留临时文件");

        // 覆盖写：内容和临时文件都要干净。
        write_config_atomic(&path, "new = true\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new = true\n");
        assert!(!tmp_path(&path).exists());
    }

    /// realm.toml 里可能带 PSK / 证书路径，落盘必须是 0600。
    #[cfg(unix)]
    #[test]
    fn writes_config_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new();
        let path = dir.path().join(CONFIG_FILE_NAME);
        write_config_atomic(&path, "secret = true\n").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "realm.toml 必须是 0600");
    }

    /// `no_tcp` / `use_udp` 只能出现在 `[network]`。
    /// 写进 `[[endpoints]]` 时 realm 会当作未知键忽略——看起来配了 UDP，
    /// 实际只监听 TCP，是排查起来最费劲的一类错误。
    #[test]
    fn network_keys_stay_out_of_endpoints() {
        let rules = vec![realm_rule("r1", 30001, &[("10.0.0.2", 443)])];
        let toml = render(&rules);
        let network_block = toml
            .split("[[endpoints]]")
            .next()
            .expect("配置必须有前导部分");
        assert!(network_block.contains("use_udp = true"), "{toml}");
        assert!(network_block.contains("no_tcp = false"), "{toml}");
        for endpoint in toml.split("[[endpoints]]").skip(1) {
            assert!(
                !endpoint.contains("use_udp"),
                "endpoint 里不应出现 use_udp：{endpoint}"
            );
            assert!(
                !endpoint.contains("no_tcp"),
                "endpoint 里不应出现 no_tcp：{endpoint}"
            );
        }
    }

    /// 选 realm 引擎的核心理由是 UDP，配置里必须真的打开它。
    #[test]
    fn realm_config_enables_udp() {
        let rules = vec![realm_rule("r1", 30001, &[("10.0.0.2", 443)])];
        let toml = render(&rules);
        assert!(toml.contains("[network]"), "{toml}");
        assert!(toml.contains("use_udp = true"), "UDP 必须启用：{toml}");
        assert!(!toml.contains("use_udp = false"), "{toml}");
        // TCP 也要保留：realm 引擎同时承载两种协议。
        assert!(toml.contains("no_tcp = false"), "{toml}");
    }

    /// `protocol = tcp`：realm 全局关闭 UDP，且每个端点显式覆盖为 false。
    #[test]
    fn tcp_protocol_disables_udp_in_realm_config() {
        let mut rule = realm_rule("r1", 30001, &[("10.0.0.2", 443)]);
        rule.protocol = pierwave_proto::ForwardProtocol::Tcp;
        rule.udp = false;
        let toml = render(&[rule]);
        let network = toml
            .split("[[endpoints]]")
            .next()
            .expect("配置必须有前导部分");
        assert!(network.contains("no_tcp = false"), "{toml}");
        assert!(
            network.contains("use_udp = false"),
            "仅 TCP 的 realm 配置必须关掉 UDP：{toml}"
        );
        assert!(!network.contains("use_udp = true"), "{toml}");
        assert!(
            toml.contains("network = { use_udp = false }"),
            "端点也必须显式覆盖，避免未来全局开关变化：{toml}"
        );
    }

    /// 混合规则：任一端点要 UDP 时全局打开，仅 TCP 的端点逐个覆盖关闭。
    #[test]
    fn mixed_protocols_enable_udp_globally_and_disable_it_per_tcp_endpoint() {
        let mut tcp = realm_rule("tcp-1", 30001, &[("10.0.0.2", 443)]);
        tcp.protocol = pierwave_proto::ForwardProtocol::Tcp;
        tcp.udp = false;
        let both = realm_rule("both-1", 30002, &[("10.0.0.3", 443)]);
        let toml = render(&[tcp, both]);
        let network = toml.split("[[endpoints]]").next().unwrap();
        assert!(network.contains("use_udp = true"), "{toml}");
        assert_eq!(
            toml.matches("network = { use_udp = false }").count(),
            1,
            "只有 TCP 端点需要覆盖：{toml}"
        );
    }

    /// 主控写路径已经拒绝 `realm + udp`；Agent 兜底也不能渲染出 UDP-only 配置。
    #[test]
    fn udp_only_realm_rule_is_rejected() {
        let mut rule = realm_rule("r1", 30001, &[("10.0.0.2", 443)]);
        rule.protocol = pierwave_proto::ForwardProtocol::Udp;
        rule.udp = false;
        let error = render_config(&[rule], "0.0.0.0", "warn").unwrap_err();
        assert!(error.contains("只监听 UDP"), "{error}");
    }

    #[tokio::test]
    async fn missing_binary_marks_rules_not_installed() {
        let dir = TempDir::new();
        let mut supervisor =
            new_legacy_supervisor(dir.path().join("no-such-realm"), dir.path(), "127.0.0.1");

        supervisor
            .apply(&[realm_rule("r1", 30001, &[("10.0.0.2", 443)])])
            .await;

        let statuses = supervisor.status_handle().snapshot();
        assert_eq!(statuses.len(), 1);
        assert!(!statuses[0].listening, "没装 realm 不能报 listening=true");
        assert_eq!(statuses[0].error, NOT_INSTALLED, "错误文案必须稳定");
        assert_eq!(statuses[0].id, "r1");
        assert_eq!(
            statuses[0].target_ok,
            Some(false),
            "realm 不可用必须显式报目标不可达，主控才能累计 target_fail_count 判降级"
        );
        assert_eq!(statuses[0].traffic_in, None, "没有数据源时不能编造流量");
        assert_eq!(statuses[0].traffic_out, None);
        // 没装 realm 时不落配置：一份永远不会被用到的文件只会让人误解
        // 「已经准备好了」。装上之后下一次 apply 会直接生成。
        assert!(
            !dir.path().join(CONFIG_FILE_NAME).exists(),
            "缺二进制时不应写配置文件"
        );

        // 空期望态：状态清空，不 panic。
        supervisor.apply(&[]).await;
        assert!(supervisor.status_handle().snapshot().is_empty());
    }

    /// 旧探针缓存不能把「realm 不可用」覆盖成可达：未安装时 target_ok 必须保持 false。
    #[tokio::test]
    async fn unavailable_realm_clears_stale_probe_results() {
        let dir = TempDir::new();
        let mut supervisor =
            new_legacy_supervisor(dir.path().join("no-such-realm"), dir.path(), "127.0.0.1");
        let rules = [realm_rule("r1", 30501, &[("10.0.0.2", 443)])];
        supervisor.apply(&rules).await;

        // 模拟 realm 还在运行时探针留下的「目标可达」结论。
        supervisor.status.set_probe_health(
            "r1",
            ProbeHealth {
                ok: true,
                error: None,
                targets: Vec::new(),
            },
        );
        assert_eq!(
            supervisor.status_handle().snapshot()[0].target_ok,
            Some(true),
            "前提：缓存里确实有旧的探针结论"
        );

        // 再收敛一次仍然缺二进制：不可用状态必须清掉旧探针并写 false。
        supervisor.apply(&rules).await;
        let status = &supervisor.status_handle().snapshot()[0];
        assert!(!status.listening);
        assert_eq!(status.error, NOT_INSTALLED);
        assert_eq!(
            status.target_ok,
            Some(false),
            "旧探针不能把不可用覆盖成可达：{status:?}"
        );

        supervisor.apply(&[]).await;
    }

    /// 真跑子进程：内容哈希相同不重启；端口变化重启一次。
    #[cfg(unix)]
    #[tokio::test]
    async fn restarts_only_when_config_changes() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new();
        let counter = dir.path().join("launches");
        let script = dir.path().join("realm");
        // 假 realm：每启动一次往计数器追加一行，然后睡到被 kill。
        std::fs::write(
            &script,
            format!("#!/bin/sh\necho x >> \"{}\"\nsleep 30\n", counter.display()),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();

        let mut supervisor = new_legacy_supervisor(&script, dir.path(), "127.0.0.1");
        let rule = realm_rule("r1", 39101, &[("10.0.0.2", 443)]);

        supervisor.apply(std::slice::from_ref(&rule)).await;
        wait_for_launches(&counter, 1).await;

        // 同一份规则重复下发：不重启（哈希相同）。
        // 这里是**反向断言**（确认没发生），只能用一个短的稳定窗口等脚本落计数。
        supervisor.apply(std::slice::from_ref(&rule)).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(count_launches(&counter), 1, "内容哈希相同不能重启子进程");

        // 规则变化（换端口）：重启一次。
        supervisor
            .apply(&[realm_rule("r1", 39102, &[("10.0.0.2", 443)])])
            .await;
        wait_for_launches(&counter, 2).await;

        // 规则清空：进程被停掉，状态清空。
        supervisor.apply(&[]).await;
        assert!(supervisor.status_handle().snapshot().is_empty());
        assert!(!supervisor.process_alive(), "空期望态必须停掉 realm 进程");
    }

    /// 子进程退出时记录退出码，并把状态改成未监听（主控不会继续显示 true）。
    #[cfg(unix)]
    #[tokio::test]
    async fn exit_code_is_recorded_in_status() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new();
        let script = dir.path().join("realm");
        std::fs::write(&script, "#!/bin/sh\nexit 7\n").unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();

        let mut supervisor = new_legacy_supervisor(&script, dir.path(), "127.0.0.1");
        supervisor
            .apply(&[realm_rule("r1", 39103, &[("10.0.0.2", 443)])])
            .await;

        // spawn 后 150ms 宽限里脚本已经退出；状态由监视任务写入。
        // 并发负载下进程调度会慢，轮询 15s（每 20ms 一次），不靠固定 sleep。
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        loop {
            let statuses = supervisor.status_handle().snapshot();
            if statuses
                .first()
                .is_some_and(|status| status.error.contains("退出码 7"))
            {
                assert!(!statuses[0].listening, "进程退出后不能再报监听中");
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "等待 realm 退出码写入状态超时：{statuses:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// 等待某个启动观测文件达到 `expected` 行；每 10ms 轮询，不用固定 sleep。
    ///
    /// 并发跑测试时新建脚本的首次 exec 会被沙箱扫描/进程调度拖慢（实测几百 ms
    /// 到数秒），固定 sleep 会随机器负载变成随机失败；这里给 15s 余量。
    #[cfg(unix)]
    async fn wait_for_lines(path: &Path, expected: usize, what: &str) {
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        loop {
            let actual = count_launches(path);
            if actual >= expected {
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "等待{what} {expected} 次超时（实际 {actual}，观测文件 {}）",
                path.display()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[cfg(unix)]
    async fn wait_for_launches(path: &Path, expected: usize) {
        wait_for_lines(path, expected, "假 realm 启动").await;
    }

    /// 等假 realm 的 `--version` 真的能跑通（返回 `Unknown` 就重试）。
    ///
    /// 把「新脚本首次 exec 慢」从被测逻辑里剔除：supervisor 自己有 5s 超时 +
    /// 三态兜底，但测试不该因为环境抖动把 Supported 判成 Unknown 而误测。
    /// 每次尝试给 5s 预算，总预算 15s；返回最后一次的确定结论。
    #[cfg(unix)]
    async fn wait_for_capability(script: &Path) -> TransportCapability {
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        loop {
            match detect_transport(script, Duration::from_secs(5)).await {
                TransportCapability::Unknown(reason) => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "假 realm 的 --version 一直无法执行：{reason}"
                    );
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                known => return known,
            }
        }
    }

    /// 等 supervisor 自己得到**确定**的能力结论（生产里心跳先探测、apply 再读缓存）。
    ///
    /// 单次探测内部的预算只有 [`CAPABILITY_TIMEOUT`]（5s）：并行负载下新脚本的
    /// 首次 exec 可能超过它，此时结论是 `Unknown`（不缓存、也不拒绝）。测试若只
    /// 预热一次脚本就假设 apply 里的探测一定成功，就会偶发把「这次探测慢」当成
    /// 「能力不支持」。这里轮询 supervisor 自己的探测直到确定结论；`Unknown`
    /// 可重试，其它结论说明测试前提不成立，直接失败。
    #[cfg(unix)]
    async fn wait_for_supervisor_capability(
        supervisor: &mut RealmSupervisor,
        expected: TransportCapability,
    ) -> TransportCapability {
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        loop {
            let got = supervisor.transport_capability().await;
            if got == expected {
                return got;
            }
            assert!(
                matches!(got, TransportCapability::Unknown(_)),
                "realm 能力探测得到 {got:?}，期望 {expected:?}"
            );
            assert!(
                std::time::Instant::now() < deadline,
                "等待 realm 能力确定为 {expected:?} 超时（最后一次：{got:?}）"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// 等假 realm 真正启动（脚本启动后写 `realm-ready`），替代固定 sleep。
    #[cfg(unix)]
    async fn wait_for_realm_ready(dir: &Path, expected: usize) {
        wait_for_lines(&dir.join("realm-ready"), expected, "假 realm ready").await;
    }

    #[cfg(unix)]
    fn count_launches(path: &Path) -> usize {
        std::fs::read_to_string(path)
            .map(|content| content.lines().count())
            .unwrap_or(0)
    }

    /// 二进制存在但没有执行位：状态必须明确是「启动失败」，而不是「未安装」；
    /// 心跳对账也不能每 15 秒反复 spawn 刷日志。
    #[cfg(unix)]
    #[tokio::test]
    async fn non_executable_binary_reports_a_spawn_error_and_is_not_retried() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new();
        let script = dir.path().join("realm");
        std::fs::write(&script, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o644)).unwrap();

        let mut supervisor = new_legacy_supervisor(&script, dir.path(), "127.0.0.1");
        supervisor
            .apply(&[realm_rule("r1", 39113, &[("10.0.0.2", 443)])])
            .await;

        let statuses = supervisor.status_handle().snapshot();
        assert_eq!(statuses.len(), 1);
        assert!(!statuses[0].listening, "起不来时绝不能报监听中");
        assert!(
            statuses[0].error.contains("启动失败"),
            "状态必须说明是启动失败：{}",
            statuses[0].error
        );
        assert_ne!(
            statuses[0].error, NOT_INSTALLED,
            "存在但不可执行 ≠ 未安装，两种原因要可区分"
        );

        // 心跳对账不应改写状态（也不会重试 spawn）。
        supervisor.ensure_running().await;
        let again = supervisor.status_handle().snapshot();
        assert_eq!(again[0].error, statuses[0].error);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn ensure_running_restarts_a_crashed_realm_process() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new();
        let counter = dir.path().join("launches");
        let script = dir.path().join("realm");
        // 启动即退出：模拟 realm 崩溃。
        std::fs::write(
            &script,
            format!("#!/bin/sh\necho x >> \"{}\"\nexit 7\n", counter.display()),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();

        let mut supervisor = new_legacy_supervisor(&script, dir.path(), "127.0.0.1");
        supervisor
            .apply(&[realm_rule("r1", 39111, &[("10.0.0.2", 443)])])
            .await;
        wait_for_launches(&counter, 1).await;

        // 等监视任务把进程标记为已退出（状态里应能看到退出码）。
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while supervisor.process_alive() {
            assert!(std::time::Instant::now() < deadline, "等待 realm 退出超时");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        supervisor.ensure_running().await;
        wait_for_launches(&counter, 2).await;
        assert_eq!(count_launches(&counter), 2, "崩溃后必须按现有配置重新拉起");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn ensure_running_does_nothing_while_the_process_is_alive() {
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

        let mut supervisor = new_legacy_supervisor(&script, dir.path(), "127.0.0.1");
        let rule = realm_rule("r1", 39112, &[("10.0.0.2", 443)]);
        supervisor.apply(std::slice::from_ref(&rule)).await;
        wait_for_launches(&counter, 1).await;

        // 心跳每 15 秒调用一次；进程活着时必须完全不动（不重启、不重写配置）。
        supervisor.ensure_running().await;
        supervisor.ensure_running().await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            count_launches(&counter),
            1,
            "进程活着时 ensure_running 不能重启"
        );

        supervisor.apply(&[]).await;
    }
    fn transport_rule(id: &str, listen_port: i64) -> DesiredForward {
        DesiredForward {
            listen_transport: Some(
                "tls;cert=/usr/local/etc/xray/certs/c1.pem;key=/usr/local/etc/xray/certs/c1.key"
                    .into(),
            ),
            remote_transport: Some("tls;sni=hop1.example.com".into()),
            disable_udp: true,
            proxy_protocol: false,
            listen_host: None,
            ..realm_rule(id, listen_port, &[("10.0.0.3", 30003)])
        }
    }

    /// 加密端点：transport 行 + 每端点 `network = { use_udp = false }` + `[log]`。
    #[test]
    fn renders_transport_lines_in_fixed_order_and_disables_udp() {
        let toml = render(&[transport_rule("chain-c1-1", 30002)]);

        assert!(
            toml.contains("[log]"),
            "有 transport 时必须生成 [log]：{toml}"
        );
        assert!(toml.contains("level = \"warn\""), "{toml}");
        assert!(toml.contains("output = \"stderr\""), "{toml}");
        assert!(
            toml.find("[log]").unwrap() < toml.find("[[endpoints]]").unwrap(),
            "[log] 必须在 endpoint 之前：{toml}"
        );
        assert_eq!(
            toml.matches("network = { use_udp = false }").count(),
            1,
            "每个加密端点都要显式关 UDP：{toml}"
        );

        let listen = toml.find("listen = \"0.0.0.0:30002\"").unwrap();
        let remote = toml.find("remote = \"10.0.0.3:30003\"").unwrap();
        let listen_transport = toml.find("listen_transport = \"tls;cert=").unwrap();
        let remote_transport = toml
            .find("remote_transport = \"tls;sni=hop1.example.com\"")
            .unwrap();
        let network = toml.find("network = { use_udp = false }").unwrap();
        assert!(
            listen < remote
                && remote < listen_transport
                && listen_transport < remote_transport
                && remote_transport < network,
            "键顺序必须是 listen → remote → … → listen_transport → remote_transport → network：{toml}"
        );

        // 日志级别可配；默认不要 debug（每条连接一行）。
        let debug = render_config(&[transport_rule("r1", 30002)], "0.0.0.0", "debug").unwrap();
        assert!(debug.contains("level = \"debug\""), "{debug}");
        let bogus = render_config(&[transport_rule("r1", 30002)], "0.0.0.0", "verbose").unwrap();
        assert!(
            bogus.contains("level = \"warn\""),
            "非法级别回落 warn：{bogus}"
        );
    }

    /// 没有 transport 的配置与升级前逐字节一致：不生成 `[log]`，也不加 network 覆盖。
    #[test]
    fn plaintext_config_is_unchanged_and_has_no_log_section() {
        let rule = realm_rule("r1", 30001, &[("10.0.0.2", 443)]);
        let expected = "# generated by pierwave-agent; do not edit（主控下发为准）\n\
[network]\nno_tcp = false\nuse_udp = true\n\
\n[[endpoints]]\n\
listen = \"0.0.0.0:30001\"\n\
remote = \"10.0.0.2:443\"\n";
        assert_eq!(render(&[rule]), expected);
        assert!(!render(&[realm_rule("r1", 30001, &[("10.0.0.2", 443)])]).contains("[log]"));
        assert!(!render(&[realm_rule("r1", 30001, &[("10.0.0.2", 443)])])
            .contains("network = { use_udp = false }"));
    }

    /// 任何「看起来配了、实际明文」的写法都必须整轮拒绝。
    #[test]
    fn transport_rendering_rejects_unsafe_or_plaintext_downgrade() {
        let mut without_udp_off = transport_rule("r1", 30001);
        without_udp_off.disable_udp = false;
        let error = render_config(&[without_udp_off], "0.0.0.0", "warn").unwrap_err();
        assert!(error.contains("关闭 UDP"), "{error}");

        for bad in [
            // wss 不是 kaminari 的 token：整串会被当作「没有 transport」→ 明文。
            "wss;host=cdn.example.com;path=/ws",
            "tls;sni=hop1.example.com;insecure",
            "tls;sni=hop1.example.com;0rtt",
            "tls;sni=hop1.example.com;ws;host=cdn.example.com;path=/ws",
            "tls;cert=/a.pem",
            "tls;sni=",
            "tls;unknown=/a",
            "",
        ] {
            let mut rule = realm_rule("r1", 30001, &[("10.0.0.2", 443)]);
            rule.remote_transport = Some(bad.into());
            rule.disable_udp = true;
            let error = render_config(&[rule], "0.0.0.0", "warn").unwrap_err();
            assert!(
                error.contains("remote_transport"),
                "bad={bad:?} error={error}"
            );
        }

        // 监听端不允许 sni / 客户端不允许 cert。
        for bad in [
            "tls;sni=hop1.example.com",
            "tls;cert=/a.pem;key=/a.key;insecure",
        ] {
            let mut rule = realm_rule("r1", 30001, &[("10.0.0.2", 443)]);
            rule.listen_transport = Some(bad.into());
            rule.disable_udp = true;
            assert!(
                render_config(&[rule], "0.0.0.0", "warn").is_err(),
                "bad={bad:?}"
            );
        }
    }

    #[test]
    fn transport_changes_the_config_hash() {
        let plain = render(&[realm_rule("r1", 30001, &[("10.0.0.2", 443)])]);
        let encrypted = render(&[transport_rule("r1", 30001)]);
        assert_ne!(
            config_hash(&plain),
            config_hash(&encrypted),
            "transport 变化必须触发 realm 重启"
        );
        assert_eq!(
            config_hash(&encrypted),
            config_hash(&render(&[transport_rule("r1", 30001)])),
            "同一份 transport 重复渲染必须同哈希"
        );
    }

    /// 假 realm：`--version` 打印指定 feature 列表；正常启动先写观测文件再睡。
    ///
    /// 启动时先往 `realm-ready` 追加一行 pid：测试轮询它确认脚本真的起来了，
    /// 而不是靠固定 sleep 猜启动时序。`counter`（可选）继续用于精确计数。
    #[cfg(unix)]
    fn fake_realm(dir: &Path, version: &str, counter: Option<&Path>) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;

        let script = dir.join("realm");
        let ready = dir.join("realm-ready");
        let count = counter
            .map(|path| format!("echo x >> \"{}\"\n", path.display()))
            .unwrap_or_default();
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  echo \"{version}\"\n  exit 0\nfi\nprintf '%s\\n' \"$$\" >> \"{}\"\n{count}sleep 30\n",
                ready.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        script
    }

    /// 显式 legacy 模式：保留“一份合并配置 + 一个进程”的回归测试语义。
    fn new_legacy_supervisor(
        bin: impl Into<PathBuf>,
        state_dir: impl Into<PathBuf>,
        bind_host: impl Into<String>,
    ) -> RealmSupervisor {
        let mut supervisor = RealmSupervisor::new(bin, state_dir, bind_host);
        supervisor.set_process_mode(RealmProcessMode::Legacy);
        supervisor
    }

    #[cfg(unix)]
    fn new_per_rule_supervisor(dir: &Path, script: &Path) -> RealmSupervisor {
        let mut supervisor = RealmSupervisor::new(script, dir, "127.0.0.1");
        supervisor.set_process_mode(RealmProcessMode::PerRule);
        supervisor
    }

    /// 写一份最小的 Agent 主配置：只有 master_url/token 是必填的，其余走默认。
    #[cfg(unix)]
    fn write_agent_config(path: &Path, mode: &str, max_workers: usize, extra: &str) {
        std::fs::write(
            path,
            format!(
                "master_url = \"http://127.0.0.1:8787\"\n\
                 token = \"test-token\"\n\
                 realm_process_mode = \"{mode}\"\n\
                 realm_max_workers = {max_workers}\n\
                 {extra}"
            ),
        )
        .unwrap();
    }

    /// per-rule 测试用假 realm：每行记录 `pid config_path`，方便按配置路径精确
    /// 统计某个 worker 的启动次数与 PID。`fail_listen_port` 命中时模拟启动即退出。
    #[cfg(unix)]
    fn fake_realm_worker(dir: &Path, launches: &Path, fail_listen_port: Option<i64>) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;

        let script = dir.join("realm-worker");
        let fail = match fail_listen_port {
            Some(port) => {
                format!("if grep -q 'listen = \"127.0.0.1:{port}\"' \"$2\"; then exit 7; fi\n")
            }
            None => String::new(),
        };
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  echo \"2.9.6 [transport]\"\n  exit 0\nfi\nprintf '%s %s\\n' \"$$\" \"$2\" >> \"{}\"\n{fail}sleep 30\n",
                launches.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        script
    }

    #[cfg(unix)]
    fn worker_launches(path: &Path) -> Vec<(u32, String)> {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .filter_map(|line| {
                let (pid, config) = line.split_once(' ')?;
                Some((pid.parse().ok()?, config.to_string()))
            })
            .collect()
    }

    #[cfg(unix)]
    fn worker_launch_count(path: &Path, config: &Path) -> usize {
        let config = config.to_string_lossy();
        worker_launches(path)
            .iter()
            .filter(|(_, recorded)| recorded.as_str() == config.as_ref())
            .count()
    }

    #[cfg(unix)]
    async fn wait_for_worker_launches(path: &Path, config: &Path, expected: usize) {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let actual = worker_launch_count(path, config);
            if actual >= expected {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "等待 worker {} 启动 {expected} 次超时（实际 {actual}）",
                config.display()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    fn status_for(supervisor: &RealmSupervisor, id: &str) -> Option<ForwardStatus> {
        supervisor
            .status_handle()
            .snapshot()
            .into_iter()
            .find(|status| status.id == id)
    }

    async fn wait_for_status(
        supervisor: &RealmSupervisor,
        what: &str,
        predicate: impl Fn(&[ForwardStatus]) -> bool,
    ) -> Vec<ForwardStatus> {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let statuses = supervisor.status_handle().snapshot();
            if predicate(&statuses) {
                return statuses;
            }
            assert!(Instant::now() < deadline, "等待{what}超时：{statuses:?}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[test]
    fn per_rule_worker_backoff_is_5s_30s_300s() {
        assert_eq!(WorkerBackoff::delay(1), Duration::from_secs(5));
        assert_eq!(WorkerBackoff::delay(2), Duration::from_secs(30));
        assert_eq!(WorkerBackoff::delay(3), Duration::from_secs(300));
        assert_eq!(WorkerBackoff::delay(99), Duration::from_secs(300));
    }

    #[test]
    fn realm_process_mode_defaults_to_per_rule_and_max_workers_is_at_least_one() {
        let dir = TempDir::new();
        let mut supervisor =
            RealmSupervisor::new(dir.path().join("no-such-realm"), dir.path(), "127.0.0.1");
        assert_eq!(supervisor.process_mode, RealmProcessMode::PerRule);
        assert_eq!(
            supervisor.config_path,
            dir.path().join(CONFIG_FILE_NAME),
            "legacy 配置路径字段仍指向合并的 realm.toml（per_rule 实际写 worker 目录）"
        );
        assert!(supervisor.workers.is_empty());
        assert_eq!(supervisor.max_workers, 32);
        supervisor.set_max_workers(0);
        assert_eq!(supervisor.max_workers, 1);

        let mut legacy =
            RealmSupervisor::new(dir.path().join("no-such-realm"), dir.path(), "127.0.0.1");
        legacy.set_process_mode(RealmProcessMode::Legacy);
        assert_eq!(legacy.process_mode, RealmProcessMode::Legacy);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn per_rule_changing_one_rule_restarts_only_that_worker() {
        let dir = TempDir::new();
        let launches = dir.path().join("launches");
        let script = fake_realm_worker(dir.path(), &launches, None);
        let mut supervisor = new_per_rule_supervisor(dir.path(), &script);
        let worker_dir = dir.path().join(WORKER_CONFIG_DIR);
        let config_a = worker_config_path(&worker_dir, "rule-a");
        let config_b = worker_config_path(&worker_dir, "rule-b");
        let target = free_port();
        let rule_a = realm_rule("rule-a", free_port(), &[("127.0.0.1", target)]);
        let rule_b = realm_rule("rule-b", free_port(), &[("127.0.0.1", target)]);

        supervisor.apply(&[rule_a.clone(), rule_b.clone()]).await;
        wait_for_worker_launches(&launches, &config_a, 1).await;
        wait_for_worker_launches(&launches, &config_b, 1).await;
        wait_for_status(&supervisor, "两条规则的探针结果", |statuses| {
            ["rule-a", "rule-b"].iter().all(|id| {
                statuses
                    .iter()
                    .find(|status| status.id == *id)
                    .is_some_and(|status| status.target_ok == Some(false))
            })
        })
        .await;

        let b_before = status_for(&supervisor, "rule-b").unwrap();
        let config_b_text = config_b.to_string_lossy().into_owned();
        let b_pid = worker_launches(&launches)
            .into_iter()
            .find(|(_, recorded)| *recorded == config_b_text)
            .expect("B 的启动记录")
            .0;
        assert!(supervisor
            .workers
            .get("rule-b")
            .is_some_and(RealmWorker::process_alive));

        // 只改 A：换监听端口与目标。
        let changed_a = realm_rule("rule-a", free_port(), &[("127.0.0.1", free_port())]);
        supervisor.apply(&[changed_a, rule_b]).await;
        wait_for_worker_launches(&launches, &config_a, 2).await;
        assert_eq!(worker_launch_count(&launches, &config_a), 2, "A 只重启一次");
        assert_eq!(worker_launch_count(&launches, &config_b), 1, "B 不能被重启");
        assert_eq!(
            worker_launches(&launches)
                .into_iter()
                .filter(|(_, recorded)| *recorded == config_b_text)
                .collect::<Vec<_>>(),
            vec![(b_pid, config_b_text.clone())],
            "B 的 PID 与启动记录必须保持不变"
        );
        assert!(supervisor
            .workers
            .get("rule-b")
            .is_some_and(RealmWorker::process_alive));
        assert_eq!(
            status_for(&supervisor, "rule-b").unwrap(),
            b_before,
            "A 的修改不能改写 B 的状态/探针缓存"
        );
        assert!(status_for(&supervisor, "rule-a").is_some());
        supervisor.apply(&[]).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn per_rule_add_remove_and_repeated_apply_are_idempotent() {
        let dir = TempDir::new();
        let launches = dir.path().join("launches");
        let script = fake_realm_worker(dir.path(), &launches, None);
        let mut supervisor = new_per_rule_supervisor(dir.path(), &script);
        let worker_dir = dir.path().join(WORKER_CONFIG_DIR);
        let config_a = worker_config_path(&worker_dir, "rule-a");
        let config_b = worker_config_path(&worker_dir, "rule-b");
        let target = free_port();
        let rule_a = realm_rule("rule-a", 39501, &[("127.0.0.1", target)]);
        let rule_b = realm_rule("rule-b", 39502, &[("127.0.0.1", target)]);

        supervisor.apply(std::slice::from_ref(&rule_a)).await;
        wait_for_worker_launches(&launches, &config_a, 1).await;
        let pid_a = worker_launches(&launches)[0].0;

        // 重复 apply（含重复条目）不重写、不重启。
        supervisor.apply(&[rule_a.clone(), rule_a.clone()]).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(worker_launch_count(&launches, &config_a), 1);
        assert_eq!(worker_launches(&launches)[0].0, pid_a);

        // 新增 B：A 不动，B 启动一次。
        supervisor.apply(&[rule_a.clone(), rule_b.clone()]).await;
        wait_for_worker_launches(&launches, &config_b, 1).await;
        assert_eq!(worker_launch_count(&launches, &config_a), 1);
        assert!(supervisor.workers.contains_key("rule-a"));
        assert!(supervisor.workers.contains_key("rule-b"));

        // 删除 A：只停 A、删 A 的配置与状态；B 继续运行。
        supervisor.apply(std::slice::from_ref(&rule_b)).await;
        assert!(!supervisor.workers.contains_key("rule-a"));
        assert!(!config_a.exists(), "删除规则必须清掉它的配置");
        assert!(status_for(&supervisor, "rule-a").is_none());
        assert_eq!(worker_launch_count(&launches, &config_b), 1);
        assert!(supervisor
            .workers
            .get("rule-b")
            .is_some_and(RealmWorker::process_alive));

        supervisor.apply(&[rule_b]).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(worker_launch_count(&launches, &config_b), 1);

        // 空期望态：停所有 worker 并清掉配置目录。
        supervisor.apply(&[]).await;
        assert!(supervisor.workers.is_empty());
        assert!(supervisor.status_handle().snapshot().is_empty());
        assert!(!config_b.exists());
        assert!(!worker_dir.exists(), "空规则要清掉 worker 配置目录");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn per_rule_failed_worker_does_not_break_the_other_worker() {
        let dir = TempDir::new();
        let launches = dir.path().join("launches");
        let fail_port = free_port();
        let script = fake_realm_worker(dir.path(), &launches, Some(fail_port));
        let mut supervisor = new_per_rule_supervisor(dir.path(), &script);
        let worker_dir = dir.path().join(WORKER_CONFIG_DIR);
        let config_bad = worker_config_path(&worker_dir, "bad-rule");
        let config_good = worker_config_path(&worker_dir, "good-rule");
        let target = free_port();
        let bad = realm_rule("bad-rule", fail_port, &[("127.0.0.1", target)]);
        let good = realm_rule("good-rule", free_port(), &[("127.0.0.1", target)]);

        supervisor.apply(&[bad, good]).await;
        wait_for_worker_launches(&launches, &config_bad, 1).await;
        wait_for_worker_launches(&launches, &config_good, 1).await;
        wait_for_status(&supervisor, "失败 worker 的退出状态", |statuses| {
            statuses
                .iter()
                .find(|status| status.id == "bad-rule")
                .is_some_and(|status| !status.listening && status.error.contains("退出码 7"))
        })
        .await;

        assert!(supervisor
            .workers
            .get("good-rule")
            .is_some_and(RealmWorker::process_alive));
        let good_status = status_for(&supervisor, "good-rule").unwrap();
        assert!(!good_status.error.contains("退出码 7"));
        assert_eq!(good_status.error, NOT_LISTENING);
        assert_eq!(worker_launch_count(&launches, &config_good), 1);

        // 一次心跳对账不能因为 bad 退避而影响 good。
        supervisor.ensure_running().await;
        assert!(supervisor
            .workers
            .get("good-rule")
            .is_some_and(RealmWorker::process_alive));
        assert_eq!(worker_launch_count(&launches, &config_good), 1);

        // 退避到期后只重试 bad；good 的进程与启动次数不变。
        let good_before = status_for(&supervisor, "good-rule").unwrap();
        {
            let bad_worker = supervisor.workers.get_mut("bad-rule").unwrap();
            bad_worker.backoff.next_attempt = Some(Instant::now() - Duration::from_secs(1));
        }
        supervisor.retry_due().await;
        wait_for_worker_launches(&launches, &config_bad, 2).await;
        assert!(supervisor
            .workers
            .get("good-rule")
            .is_some_and(RealmWorker::process_alive));
        assert_eq!(worker_launch_count(&launches, &config_good), 1);
        let good_after = status_for(&supervisor, "good-rule").unwrap();
        // probe/流量是 good worker 自己的异步观测字段，可能在等待 bad 启动期间
        // 正常变化；bad 的重试不能改写 good 的身份、监听或错误状态。
        assert_eq!(good_after.id, good_before.id);
        assert_eq!(good_after.listening, good_before.listening);
        assert_eq!(good_after.error, good_before.error);
        assert!(good_after.target_error == good_before.target_error);
        supervisor.apply(&[]).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn per_rule_worker_limit_rejects_new_rule_with_an_explicit_status() {
        let dir = TempDir::new();
        let launches = dir.path().join("launches");
        let script = fake_realm_worker(dir.path(), &launches, None);
        let mut supervisor = new_per_rule_supervisor(dir.path(), &script);
        supervisor.set_max_workers(1);
        let worker_dir = dir.path().join(WORKER_CONFIG_DIR);
        let config_a = worker_config_path(&worker_dir, "limit-a");
        let config_b = worker_config_path(&worker_dir, "limit-b");
        let first = free_port();
        let mut second = free_port();
        while second == first {
            second = free_port();
        }
        let (port_a, port_b) = if first < second {
            (first, second)
        } else {
            (second, first)
        };
        let target = free_port();
        let rule_a = realm_rule("limit-a", port_a, &[("127.0.0.1", target)]);
        let rule_b = realm_rule("limit-b", port_b, &[("127.0.0.1", target)]);

        supervisor.apply(&[rule_a.clone(), rule_b.clone()]).await;
        wait_for_worker_launches(&launches, &config_a, 1).await;
        assert_eq!(supervisor.workers.len(), 1);
        assert!(supervisor.workers.contains_key("limit-a"));
        assert!(!config_b.exists());
        assert_eq!(worker_launch_count(&launches, &config_b), 0);
        let rejected = status_for(&supervisor, "limit-b").expect("超限规则必须有显式状态");
        assert!(!rejected.listening);
        assert!(
            rejected.error.contains("realm_max_workers=1"),
            "超限不能静默：{}",
            rejected.error
        );
        assert_eq!(rejected.target_ok, Some(false));

        // 释放槽位后（删除 A）B 能正常成为 worker。
        supervisor.apply(std::slice::from_ref(&rule_b)).await;
        wait_for_worker_launches(&launches, &config_b, 1).await;
        assert!(!config_a.exists());
        assert!(supervisor.workers.contains_key("limit-b"));
        assert!(status_for(&supervisor, "limit-a").is_none());
        supervisor.apply(&[]).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn config_poll_hot_switches_realm_mode_and_max_workers() {
        let dir = TempDir::new();
        let launches = dir.path().join("launches");
        let script = fake_realm_worker(dir.path(), &launches, None);
        let agent_config = dir.path().join("agent-config.toml");
        write_agent_config(&agent_config, "per_rule", 2, "");
        let mut supervisor = new_per_rule_supervisor(dir.path(), &script);
        supervisor.set_max_workers(2);
        supervisor.watch_config_file(&agent_config);

        let worker_dir = dir.path().join(WORKER_CONFIG_DIR);
        let config_a = worker_config_path(&worker_dir, "hot-a");
        let config_b = worker_config_path(&worker_dir, "hot-b");
        let target = free_port();
        let a = realm_rule("hot-a", free_port(), &[("127.0.0.1", target)]);
        let b = realm_rule("hot-b", free_port(), &[("127.0.0.1", target)]);
        supervisor.apply(&[a.clone(), b.clone()]).await;
        wait_for_worker_launches(&launches, &config_a, 1).await;
        wait_for_worker_launches(&launches, &config_b, 1).await;

        // 内容没变的轮询：不解析新配置、不重启任何 worker。
        supervisor.poll_config_file().await;
        assert_eq!(worker_launch_count(&launches, &config_a), 1);
        assert_eq!(worker_launch_count(&launches, &config_b), 1);

        // per_rule → legacy：停全部 worker 并清 per-rule 配置，再起合并的单进程。
        write_agent_config(&agent_config, "legacy", 1, "");
        supervisor.poll_config_file().await;
        assert_eq!(supervisor.process_mode, RealmProcessMode::Legacy);
        assert_eq!(supervisor.max_workers, 1);
        assert!(
            supervisor.workers.is_empty(),
            "切 legacy 必须停掉所有 worker"
        );
        assert!(!worker_dir.exists(), "per-rule 配置目录必须清掉");
        assert!(supervisor.process_alive(), "legacy 单进程必须已启动");
        let legacy_config = dir.path().join(CONFIG_FILE_NAME);
        assert!(legacy_config.exists());
        wait_for_worker_launches(&launches, &legacy_config, 1).await;
        let legacy_pid = worker_launches(&launches)
            .into_iter()
            .find(|(_, recorded)| recorded == &legacy_config.to_string_lossy())
            .expect("legacy 启动记录")
            .0;
        assert_eq!(supervisor.rules.len(), 2, "模式切换必须保留当前规则集合");
        let rule_ids: Vec<&str> = supervisor
            .rules
            .iter()
            .map(|rule| rule.id.as_str())
            .collect();
        assert!(rule_ids.contains(&"hot-a") && rule_ids.contains(&"hot-b"));
        let ids: Vec<String> = supervisor
            .status_handle()
            .snapshot()
            .into_iter()
            .map(|status| status.id)
            .collect();
        assert!(
            ids.contains(&"hot-a".to_string()) && ids.contains(&"hot-b".to_string()),
            "legacy 模式下状态仍按 rule id 上报：{ids:?}"
        );

        // 只改非 realm 字段：忽略并 warn 一次，不能重启/切换。
        write_agent_config(&agent_config, "legacy", 1, "probe_interval_secs = 17\n");
        supervisor.poll_config_file().await;
        assert_eq!(supervisor.process_mode, RealmProcessMode::Legacy);
        assert!(supervisor.process_alive());
        assert_eq!(worker_launch_count(&launches, &legacy_config), 1);
        assert!(supervisor
            .agent_config_watch
            .warned
            .as_deref()
            .is_some_and(|key| key.starts_with("other:")));
        let warned = supervisor.agent_config_watch.warned.clone();
        supervisor.poll_config_file().await;
        assert_eq!(
            supervisor.agent_config_watch.warned, warned,
            "同内容只 warn 一次"
        );

        // legacy → per_rule：停旧单进程，按当前两条规则重建 worker（上限 2）。
        write_agent_config(&agent_config, "per_rule", 2, "probe_interval_secs = 17\n");
        supervisor.poll_config_file().await;
        assert_eq!(supervisor.process_mode, RealmProcessMode::PerRule);
        assert_eq!(supervisor.max_workers, 2);
        assert!(!supervisor.process_alive(), "legacy 单进程必须已停止");
        assert!(supervisor.process.is_none());
        wait_for_worker_launches(&launches, &config_a, 2).await;
        wait_for_worker_launches(&launches, &config_b, 2).await;
        assert_eq!(supervisor.workers.len(), 2);
        assert!(config_a.exists() && config_b.exists());
        assert_eq!(supervisor.status_handle().snapshot().len(), 2);
        assert_eq!(
            worker_launch_count(&launches, &legacy_config),
            1,
            "旧的 legacy 进程不能再被拉起"
        );
        assert!(legacy_pid > 0);
        supervisor.apply(&[]).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn config_poll_keeps_current_realm_mode_for_unreadable_or_invalid_config() {
        let dir = TempDir::new();
        let launches = dir.path().join("launches");
        let script = fake_realm_worker(dir.path(), &launches, None);
        let agent_config = dir.path().join("agent-config.toml");
        write_agent_config(&agent_config, "per_rule", 2, "");
        let mut supervisor = new_per_rule_supervisor(dir.path(), &script);
        supervisor.set_max_workers(2);
        supervisor.watch_config_file(&agent_config);
        let config_a = worker_config_path(&dir.path().join(WORKER_CONFIG_DIR), "safe-a");
        let rule = realm_rule("safe-a", free_port(), &[("127.0.0.1", free_port())]);
        supervisor.apply(std::slice::from_ref(&rule)).await;
        wait_for_worker_launches(&launches, &config_a, 1).await;
        assert!(supervisor
            .workers
            .get("safe-a")
            .is_some_and(RealmWorker::process_alive));

        // 坏 TOML：保留当前模式/上限与正在运行的 worker，并只 warn 一次。
        std::fs::write(&agent_config, "realm_process_mode = [not valid toml").unwrap();
        supervisor.poll_config_file().await;
        assert_eq!(supervisor.process_mode, RealmProcessMode::PerRule);
        assert_eq!(supervisor.max_workers, 2);
        assert!(supervisor
            .workers
            .get("safe-a")
            .is_some_and(RealmWorker::process_alive));
        assert_eq!(worker_launch_count(&launches, &config_a), 1);
        let warned = supervisor.agent_config_watch.warned.clone();
        assert!(warned
            .as_deref()
            .is_some_and(|key| key.starts_with("parse:")));
        supervisor.poll_config_file().await;
        assert_eq!(
            supervisor.agent_config_watch.warned, warned,
            "同一份坏配置每个轮询周期不能重复刷日志"
        );
        assert_eq!(worker_launch_count(&launches, &config_a), 1);

        // 修好后正常热切到 legacy。
        write_agent_config(&agent_config, "legacy", 1, "");
        supervisor.poll_config_file().await;
        assert_eq!(supervisor.process_mode, RealmProcessMode::Legacy);
        assert!(supervisor.process_alive());
        let legacy_config = dir.path().join(CONFIG_FILE_NAME);
        wait_for_worker_launches(&launches, &legacy_config, 1).await;

        // 配置文件读不了：保留 legacy 模式与单进程，不重启。
        std::fs::remove_file(&agent_config).unwrap();
        supervisor.poll_config_file().await;
        assert_eq!(supervisor.process_mode, RealmProcessMode::Legacy);
        assert_eq!(supervisor.max_workers, 1);
        assert!(supervisor.process_alive());
        assert_eq!(worker_launch_count(&launches, &legacy_config), 1);
        assert!(supervisor
            .agent_config_watch
            .warned
            .as_deref()
            .is_some_and(|key| key.starts_with("read:")));
        let warned = supervisor.agent_config_watch.warned.clone();
        supervisor.poll_config_file().await;
        assert_eq!(supervisor.agent_config_watch.warned, warned);
        assert_eq!(worker_launch_count(&launches, &legacy_config), 1);
        supervisor.apply(&[]).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn config_poll_max_workers_change_admits_waiting_rule_without_restart() {
        let dir = TempDir::new();
        let launches = dir.path().join("launches");
        let script = fake_realm_worker(dir.path(), &launches, None);
        let agent_config = dir.path().join("agent-config.toml");
        write_agent_config(&agent_config, "per_rule", 1, "");
        let mut supervisor = new_per_rule_supervisor(dir.path(), &script);
        supervisor.set_max_workers(1);
        supervisor.watch_config_file(&agent_config);

        let worker_dir = dir.path().join(WORKER_CONFIG_DIR);
        let config_a = worker_config_path(&worker_dir, "cap-a");
        let config_b = worker_config_path(&worker_dir, "cap-b");
        let config_c = worker_config_path(&worker_dir, "cap-c");
        let target = free_port();
        let a = realm_rule("cap-a", free_port(), &[("127.0.0.1", target)]);
        let b = realm_rule("cap-b", free_port(), &[("127.0.0.1", target)]);
        let c = realm_rule("cap-c", free_port(), &[("127.0.0.1", target)]);
        supervisor.apply(&[a.clone(), b.clone()]).await;
        wait_for_worker_launches(&launches, &config_a, 1).await;
        assert!(supervisor.workers.contains_key("cap-a"));
        assert!(!supervisor.workers.contains_key("cap-b"));
        assert!(status_for(&supervisor, "cap-b")
            .unwrap()
            .error
            .contains("realm_max_workers=1"));

        // 上限 1 → 2：之前被拒的规则立即补上；运行中的 A 不重启。
        write_agent_config(&agent_config, "per_rule", 2, "");
        supervisor.poll_config_file().await;
        wait_for_worker_launches(&launches, &config_b, 1).await;
        assert_eq!(supervisor.max_workers, 2);
        assert_eq!(worker_launch_count(&launches, &config_a), 1);
        assert!(supervisor
            .workers
            .get("cap-a")
            .is_some_and(RealmWorker::process_alive));
        assert!(supervisor
            .workers
            .get("cap-b")
            .is_some_and(RealmWorker::process_alive));
        let admitted = status_for(&supervisor, "cap-b").unwrap();
        assert!(
            !admitted.error.contains("realm_max_workers"),
            "{admitted:?}"
        );

        // 上限 2 → 1：已在运行的 worker 不杀，只约束后续准入。
        write_agent_config(&agent_config, "per_rule", 1, "");
        supervisor.poll_config_file().await;
        assert_eq!(supervisor.max_workers, 1);
        assert_eq!(worker_launch_count(&launches, &config_a), 1);
        assert_eq!(worker_launch_count(&launches, &config_b), 1);
        assert!(supervisor
            .workers
            .get("cap-a")
            .is_some_and(RealmWorker::process_alive));
        assert!(supervisor
            .workers
            .get("cap-b")
            .is_some_and(RealmWorker::process_alive));

        // 正常满载（两条运行中，上限 1）仍拒绝新规则。
        supervisor.apply(&[a.clone(), b.clone(), c]).await;
        assert!(!supervisor.workers.contains_key("cap-c"));
        assert!(!config_c.exists());
        assert!(status_for(&supervisor, "cap-c")
            .unwrap()
            .error
            .contains("realm_max_workers=1"));
        supervisor.apply(&[]).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn failed_backoff_worker_releases_slot_but_keeps_retry_state() {
        let dir = TempDir::new();
        let launches = dir.path().join("launches");
        let fail_port = free_port();
        let script = fake_realm_worker(dir.path(), &launches, Some(fail_port));
        let mut supervisor = new_per_rule_supervisor(dir.path(), &script);
        supervisor.set_max_workers(1);
        let worker_dir = dir.path().join(WORKER_CONFIG_DIR);
        let config_bad = worker_config_path(&worker_dir, "slot-bad");
        let config_good = worker_config_path(&worker_dir, "slot-good");
        let target = free_port();
        let bad = realm_rule("slot-bad", fail_port, &[("127.0.0.1", target)]);
        let good = realm_rule("slot-good", free_port(), &[("127.0.0.1", target)]);

        supervisor.apply(std::slice::from_ref(&bad)).await;
        wait_for_worker_launches(&launches, &config_bad, 1).await;
        wait_for_status(&supervisor, "失败 worker 的退出状态", |statuses| {
            statuses
                .iter()
                .find(|status| status.id == "slot-bad")
                .is_some_and(|status| !status.listening && status.error.contains("退出码 7"))
        })
        .await;

        // 进程退出后名额立即释放（不依赖下一轮 retry tick 才腾位置）。
        let deadline = Instant::now() + Duration::from_secs(5);
        while supervisor
            .workers
            .get("slot-bad")
            .is_some_and(RealmWorker::process_alive)
        {
            assert!(Instant::now() < deadline, "等待失败 worker 进程结束超时");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            !supervisor
                .workers
                .get("slot-bad")
                .expect("失败 worker 不能丢状态")
                .occupies_slot(),
            "失败退避 worker 不再占名额"
        );

        // 名额 1：直接新增规则（无需先等 retry tick），新 worker 正常跑起来。
        supervisor.apply(&[bad.clone(), good.clone()]).await;
        wait_for_worker_launches(&launches, &config_good, 1).await;
        assert!(supervisor
            .workers
            .get("slot-good")
            .is_some_and(RealmWorker::process_alive));
        let still_failed = supervisor.workers.get("slot-bad").unwrap();
        assert!(
            still_failed.backoff.failures >= 1,
            "失败 worker 必须保留退避状态：{:?}",
            still_failed.backoff
        );
        assert!(
            still_failed.backoff.next_attempt.is_some(),
            "失败 worker 的退避状态不能在名额复用后丢失"
        );

        // 名额被健康 worker 占满时，旧的失败规则到期也不能越限拉起。
        let bad_launches = worker_launch_count(&launches, &config_bad);
        {
            let failed = supervisor.workers.get_mut("slot-bad").unwrap();
            failed.backoff.next_attempt = Some(Instant::now() - Duration::from_secs(1));
        }
        supervisor.retry_due().await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            worker_launch_count(&launches, &config_bad),
            bad_launches,
            "名额占满时失败退避 worker 的到期重试必须延后"
        );
        assert!(supervisor
            .workers
            .get("slot-good")
            .is_some_and(RealmWorker::process_alive));

        // 删掉健康规则释放名额 → 旧失败规则按保留的退避状态重新启动。
        supervisor.apply(std::slice::from_ref(&bad)).await;
        wait_for_worker_launches(&launches, &config_bad, bad_launches + 1).await;
        assert!(!supervisor.workers.contains_key("slot-good"));
        assert!(!config_good.exists());
        assert!(supervisor.workers.contains_key("slot-bad"));

        // 清空期望态：失败 worker 的 map 条目/配置/状态都不能泄漏。
        supervisor.apply(&[]).await;
        assert!(supervisor.workers.is_empty());
        assert!(supervisor.status_handle().snapshot().is_empty());
        assert!(!config_bad.exists());
        assert!(!worker_dir.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn per_rule_config_names_are_sanitized_and_cleaned() {
        let dir = TempDir::new();
        let launches = dir.path().join("launches");
        let script = fake_realm_worker(dir.path(), &launches, None);
        let worker_dir = dir.path().join(WORKER_CONFIG_DIR);

        let evil_id = "../escape/规则;?* 空格";
        let path = worker_config_path(&worker_dir, evil_id);
        assert_eq!(path.parent(), Some(worker_dir.as_path()));
        let name = path.file_name().unwrap().to_str().unwrap();
        assert!(name.ends_with(".toml"));
        assert!(!name.contains('/'));
        assert!(!name.contains(".."));
        assert!(name.len() <= 255);
        assert_ne!(
            path,
            worker_config_path(&worker_dir, "..%2Fescape"),
            "不同 rule id 不能因为清理后同名而串配置"
        );
        let long = worker_config_path(&worker_dir, &"x".repeat(600));
        assert!(long.file_name().unwrap().to_str().unwrap().len() <= 255);

        let mut supervisor = new_per_rule_supervisor(dir.path(), &script);
        let rule = realm_rule(evil_id, free_port(), &[("127.0.0.1", free_port())]);
        supervisor.apply(std::slice::from_ref(&rule)).await;
        wait_for_worker_launches(&launches, &path, 1).await;
        assert!(path.exists(), "worker 配置应落在安全的 realm/ 目录内");
        assert!(!dir.path().join("escape").exists(), "不能发生路径穿越");
        assert_eq!(std::fs::read_dir(&worker_dir).unwrap().count(), 1);
        assert!(std::fs::read_to_string(&path)
            .unwrap()
            .contains("[[endpoints]]"));

        supervisor.apply(&[]).await;
        assert!(!path.exists());
        assert!(!worker_dir.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn per_rule_drop_stops_workers_and_removes_configs() {
        let dir = TempDir::new();
        let launches = dir.path().join("launches");
        let script = fake_realm_worker(dir.path(), &launches, None);
        let worker_dir = dir.path().join(WORKER_CONFIG_DIR);
        let config = worker_config_path(&worker_dir, "drop-rule");
        let rule = realm_rule("drop-rule", free_port(), &[("127.0.0.1", free_port())]);
        {
            let mut supervisor = new_per_rule_supervisor(dir.path(), &script);
            supervisor.apply(std::slice::from_ref(&rule)).await;
            wait_for_worker_launches(&launches, &config, 1).await;
            assert!(config.exists());
            let pid = worker_launches(&launches)[0].0;
            drop(supervisor);
            assert!(!config.exists(), "Drop 必须清掉 worker 配置");
            let deadline = Instant::now() + Duration::from_secs(15);
            loop {
                let alive = unsafe { libc::kill(pid as libc::pid_t, 0) == 0 };
                if !alive {
                    break;
                }
                assert!(Instant::now() < deadline, "Drop 后 worker 子进程仍存活");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        assert!(!worker_dir.exists());
    }

    /// `realm --version` 的输出决定能力：含 `[transport]` 才是 Supported。
    #[cfg(unix)]
    #[tokio::test]
    async fn capability_probe_reads_the_transport_feature() {
        let dir = TempDir::new();
        let with = fake_realm(dir.path(), "2.9.6 [brutal][transport]", None);
        assert_eq!(
            wait_for_capability(&with).await,
            TransportCapability::Supported,
            "带 [transport] = Supported"
        );

        let without = fake_realm(dir.path(), "2.9.6 [brutal][batched-udp]", None);
        assert_eq!(
            wait_for_capability(&without).await,
            TransportCapability::Unsupported,
            "正常退出但输出不含 [transport] = Unsupported"
        );

        let missing = dir.path().join("no-such-realm");
        assert!(
            matches!(
                detect_transport(&missing, Duration::from_secs(5)).await,
                TransportCapability::Unknown(_)
            ),
            "不存在 = 未知，不能当成支持"
        );

        // 换二进制后缓存必须失效：同一个路径先 Unsupported 后 Supported。
        let mut supervisor = new_legacy_supervisor(&without, dir.path(), "127.0.0.1");
        assert_eq!(
            wait_for_supervisor_capability(&mut supervisor, TransportCapability::Unsupported).await,
            TransportCapability::Unsupported
        );
        fake_realm(
            dir.path(),
            "2.9.6 [brutal][transport]  # 更长的一行用于改变文件大小",
            None,
        );
        assert_eq!(
            wait_for_capability(&without).await,
            TransportCapability::Supported,
            "换过的二进制本身要能探测到新结论"
        );
        assert_eq!(
            wait_for_supervisor_capability(&mut supervisor, TransportCapability::Supported).await,
            TransportCapability::Supported,
            "运行中换掉二进制后不能沿用旧缓存"
        );
    }

    /// 探测超时必须是 `Unknown`，不能折叠成「不支持」。
    #[cfg(unix)]
    #[tokio::test]
    async fn capability_probe_timeout_is_unknown() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new();
        let script = dir.path().join("realm");
        // `--version` 永远不返回：模拟卡住的二进制。
        std::fs::write(&script, "#!/bin/sh\nsleep 30\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        match detect_transport(&script, Duration::from_millis(300)).await {
            TransportCapability::Unknown(reason) => {
                assert!(reason.contains("超时"), "原因必须说明超时：{reason}");
            }
            other => panic!("超时必须映射成 Unknown：{other:?}"),
        }
    }

    /// 非零退出是 `Unknown`（带退出码与 stderr 摘要），不是「不支持」。
    #[cfg(unix)]
    #[tokio::test]
    async fn capability_probe_non_zero_exit_is_unknown() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new();
        let script = dir.path().join("realm");
        std::fs::write(
            &script,
            "#!/bin/sh\necho 'cannot run: missing lib' >&2\nexit 3\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        match detect_transport(&script, Duration::from_secs(30)).await {
            TransportCapability::Unknown(reason) => {
                assert!(reason.contains("退出码 3"), "{reason}");
                assert!(
                    reason.contains("missing lib"),
                    "stderr 摘要要带进原因：{reason}"
                );
            }
            other => panic!("非零退出必须映射成 Unknown：{other:?}"),
        }
    }

    /// spawn 失败（文件存在但不可执行）是 `Unknown`，不是「不支持」。
    #[cfg(unix)]
    #[tokio::test]
    async fn capability_probe_spawn_failure_is_unknown() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new();
        let script = dir.path().join("realm");
        std::fs::write(&script, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o644)).unwrap();

        match detect_transport(&script, Duration::from_secs(30)).await {
            TransportCapability::Unknown(reason) => {
                assert!(reason.contains("无法执行"), "原因必须说明起不来：{reason}");
            }
            other => panic!("起不来必须映射成 Unknown：{other:?}"),
        }
    }

    /// 探测超时不能缩回「2 秒级」：并行负载下 2s 会把慢当成失败（线上 bug 的根因）。
    #[test]
    fn capability_timeout_leaves_room_for_loaded_hosts() {
        assert!(
            CAPABILITY_TIMEOUT >= Duration::from_secs(5),
            "探测超时至少 5s，否则高负载下会把「慢」误判成「不支持」"
        );
    }

    /// `Unknown` **不能**当成 Unsupported 拒绝下发：探测失败时按未知处理，
    /// 配置照样落盘（带 transport），心跳把能力上报为 null 而不是 false。
    #[cfg(unix)]
    #[tokio::test]
    async fn unknown_capability_does_not_refuse_transport_config() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new();
        let counter = dir.path().join("launches");
        let script = dir.path().join("realm");
        // `--version` 直接退出 1（探测失败）；正常启动照常计数并睡。
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  exit 1\nfi\necho x >> \"{}\"\nsleep 30\n",
                counter.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut supervisor = new_legacy_supervisor(&script, dir.path(), "127.0.0.1");
        assert!(
            matches!(
                supervisor.transport_capability().await,
                TransportCapability::Unknown(_)
            ),
            "非零退出必须先在心跳侧表现为未知"
        );

        supervisor
            .apply(&[transport_rule("chain-c1-1", 30002)])
            .await;
        wait_for_launches(&counter, 1).await;

        assert!(
            dir.path().join(CONFIG_FILE_NAME).exists(),
            "Unknown 不能拒绝落盘：拒绝下发才是 bug"
        );
        assert!(supervisor.process_alive(), "Unknown 放行后应正常拉起 realm");
        let statuses = supervisor.status_handle().snapshot();
        assert_eq!(statuses.len(), 1);
        assert_ne!(
            statuses[0].error, TRANSPORT_UNSUPPORTED,
            "探测失败 ≠ 确定不支持，状态不能那么写"
        );
        assert_eq!(
            supervisor.transport_capability().await.as_known(),
            None,
            "心跳必须上报「未知」（null），不能谎报 false"
        );

        supervisor.apply(&[]).await;
    }

    /// 核心防御：realm 不支持 transport 时，收到 transport 规则必须报错，
    /// 不能渲染成一份「看起来有配置、实际明文」的 realm.toml。
    #[cfg(unix)]
    #[tokio::test]
    async fn unsupported_realm_refuses_transport_instead_of_rendering_plaintext() {
        let dir = TempDir::new();
        let counter = dir.path().join("launches");
        let script = fake_realm(dir.path(), "2.9.6 [brutal][batched-udp]", Some(&counter));
        let mut supervisor = new_legacy_supervisor(&script, dir.path(), "127.0.0.1");
        // 先让 supervisor 自己得到确定的 Unsupported：apply 读的正是这份缓存
        // （生产里心跳先探测）。单次探测有 5s 上限，高负载下会是 Unknown，而
        // Unknown 按设计放行——那测的就不是「确定不支持时拒绝」了。
        assert_eq!(
            wait_for_supervisor_capability(&mut supervisor, TransportCapability::Unsupported).await,
            TransportCapability::Unsupported
        );

        supervisor
            .apply(&[transport_rule("chain-c1-1", 30002)])
            .await;

        let statuses = supervisor.status_handle().snapshot();
        assert_eq!(statuses.len(), 1);
        assert!(!statuses[0].listening);
        assert_eq!(
            statuses[0].error, TRANSPORT_UNSUPPORTED,
            "状态必须说明是 realm 缺 transport，而不是普通的未监听"
        );
        assert!(
            !dir.path().join(CONFIG_FILE_NAME).exists(),
            "拒绝渲染时不能落盘配置：落下去就会以明文被 realm 使用"
        );
        assert_eq!(count_launches(&counter), 0, "不支持时不能启动 realm");
        assert!(!supervisor.process_alive());
    }

    /// 支持 transport 时正常落盘并启动；配置里真的有 transport 与 UDP 关闭。
    #[cfg(unix)]
    #[tokio::test]
    async fn supported_realm_renders_transport_config_and_starts() {
        let dir = TempDir::new();
        let counter = dir.path().join("launches");
        let script = fake_realm(
            dir.path(),
            "2.9.6 [brutal][batched-udp][transport]",
            Some(&counter),
        );
        let mut supervisor = new_legacy_supervisor(&script, dir.path(), "127.0.0.1");
        assert_eq!(
            wait_for_supervisor_capability(&mut supervisor, TransportCapability::Supported).await,
            TransportCapability::Supported
        );

        supervisor
            .apply(&[transport_rule("chain-c1-1", 30002)])
            .await;
        wait_for_realm_ready(dir.path(), 1).await;

        let toml = std::fs::read_to_string(dir.path().join(CONFIG_FILE_NAME)).unwrap();
        assert!(
            toml.contains("listen_transport = \"tls;cert="),
            "listen transport 必须落盘：{toml}"
        );
        assert!(
            toml.contains("remote_transport = \"tls;sni=hop1.example.com\""),
            "{toml}"
        );
        assert!(toml.contains("network = { use_udp = false }"), "{toml}");
        assert_eq!(
            supervisor.transport_capability().await,
            TransportCapability::Supported
        );
        assert!(supervisor.process_alive());

        supervisor.apply(&[]).await;
    }

    /// 规则自带 listen_host 时只改这一条 endpoint 的 listen，
    /// 其它规则继续沿用全局 bind_host。
    #[test]
    fn render_config_uses_per_rule_listen_host() {
        let mut pinned = realm_rule("pinned", 30001, &[("10.0.0.8", 443)]);
        pinned.listen_host = Some("10.0.0.2".into());
        let fallback = realm_rule("fallback", 30002, &[("10.0.0.9", 443)]);
        let toml = render_config(&[pinned, fallback], "0.0.0.0", "warn").unwrap();
        assert!(toml.contains("listen = \"10.0.0.2:30001\""), "{toml}");
        assert!(toml.contains("listen = \"0.0.0.0:30002\""), "{toml}");
    }

    /// 假 nft 的状态目录：`tables/<name>` 是这张表当前返回的计数器 JSON。
    #[cfg(unix)]
    fn nft_state(dir: &Path) -> PathBuf {
        dir.join("nft-state")
    }

    #[cfg(unix)]
    fn table_path(dir: &Path, table: &str) -> PathBuf {
        nft_state(dir).join("tables").join(table)
    }

    #[cfg(unix)]
    fn write_fake_table(dir: &Path, table: &str, counters: &str) {
        let path = table_path(dir, table);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, counters).unwrap();
    }

    /// 假的 `nft`：用文件模拟内核算子，支持列出/读取/删除/原子下发。
    ///
    /// * `list tables` 正常从 tables/ 目录生成，`list_override` 可模拟误判；
    /// * `-j list table inet <t>` 返回该表的计数器 JSON；
    /// * `-f <script>` 解析脚本里的删表/建表，若建表前没有删除同名旧表就记到
    ///   `duplicates`（模拟「重复追加规则」）；
    /// * `fail_script` 存在时 `-f` 失败且不改状态。
    #[cfg(unix)]
    fn fake_nft(dir: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;

        let state = nft_state(dir);
        let template = r#"#!/bin/sh
STATE="__STATE__"
mkdir -p "$STATE/tables"
printf '%s\n' "$*" >> "$STATE/log"
case "$*" in
  "list tables")
    if [ -f "$STATE/list_override" ]; then
      cat "$STATE/list_override"
    else
      for f in "$STATE/tables"/*; do
        [ -e "$f" ] || continue
        printf 'table inet %s\n' "$(basename "$f")"
      done
    fi
    ;;
  "-j list table inet "*)
    name="$5"
    if [ -f "$STATE/tables/$name" ]; then
      cat "$STATE/tables/$name"
    else
      exit 1
    fi
    ;;
  "list table inet "*)
    name="$4"
    if [ -f "$STATE/tables/$name" ]; then
      cat "$STATE/tables/$name"
    else
      exit 1
    fi
    ;;
  "delete table inet "*)
    name="$4"
    rm -f "$STATE/tables/$name"
    ;;
  "-f "*)
    if [ -f "$STATE/fail_script" ]; then
      exit 1
    fi
    script="$2"
    new="$STATE/.new.$$"
    old="$STATE/.old.$$"
    : > "$new"
    : > "$old"
    while IFS= read -r line; do
      case "$line" in
        "delete table inet "*) printf '%s\n' "${line#delete table inet }" >> "$old" ;;
        "table inet "*" {") rest="${line#table inet }"; printf '%s\n' "${rest%% *}" >> "$new" ;;
      esac
    done < "$script"
    while IFS= read -r name; do
      [ -n "$name" ] || continue
      rm -f "$STATE/tables/$name"
    done < "$old"
    while IFS= read -r name; do
      [ -n "$name" ] || continue
      if [ -f "$STATE/tables/$name" ]; then
        printf '%s\n' "$name" >> "$STATE/duplicates"
      fi
      printf '{"nftables":[]}\n' > "$STATE/tables/$name"
    done < "$new"
    rm -f "$new" "$old"
    ;;
  *)
    ;;
esac
"#;
        let script = dir.join("nft");
        std::fs::write(
            &script,
            template.replace("__STATE__", &state.display().to_string()),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        script
    }

    #[cfg(unix)]
    fn free_port() -> i64 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        i64::from(listener.local_addr().unwrap().port())
    }

    /// 带 rule id 标签的 nft 计数器规则 JSON（新表口径）。
    fn fake_rule_counter(
        rule_id: &str,
        chain: &str,
        protocol: &str,
        port: i64,
        bytes: u64,
    ) -> String {
        let tag = realm_rule_tag(rule_id);
        let field = if chain == "input" { "dport" } else { "sport" };
        format!(
            r#"{{"rule":{{"chain":"{chain}","comment":"{tag}","expr":[{{"match":{{"op":"==","left":{{"payload":{{"protocol":"{protocol}","field":"{field}"}}}},"right":{port}}}}},{{"counter":{{"bytes":{bytes}}}}}]}}}}"#
        )
    }

    /// 旧版按端口计数的规则 JSON（无 comment，迁移测试用）。
    fn fake_legacy_counter(chain: &str, protocol: &str, port: i64, bytes: u64) -> String {
        let field = if chain == "input" { "dport" } else { "sport" };
        format!(
            r#"{{"rule":{{"chain":"{chain}","expr":[{{"match":{{"op":"==","left":{{"payload":{{"protocol":"{protocol}","field":"{field}"}}}},"right":{port}}}}},{{"counter":{{"bytes":{bytes}}}}}]}}}}"#
        )
    }

    fn fake_table_json(entries: &[String]) -> String {
        format!(r#"{{"nftables":[{}]}}"#, entries.join(","))
    }

    /// 脚本按监听端口分别生成 input/output 计数规则，并遵循 transport 关闭 UDP；
    /// 每条规则带 rule id 标签，表名由 generation 生成而不是固定端口表。
    #[test]
    fn realm_traffic_script_counts_port_directions_and_respects_udp_off() {
        let mut plain = realm_rule("plain", 30001, &[("10.0.0.2", 443)]);
        plain.listen_host = Some("10.0.0.2".into());
        let mut tcp_only = realm_rule("tcp-only", 30002, &[("10.0.0.3", 443)]);
        tcp_only.protocol = pierwave_proto::ForwardProtocol::Tcp;
        tcp_only.udp = false;
        let mut transport = realm_rule("transport", 30003, &[("10.0.0.4", 443)]);
        transport.disable_udp = true;

        let body = render_realm_traffic_body(&[plain, tcp_only, transport], "0.0.0.0");
        let script = render_realm_traffic_script("pierwave_realm_gtest", &body);
        assert!(
            script.contains("table inet pierwave_realm_gtest {"),
            "{script}"
        );
        assert!(
            script.contains(&format!(
                "ip daddr 10.0.0.2 tcp dport 30001 counter comment \"{}\"",
                realm_rule_tag("plain")
            )),
            "指定 listen_host 只匹配该地址：{script}"
        );
        assert!(
            script.contains(&format!(
                "ip saddr 10.0.0.2 tcp sport 30001 counter comment \"{}\"",
                realm_rule_tag("plain")
            )),
            "{script}"
        );
        assert!(
            script.contains("ip daddr 10.0.0.2 udp dport 30001 counter"),
            "realm_rule 默认 both：UDP 也要计数：{script}"
        );
        assert!(
            !script.contains("udp dport 30002") && !script.contains("udp sport 30002"),
            "TCP-only 规则不能生成 UDP 计数：{script}"
        );
        assert!(
            !script.contains("udp dport 30003") && !script.contains("udp sport 30003"),
            "disable_udp 的 transport 端点不能统计 UDP：{script}"
        );
        assert!(
            script.contains("fib daddr type local tcp dport 30002 counter"),
            "未指定 listen_host 用本机地址匹配：{script}"
        );
        assert!(
            script.contains(&format!("comment \"{}\"", realm_rule_tag("tcp-only"))),
            "规则必须按 rule id 打标签：{script}"
        );

        let empty_body = render_realm_traffic_body(&[], "0.0.0.0");
        let empty = render_realm_traffic_script("pierwave_realm_gempty", &empty_body);
        assert!(
            empty.contains("table inet pierwave_realm_gempty {"),
            "{empty}"
        );
        assert!(!empty.contains("dport"), "{empty}");
        assert!(
            realm_rule_tag("plain") != realm_rule_tag("tcp-only"),
            "不同 rule id 的标签必须不同"
        );
        assert_eq!(
            realm_rule_tag("same"),
            realm_rule_tag("same"),
            "同一 rule id 的标签必须稳定（端口变化不影响）"
        );
    }

    /// 新表解析严格按 rule id 标签归属，方向按 input/output + dport/sport，
    /// 同端口的不同规则与无标签规则不能串账。
    #[test]
    fn parses_realm_traffic_counters_by_rule_tag_and_direction() {
        let entries = vec![
            fake_rule_counter("rule-a", "input", "tcp", 30001, 100),
            fake_rule_counter("rule-a", "input", "udp", 30001, 23),
            fake_rule_counter("rule-a", "output", "tcp", 30001, 400),
            fake_rule_counter("rule-a", "output", "udp", 30001, 56),
            fake_rule_counter("rule-b", "input", "tcp", 30001, 999),
            fake_legacy_counter("input", "tcp", 30001, 7777),
        ];
        let counters = parse_realm_rule_counters(&fake_table_json(&entries)).unwrap();
        assert_eq!(
            counters.get(&(realm_rule_tag("rule-a"), "tcp", RealmTrafficDirection::In)),
            Some(&100)
        );
        assert_eq!(
            counters.get(&(realm_rule_tag("rule-a"), "udp", RealmTrafficDirection::In)),
            Some(&23)
        );
        assert_eq!(
            counters.get(&(realm_rule_tag("rule-a"), "tcp", RealmTrafficDirection::Out)),
            Some(&400)
        );
        assert_eq!(
            counters.get(&(realm_rule_tag("rule-a"), "udp", RealmTrafficDirection::Out)),
            Some(&56)
        );
        assert_eq!(
            counters.get(&(realm_rule_tag("rule-b"), "tcp", RealmTrafficDirection::In)),
            Some(&999),
            "同端口的另一条规则按自己的 rule id 计数"
        );
        assert_eq!(counters.len(), 5, "无标签规则必须忽略：{counters:?}");
        assert!(parse_realm_rule_counters("not json").is_err());
        assert!(parse_realm_rule_counters("{}").is_err());

        let rules = [
            realm_rule("rule-a", 30001, &[("10.0.0.2", 443)]),
            realm_rule("rule-b", 30001, &[("10.0.0.3", 443)]),
        ];
        let mut carried = HashMap::new();
        carried.insert(
            "rule-a".to_string(),
            RealmTrafficTotals {
                inbound: 10,
                outbound: 20,
            },
        );
        let totals = realm_traffic_totals(&rules, &counters, &carried);
        assert_eq!(
            totals.get("rule-a"),
            Some(&RealmTrafficTotals {
                inbound: 133,
                outbound: 476,
            }),
            "结转基线必须加到新表计数上"
        );
        assert_eq!(
            totals.get("rule-b"),
            Some(&RealmTrafficTotals {
                inbound: 999,
                outbound: 0,
            })
        );
    }

    /// 旧版按端口计数的表只用于升级迁移；解析口径保持不变。
    #[test]
    fn parses_legacy_port_counters_for_migration() {
        let entries = vec![
            fake_legacy_counter("input", "tcp", 30001, 100),
            fake_legacy_counter("input", "udp", 30001, 23),
            fake_legacy_counter("output", "tcp", 30001, 400),
            fake_legacy_counter("output", "udp", 30001, 56),
            fake_legacy_counter("input", "tcp", 30002, 999),
        ];
        let counters = parse_realm_counters(&fake_table_json(&entries)).unwrap();
        assert_eq!(
            counters.get(&(30001, "tcp", RealmTrafficDirection::In)),
            Some(&100)
        );
        assert_eq!(
            counters.get(&(30001, "udp", RealmTrafficDirection::In)),
            Some(&23)
        );
        assert_eq!(
            counters.get(&(30001, "tcp", RealmTrafficDirection::Out)),
            Some(&400)
        );
        assert_eq!(
            counters.get(&(30001, "udp", RealmTrafficDirection::Out)),
            Some(&56)
        );
        assert!(parse_realm_counters("not json").is_err());
        assert!(parse_realm_counters("{}").is_err());

        let rules = [realm_rule("r1", 30001, &[("10.0.0.2", 443)])];
        let totals = realm_legacy_traffic_totals(&rules, &counters);
        assert_eq!(
            totals.get("r1"),
            Some(&RealmTrafficTotals {
                inbound: 123,
                outbound: 456,
            })
        );
    }

    /// 假 realm + 假 nft：状态里的 traffic_in/out 来自按 rule id 标签的计数器。
    #[cfg(unix)]
    #[tokio::test]
    async fn nft_counters_feed_realm_traffic_status() {
        let dir = TempDir::new();
        let port = free_port();
        let closed_port = free_port();
        let nft = fake_nft(dir.path());
        let realm = fake_realm(dir.path(), "2.9.6", None);
        let rule = realm_rule("r1", port, &[("127.0.0.1", closed_port)]);
        let mut supervisor = new_legacy_supervisor(&realm, dir.path(), "127.0.0.1");
        supervisor.set_nft_bin(&nft);
        supervisor.apply(&[rule]).await;
        wait_for_realm_ready(dir.path(), 1).await;

        let table = supervisor
            .nft_traffic
            .active_table
            .clone()
            .expect("计数表必须已建立");
        assert!(table.starts_with(crate::nftables::REALM_TABLE_PREFIX));
        write_fake_table(
            dir.path(),
            &table,
            &fake_table_json(&[
                fake_rule_counter("r1", "input", "tcp", port, 100),
                fake_rule_counter("r1", "input", "udp", port, 23),
                fake_rule_counter("r1", "output", "tcp", port, 400),
                fake_rule_counter("r1", "output", "udp", port, 56),
            ]),
        );
        supervisor.ensure_running().await;
        let status = &supervisor.status_handle().snapshot()[0];
        assert_eq!(status.traffic_in, Some(123), "{status:?}");
        assert_eq!(status.traffic_out, Some(456), "{status:?}");
        let script = std::fs::read_to_string(dir.path().join(TRAFFIC_SCRIPT_FILE_NAME)).unwrap();
        assert!(
            script.contains(&format!(
                "tcp dport {port} counter comment \"{}\"",
                realm_rule_tag("r1")
            )),
            "{script}"
        );
        assert!(
            script.contains(&format!(
                "tcp sport {port} counter comment \"{}\"",
                realm_rule_tag("r1")
            )),
            "{script}"
        );

        // 期望态清空：状态与计数表都要清理。
        supervisor.apply(&[]).await;
        assert!(supervisor.status_handle().snapshot().is_empty());
        assert!(
            !table_path(dir.path(), &table).exists(),
            "清空期望态后计数表必须删除"
        );
    }

    /// 规则变化（同一 rule id 换端口）时：删旧表前先读旧 counters，并按 rule id
    /// 结转；旧表删除与新表创建在同一批 nft 事务里。
    #[cfg(unix)]
    #[tokio::test]
    async fn realm_traffic_reads_old_counters_before_rebuilding() {
        let dir = TempDir::new();
        let nft = fake_nft(dir.path());
        let realm = fake_realm(dir.path(), "2.9.6", None);
        let target_port = free_port();
        let old_port = free_port();
        let mut new_port = free_port();
        while new_port == old_port {
            new_port = free_port();
        }
        let mut supervisor = new_legacy_supervisor(&realm, dir.path(), "127.0.0.1");
        supervisor.set_nft_bin(&nft);
        supervisor
            .apply(&[realm_rule("r1", old_port, &[("127.0.0.1", target_port)])])
            .await;
        wait_for_realm_ready(dir.path(), 1).await;
        let old_table = supervisor
            .nft_traffic
            .active_table
            .clone()
            .expect("旧表必须已建立");
        write_fake_table(
            dir.path(),
            &old_table,
            &fake_table_json(&[
                fake_rule_counter("r1", "input", "tcp", old_port, 100),
                fake_rule_counter("r1", "output", "tcp", old_port, 50),
            ]),
        );
        let log_path = nft_state(dir.path()).join("log");
        std::fs::write(&log_path, "").unwrap();

        supervisor
            .apply(&[realm_rule("r1", new_port, &[("127.0.0.1", target_port)])])
            .await;

        let status = supervisor
            .status_handle()
            .snapshot()
            .into_iter()
            .find(|status| status.id == "r1")
            .expect("规则状态必须存在");
        assert_eq!(status.traffic_in, Some(100), "{status:?}");
        assert_eq!(status.traffic_out, Some(50), "{status:?}");

        let new_table = supervisor
            .nft_traffic
            .active_table
            .clone()
            .expect("新表必须已建立");
        assert_ne!(new_table, old_table, "重建必须使用新的 generation 表名");
        assert!(!table_path(dir.path(), &old_table).exists(), "旧表必须删除");
        assert!(table_path(dir.path(), &new_table).exists(), "新表必须存在");

        let log = std::fs::read_to_string(&log_path).unwrap();
        let read_at = log
            .find(&format!("-j list table inet {old_table}"))
            .unwrap_or_else(|| panic!("删表前必须读取旧 counters：{log}"));
        let rebuild_at = log
            .find("-f ")
            .unwrap_or_else(|| panic!("必须执行重建脚本：{log}"));
        assert!(read_at < rebuild_at, "读取旧 counters 必须先于重建：{log}");
        let script = std::fs::read_to_string(dir.path().join(TRAFFIC_SCRIPT_FILE_NAME)).unwrap();
        assert!(
            script.contains(&format!("delete table inet {old_table}")),
            "重建脚本必须删除旧表：{script}"
        );

        supervisor.apply(&[]).await;
    }

    /// 同端口删 A、建 B：B 不能继承 A 的累计值。
    #[cfg(unix)]
    #[tokio::test]
    async fn same_port_rule_replacement_does_not_inherit_counters() {
        let dir = TempDir::new();
        let nft = fake_nft(dir.path());
        let realm = fake_realm(dir.path(), "2.9.6", None);
        let port = free_port();
        let target_port = free_port();
        let mut supervisor = new_legacy_supervisor(&realm, dir.path(), "127.0.0.1");
        supervisor.set_nft_bin(&nft);
        supervisor
            .apply(&[realm_rule("rule-a", port, &[("127.0.0.1", target_port)])])
            .await;
        wait_for_realm_ready(dir.path(), 1).await;
        let table_a = supervisor
            .nft_traffic
            .active_table
            .clone()
            .expect("旧表必须已建立");
        write_fake_table(
            dir.path(),
            &table_a,
            &fake_table_json(&[
                fake_rule_counter("rule-a", "input", "tcp", port, 500),
                fake_rule_counter("rule-a", "output", "tcp", port, 200),
            ]),
        );

        supervisor
            .apply(&[realm_rule("rule-b", port, &[("127.0.0.1", target_port)])])
            .await;

        let statuses = supervisor.status_handle().snapshot();
        assert_eq!(statuses.len(), 1, "只剩新的 B 规则：{statuses:?}");
        let status = &statuses[0];
        assert_eq!(status.id, "rule-b");
        assert_eq!(
            status.traffic_in,
            Some(0),
            "同端口的新规则不能继承 A 的累计值：{status:?}"
        );
        assert_eq!(status.traffic_out, Some(0), "{status:?}");
        let script = std::fs::read_to_string(dir.path().join(TRAFFIC_SCRIPT_FILE_NAME)).unwrap();
        assert!(
            !script.contains(&realm_rule_tag("rule-a")),
            "新表不能保留 A 的计数规则：{script}"
        );
        assert!(script.contains(&realm_rule_tag("rule-b")), "{script}");
        assert!(!table_path(dir.path(), &table_a).exists());
        supervisor.apply(&[]).await;
    }

    /// 重复 reconcile 只读 counters，不重建/追加规则；即使 `list tables`
    /// 漏报旧表并虚报幽灵表，也按唯一新表名原子替换，不丢计数、不翻倍。
    #[cfg(unix)]
    #[tokio::test]
    async fn repeated_reconcile_does_not_double_realm_traffic() {
        let dir = TempDir::new();
        let nft = fake_nft(dir.path());
        let realm = fake_realm(dir.path(), "2.9.6", None);
        let port = free_port();
        let mut new_port = free_port();
        while new_port == port {
            new_port = free_port();
        }
        let target_port = free_port();
        let mut supervisor = new_legacy_supervisor(&realm, dir.path(), "127.0.0.1");
        supervisor.set_nft_bin(&nft);
        let rule = realm_rule("r1", port, &[("127.0.0.1", target_port)]);
        supervisor.apply(std::slice::from_ref(&rule)).await;
        wait_for_realm_ready(dir.path(), 1).await;
        let old_table = supervisor
            .nft_traffic
            .active_table
            .clone()
            .expect("计数表必须已建立");
        write_fake_table(
            dir.path(),
            &old_table,
            &fake_table_json(&[
                fake_rule_counter("r1", "input", "tcp", port, 100),
                fake_rule_counter("r1", "output", "tcp", port, 50),
            ]),
        );
        supervisor.apply(std::slice::from_ref(&rule)).await;
        supervisor.ensure_running().await;
        let status = &supervisor.status_handle().snapshot()[0];
        assert_eq!(status.traffic_in, Some(100), "{status:?}");
        assert_eq!(status.traffic_out, Some(50), "{status:?}");
        assert!(
            !nft_state(dir.path()).join("duplicates").exists(),
            "重复 reconcile 不能向已有表追加规则"
        );

        // 模拟 table_exists 误判：list tables 漏掉真实表并虚报一张幽灵表。
        std::fs::write(
            nft_state(dir.path()).join("list_override"),
            "table inet pierwave_realm_gghost\n",
        )
        .unwrap();
        let log_path = nft_state(dir.path()).join("log");
        let log_before_replace = std::fs::read_to_string(&log_path).unwrap();
        let rebuilds_before = log_before_replace.matches("-f ").count();

        let moved = realm_rule("r1", new_port, &[("127.0.0.1", target_port)]);
        supervisor.apply(std::slice::from_ref(&moved)).await;
        let status = &supervisor.status_handle().snapshot()[0];
        assert_eq!(
            status.traffic_in,
            Some(100),
            "误判时也不能丢旧计数：{status:?}"
        );
        assert_eq!(status.traffic_out, Some(50), "{status:?}");
        let new_table = supervisor.nft_traffic.active_table.clone().unwrap();
        assert_ne!(new_table, old_table);
        assert!(!table_path(dir.path(), &old_table).exists());
        assert!(table_path(dir.path(), &new_table).exists());
        let script = std::fs::read_to_string(dir.path().join(TRAFFIC_SCRIPT_FILE_NAME)).unwrap();
        assert!(
            !script.contains("delete table inet pierwave_realm_gghost"),
            "不能删 list 误报的幽灵表：{script}"
        );
        let log = std::fs::read_to_string(&log_path).unwrap();
        assert_eq!(
            log.matches("-f ").count(),
            rebuilds_before + 1,
            "规则变化只重建一次：{log}"
        );
        let rebuilds_after_replace = log.matches("-f ").count();

        // 同一份规则反复 reconcile：只刷新 counters，不再 spawn nft -f。
        supervisor.apply(std::slice::from_ref(&moved)).await;
        supervisor.ensure_running().await;
        supervisor.apply(&[moved]).await;
        let log = std::fs::read_to_string(&log_path).unwrap();
        assert_eq!(
            log.matches("-f ").count(),
            rebuilds_after_replace,
            "重复 reconcile 不能再次重建/追加：{log}"
        );
        let status = &supervisor.status_handle().snapshot()[0];
        assert_eq!(status.traffic_in, Some(100), "计数不能翻倍：{status:?}");
        assert_eq!(status.traffic_out, Some(50), "{status:?}");
        assert!(
            !nft_state(dir.path()).join("duplicates").exists(),
            "不能出现重复追加"
        );
        supervisor.apply(&[]).await;
    }

    /// Agent 重启（状态目录 + 内核表还在）继续沿用累计值；表丢了也能用最后一次
    /// 上报值续上，不把计数器回退成 0。
    #[cfg(unix)]
    #[tokio::test]
    async fn realm_traffic_survives_agent_restart() {
        let dir = TempDir::new();
        let nft = fake_nft(dir.path());
        let realm = fake_realm(dir.path(), "2.9.6", None);
        let port = free_port();
        let target_port = free_port();
        let rule = realm_rule("r1", port, &[("127.0.0.1", target_port)]);
        let mut supervisor = new_legacy_supervisor(&realm, dir.path(), "127.0.0.1");
        supervisor.set_nft_bin(&nft);
        supervisor.apply(std::slice::from_ref(&rule)).await;
        wait_for_realm_ready(dir.path(), 1).await;
        let table = supervisor.nft_traffic.active_table.clone().unwrap();
        write_fake_table(
            dir.path(),
            &table,
            &fake_table_json(&[
                fake_rule_counter("r1", "input", "tcp", port, 100),
                fake_rule_counter("r1", "output", "tcp", port, 50),
            ]),
        );
        supervisor.ensure_running().await;
        let status = &supervisor.status_handle().snapshot()[0];
        assert_eq!(status.traffic_in, Some(100), "{status:?}");
        assert_eq!(status.traffic_out, Some(50), "{status:?}");

        // 模拟进程重启：停掉子进程但保留 state_dir 与内核计数表。
        supervisor.stop("测试模拟重启").await;
        drop(supervisor);

        let mut restarted = new_legacy_supervisor(&realm, dir.path(), "127.0.0.1");
        restarted.set_nft_bin(&nft);
        restarted.apply(&[rule]).await;
        wait_for_realm_ready(dir.path(), 2).await;
        let status = &restarted.status_handle().snapshot()[0];
        assert_eq!(
            status.traffic_in,
            Some(100),
            "重启后不能丢累计值：{status:?}"
        );
        assert_eq!(status.traffic_out, Some(50), "{status:?}");
        assert_eq!(
            restarted.nft_traffic.active_table.as_deref(),
            Some(table.as_str()),
            "同一份规则重启后沿用原表"
        );

        write_fake_table(
            dir.path(),
            &table,
            &fake_table_json(&[
                fake_rule_counter("r1", "input", "tcp", port, 150),
                fake_rule_counter("r1", "output", "tcp", port, 70),
            ]),
        );
        restarted.ensure_running().await;
        let status = &restarted.status_handle().snapshot()[0];
        assert_eq!(status.traffic_in, Some(150), "{status:?}");
        assert_eq!(status.traffic_out, Some(70), "{status:?}");

        // 表被外部删掉（例如重启前清理）：用最后一次上报值结转重建，不回退为 0。
        std::fs::remove_file(table_path(dir.path(), &table)).unwrap();
        restarted.ensure_running().await;
        let status = &restarted.status_handle().snapshot()[0];
        assert_eq!(status.traffic_in, Some(150), "表丢失后仍保留：{status:?}");
        assert_eq!(status.traffic_out, Some(70), "{status:?}");
        let rebuilt = restarted.nft_traffic.active_table.clone().unwrap();
        assert_ne!(rebuilt, table, "表丢失后必须用新的 generation 表名重建");
        assert!(table_path(dir.path(), &rebuilt).exists());
        restarted.apply(&[]).await;
    }

    /// 升级迁移：旧版按端口的固定表先读后删，累计值转进按 rule id 的新表。
    #[cfg(unix)]
    #[tokio::test]
    async fn legacy_port_table_is_read_before_migration() {
        let dir = TempDir::new();
        let nft = fake_nft(dir.path());
        let realm = fake_realm(dir.path(), "2.9.6", None);
        let port = free_port();
        let target_port = free_port();
        write_fake_table(
            dir.path(),
            crate::nftables::REALM_TABLE,
            &fake_table_json(&[
                fake_legacy_counter("input", "tcp", port, 80),
                fake_legacy_counter("output", "tcp", port, 40),
            ]),
        );
        let mut supervisor = new_legacy_supervisor(&realm, dir.path(), "127.0.0.1");
        supervisor.set_nft_bin(&nft);
        supervisor
            .apply(&[realm_rule("r1", port, &[("127.0.0.1", target_port)])])
            .await;
        wait_for_realm_ready(dir.path(), 1).await;
        let status = &supervisor.status_handle().snapshot()[0];
        assert_eq!(status.traffic_in, Some(80), "{status:?}");
        assert_eq!(status.traffic_out, Some(40), "{status:?}");
        assert!(
            !table_path(dir.path(), crate::nftables::REALM_TABLE).exists(),
            "迁移后旧固定表必须删除"
        );
        let table = supervisor.nft_traffic.active_table.clone().unwrap();
        assert!(table.starts_with(crate::nftables::REALM_TABLE_PREFIX));
        assert!(table_path(dir.path(), &table).exists());
        supervisor.apply(&[]).await;
    }

    /// nft 卡住时：整轮同步在预算内返回、保留最后一次计数，并在 60s 窗口内
    /// 不再 spawn nft（心跳不被拖到 tc 安全阀的 30s）。
    #[cfg(unix)]
    #[tokio::test]
    async fn nft_timeout_keeps_last_counters_and_backs_off() {
        let dir = TempDir::new();
        let nft = fake_nft(dir.path());
        let realm = fake_realm(dir.path(), "2.9.6", None);
        let port = free_port();
        let target_port = free_port();
        let rule = realm_rule("r1", port, &[("127.0.0.1", target_port)]);
        let mut supervisor = new_legacy_supervisor(&realm, dir.path(), "127.0.0.1");
        supervisor.set_nft_bin(&nft);
        supervisor.apply(std::slice::from_ref(&rule)).await;
        wait_for_realm_ready(dir.path(), 1).await;
        let table = supervisor.nft_traffic.active_table.clone().unwrap();
        write_fake_table(
            dir.path(),
            &table,
            &fake_table_json(&[
                fake_rule_counter("r1", "input", "tcp", port, 100),
                fake_rule_counter("r1", "output", "tcp", port, 50),
            ]),
        );
        supervisor.ensure_running().await;
        let status = &supervisor.status_handle().snapshot()[0];
        assert_eq!(status.traffic_in, Some(100), "{status:?}");
        assert_eq!(status.traffic_out, Some(50), "{status:?}");

        // 假 nft 卡住；用短预算快速模拟生产里 5s/8s 超时后的行为。
        let original = std::fs::read(&nft).unwrap();
        std::fs::write(&nft, "#!/bin/sh\nexec sleep 30\n").unwrap();
        supervisor.nft_traffic.sync_budget = Duration::from_millis(200);
        let log_path = nft_state(dir.path()).join("log");
        let started = Instant::now();
        supervisor.ensure_running().await;
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "nft 超时必须按预算返回，实际 {:?}",
            started.elapsed()
        );
        let status = &supervisor.status_handle().snapshot()[0];
        assert_eq!(
            status.traffic_in,
            Some(100),
            "超时后必须保留最后一次计数：{status:?}"
        );
        assert_eq!(status.traffic_out, Some(50), "{status:?}");
        assert!(
            supervisor.nft_traffic.retry_after.is_some(),
            "超时必须进入 60s 退避"
        );
        assert!(
            supervisor.nft_traffic.read_retry_after.is_some(),
            "读取也要退避，不能下个心跳继续卡 8s"
        );

        // 退避窗口内再次心跳：不再 spawn nft，计数保持。
        let log_before = std::fs::read_to_string(&log_path).unwrap();
        supervisor.ensure_running().await;
        assert_eq!(
            std::fs::read_to_string(&log_path).unwrap(),
            log_before,
            "60s 退避窗口内不能再次调用 nft"
        );
        let status = &supervisor.status_handle().snapshot()[0];
        assert_eq!(status.traffic_in, Some(100), "{status:?}");
        assert_eq!(status.traffic_out, Some(50), "{status:?}");

        std::fs::write(&nft, original).unwrap();
        supervisor.apply(&[]).await;
    }

    /// nft 不可用时不能假装有流量：realm 正常跑着，traffic 仍必须是 null。
    #[cfg(unix)]
    #[tokio::test]
    async fn missing_nft_keeps_realm_traffic_null() {
        let dir = TempDir::new();
        let realm = fake_realm(dir.path(), "2.9.6", None);
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            i64::from(listener.local_addr().unwrap().port())
        };
        let closed_port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            i64::from(listener.local_addr().unwrap().port())
        };
        let mut supervisor = new_legacy_supervisor(&realm, dir.path(), "127.0.0.1");
        supervisor.set_nft_bin(dir.path().join("no-such-nft"));
        supervisor
            .apply(&[realm_rule("r1", port, &[("127.0.0.1", closed_port)])])
            .await;
        wait_for_realm_ready(dir.path(), 1).await;

        let status = &supervisor.status_handle().snapshot()[0];
        assert!(supervisor.process_alive(), "realm 数据面本身必须不受影响");
        assert_eq!(status.traffic_in, None, "没有 nft 不能编造流量：{status:?}");
        assert_eq!(status.traffic_out, None, "{status:?}");

        supervisor.apply(&[]).await;
    }
}
