//! 单跳 TCP 端口转发的收敛器。
//!
//! 主控在期望态里下发 [`DesiredForward`]，本模块负责让实际监听集合收敛到这份列表：
//!
//! - 新增 → 绑定监听并 spawn accept 循环；
//! - 删除 → 通知 accept 循环退出、等它真正释放端口，并中止该规则已建立的
//!   TCP 转发连接（连接 task 随 future drop 关闭两端流）；
//! - 端口或目标变化 → 先关旧监听与旧连接、再绑新监听（否则同端口换目标会自己撞自己）；
//! - 幂等 → 同一份列表重复下发只做 diff，不重建任何监听。
//!
//! 监听哪些协议由 [`DesiredForward::effective_protocol`] 决定：`tcp` 只绑 TCP
//! （行为与升级前一致）、`udp` 只绑 UDP（[`crate::udp`]，完全不碰 TCP）、
//! `both` 在同一端口号上两套都绑。旧主控的 `udp = true` 会被还原成 `both`。
//!
//! 单条规则失败只写进它自己的 [`ForwardStatus`]，不影响其它规则：
//! 绑定失败（端口被占用）上报 `listening=false` + 原因；目标不可达时
//! 只关闭这条客户端连接、计数并打日志，绝不 panic。

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use pierwave_proto::{DesiredForward, ForwardStatus, ForwardStrategy, ForwardTarget, TargetProbe};
use tokio::io::{copy_bidirectional, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::selector::{Selector, TargetHealth};
use crate::udp;

/// 连接目标的上限；超时按「目标不可达」处理，避免客户端永久挂起。
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// 关闭监听时等待 accept 循环退出的上限，超时就强制中止任务。
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
/// accept 出错（例如 fd 耗尽）后的退避，避免空转烧 CPU。
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);
/// native 绑定失败后的周期重试退避：首次 5 秒，逐次翻倍，封顶 5 分钟。
///
/// 上限与 realm worker 的退避上限一致；失败期间绝不刷屏（只在首次失败
/// warn，后续重试用 debug），端口释放后由心跳 `reconcile` 自动恢复。
const BIND_RETRY_BASE: Duration = Duration::from_secs(5);
const BIND_RETRY_MAX: Duration = Duration::from_secs(300);
/// `forward_bind` 留空时的兜底值，与配置默认值保持一致。
const DEFAULT_BIND_HOST: &str = "0.0.0.0";
/// 目标可达性探测周期。与主控「连续 2 次失败」的判定配合，约 1 分钟内可见降级。
const TARGET_PROBE_INTERVAL: Duration = Duration::from_secs(30);
/// 单次目标探测预算；目标黑洞时不能拖住下一轮心跳。
const TARGET_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// native TCP 转发的连接限额与空闲 / 生命周期预算。
///
/// 全局与单规则上限都在 accept 处检查：第 N+1 条连接直接关闭，不 spawn task。
/// 配额由连接任务的 RAII 守卫在结束时归还（正常断开、出错、规则重建 abort
/// 都会归还），不会泄漏。限额为 0 表示不限制（配置入口会把 0 归一成默认值）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpForwardLimits {
    /// 所有 native 规则合计的活跃 TCP 连接上限。
    pub max_connections: usize,
    /// 单条规则的活跃 TCP 连接上限。
    pub max_connections_per_rule: usize,
    /// 两个方向都没有转发出任何字节的判定时间。
    pub idle_timeout: Duration,
    /// 连接最长存活时间；`None` = 不限制。
    pub max_lifetime: Option<Duration>,
}

impl Default for TcpForwardLimits {
    fn default() -> Self {
        Self {
            max_connections: crate::config::DEFAULT_FORWARD_TCP_MAX_CONNECTIONS,
            max_connections_per_rule: crate::config::DEFAULT_FORWARD_TCP_MAX_CONNECTIONS_PER_RULE,
            idle_timeout: Duration::from_secs(crate::config::DEFAULT_FORWARD_TCP_IDLE_TIMEOUT_SECS),
            max_lifetime: None,
        }
    }
}

/// accept 被限额拒绝时的日志最小间隔：超限洪泛时不能每条连接都打一条 warn。
const LIMIT_REJECT_LOG_INTERVAL: Duration = Duration::from_secs(5);

/// 心跳可无锁读取的监听状态快照。
///
/// 心跳线程只 clone 这个 `Arc`，不碰 supervisor 本体，因此收敛期间
/// （关闭旧监听最多等 [`SHUTDOWN_TIMEOUT`]）心跳不会被锁住。
///
/// 目标健康按「规则 + 候选目标」逐条存在 map 里：探测任务每 30 秒写一次，
/// 连接失败时也会立即补测被选中的那个目标。心跳读取时把逐目标结果聚合成
/// 整体 `target_ok`。这样监听状态（端口绑定）和目标可达性互不覆盖。
#[derive(Debug, Clone, Default)]
pub struct ForwardStatusHandle {
    inner: Arc<Mutex<StatusState>>,
}

#[derive(Debug, Default)]
struct StatusState {
    statuses: Vec<ForwardStatus>,
    /// 规则 id → 每个候选目标的探测结果，顺序与规则里的 `targets` 一致。
    /// `health = None` = 这一轮还没测过（启动瞬间按健康处理，避免无谓断流）。
    target_health: HashMap<String, Vec<TargetSlot>>,
    /// 规则 id → 选路策略。心跳据此判断要不要给目标打「当前选中」标记（协议 30）；
    /// 轮询 / 哈希 / 加权 / 最少连接没有唯一选中项，`current` 会返回 `None`。
    strategies: HashMap<String, ForwardStrategy>,
    /// 规则 id → 双向累计字节（native 的 TCP 与 UDP 共用同一组计数器，
    /// `both` 规则两个协议的总和）。
    ///
    /// 累计值**按 rule id 跨监听生命周期保留**（进程生命周期）：停用 / 删除 /
    /// 改目标 / 改端口 / 绑定失败都不清零，同 id 重建后接着累计。心跳只对
    /// 当前 `statuses` 里出现的 id 填 traffic，所以停用 / 删除的规则不会
    /// 上报旧值。只有 native 规则会注册条目；realm / nftables / 无数据源规则
    /// 没有条目，心跳保持 null。
    traffic: HashMap<String, TrafficCounters>,
    /// 规则 id → 自监听启动以来的目标探测累计次数 / 失败次数。
    ///
    /// 只有真正跑探测循环的规则（TCP 且不带 UDP）才有条目；其它规则心跳上报
    /// `None`，主控显示 `—` 而不是 0%。累计值由主控做差分，避免心跳丢失时
    /// 丢掉一个采样窗口。
    probes: HashMap<String, ProbeCounters>,
}

/// 一条规则的目标探测累计计数。
#[derive(Debug, Clone, Copy, Default)]
struct ProbeCounters {
    attempts: u64,
    failures: u64,
}

/// 一条 native 转发规则的累计字节计数器（连接 / UDP 会话任务写、心跳读）。
///
/// `inbound` = 客户端 → 目标，`outbound` = 目标 → 客户端；TCP 与 UDP
/// 共用同一组原子量，`both` 规则上报的是两种协议的合计。
#[derive(Debug, Clone, Default)]
pub(crate) struct TrafficCounters {
    /// 客户端 → 目标（handle_connection 里 `copy_bidirectional` 的第一项）。
    pub(crate) inbound: Arc<AtomicU64>,
    /// 目标 → 客户端。
    pub(crate) outbound: Arc<AtomicU64>,
}

/// 一条规则绑定失败后的退避状态。
#[derive(Debug, Clone)]
struct BindRetry {
    /// 连续失败次数（含首次），用于指数退避与日志节流。
    attempts: u32,
    /// 下一次允许由心跳 reconcile 重试的时刻。
    next_attempt: Instant,
}

/// 第 `attempts` 次绑定失败后的等待时间：base × 2^(attempts-1)，封顶 max。
fn bind_retry_delay(base: Duration, max: Duration, attempts: u32) -> Duration {
    let exponent = attempts.saturating_sub(1).min(20);
    let factor = 1u32.checked_shl(exponent).unwrap_or(u32::MAX);
    base.saturating_mul(factor).min(max)
}

/// 一个候选目标的服务器 id + 最近一次探测结果。
///
/// 单独保留 `server_id` 是因为心跳要把逐目标 RTT 按成员回报给主控：
/// 主控据此把「上一跳对第 i 跳某成员的实测 RTT」挂到链视图的成员上。
#[derive(Debug, Clone)]
struct TargetSlot {
    server_id: String,
    health: Option<TargetHealth>,
}

impl TargetSlot {
    fn new(server_id: &str) -> Self {
        Self {
            server_id: server_id.to_string(),
            health: None,
        }
    }
}

impl ForwardStatusHandle {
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
                // 流量是累计值，直接读原子量；没有数据源的规则保持 None。
                if let Some(traffic) = state.traffic.get(&status.id) {
                    status.traffic_in = Some(traffic.inbound.load(Ordering::Relaxed));
                    status.traffic_out = Some(traffic.outbound.load(Ordering::Relaxed));
                }
                // `ForwardStatus` 只有一个整体 `target_ok`：主控只关心
                // 「这条规则现在还有没有可用的成员」，不逐个回报。
                status.target_ok = state
                    .target_health
                    .get(&status.id)
                    .and_then(|slots| overall_target_ok(slots));
                // 只上报**已经探测过**的目标：未探测保持空数组（主控显示 null），
                // 不能把「还没测」伪装成 ok=false 或 0ms。
                //
                // `current` 必须先用**完整**槽位（含未探测，按健康处理）算出来，
                // 再在过滤时用**原始下标**打标记：否则未探测目标被过滤后下标左移，
                // active 会指到另一台成员。这里也不能调用 `healthy_targets`——
                // 它自己会再锁一次，当前已经持锁会死锁。
                let strategy = state.strategies.get(&status.id).copied();
                status.targets = state
                    .target_health
                    .get(&status.id)
                    .map(|slots| {
                        let health: Vec<TargetHealth> = slots
                            .iter()
                            .map(|slot| slot.health.unwrap_or_else(TargetHealth::up))
                            .collect();
                        let current =
                            strategy.and_then(|strategy| Selector::current(strategy, &health));
                        slots
                            .iter()
                            .enumerate()
                            .filter_map(|(slot_index, slot)| {
                                slot.health.map(|health| TargetProbe {
                                    server_id: slot.server_id.clone(),
                                    ok: health.healthy,
                                    latency_ms: health.latency_ms,
                                    // 有确定答案时每个已探测目标都写 Some：选中的
                                    // 是 true、其余 false；没有答案时整数组都是 None。
                                    active: current.map(|current| current == slot_index),
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                // 探测累计计数：只有真正在跑探测循环的规则才有；监听失败 /
                // UDP-only / realm 的规则保持 None，主控显示 `—` 而不是 0%。
                if state.target_health.contains_key(&status.id) {
                    let probes = state.probes.get(&status.id).copied().unwrap_or_default();
                    status.probe_attempts = Some(probes.attempts);
                    status.probe_failures = Some(probes.failures);
                }
                status
            })
            .collect()
    }

    pub(crate) fn store(&self, statuses: Vec<ForwardStatus>) {
        let ids: HashSet<String> = statuses.iter().map(|status| status.id.clone()).collect();
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.statuses = statuses;
        // 探测结果 / 策略 / 探测累计随当前规则生命周期清掉。
        // 流量累计不在这里删：规则停用 / 删除后同 id 重建必须接着累计，
        // snapshot 只遍历当前 statuses，旧值自然不会上报。
        state.target_health.retain(|id, _| ids.contains(id));
        state.strategies.retain(|id, _| ids.contains(id));
        state.probes.retain(|id, _| ids.contains(id));
    }

    /// 为一条 native 规则注册累计计数器：已有条目直接返回同一组 Arc，
    /// **绝不清零**；只有首次见到的 id 才从 0 开始。
    fn register_traffic(&self, id: &str) -> TrafficCounters {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .traffic
            .entry(id.to_string())
            .or_default()
            .clone()
    }

    /// 新规则接管监听前先建好逐目标槽位（全部未探测），并清零探测计数。
    ///
    /// 计数口径是「自本次监听启动以来」，规则重建时旧计数不能带过来。
    fn init_target_health(&self, id: &str, targets: &[ForwardTarget], strategy: ForwardStrategy) {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.strategies.insert(id.to_string(), strategy);
        state.target_health.insert(
            id.to_string(),
            targets
                .iter()
                .map(|target| TargetSlot::new(&target.server_id))
                .collect(),
        );
        state
            .probes
            .insert(id.to_string(), ProbeCounters::default());
    }

    /// 累加一轮目标探测的次数与失败次数（心跳据此上报累计计数）。
    fn record_probe(&self, id: &str, attempts: u64, failures: u64) {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let counters = state.probes.entry(id.to_string()).or_default();
        counters.attempts = counters.attempts.saturating_add(attempts);
        counters.failures = counters.failures.saturating_add(failures);
    }

    fn set_target_health(&self, id: &str, index: usize, health: TargetHealth) {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(slot) = state
            .target_health
            .get_mut(id)
            .and_then(|targets| targets.get_mut(index))
        {
            slot.health = Some(health);
        }
    }

    /// 供选路使用的健康快照；未探测过的目标按健康处理。
    fn healthy_targets(&self, id: &str) -> Vec<TargetHealth> {
        let state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state
            .target_health
            .get(id)
            .map(|targets| {
                targets
                    .iter()
                    .map(|slot| slot.health.unwrap_or_else(TargetHealth::up))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// 规则删除 / 目标变化 / 切到 UDP：探测结果与策略一起清掉，不能留下
    /// 上一版目标列表的 `active` 依据。
    fn clear_target_health(&self, id: &str) {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.target_health.remove(id);
        state.strategies.remove(id);
    }

    /// 测试辅助：读逐目标原始探测结果（`None` = 尚未探测）。
    #[cfg(test)]
    fn target_health_snapshot(&self, id: &str) -> Vec<Option<TargetHealth>> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .target_health
            .get(id)
            .map(|slots| slots.iter().map(|slot| slot.health).collect())
            .unwrap_or_default()
    }
}

/// 整体 `target_ok`：是否存在任一健康目标。
///
/// 尚未探测的目标按健康处理——否则规则刚启动的那一瞬间会被报成全体不可用，
/// 主控可能据此误判。至少探测过一个目标后，就按已知结果聚合；还没测到的
/// 成员依旧默认健康，避免探测逐个完成的过程中状态抖动。
fn overall_target_ok(slots: &[TargetSlot]) -> Option<bool> {
    if slots.iter().all(|slot| slot.health.is_none()) {
        return None;
    }
    Some(
        slots
            .iter()
            .any(|slot| slot.health.is_none_or(|health| health.healthy)),
    )
}

/// 一条规则在 accept 循环、连接 task、探测循环之间共享的运行时上下文。
///
/// `selector` 是这条规则自己的（不是全局的）：游标必须跨连接保留，
/// 同时规则重建时随旧 `RunningForward` 一起丢弃，不会把旧目标的轮询相位
/// 带到新目标列表上。
#[derive(Clone)]
struct ForwardRuntime {
    id: String,
    /// 候选目标；`targets` 为空时这里已经归一化成单个兼容目标。
    targets: Arc<[ForwardTarget]>,
    /// 规则来自旧主控的单目标格式（`targets` 为空）。
    ///
    /// 单目标不做健康门控：旧版总是尝试连接 `target_host:target_port`，
    /// 目标探测只用于心跳上报。这样升级 Agent 不会改变旧规则的行为
    /// （例如目标短暂不可达时，连接仍按原来的方式尝试/超时）。
    legacy_single: bool,
    /// 这条规则同时监听 UDP。UDP 规则不做 TCP 目标探测，TCP 连接也不做健康门控。
    udp: bool,
    /// `true` = 连上目标后、转发首字节前写一个 PROXY protocol v2 头。
    ///
    /// 只对 TCP 有意义；UDP 转发没有「首包前」这个位置，主控已在保存时拒绝
    /// 该组合，这里不会再对 UDP 数据报做任何改写。
    proxy_protocol: bool,
    strategy: ForwardStrategy,
    selector: Arc<Mutex<Selector>>,
    status: ForwardStatusHandle,
    /// 连接失败时把目标下标丢给探测循环，立即补测这一个目标。
    probe_requests: mpsc::UnboundedSender<usize>,
    /// 连接目标失败 / 转发中断的累计次数。
    connect_failures: Arc<AtomicU64>,
    /// 这条规则双向累计字节（TCP 与 UDP 共用；`both` 为两协议合计），
    /// 按 rule id 跨监听生命周期保留。
    traffic: TrafficCounters,
    /// 当前已 accept 但还没结束的 TCP 连接 task。
    ///
    /// 规则删除 / 目标或规则重建时由 [`RunningForward::close`] 统一 abort，
    /// 已建立的 native TCP 转发连接随之关闭（而不是只关监听、让旧连接
    /// 一直活到自然断开）。连接自然结束或被 abort 时由 [`ConnectionLease`]
    /// 自行移除，登记表大小只跟「当前活跃连接数」有关。
    connections: ConnectionRegistry,
    /// 这条规则的连接限额（accept 时检查）。
    tcp_limits: TcpForwardLimits,
}

/// 一条规则当前活跃的 native TCP 连接任务登记表。
///
/// 必须用 `JoinHandle` 而不是只存 id：`close` 里 abort 之后要 await 任务
/// 真正退出，才能保证两端 socket 已经 drop、端口可以立即重绑。
#[derive(Clone)]
struct ConnectionRegistry {
    inner: Arc<Mutex<ConnectionRegistryState>>,
    /// 所有 native 规则共享的活跃连接计数；`try_spawn` 里原子预占，守卫 Drop 归还。
    global_active: Arc<AtomicUsize>,
    limits: TcpForwardLimits,
    rule_id: String,
}

#[derive(Default)]
struct ConnectionRegistryState {
    next_id: u64,
    tasks: HashMap<u64, JoinHandle<()>>,
    /// 被限额拒绝的连接累计数（诊断用）。
    rejected: u64,
    last_reject_warn: Option<Instant>,
}

/// 连接任务的 RAII 登记守卫：任务正常结束、出错或被 abort（future 被 drop）
/// 时都会从登记表移除自己，避免已结束的连接堆积。
struct ConnectionLease {
    registry: ConnectionRegistry,
    id: u64,
}

impl Drop for ConnectionLease {
    fn drop(&mut self) {
        let mut state = self
            .registry
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let removed = state.tasks.remove(&self.id);
        // 配额与登记表在同一把锁下归还：先减全局计数再放锁，避免并发 accept
        // 看到「名额已释放但任务还在表里」的中间态（反向不会造成泄漏）。
        self.registry.global_active.fetch_sub(1, Ordering::AcqRel);
        // 在锁外 drop JoinHandle：从任务自身内部丢掉自己的句柄只是 detach。
        drop(removed);
    }
}

impl ConnectionRegistry {
    fn new(global_active: Arc<AtomicUsize>, limits: TcpForwardLimits, rule_id: String) -> Self {
        Self {
            inner: Arc::new(Mutex::new(ConnectionRegistryState::default())),
            global_active,
            limits,
            rule_id,
        }
    }

    /// 为一条刚 accept 的客户端连接 spawn task 并登记。
    ///
    /// spawn 与插入句柄必须在同一把锁里完成：否则任务可能在登记前就结束，
    /// 清理时删不到条目，留下永远不回收的句柄（或者误删之后复用的 id）。
    /// 这里不跨 await 持锁，任务即使抢先结束也只会短暂等锁。
    ///
    /// 先检查单规则与全局限额：超限返回 `false`，调用方立即关闭客户端连接。
    /// 检查、全局名额预占与任务登记都在同一把锁里完成，不会出现并发 accept
    /// 同时通过检查再超卖的情况。
    fn try_spawn(&self, runtime: ForwardRuntime, client: TcpStream, peer: SocketAddr) -> bool {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let per_rule = self.limits.max_connections_per_rule;
        let global = self.limits.max_connections;
        let reason = if per_rule > 0 && state.tasks.len() >= per_rule {
            Some(("per_rule", state.tasks.len(), per_rule))
        } else if global > 0 {
            let mut current = self.global_active.load(Ordering::Acquire);
            let mut reserved = false;
            while current < global {
                match self.global_active.compare_exchange_weak(
                    current,
                    current + 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        reserved = true;
                        break;
                    }
                    Err(actual) => current = actual,
                }
            }
            if reserved {
                None
            } else {
                Some(("global", current, global))
            }
        } else {
            // 无限额时也要计数，保证守卫 Drop 的减一始终有对应预占。
            self.global_active.fetch_add(1, Ordering::AcqRel);
            None
        };
        if let Some((scope, active, limit)) = reason {
            state.rejected = state.rejected.saturating_add(1);
            let should_warn = state
                .last_reject_warn
                .is_none_or(|at| at.elapsed() >= LIMIT_REJECT_LOG_INTERVAL);
            if should_warn {
                state.last_reject_warn = Some(Instant::now());
                tracing::warn!(
                    id = %self.rule_id,
                    scope,
                    active,
                    limit,
                    rejected = state.rejected,
                    peer = %peer,
                    "native TCP 转发连接数达到上限，拒绝新连接 / native TCP forward connection limit reached; rejecting new connection"
                );
            }
            return false;
        }
        let id = state.next_id;
        state.next_id = state.next_id.wrapping_add(1);
        let lease_registry = self.clone();
        let task = tokio::spawn(async move {
            let _lease = ConnectionLease {
                registry: lease_registry,
                id,
            };
            handle_connection(runtime, client, peer).await;
        });
        state.tasks.insert(id, task);
        true
    }

    /// 中止并等完所有当前连接任务：socket 随 task future drop 关闭。
    async fn close_all(&self) {
        let tasks: Vec<JoinHandle<()>> = {
            let mut state = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.tasks.drain().map(|(_, task)| task).collect()
        };
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            let _ = task.await;
        }
    }

    /// 测试辅助：当前仍登记着的连接任务数。
    #[cfg(test)]
    fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .tasks
            .len()
    }
}

/// 正在运行的一条转发。
struct RunningForward {
    spec: DesiredForward,
    /// `Some` 时用来通知 accept 循环优雅退出；`None` 表示没有 TCP 监听
    /// （`protocol = udp`）或已经通知过。
    shutdown: Option<oneshot::Sender<()>>,
    /// TCP accept 任务；`None` = 这条规则没有监听 TCP（仅 UDP 模式）。
    task: Option<JoinHandle<()>>,
    /// 需要监听 UDP 时的 UDP 转发；`None` = 这条规则没有监听 UDP。
    udp: Option<udp::UdpForward>,
    /// 目标可达性探测循环；规则变化/删除时 abort。UDP 规则不做 TCP 探测，所以是 `Option`。
    health_task: Option<JoinHandle<()>>,
    /// 供测试断言「重复下发没有重建监听」。
    started_at: Instant,
    runtime: ForwardRuntime,
    /// 实际绑定的端口。规则写 `listen_port = 0` 时由内核分配，这里读回；
    /// 只切换 UDP 位时要用它把 UDP socket 绑到同一个端口号上。
    bound_port: u16,
}

impl RunningForward {
    /// 这条规则是否正在监听 TCP。
    fn has_tcp(&self) -> bool {
        self.task.is_some()
    }

    /// 通知 accept 循环退出，并等它 drop 掉 listener（端口真正释放）。
    async fn close(mut self, id: &str) {
        // 先停探测：规则已不在期望态，再写 target_ok 也没有意义。
        if let Some(health_task) = self.health_task.take() {
            health_task.abort();
        }
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(mut task) = self.task.take() {
            if timeout(SHUTDOWN_TIMEOUT, &mut task).await.is_err() {
                // 理论上不会发生：accept 循环只 select 一个 oneshot。
                // 真卡住了也必须让端口尽快释放，否则下次同端口绑定会失败。
                tracing::warn!(%id, "转发监听关闭超时，强制中止任务");
                task.abort();
                let _ = task.await;
            }
        }
        // accept 循环已经退出，不会再有新连接登记；现在关闭这条规则所有
        // 已建立的 native TCP 连接（目标/规则重建或规则删除）。UDP 那一半
        // 与健康探测不受影响，least_conn 计数随连接任务一起释放。
        self.runtime.connections.close_all().await;
        // UDP 端口与 TCP 端口是两套空间，都要真正释放，否则同端口改配置会撞自己。
        if let Some(udp) = self.udp.take() {
            udp.close().await;
        }
        tracing::info!(
            %id,
            uptime_secs = self.started_at.elapsed().as_secs(),
            failures = self.runtime.connect_failures.load(Ordering::Relaxed),
            "转发监听已停止"
        );
    }
}

/// 端口转发的收敛器。
///
/// 生命周期跨 websocket 重连保留：断线不影响已经在跑的监听，
/// 重连后主控重放同一份期望态时这里只做一次空 diff。
pub struct ForwardSupervisor {
    /// 监听地址（配置项 `forward_bind`，默认 `0.0.0.0`）。
    bind_host: String,
    running: HashMap<String, RunningForward>,
    /// 绑定失败的规则：id → 原因。保留到下次 `apply` 重试绑定。
    failed: HashMap<String, String>,
    /// 只切换 `udp` 位时 UDP 绑定失败的原因（TCP 仍在监听）。
    ///
    /// 与 `failed` 分开：`failed` 表示整条规则没起来；这里表示 TCP 已经可用、
    /// 但 UDP 那一半没绑上，状态必须如实报 `listening=false`，下一轮继续重试。
    udp_failures: HashMap<String, String>,
    /// 绑定失败规则（整条失败或 UDP 半条失败）的退避状态。
    ///
    /// `failed` / `udp_failures` 记录原因，这里决定心跳 reconcile 何时允许
    /// 重试：端口被占时不要每个心跳都尝试并打一条 warn。
    retries: HashMap<String, BindRetry>,
    /// 最近一次期望列表的完整副本，供心跳 reconcile 仅重试到期失败项。
    last_desired: Vec<DesiredForward>,
    /// 最近一次期望列表的顺序，保证心跳里的状态顺序稳定。
    order: Vec<String>,
    status: ForwardStatusHandle,
    /// native TCP 连接限额 / 全局限额共享计数（所有规则共用同一个原子量）。
    tcp_limits: TcpForwardLimits,
    tcp_global_active: Arc<AtomicUsize>,
}

impl ForwardSupervisor {
    pub fn new(bind_host: impl Into<String>) -> Self {
        let bind_host = bind_host.into();
        let bind_host = if bind_host.trim().is_empty() {
            DEFAULT_BIND_HOST.to_string()
        } else {
            bind_host
        };
        Self {
            bind_host,
            running: HashMap::new(),
            failed: HashMap::new(),
            udp_failures: HashMap::new(),
            retries: HashMap::new(),
            last_desired: Vec::new(),
            order: Vec::new(),
            status: ForwardStatusHandle::default(),
            tcp_limits: TcpForwardLimits::default(),
            tcp_global_active: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// 覆盖 native TCP 连接限额（默认值见 [`TcpForwardLimits`]）。
    pub fn with_tcp_limits(mut self, limits: TcpForwardLimits) -> Self {
        self.tcp_limits = limits;
        self
    }

    /// 测试辅助：让某条失败规则的退避立即到期。
    #[cfg(test)]
    fn make_bind_retry_due(&mut self, id: &str) {
        if let Some(retry) = self.retries.get_mut(id) {
            retry.next_attempt = Instant::now();
        }
    }

    /// 心跳侧读状态用；clone 出来的句柄可以脱离 supervisor 借用。
    pub fn status_handle(&self) -> ForwardStatusHandle {
        self.status.clone()
    }

    /// 测试辅助：读回内核实际分配的监听端口（规则里 `listen_port = 0` 时用）。
    #[cfg(test)]
    pub(crate) fn bound_port(&self, id: &str) -> Option<u16> {
        self.running.get(id).map(|running| running.bound_port)
    }

    /// 测试辅助：读某条规则各候选目标的活跃连接数（验证守卫无泄漏）。
    #[cfg(test)]
    pub(crate) fn active_connections(&self, id: &str) -> Option<Vec<usize>> {
        self.running.get(id).map(|running| {
            running
                .runtime
                .selector
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .active_snapshot()
        })
    }

    /// 测试辅助：读某条规则当前登记着的连接 task 数（验证登记表清理）。
    #[cfg(test)]
    pub(crate) fn tracked_connection_count(&self, id: &str) -> Option<usize> {
        self.running
            .get(id)
            .map(|running| running.runtime.connections.len())
    }

    /// 一条规则实际使用的监听地址：规则自带 `listen_host` 时优先，否则退回
    /// 全局 `forward_bind`。空白值按「没有」处理，避免主控脏数据把监听变成 `:port`。
    fn bind_host_for(&self, spec: &DesiredForward) -> String {
        spec.listen_host
            .as_deref()
            .map(str::trim)
            .filter(|host| !host.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| self.bind_host.clone())
    }

    /// 日志用的 `host:port`：IPv6 自动补方括号。
    fn host_port(host: &str, port: i64) -> String {
        if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        }
    }

    /// 记录一次绑定失败并安排下一次重试；只在首次失败 warn，避免端口被
    /// 长期占用时每个心跳都刷一条同样的警告。
    fn record_bind_failure(&mut self, spec: &DesiredForward, listen: &str, reason: String) {
        let attempts = self
            .retries
            .get(&spec.id)
            .map(|retry| retry.attempts)
            .unwrap_or(0)
            .saturating_add(1);
        let delay = bind_retry_delay(BIND_RETRY_BASE, BIND_RETRY_MAX, attempts);
        self.retries.insert(
            spec.id.clone(),
            BindRetry {
                attempts,
                next_attempt: Instant::now() + delay,
            },
        );
        if attempts == 1 {
            tracing::warn!(
                id = %spec.id,
                %listen,
                %reason,
                attempts,
                retry_after_ms = delay.as_millis() as u64,
                "native 转发监听绑定失败，等待端口释放后按退避重试"
            );
        } else {
            tracing::debug!(
                id = %spec.id,
                %listen,
                %reason,
                attempts,
                retry_after_ms = delay.as_millis() as u64,
                "native 转发监听仍绑定失败，继续退避"
            );
        }
        self.failed.insert(spec.id.clone(), reason);
    }

    /// 记一次 UDP 半条规则绑定失败（`failed` 不覆盖：TCP 仍在监听）。
    fn record_udp_failure(&mut self, id: &str, reason: String) {
        let attempts = self
            .retries
            .get(id)
            .map(|retry| retry.attempts)
            .unwrap_or(0)
            .saturating_add(1);
        let delay = bind_retry_delay(BIND_RETRY_BASE, BIND_RETRY_MAX, attempts);
        if attempts == 1 {
            tracing::warn!(
                %id,
                %reason,
                retry_after_ms = delay.as_millis() as u64,
                "UDP 监听绑定失败，TCP 继续监听；等待端口释放后按退避重试"
            );
        } else {
            tracing::debug!(
                %id,
                %reason,
                attempts,
                retry_after_ms = delay.as_millis() as u64,
                "UDP 监听仍绑定失败，继续退避（TCP 未中断）"
            );
        }
        self.retries.insert(
            id.to_string(),
            BindRetry {
                attempts,
                next_attempt: Instant::now() + delay,
            },
        );
        self.udp_failures.insert(id.to_string(), reason);
    }

    /// `respect_backoff == false` 是主控/本地期望态主动 apply：立即重试；
    /// 心跳 reconcile 走 `true`，未到期的失败项跳过，避免刷日志或反复绑定。
    fn retry_allowed(&self, id: &str, respect_backoff: bool) -> bool {
        !respect_backoff
            || self
                .retries
                .get(id)
                .is_none_or(|retry| retry.next_attempt <= Instant::now())
    }

    /// 心跳周期对账：只重试退避到期的 native 绑定失败规则。
    ///
    /// 不重建任何已经在监听的规则；`apply_inner` 的 diff 会跳过它们。
    /// 没有到期项时零开销直接返回；与 nftables/realm/tunnel 对账互相独立。
    pub async fn reconcile(&mut self) {
        if self.last_desired.is_empty() {
            return;
        }
        let now = Instant::now();
        let due = self.retries.iter().any(|(id, retry)| {
            retry.next_attempt <= now && self.last_desired.iter().any(|spec| &spec.id == id)
        });
        if !due {
            return;
        }
        let desired = self.last_desired.clone();
        self.apply_inner(&desired, true).await;
    }

    /// 收敛到期望列表。空列表 = 关闭所有监听。
    ///
    /// 幂等：同样的列表重复调用不会重建监听；但绑定失败的规则会在每次
    /// `apply` 时重试一次——端口被释放后，下一次期望态重放就能自动恢复。
    pub async fn apply(&mut self, desired: &[DesiredForward]) {
        self.apply_inner(desired, false).await;
    }

    async fn apply_inner(&mut self, desired: &[DesiredForward], respect_backoff: bool) {
        // 期望列表按 id 去重（id 是主控侧的主键），保留第一条与原始顺序。
        let mut wanted: Vec<&DesiredForward> = Vec::with_capacity(desired.len());
        let mut seen: HashSet<&str> = HashSet::new();
        for spec in desired {
            if !seen.insert(spec.id.as_str()) {
                tracing::warn!(id = %spec.id, "期望态里有重复的转发 id，忽略后一条");
                continue;
            }
            wanted.push(spec);
        }
        // 期望态里同 id 的规则发生变化时，旧失败项的退避不再适用：
        // 新配置应立刻尝试一次（例如端口/目标已改）。
        let previous_specs: HashMap<&str, &DesiredForward> = self
            .last_desired
            .iter()
            .map(|spec| (spec.id.as_str(), spec))
            .collect();
        for spec in wanted.iter().copied() {
            if previous_specs
                .get(spec.id.as_str())
                .is_some_and(|previous| *previous != spec)
            {
                self.retries.remove(&spec.id);
            }
        }

        // 1a. 只切换 UDP：TCP 监听保持不动，只增删 UDP 那一半。
        //     已验收的 TCP 服务不能因为补一个 UDP 监听就短暂拒绝新连接。
        //     仅当规则当前有 TCP、且新规则仍要 TCP 时才走这条快速路径；
        //     udp-only 与 tcp-only 之间的切换必须重建（补/拆 TCP 监听）。
        let mut udp_retry_failed: Vec<(String, String)> = Vec::new();
        for spec in wanted.iter().copied() {
            // 心跳重试只处理仍有失败状态的规则；其它已监听规则完全不动。
            if respect_backoff && !self.retries.contains_key(&spec.id) {
                continue;
            }
            if !self.retry_allowed(&spec.id, respect_backoff) {
                continue;
            }
            let bind_host = self.bind_host_for(spec);
            let Some(running) = self.running.get_mut(&spec.id) else {
                continue;
            };
            if !running.has_tcp()
                || !spec.effective_protocol().allows_tcp()
                || !differs_only_in_protocol(&running.spec, spec)
            {
                continue;
            }
            if spec.effective_protocol().allows_udp() {
                if running.udp.is_some() {
                    running.spec = spec.clone();
                    self.udp_failures.remove(&spec.id);
                    self.retries.remove(&spec.id);
                    continue;
                }
                // UDP 规则不做 TCP 目标探测：TCP 握手证明不了 UDP 可达。
                // 把旧的探测任务与结果清掉，避免心跳拿一个过期结论冒充 target_ok。
                if let Some(health_task) = running.health_task.take() {
                    health_task.abort();
                    // 等它真正停下再清结果，否则刚清完又可能被写回一个探测值。
                    let _ = health_task.await;
                }
                self.status.clear_target_health(&spec.id);
                let port = running.bound_port;
                let targets = running.runtime.targets.clone();
                let failures = running.runtime.connect_failures.clone();
                let traffic = running.runtime.traffic.clone();
                match udp::start(
                    spec.id.clone(),
                    &bind_host,
                    port,
                    targets,
                    failures,
                    traffic,
                )
                .await
                {
                    Ok(forward) => {
                        running.udp = Some(forward);
                        // 带 UDP 的规则不再用 TCP 目标探测做健康门控。
                        running.runtime.udp = true;
                        running.spec = spec.clone();
                        self.udp_failures.remove(&spec.id);
                        self.retries.remove(&spec.id);
                        tracing::info!(id = %spec.id, port, "补上 UDP 监听（TCP 未中断）");
                    }
                    Err(error) => {
                        udp_retry_failed.push((
                            spec.id.clone(),
                            format!(
                                "UDP 监听 {} 失败: {error}",
                                Self::host_port(&bind_host, i64::from(port))
                            ),
                        ));
                    }
                }
            } else {
                if let Some(udp) = running.udp.take() {
                    udp.close().await;
                }
                running.spec = spec.clone();
                running.runtime.udp = false;
                // 探测任务已在补 UDP 时停掉，且 receiver 已随任务释放；
                // 这里只重置成「全部未知（按健康处理）」，避免健康列表为空
                // 导致 TCP 连接全部被立即关闭。下一次完整重建会恢复周期探测。
                self.status.init_target_health(
                    &spec.id,
                    &running.runtime.targets,
                    running.runtime.strategy,
                );
                self.udp_failures.remove(&spec.id);
                tracing::info!(id = %spec.id, "关闭 UDP 监听（TCP 未中断）");
            }
        }
        for (id, reason) in udp_retry_failed {
            self.record_udp_failure(&id, reason);
        }

        // 1b. 再关掉「已删除」和「参数已变化」的监听。
        //     顺序很重要：同一端口换目标时，旧监听不先释放会让新绑定 EADDRINUSE。
        //     只差 UDP 位的规则已经在 1a 里就地处理，不能在这里把 TCP 也拆掉。
        let stale: Vec<String> = self
            .running
            .iter()
            .filter(|(id, running)| {
                !wanted.iter().any(|spec| {
                    spec.id == **id
                        && (*spec == &running.spec
                            || (running.has_tcp()
                                && spec.effective_protocol().allows_tcp()
                                && differs_only_in_protocol(&running.spec, spec)))
                })
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in stale {
            if let Some(running) = self.running.remove(&id) {
                running.close(&id).await;
            }
            self.status.clear_target_health(&id);
            self.udp_failures.remove(&id);
            self.retries.remove(&id);
        }
        // 已经不在期望态里的失败项也清掉，别让心跳一直报旧规则。
        self.failed
            .retain(|id, _| wanted.iter().any(|spec| &spec.id == id));
        self.udp_failures
            .retain(|id, _| wanted.iter().any(|spec| &spec.id == id));
        self.retries
            .retain(|id, _| wanted.iter().any(|spec| &spec.id == id));

        // 2. 绑定新增 / 变化的监听。失败只记录状态，不影响其它规则。
        for spec in wanted.iter().copied() {
            let unchanged = self
                .running
                .get(&spec.id)
                .is_some_and(|running| running.spec == *spec);
            if unchanged {
                continue;
            }
            // 心跳 reconcile 只为退避到期的失败规则重试绑定，不触碰其它规则。
            if respect_backoff && !self.retries.contains_key(&spec.id) {
                continue;
            }
            if !self.retry_allowed(&spec.id, respect_backoff) {
                continue;
            }
            // 只差 UDP 位的失败（TCP 仍在监听）已在 1a 里处理：即便本轮
            // 退避未到期或 UDP 仍然失败，也不能把已经验收的 TCP 监听拆掉重来。
            if self.running.contains_key(&spec.id) && self.udp_failures.contains_key(&spec.id) {
                continue;
            }
            // 目标可能变了：旧探测结果不能带过来，等新探测任务写。
            self.status.clear_target_health(&spec.id);
            let protocol = spec.effective_protocol();
            let wants_tcp = protocol.allows_tcp();
            let wants_udp = protocol.allows_udp();
            // 主控写路径已拒绝 UDP + PROXY protocol；这里再显式告警一次，
            // 避免手工构造的期望态看起来「生效了」，实际 UDP 侧拿不到真实 IP。
            if spec.proxy_protocol && wants_udp {
                tracing::warn!(
                    id = %spec.id,
                    protocol = protocol.as_str(),
                    "PROXY protocol v2 只对 TCP 生效：UDP 部分不会收到 PROXY 头"
                );
            }
            let bind_host = self.bind_host_for(spec);
            // `targets` 为空 = 旧主控的单目标兼容格式，归一化成一个成员。
            // 这样 accept 循环只有一条「先选、再连」的路径。
            let legacy_single = spec.targets.is_empty();
            let targets: Arc<[ForwardTarget]> = resolve_targets(spec).into();
            let target_count = targets.len();
            let failures = Arc::new(AtomicU64::new(0));
            let listen = Self::host_port(&bind_host, spec.listen_port);
            let Ok(mut bound_port) = u16::try_from(spec.listen_port) else {
                let reason = format!("监听端口 {} 超出范围", spec.listen_port);
                self.record_bind_failure(spec, &listen, reason);
                continue;
            };

            // TCP 与 UDP 是两套独立的端口空间，同端口号可以共存。
            // 先绑 TCP（若需要），UDP 再复用内核分配给 TCP 的实际端口号。
            // 用 `(host, port)` 元组而不是拼字符串：IPv6 字面量必须加方括号，
            // 交给标准库解析比手拼更稳。
            let listener = if wants_tcp {
                match TcpListener::bind((bind_host.as_str(), bound_port)).await {
                    Ok(listener) => match listener.local_addr() {
                        Ok(local_addr) => {
                            bound_port = local_addr.port();
                            Some(listener)
                        }
                        Err(error) => {
                            self.record_bind_failure(
                                spec,
                                &listen,
                                format!("监听 {listen} 无法读取本地地址: {error}"),
                            );
                            continue;
                        }
                    },
                    Err(error) => {
                        let reason = format!("监听 {listen} 失败: {error}");
                        self.record_bind_failure(spec, &listen, reason);
                        continue;
                    }
                }
            } else {
                None
            };

            // `protocol = udp / both`：在同一个端口号上绑 UDP socket。
            // 任一被选中的协议绑定失败都算这条规则没起来（listening=false），
            // 不会留下「TCP 通了但 UDP 没通」这种自相矛盾的状态。
            // TCP / UDP 共用同一组计数器（`both` 为两协议合计）。累计按
            // rule id 跨监听生命周期保留：重建 / 绑定失败都不清零；失败时
            // 心跳即使带着旧值，主控看到的 current 不增也不会重复计费。
            let traffic = self.status.register_traffic(&spec.id);
            let udp_forward = if wants_udp {
                let udp_listen = Self::host_port(&bind_host, i64::from(bound_port));
                match udp::start(
                    spec.id.clone(),
                    &bind_host,
                    bound_port,
                    targets.clone(),
                    failures.clone(),
                    traffic.clone(),
                )
                .await
                {
                    Ok(forward) => {
                        // UDP-only 时端口是它自己分配的（listen_port 可能是 0）。
                        bound_port = forward.bound_port;
                        Some(forward)
                    }
                    Err(error) => {
                        let reason = format!("UDP 监听 {udp_listen} 失败: {error}");
                        // 释放已经绑上的 TCP 监听，避免占着端口却报失败。
                        drop(listener);
                        self.record_bind_failure(spec, &udp_listen, reason);
                        continue;
                    }
                }
            } else {
                None
            };
            if !wants_tcp && udp_forward.is_none() {
                self.record_bind_failure(spec, &listen, "协议模式没有可监听的协议".into());
                continue;
            }

            // 探测请求：连接失败时 accept 侧只发一个下标，
            // 由探测循环立即补测该目标（不必等 30 秒周期）。
            let (probe_tx, probe_rx) = mpsc::unbounded_channel();
            let runtime = ForwardRuntime {
                id: spec.id.clone(),
                targets: targets.clone(),
                legacy_single,
                udp: wants_udp,
                proxy_protocol: spec.proxy_protocol,
                strategy: spec.strategy,
                // 权重与活跃连接计数按这条规则的候选目标初始化；
                // 规则重建时连同 Selector 一起丢弃，旧计数随守卫释放。
                selector: Arc::new(Mutex::new(Selector::for_targets(&targets))),
                status: self.status.clone(),
                probe_requests: probe_tx,
                connect_failures: failures,
                traffic,
                connections: ConnectionRegistry::new(
                    self.tcp_global_active.clone(),
                    self.tcp_limits,
                    spec.id.clone(),
                ),
                tcp_limits: self.tcp_limits,
            };
            // 仅 UDP 模式没有 accept 循环：TCP 那一半根本不存在。
            let (task, shutdown) = match listener {
                Some(listener) => {
                    let (shutdown_tx, shutdown_rx) = oneshot::channel();
                    let task = tokio::spawn(accept_loop(runtime.clone(), listener, shutdown_rx));
                    (Some(task), Some(shutdown_tx))
                }
                None => (None, None),
            };
            // 监听成功与目标可达是两件事：这里只负责周期探测目标，
            // 结果写进 status handle，心跳把两者一起带上去。
            //
            // 带 UDP 的规则不做 TCP 目标探测：TCP 握手证明不了 UDP 可达，
            // 对「只开 UDP」的目标会报出假降级；`target_ok` 保持 `None`（未知）。
            let health_task = if wants_tcp && !wants_udp {
                self.status
                    .init_target_health(&spec.id, &targets, spec.strategy);
                Some(tokio::spawn(target_health_loop(
                    spec.id.clone(),
                    targets,
                    self.status.clone(),
                    probe_rx,
                )))
            } else {
                None
            };
            tracing::info!(
                id = %spec.id,
                %listen,
                target_count,
                protocol = protocol.as_str(),
                strategy = ?spec.strategy,
                "转发监听已启动"
            );
            self.failed.remove(&spec.id);
            self.udp_failures.remove(&spec.id);
            self.retries.remove(&spec.id);
            self.running.insert(
                spec.id.clone(),
                RunningForward {
                    spec: spec.clone(),
                    shutdown,
                    task,
                    udp: udp_forward,
                    health_task,
                    started_at: Instant::now(),
                    runtime,
                    bound_port,
                },
            );
        }

        // 3. 刷新心跳状态快照（顺序 = 期望列表顺序，方便主控按 id 对齐）。
        self.last_desired = wanted.iter().map(|spec| (*spec).clone()).collect();
        self.order = wanted.iter().map(|spec| spec.id.clone()).collect();
        self.publish_status();
    }

    fn publish_status(&self) {
        let statuses = self
            .order
            .iter()
            .map(|id| match self.running.get(id) {
                // TCP 在跑、但补 UDP 时绑定失败：如实报 listening=false，
                // 原因里说明是哪一半失败，下一轮 apply 会继续重试。
                Some(_) if self.udp_failures.contains_key(id) => ForwardStatus {
                    id: id.clone(),
                    listening: false,
                    error: self
                        .udp_failures
                        .get(id)
                        .cloned()
                        .unwrap_or_else(|| "UDP 监听未启动".into()),
                    target_ok: None,
                    target_error: None,
                    targets: Vec::new(),
                    traffic_in: None,
                    traffic_out: None,
                    probe_attempts: None,
                    probe_failures: None,
                },
                Some(_) => ForwardStatus {
                    id: id.clone(),
                    listening: true,
                    error: String::new(),
                    // 探测结果由 status handle 在 snapshot 时叠加。
                    target_ok: None,
                    target_error: None,
                    targets: Vec::new(),
                    traffic_in: None,
                    traffic_out: None,
                    probe_attempts: None,
                    probe_failures: None,
                },
                None => ForwardStatus {
                    id: id.clone(),
                    listening: false,
                    // 正常流程里 failed 一定有值；保底也给出非空原因。
                    error: self
                        .failed
                        .get(id)
                        .cloned()
                        .unwrap_or_else(|| "监听未启动".into()),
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

/// 两条规则是否只有「协议位」不同（`protocol` / 旧 `udp`）。
///
/// 只差这些位时可以在已有 TCP 监听上就地增删 UDP socket，不必拆掉已经验收的
/// TCP 监听。调用方还必须确认两边都需要 TCP；`udp-only` 与 `tcp-only` 的切换
/// 需要补/拆 TCP 本身，走完整重建。
fn differs_only_in_protocol(current: &DesiredForward, wanted: &DesiredForward) -> bool {
    let mut current = current.clone();
    let mut wanted = wanted.clone();
    current.udp = false;
    wanted.udp = false;
    current.protocol = Default::default();
    wanted.protocol = Default::default();
    current == wanted
}

/// 把规则里的候选目标归一化成运行时列表。
///
/// `targets` 非空时直接用（主控的「组」）；为空时退回旧字段
/// `target_host:target_port`，构造一个单成员列表。这样 accept 循环
/// 永远只面对「多目标」一种形态，单目标行为与旧版一致。
fn resolve_targets(spec: &DesiredForward) -> Vec<ForwardTarget> {
    if spec.targets.is_empty() {
        vec![ForwardTarget {
            host: spec.target_host.clone(),
            port: spec.target_port,
            server_id: String::new(),
            resolved_ip: crate::dns_pin::pinned_ip(spec.resolved_ip.as_deref())
                .map(|ip| ip.to_string()),
            weight: pierwave_proto::default_target_weight(),
        }]
    } else {
        let mut targets = spec.targets.clone();
        for target in &mut targets {
            crate::dns_pin::normalize_target(target);
        }
        targets
    }
}

/// 探测一个目标，返回 TCP 握手 RTT（毫秒）；失败/超时为 `None`。
async fn probe_target(target_host: &str, target_port: i64) -> Option<u32> {
    let host = target_host.to_string();
    tokio::task::spawn_blocking(move || {
        crate::probe::measure_target(&host, target_port, TARGET_PROBE_TIMEOUT)
    })
    .await
    .ok()
    .flatten()
}

/// 并发探测一条规则的所有目标，逐目标写回状态。
///
/// 复用 `probe::measure_target`（内部就是 `probe::measure` 的 TCP 握手探测）；
/// 失败只写该目标的 `healthy=false`，绝不影响 `listening`——端口绑定是否成功
/// 由 accept 循环单独决定。
async fn probe_targets(id: &str, targets: &[ForwardTarget], status: &ForwardStatusHandle) {
    let measured = futures_util::future::join_all(
        targets
            .iter()
            .map(|target| probe_target(target.connect_host(), target.port)),
    )
    .await;
    let healthy = measured.iter().filter(|latency| latency.is_some()).count();
    // 失败率是「探测失败率」：每次目标探测都进分母，失败/超时进分子。
    status.record_probe(
        id,
        targets.len() as u64,
        targets.len().saturating_sub(healthy) as u64,
    );
    for (index, latency) in measured.into_iter().enumerate() {
        status.set_target_health(
            id,
            index,
            TargetHealth {
                healthy: latency.is_some(),
                latency_ms: latency,
            },
        );
    }
    tracing::debug!(%id, total = targets.len(), healthy, "转发目标批量探测完成");
}

/// 周期探测一条转发的**每个**目标，把逐目标结果写进心跳状态句柄。
///
/// 启动时立即测一轮，之后每 [`TARGET_PROBE_INTERVAL`] 一次；同时接收
/// accept 侧发来的补测请求——某条连接选中的目标连不上时，只补测那一个，
/// 让后续选择尽快跳过它。探测失败只写 `healthy=false`，不影响监听。
async fn target_health_loop(
    id: String,
    targets: Arc<[ForwardTarget]>,
    status: ForwardStatusHandle,
    mut probe_requests: mpsc::UnboundedReceiver<usize>,
) {
    probe_targets(&id, &targets, &status).await;
    let mut interval = tokio::time::interval(TARGET_PROBE_INTERVAL);
    // interval 的第一次 tick 立即就绪；上面已经测过一轮，消费掉避免连测两次。
    interval.tick().await;
    loop {
        tokio::select! {
            _ = interval.tick() => probe_targets(&id, &targets, &status).await,
            Some(index) = probe_requests.recv() => {
                let Some(target) = targets.get(index) else { continue };
                let latency = probe_target(target.connect_host(), target.port).await;
                // 连接失败后的补测同样计入探测窗口：它是一次真实探测。
                status.record_probe(&id, 1, u64::from(latency.is_none()));
                status.set_target_health(
                    &id,
                    index,
                    TargetHealth {
                        healthy: latency.is_some(),
                        latency_ms: latency,
                    },
                );
                tracing::debug!(
                    %id,
                    index,
                    host = %target.host,
                    port = target.port,
                    target_ok = latency.is_some(),
                    "连接失败后立即复测被选中的目标"
                );
            }
        }
    }
}

/// 监听 accept 循环：`shutdown` 一到就退出并 drop listener。
async fn accept_loop(
    runtime: ForwardRuntime,
    listener: TcpListener,
    mut shutdown: oneshot::Receiver<()>,
) {
    loop {
        tokio::select! {
            // 优先处理关闭：删除规则后不要再接受排队中的新连接。
            biased;
            _ = &mut shutdown => {
                tracing::debug!(id = %runtime.id, "转发 accept 循环退出");
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((client, peer)) => {
                        let runtime = runtime.clone();
                        // 每条连接独立 task：单条失败/卡住不影响 accept 循环。
                        // 任务登记在规则自己的连接表里，规则删除/重建时统一 abort。
                        // 超限由 `try_spawn` 在 accept 处直接拒绝并关闭客户端，不 spawn。
                        if !runtime
                            .connections
                            .try_spawn(runtime.clone(), client, peer)
                        {
                            // `client` 已在 try_spawn 内被 drop（快速关闭）；
                            // 不在这里 sleep，避免限额洪泛拖慢 accept 循环。
                        }
                    }
                    Err(error) => {
                        // accept 失败（EMFILE 等）不能退出监听，否则整条规则假死。
                        tracing::warn!(id = %runtime.id, %error, "转发 accept 失败，稍后重试");
                        tokio::time::sleep(ACCEPT_BACKOFF).await;
                    }
                }
            }
        }
    }
}

/// 一条客户端连接：先按策略 `pick`，再连选中的那个目标。
///
/// 选中目标连接失败时**只关闭本次连接、计数、立即补测**，不回头重试其它
/// 目标：组内成员通常跨机跨地域，逐个重试会把连接延迟成倍放大，而且
/// 失败本身已经说明该成员此刻不可用；交给下一次新连接（探测结果更新后）
/// 重新选路代价更小。
async fn handle_connection(runtime: ForwardRuntime, client: TcpStream, peer: SocketAddr) {
    // 入口连接关闭 Nagle，避免小帧被延迟 ACK 拖慢；keepalive 用来回收半开连接。
    // 失败只 warn，不影响已经 accept 的连接转发。
    crate::tcp_opts::tune_tcp_stream_best_effort(&client, "forward client");
    // 健康快照与选路都在连接开始时取一次：同一连接不会中途换目标。
    // 旧主控的单目标规则不做健康门控，保持升级前的行为：总是尝试连接。
    // UDP 规则同样不做门控：它没有 TCP 探测结果（见 `apply`），而 TCP 只是
    // 顺带监听的那一半，不能因为「没探测过」就把连接全关掉。
    let health = if runtime.legacy_single || runtime.udp {
        vec![TargetHealth::up(); runtime.targets.len()]
    } else {
        runtime.status.healthy_targets(&runtime.id)
    };
    // 选路与连接计数必须原子完成：`least_conn` 看到的是「已选中且尚未关闭」
    // 的连接数，避免并发 accept 同时选中同一台。守卫在这里拿到，活到
    // `handle_connection` 结束——成功、连接失败、超时或 panic 解栈都由 Drop 归零。
    let (index, _active) = {
        let mut selector = runtime
            .selector
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(index) = selector.pick(runtime.strategy, peer.ip(), &health) else {
            // 没有健康目标：直接关闭客户端（drop 即 FIN/RST），不 panic。
            tracing::debug!(id = %runtime.id, %peer, "没有健康目标，关闭新连接");
            return;
        };
        let Some(guard) = selector.track(index) else {
            // 选择器的下标一定来自 targets；真越界只能记日志并关闭本次连接。
            tracing::error!(id = %runtime.id, index, "选择器返回了越界目标");
            return;
        };
        (index, guard)
    };
    let Some(target) = runtime.targets.get(index) else {
        tracing::error!(id = %runtime.id, index, "选择器返回了越界目标");
        return;
    };
    let target_label = format!("{}:{}", target.host, target.port);
    // 计数在 copy 过程中逐块写进原子量（见 `CountingWriter`），连接半途
    // 断开 / RST / 超时也会留下已转发字节；这里只记录这条连接的增量用于日志。
    let inbound_before = runtime.traffic.inbound.load(Ordering::Relaxed);
    let outbound_before = runtime.traffic.outbound.load(Ordering::Relaxed);
    match proxy_with_limits(
        client,
        target.connect_host(),
        target.port,
        runtime.proxy_protocol,
        &runtime.traffic,
        runtime.tcp_limits,
    )
    .await
    {
        Ok(()) => {
            let up = runtime
                .traffic
                .inbound
                .load(Ordering::Relaxed)
                .saturating_sub(inbound_before);
            let down = runtime
                .traffic
                .outbound
                .load(Ordering::Relaxed)
                .saturating_sub(outbound_before);
            tracing::debug!(
                id = %runtime.id,
                target = %target_label,
                server_id = %target.server_id,
                %peer,
                up,
                down,
                "转发连接关闭"
            );
        }
        Err(error) => {
            let count = runtime.connect_failures.fetch_add(1, Ordering::Relaxed) + 1;
            // 目标不可达 / 超时 / 半路断开都走这里：已写出的字节在 copy 过程中
            // 已经计入原子量（不会因走错误分支而丢），这里只记失败 + 日志，
            // 客户端连接随函数返回被关闭；不在这里换目标重试。
            tracing::warn!(
                id = %runtime.id,
                target = %target_label,
                server_id = %target.server_id,
                %peer,
                %error,
                failures = count,
                "转发连接失败"
            );
            // 让探测循环立刻复测这一个目标，下一批连接就能跳过它。
            let _ = runtime.probe_requests.send(index);
        }
    }
}

/// 构造入口侧的 PROXY v2 头（拿不到就返回错误，由调用方关闭连接）。
///
/// `source` 是客户端连接的 `peer_addr()`；`entry_local` 必须来自**同一条客户端
/// 连接**的 `local_addr()`，即入口监听地址——v2 规范里的 dst 是「客户端原本
/// 要连的地址」，不是后端 `upstream.peer_addr()`。
///
/// fail-closed：`proxy_protocol = true` 是用户显式打开的契约（落地端会按
/// PROXY 头解析首包）。入口本地地址取不到（连接已重置等）时**不能**跳过头发
/// 送，否则客户端载荷会被落地端当成 PROXY 头，连接必然错乱且用户毫无感知。
/// 这里返回错误，`proxy()` 随之中止并关闭两端。
fn proxy_v2_header(source: SocketAddr, entry_local: io::Result<SocketAddr>) -> io::Result<Vec<u8>> {
    let destination = match entry_local {
        Ok(destination) => destination,
        Err(error) => {
            tracing::warn!(
                %source,
                %error,
                "无法读取入口连接的本地地址（local_addr），关闭连接（PROXY v2 头必须发送）"
            );
            return Err(io::Error::new(
                error.kind(),
                format!("无法读取入口连接的本地地址（local_addr）：{error}"),
            ));
        }
    };
    match crate::proxy_protocol::v2_header(source, destination) {
        Ok(header) => Ok(header),
        Err(error) => {
            tracing::warn!(
                %source,
                %destination,
                %error,
                "PROXY v2 头构造失败，关闭连接"
            );
            Err(error)
        }
    }
}

/// 写 PROXY 头；失败即中止连接（不进入双向拷贝）。
async fn write_proxy_header(
    source: SocketAddr,
    entry_local: io::Result<SocketAddr>,
    upstream: &mut TcpStream,
) -> io::Result<usize> {
    let header = proxy_v2_header(source, entry_local)?;
    upstream.write_all(&header).await?;
    upstream.flush().await?;
    Ok(header.len())
}

/// 在**成功写出**的每一块字节上增加计数的 `AsyncWrite` 包装。
///
/// 用写出而不是读入计数：只有真正写进对端 socket 的字节才算「已转发」，
/// 写失败（连接被 RST / 超时）前已写出的部分仍保留；计数逐块原子累加，
/// 所以连接半途被中断时也能把已转字节计入，不必等 copy 正常返回。
struct CountingWriter<W> {
    inner: W,
    counter: Arc<AtomicU64>,
    /// 这条连接自己的活动计数（空闲超时判定用，与规则级累计流量分开）。
    activity: Arc<AtomicU64>,
}

impl<W: AsyncWrite + Unpin> AsyncWrite for CountingWriter<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(size)) => {
                if size > 0 {
                    this.counter.fetch_add(size as u64, Ordering::Relaxed);
                    this.activity.fetch_add(size as u64, Ordering::Relaxed);
                }
                Poll::Ready(Ok(size))
            }
            other => other,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// 一条连接：连目标 →（可选）写 PROXY v2 头 → 双向拷贝。
///
/// 头只在 `proxy_protocol = true` 时写一次，位置严格在目标连接建立之后、
/// 任何客户端载荷之前；关闭时一个字节也不多发，报文与升级前完全一致。
/// 头的 dst 用入口连接的 `local_addr()`，不是上游目标地址。
/// 任一方向结束/出错都由 `copy_bidirectional` 收尾；两个方向各自包一层
/// [`CountingWriter`]，每成功写出一块就原子累加，成功、客户端断开、RST、
/// 超时中断都只计已经写出的字节（不重复）。
#[cfg(test)]
async fn proxy(
    client: TcpStream,
    target_host: &str,
    target_port: i64,
    proxy_protocol: bool,
    traffic: &TrafficCounters,
) -> io::Result<()> {
    proxy_with_limits(
        client,
        target_host,
        target_port,
        proxy_protocol,
        traffic,
        TcpForwardLimits::default(),
    )
    .await
}

/// 带空闲 / 生命周期上限的 [`proxy`]。
///
/// 空闲按**这条连接自己**转发的字节数判定（不是规则级累计值，避免别的连接
/// 的流量让本连接永不超时）。任一方向都没有写出字节超过 `idle_timeout`
/// 即关闭两端；`max_lifetime` 非空时即使持续有流量也会在到点后关闭。
async fn proxy_with_limits(
    client: TcpStream,
    target_host: &str,
    target_port: i64,
    proxy_protocol: bool,
    traffic: &TrafficCounters,
    limits: TcpForwardLimits,
) -> io::Result<()> {
    let port = u16::try_from(target_port).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("目标端口非法: {target_port}"),
        )
    })?;
    // 用 (host, port) 而不是拼字符串：目标写成 IPv6 时不需要手写方括号。
    let mut upstream = match timeout(CONNECT_TIMEOUT, TcpStream::connect((target_host, port))).await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => return Err(error),
        Err(_) => {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("连接目标超时（{}s）", CONNECT_TIMEOUT.as_secs()),
            ))
        }
    };
    // 与入口连接共用同一组 TCP 选项（realm 探测也走这个 helper）。
    crate::tcp_opts::tune_tcp_stream_best_effort(&upstream, "forward upstream");
    if proxy_protocol {
        // 源 = 入口连接的 peer；dst = 同一条客户端连接的 local_addr（入口监听
        // 地址），即客户端原本要连的目的地址，不能用 upstream.peer_addr()。
        // 拿不到 local_addr / 写头失败都必须关闭连接（fail-closed），不能把
        // 客户端载荷裸转给要求 PROXY 头的落地端。
        let source = client.peer_addr()?;
        let header_len = write_proxy_header(source, client.local_addr(), &mut upstream).await?;
        // PROXY v2 头也是成功写给目标的字节，属于客户端 → 目标的 inbound 流量；
        // 之前只统计 copy_bidirectional 的载荷会漏掉它。写失败（? 提前返回）不计。
        traffic
            .inbound
            .fetch_add(header_len as u64, Ordering::Relaxed);
    }
    // 拆成读 / 写半部，分别把「写向目标」的字节记到 inbound、把「写向客户端」
    // 的字节记到 outbound。`copy_bidirectional` 仍然负责半关闭（FIN）语义。
    let (client_read, client_write) = client.into_split();
    let (upstream_read, upstream_write) = upstream.into_split();
    let activity = Arc::new(AtomicU64::new(0));
    let mut client_io = tokio::io::join(
        client_read,
        CountingWriter {
            inner: client_write,
            counter: Arc::clone(&traffic.outbound),
            activity: Arc::clone(&activity),
        },
    );
    let mut upstream_io = tokio::io::join(
        upstream_read,
        CountingWriter {
            inner: upstream_write,
            counter: Arc::clone(&traffic.inbound),
            activity: Arc::clone(&activity),
        },
    );
    let copy = copy_bidirectional(&mut client_io, &mut upstream_io);
    tokio::pin!(copy);
    // 空闲判定粒度：空闲预算的 1/4，夹在 10ms–5s；测试可把 idle_timeout 调到
    // 很小来验证快速关闭。
    let check_every = (limits.idle_timeout / 4)
        .max(Duration::from_millis(10))
        .min(Duration::from_secs(5));
    let mut ticker = tokio::time::interval(check_every);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // 第一个 tick 立即就绪；先消费掉，让第一次判定在一个周期之后。
    ticker.tick().await;
    let lifetime_deadline = limits
        .max_lifetime
        .map(|limit| tokio::time::Instant::now() + limit);
    let mut last_activity = Instant::now();
    let mut last_total = activity.load(Ordering::Relaxed);
    loop {
        tokio::select! {
            result = &mut copy => return result.map(|_| ()),
            _ = ticker.tick() => {
                let total = activity.load(Ordering::Relaxed);
                if total != last_total {
                    last_total = total;
                    last_activity = Instant::now();
                } else if limits.idle_timeout > Duration::ZERO
                    && last_activity.elapsed() >= limits.idle_timeout
                {
                    tracing::debug!(
                        "native TCP 转发连接空闲超时，关闭连接 / native TCP forward connection idle timeout; closing"
                    );
                    return Ok(());
                }
            }
            _ = async {
                match lifetime_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                tracing::debug!(
                    "native TCP 转发连接达到生命周期上限，关闭连接 / native TCP forward connection lifetime cap reached; closing"
                );
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, SocketAddr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// 测试用的规则构造器。
    ///
    /// `listen_port = 0` 交给内核分配，适合「只要一条能用的监听」的用例；
    /// 一旦断言「端口被占 / 关闭后不可连 / 释放后能重新绑」，必须用
    /// [`next_test_port`] 拿一个非 ephemeral 的独占端口 —— 内核会把刚释放的
    /// ephemeral 端口随时分给并行用例，断言就会偶发翻车（--test-threads=32）。
    fn rule(id: &str, listen_port: u16, target: SocketAddr) -> DesiredForward {
        DesiredForward {
            id: id.into(),
            listen_port: i64::from(listen_port),
            target_host: target.ip().to_string(),
            target_port: i64::from(target.port()),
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
        }
    }

    fn forward_target(addr: SocketAddr) -> ForwardTarget {
        ForwardTarget {
            host: addr.ip().to_string(),
            port: i64::from(addr.port()),
            server_id: format!("srv-{}", addr.port()),
            resolved_ip: None,
            weight: 1,
        }
    }

    /// 组规则：候选目标走 `targets`，兼容字段故意留成连不上的 `127.0.0.1:0`，
    /// 这样实现一旦错误地回退到单目标字段，测试会立刻失败。
    fn grouped_rule(
        id: &str,
        listen_port: u16,
        targets: Vec<SocketAddr>,
        strategy: ForwardStrategy,
    ) -> DesiredForward {
        DesiredForward {
            id: id.into(),
            listen_port: i64::from(listen_port),
            target_host: "127.0.0.1".into(),
            target_port: 0,
            resolved_ip: None,
            targets: targets.into_iter().map(forward_target).collect(),
            strategy,
            engine: Default::default(),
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

    /// 同一条规则额外监听 UDP：`udp = true`，其余字段与 [`rule`] 完全一致。
    fn udp_rule(id: &str, listen_port: u16, target: SocketAddr) -> DesiredForward {
        DesiredForward {
            protocol: pierwave_proto::ForwardProtocol::Both,
            udp: true,
            ..rule(id, listen_port, target)
        }
    }

    /// 本地 echo 服务：先吐一个 tag 字节（方便断言流量去了哪个 upstream），
    /// 然后把收到的字节原样写回。返回地址和 accept 循环句柄，
    /// 测试可以 abort 句柄模拟「目标中途下线」。
    async fn spawn_tagged_echo_with_handle(tag: u8) -> (SocketAddr, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    if stream.write_all(&[tag]).await.is_err() {
                        return;
                    }
                    let mut buf = [0u8; 4096];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if stream.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        (addr, handle)
    }

    async fn spawn_tagged_echo(tag: u8) -> SocketAddr {
        spawn_tagged_echo_with_handle(tag).await.0
    }

    /// 连上转发端口，读 tag + 回显，返回 (tag, 回显字节)。
    async fn roundtrip(port: u16, payload: &[u8]) -> (u8, Vec<u8>) {
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut tag = [0u8; 1];
        timeout(Duration::from_secs(2), client.read_exact(&mut tag))
            .await
            .expect("读取 upstream tag 超时")
            .expect("读取 upstream tag 失败");
        client.write_all(payload).await.unwrap();
        let mut echoed = vec![0u8; payload.len()];
        timeout(Duration::from_secs(2), client.read_exact(&mut echoed))
            .await
            .expect("读取回显超时")
            .expect("读取回显失败");
        (tag[0], echoed)
    }

    /// 等连接任务把累计字节写回（copy_bidirectional 在连接关闭后才返回）。
    async fn wait_for_traffic(
        supervisor: &ForwardSupervisor,
        id: &str,
        min_in: u64,
        min_out: u64,
    ) -> ForwardStatus {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = supervisor
                .status_handle()
                .snapshot()
                .into_iter()
                .find(|status| status.id == id)
            {
                if status.traffic_in.is_some_and(|value| value >= min_in)
                    && status.traffic_out.is_some_and(|value| value >= min_out)
                {
                    return status;
                }
            }
            assert!(Instant::now() < deadline, "等待 {id} 的流量累计超时");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// 等一条规则的累计字节**恰好**等于期望值（用来断言没有重复计数）。
    async fn wait_for_traffic_exact(
        supervisor: &ForwardSupervisor,
        id: &str,
        expected_in: u64,
        expected_out: u64,
    ) -> ForwardStatus {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = supervisor
                .status_handle()
                .snapshot()
                .into_iter()
                .find(|status| status.id == id)
            {
                if status.traffic_in == Some(expected_in)
                    && status.traffic_out == Some(expected_out)
                {
                    return status;
                }
            }
            assert!(
                Instant::now() < deadline,
                "等待 {id} 的流量累计恰为 ({expected_in}, {expected_out}) 超时"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// 等探测任务写回 target_ok（首次探测是立即执行的，通常几十毫秒内完成）。
    async fn wait_for_target_ok(supervisor: &ForwardSupervisor, id: &str) -> Option<bool> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = supervisor
                .status_handle()
                .snapshot()
                .into_iter()
                .find(|status| status.id == id)
            {
                if status.target_ok.is_some() {
                    return status.target_ok;
                }
            }
            assert!(Instant::now() < deadline, "等待 {id} 的 target_ok 超时");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// 等一条规则的**所有**候选目标都完成至少一次探测。
    async fn wait_for_all_targets_probed(
        supervisor: &ForwardSupervisor,
        id: &str,
    ) -> Vec<Option<TargetHealth>> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let health = supervisor.status_handle().target_health_snapshot(id);
            if !health.is_empty() && health.iter().all(Option::is_some) {
                return health;
            }
            assert!(Instant::now() < deadline, "等待 {id} 的逐目标探测超时");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// 等某个目标被探测成指定健康状态。
    async fn wait_for_target_health(
        supervisor: &ForwardSupervisor,
        id: &str,
        index: usize,
        healthy: bool,
    ) -> TargetHealth {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(Some(health)) = supervisor
                .status_handle()
                .target_health_snapshot(id)
                .get(index)
            {
                if health.healthy == healthy {
                    return *health;
                }
            }
            assert!(
                Instant::now() < deadline,
                "等待 {id} 的目标 {index} 变成 healthy={healthy} 超时"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn forwards_client_bytes_to_target_and_back() {
        let target = spawn_tagged_echo(b'E').await;
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");

        // listen_port = 0 交给内核选端口，绑定后读回实际端口。
        supervisor.apply(&[rule("fwd", 0, target)]).await;
        let listen_port = supervisor
            .bound_port("fwd")
            .expect("绑定成功后应能读到实际端口");

        let status = supervisor.status_handle().snapshot();
        assert_eq!(status.len(), 1);
        assert_eq!(status[0].id, "fwd");
        assert!(status[0].listening, "绑定成功的规则应上报 listening=true");
        assert!(status[0].error.is_empty());
        assert_eq!(
            (status[0].traffic_in, status[0].traffic_out),
            (Some(0), Some(0)),
            "native TCP 规则一开始就是「已统计 0 字节」，不是「没有数据源」"
        );

        // 双向字节流：客户端写入 → 目标收到并回显。
        let (tag, echoed) = roundtrip(listen_port, b"hello forward").await;
        assert_eq!(tag, b'E');
        assert_eq!(echoed, b"hello forward", "目标必须收到原始字节并原样回显");

        // 回显里第一个字节是 echo 服务的 tag；两个方向都必须至少包含它。
        let status = wait_for_traffic(
            &supervisor,
            "fwd",
            b"hello forward".len() as u64,
            b"hello forward".len() as u64 + 1,
        )
        .await;
        assert!(
            status.traffic_in.unwrap() >= b"hello forward".len() as u64,
            "入方向至少包含客户端写入的字节"
        );
        assert!(
            status.traffic_out.unwrap() > b"hello forward".len() as u64,
            "出方向至少包含 tag + 回显"
        );
    }

    /// 被客户端 RST 半途打断的下载：已经写出的字节必须立即计入 outbound，
    /// 不能只在 copy_bidirectional 正常返回 Ok 时才累加。
    #[allow(deprecated)] // 用 SO_LINGER=0 触发 RST 才能确定性地模拟半途中断
    #[tokio::test]
    async fn interrupted_tcp_download_still_counts_bytes_already_sent() {
        // 目标持续回写数据，不读客户端 → 客户端读一部分后 RST 即可模拟中断。
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let chunk = vec![b'x'; 64 * 1024];
                    while stream.write_all(&chunk).await.is_ok() {
                        // 持续发送，直到客户端 RST 让 write 失败。
                    }
                });
            }
        });

        let mut supervisor = ForwardSupervisor::new("127.0.0.1");
        supervisor.apply(&[rule("fwd-rst", 0, target)]).await;
        let port = supervisor.bound_port("fwd-rst").unwrap();

        const READ_PER_CONNECTION: u64 = 8 * 1024;
        for round in 0..5 {
            let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let mut buf = vec![0u8; READ_PER_CONNECTION as usize];
            timeout(Duration::from_secs(3), client.read_exact(&mut buf))
                .await
                .expect("等下载数据超时")
                .expect("客户端必须读到字节");
            // 连接仍然开着时就应看到计数（逐块累计，不等连接收尾）。
            wait_for_traffic(
                &supervisor,
                "fwd-rst",
                0,
                (round + 1) as u64 * READ_PER_CONNECTION,
            )
            .await;
            // SO_LINGER=0 → close 发 RST，模拟半途被客户端强行中断。
            client.set_linger(Some(Duration::ZERO)).unwrap();
            drop(client);
        }
        let status = wait_for_traffic(&supervisor, "fwd-rst", 0, 5 * READ_PER_CONNECTION).await;
        assert!(
            status.traffic_in == Some(0),
            "目标没有读客户端数据，入方向不能误计"
        );
        assert!(
            status.traffic_out.unwrap() >= 5 * READ_PER_CONNECTION,
            "5 次半途断开必须覆盖每次已经读到的字节"
        );
        server.abort();
    }

    /// 失败的目标建连（TCP connect refused）不能计入任何字节。
    #[tokio::test]
    async fn failed_tcp_connect_counts_no_bytes() {
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = closed.local_addr().unwrap();
        drop(closed);
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");
        supervisor.apply(&[rule("fwd-refused", 0, target)]).await;
        let port = supervisor.bound_port("fwd-refused").unwrap();

        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut buf = [0u8; 8];
        let _ = timeout(Duration::from_secs(3), client.read(&mut buf)).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let status = supervisor.status_handle().snapshot();
        assert_eq!(
            (status[0].traffic_in, status[0].traffic_out),
            (Some(0), Some(0)),
            "建连失败不能误计已转发字节"
        );
    }

    /// pin 进入运行时目标时逐目标规范化：单目标用 `DesiredForward.resolved_ip`，
    /// 多目标用各自的 `ForwardTarget.resolved_ip`；空/非法 IP 一律清成 None
    /// 回退原 host，状态里的 host/server_id 不因 pin 改变。
    #[test]
    fn resolve_targets_applies_and_validates_pins_per_target() {
        let mut single = rule("single", 0, SocketAddr::from(([127, 0, 0, 1], 443)));
        single.target_host = "single.example".into();
        single.resolved_ip = Some("203.0.113.10".into());
        let targets = resolve_targets(&single);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].host, "single.example");
        assert_eq!(targets[0].resolved_ip.as_deref(), Some("203.0.113.10"));
        assert_eq!(targets[0].connect_host(), "203.0.113.10");

        for bad in [None, Some(""), Some("not-an-ip"), Some("[2001:db8::1]")] {
            let mut spec = single.clone();
            spec.resolved_ip = bad.map(str::to_string);
            let targets = resolve_targets(&spec);
            assert_eq!(
                targets[0].resolved_ip, None,
                "非法/空 pin ({bad:?}) 必须按 None 回退"
            );
            assert_eq!(targets[0].connect_host(), "single.example");
        }

        let mut grouped = grouped_rule(
            "group",
            0,
            vec![
                SocketAddr::from(([127, 0, 0, 1], 443)),
                SocketAddr::from(([127, 0, 0, 1], 8443)),
            ],
            ForwardStrategy::RoundRobin,
        );
        grouped.targets[0].host = "a.example".into();
        grouped.targets[0].resolved_ip = Some("203.0.113.11".into());
        grouped.targets[1].host = "b.example".into();
        grouped.targets[1].resolved_ip = Some("bad-ip".into());
        let targets = resolve_targets(&grouped);
        assert_eq!(targets[0].host, "a.example");
        assert_eq!(targets[0].connect_host(), "203.0.113.11");
        assert_eq!(targets[1].host, "b.example");
        assert_eq!(targets[1].resolved_ip, None);
        assert_eq!(targets[1].connect_host(), "b.example");
        assert_eq!(targets[0].server_id, "srv-443");
        assert_eq!(targets[1].server_id, "srv-8443");
    }

    /// 协议 35 的旧期望态 JSON 没有 `resolved_ip` 字段：必须反序列化为 None，
    /// 运行时目标继续按原 host 回退，不能因为缺字段拒绝整份期望态。
    #[test]
    fn old_protocol_forward_json_without_resolved_ip_falls_back_to_host() {
        let old = r#"{
            "id": "legacy",
            "listen_port": 8443,
            "target_host": "legacy.example",
            "target_port": 443,
            "targets": [{"host":"legacy-b.example","port":9002,"server_id":"srv-b"}]
        }"#;
        let single: DesiredForward = serde_json::from_str(old).unwrap();
        assert_eq!(single.resolved_ip, None);
        assert_eq!(single.targets[0].resolved_ip, None);
        let targets = resolve_targets(&single);
        assert_eq!(targets.len(), 1, "有 targets 时兼容字段不参与运行时列表");
        assert_eq!(targets[0].resolved_ip, None);
        assert_eq!(targets[0].connect_host(), "legacy-b.example");
        assert_eq!(targets[0].server_id, "srv-b");

        let old_single = r#"{
            "id": "legacy-single",
            "listen_port": 8443,
            "target_host": "legacy-single.example",
            "target_port": 443
        }"#;
        let single: DesiredForward = serde_json::from_str(old_single).unwrap();
        assert_eq!(single.resolved_ip, None);
        let targets = resolve_targets(&single);
        assert_eq!(targets[0].resolved_ip, None);
        assert_eq!(targets[0].connect_host(), "legacy-single.example");
    }

    /// 单目标 pin 生效时，健康探测与真实连接都用 pin IP；host 用保留的
    /// `.invalid` 域名，一旦错误地本地解析 DNS 就会失败。
    #[tokio::test]
    async fn pinned_single_target_probes_and_connects_without_local_dns() {
        let target = spawn_tagged_echo(b'P').await;
        let mut spec = rule("pinned", 0, target);
        spec.target_host = "single-pin.invalid".into();
        spec.resolved_ip = Some("127.0.0.1".into());
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");
        supervisor.apply(&[spec]).await;
        let listen_port = supervisor.bound_port("pinned").unwrap();

        assert_eq!(
            wait_for_target_ok(&supervisor, "pinned").await,
            Some(true),
            "健康探测必须走 pin IP，不能解析 .invalid 域名"
        );
        let (tag, echoed) = roundtrip(listen_port, b"pinned").await;
        assert_eq!(tag, b'P');
        assert_eq!(echoed, b"pinned");
        let status = supervisor.status_handle().snapshot();
        assert_eq!(status[0].id, "pinned", "状态回报仍是规则 id，不是 pin IP");
    }

    /// 没有 pin / pin 非法时回退原 host 本地解析；空 pin 同样回退。
    #[tokio::test]
    async fn missing_or_invalid_pin_falls_back_to_host_resolution() {
        let target = spawn_tagged_echo(b'F').await;
        let mut none = rule("none", 0, target);
        none.target_host = "localhost".into();
        let mut invalid = rule("invalid", 0, target);
        invalid.resolved_ip = Some("not-an-ip".into());
        let mut empty = rule("empty", 0, target);
        empty.resolved_ip = Some(String::new());
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");
        supervisor.apply(&[none, invalid, empty]).await;

        for id in ["none", "invalid", "empty"] {
            assert_eq!(
                wait_for_target_ok(&supervisor, id).await,
                Some(true),
                "{id}: 回退 host 后应能探测成功"
            );
            let listen_port = supervisor.bound_port(id).unwrap();
            let (tag, echoed) = roundtrip(listen_port, b"fallback").await;
            assert_eq!(tag, b'F', "{id}: 回退 host 后应能真实转发");
            assert_eq!(echoed, b"fallback");
        }
    }

    /// 多目标逐目标使用自己的 pin：两个 `.invalid` host 分别固定到不同端口，
    /// 轮询能命中各自目标，健康探测也逐目标成功。
    #[tokio::test]
    async fn pinned_multi_targets_probe_and_connect_each_pinned_ip() {
        let (echo_a, _handle_a) = spawn_tagged_echo_with_handle(b'A').await;
        let (echo_b, _handle_b) = spawn_tagged_echo_with_handle(b'B').await;
        let mut spec = grouped_rule(
            "pinned-group",
            0,
            vec![echo_a, echo_b],
            ForwardStrategy::RoundRobin,
        );
        for target in &mut spec.targets {
            target.host = format!("target-{}.pin.invalid", target.port);
            target.resolved_ip = Some("127.0.0.1".into());
        }
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");
        supervisor.apply(&[spec]).await;
        let listen_port = supervisor.bound_port("pinned-group").unwrap();

        let health = wait_for_all_targets_probed(&supervisor, "pinned-group").await;
        assert!(
            health.iter().all(|entry| entry.unwrap().healthy),
            "每个候选目标都必须用自己的 pin 探测成功：{health:?}"
        );
        let (first_tag, _) = roundtrip(listen_port, b"first").await;
        let (second_tag, _) = roundtrip(listen_port, b"second").await;
        assert_eq!((first_tag, second_tag), (b'A', b'B'));

        let status = supervisor.status_handle().snapshot();
        assert_eq!(status[0].targets.len(), 2);
        for (index, probe) in status[0].targets.iter().enumerate() {
            assert_eq!(
                probe.server_id,
                format!(
                    "srv-{}",
                    if index == 0 {
                        echo_a.port()
                    } else {
                        echo_b.port()
                    }
                ),
                "状态回报保留原 server_id，不写回 pin IP"
            );
        }
    }

    /// 监听成功 ≠ 目标可达：目标不可达时 listening 仍为 true，但 target_ok=false。
    #[tokio::test]
    async fn target_health_is_reported_separately_from_listening() {
        let reachable = spawn_tagged_echo(b'E').await;
        let dead = SocketAddr::from(([127, 0, 0, 1], 0));
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");

        supervisor
            .apply(&[rule("good", 0, reachable), rule("dead", 0, dead)])
            .await;

        assert_eq!(
            wait_for_target_ok(&supervisor, "good").await,
            Some(true),
            "可达目标应上报 target_ok=true"
        );
        assert_eq!(
            wait_for_target_ok(&supervisor, "dead").await,
            Some(false),
            "不可达目标应上报 target_ok=false"
        );

        let status = supervisor.status_handle().snapshot();
        let good = status.iter().find(|status| status.id == "good").unwrap();
        let dead = status.iter().find(|status| status.id == "dead").unwrap();
        assert!(good.listening && dead.listening, "端口都已绑定成功");
        assert_eq!(good.target_ok, Some(true));
        assert_eq!(dead.target_ok, Some(false), "目标不可达不能改 listening");
        assert!(dead.error.is_empty(), "目标探测失败不是监听错误");
    }

    #[tokio::test]
    async fn unreachable_target_closes_connection_without_panic() {
        let target = spawn_tagged_echo(b'E').await;
        // 目标端口 0 一定连不上（内核直接拒绝），用来模拟目标不可达；
        // 监听端口同样交给内核分配，互不冲突。
        let dead_target = SocketAddr::from(([127, 0, 0, 1], 0));
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");

        supervisor
            .apply(&[rule("dead", 0, dead_target), rule("good", 0, target)])
            .await;
        let dead_listen_port = supervisor.bound_port("dead").unwrap();
        let good_port = supervisor.bound_port("good").unwrap();

        // 目标不可达：监听本身是成功的，所以 listening=true，
        // 但客户端连上后应看到连接被关闭（EOF 或 RST）。
        let mut client = TcpStream::connect(("127.0.0.1", dead_listen_port))
            .await
            .unwrap();
        client.write_all(b"into the void").await.unwrap();
        let mut buf = [0u8; 16];
        let read = timeout(Duration::from_secs(3), client.read(&mut buf))
            .await
            .expect("目标不可达时客户端不应被永久挂起");
        match read {
            // 干净关闭（Linux 常见）。
            Ok(0) => {}
            // 客户端还有未读数据时直接 drop 会发 RST（macOS 常见），同样算连接被关闭。
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
            Ok(n) => panic!("目标不可达时不应回显数据，实际收到 {n} 字节"),
            Err(error) => panic!("目标不可达时应关闭连接，实际错误: {error}"),
        }

        // 失败计数会由连接 task 异步写入，轮询等它 +1。
        let failures = supervisor
            .running
            .get("dead")
            .unwrap()
            .runtime
            .connect_failures
            .clone();
        let deadline = Instant::now() + Duration::from_secs(2);
        while failures.load(Ordering::Relaxed) == 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            failures.load(Ordering::Relaxed) >= 1,
            "目标不可达必须被计数"
        );

        // 另一条规则完全不受影响。
        let (tag, echoed) = roundtrip(good_port, b"still alive").await;
        assert_eq!(tag, b'E');
        assert_eq!(echoed, b"still alive");
        assert!(supervisor
            .status_handle()
            .snapshot()
            .iter()
            .all(|status| status.listening));
    }

    /// 连接计数必须由 RAII 守卫闭环：目标不可达（错误路径）时，
    /// 每次连接尝试结束后计数都要回到 0，否则 `least_conn` 会永久偏斜。
    #[tokio::test]
    async fn failed_connections_do_not_leak_least_conn_counters() {
        let dead_target = SocketAddr::from(([127, 0, 0, 1], 0));
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");
        supervisor.apply(&[rule("counted", 0, dead_target)]).await;
        let listen_port = supervisor.bound_port("counted").unwrap();
        let failures = supervisor
            .running
            .get("counted")
            .unwrap()
            .runtime
            .connect_failures
            .clone();

        for attempt in 1..=3u64 {
            let client = TcpStream::connect(("127.0.0.1", listen_port))
                .await
                .unwrap();
            // 目标端口 0 会立刻拒绝；守卫在该连接 task 返回时释放。
            drop(client);

            let deadline = Instant::now() + Duration::from_secs(2);
            while failures.load(Ordering::Relaxed) < attempt && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(
                failures.load(Ordering::Relaxed) >= attempt,
                "第 {attempt} 次连接失败必须被计数"
            );
            // 失败计数已经写回，连接 task 的守卫也必然已经 drop。
            assert_eq!(
                supervisor.active_connections("counted"),
                Some(vec![0]),
                "第 {attempt} 次连接失败后活跃连接数必须归零"
            );
        }
    }

    #[tokio::test]
    async fn removing_rule_closes_listener() {
        let target = spawn_tagged_echo(b'E').await;
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");

        // 不能用 `0`：关闭后内核可能把同一个 ephemeral 端口分给并行用例，
        // 「connect 失败」就不再成立。固定段位的端口没有别人会绑。
        let port = next_test_port();
        supervisor.apply(&[rule("fwd", port, target)]).await;
        let listen_port = supervisor.bound_port("fwd").unwrap();
        assert_eq!(listen_port, port, "显式端口必须原样绑定");
        let (tag, _) = roundtrip(listen_port, b"hi").await;
        assert_eq!(tag, b'E');

        supervisor.apply(&[]).await;

        assert!(
            supervisor.status_handle().snapshot().is_empty(),
            "期望态为空时不再上报任何转发状态"
        );
        // 关闭监听与内核真正释放端口之间有窗口（已 accept 的连接还在收尾）。
        // 固定段位的端口不会被并行用例抢走，这里等它释放后再断言「不可连」。
        assert!(
            wait_tcp_port_free(listen_port).await,
            "删除规则后监听端口必须释放"
        );
        assert!(
            TcpStream::connect(("127.0.0.1", listen_port))
                .await
                .is_err(),
            "删除规则后端口必须不再可连"
        );
    }

    /// 删除规则不只关监听：已经建立的 native TCP 连接也要被关闭，
    /// 客户端必须读到 EOF / 连接重置，而不是继续转发到目标。
    #[tokio::test]
    async fn removing_rule_closes_established_tcp_connection() {
        let target = spawn_tagged_echo(b'E').await;
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");
        let port = next_test_port();
        supervisor.apply(&[rule("fwd", port, target)]).await;
        let listen_port = supervisor.bound_port("fwd").unwrap();

        let mut client = TcpStream::connect(("127.0.0.1", listen_port))
            .await
            .unwrap();
        let mut tag = [0u8; 1];
        client.read_exact(&mut tag).await.unwrap();
        assert_eq!(tag[0], b'E');
        client.write_all(b"before").await.unwrap();
        let mut echoed = [0u8; 6];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"before");

        wait_for_tracked_connections(&supervisor, "fwd", 1).await;
        assert_eq!(
            supervisor.active_connections("fwd"),
            Some(vec![1]),
            "活跃连接计数应把这条连接算进去"
        );

        supervisor.apply(&[]).await;

        // 连接 task 已被 abort 并 await，客户端应立刻看到连接关闭。
        assert_client_closed(&mut client).await;
        assert_eq!(
            supervisor.tracked_connection_count("fwd"),
            None,
            "规则删除后整条运行态（含连接登记表）都应移除"
        );
    }

    /// 未移除规则的已建立连接必须保持可用；被删除规则只关闭自己的连接。
    #[tokio::test]
    async fn removing_other_rule_keeps_established_connection() {
        let target = spawn_tagged_echo(b'E').await;
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");
        supervisor
            .apply(&[rule("keep", 0, target), rule("drop", 0, target)])
            .await;
        let keep_port = supervisor.bound_port("keep").unwrap();
        let drop_port = supervisor.bound_port("drop").unwrap();

        let mut keep_client = TcpStream::connect(("127.0.0.1", keep_port)).await.unwrap();
        let mut dropped_client = TcpStream::connect(("127.0.0.1", drop_port)).await.unwrap();
        let mut tag = [0u8; 1];
        keep_client.read_exact(&mut tag).await.unwrap();
        assert_eq!(tag[0], b'E');
        dropped_client.read_exact(&mut tag).await.unwrap();
        assert_eq!(tag[0], b'E');

        wait_for_tracked_connections(&supervisor, "keep", 1).await;
        wait_for_tracked_connections(&supervisor, "drop", 1).await;

        supervisor.apply(&[rule("keep", 0, target)]).await;

        assert_client_closed(&mut dropped_client).await;
        assert_eq!(
            supervisor.active_connections("drop"),
            None,
            "被删除规则不再有运行态"
        );
        assert_eq!(
            supervisor.active_connections("keep"),
            Some(vec![1]),
            "未移除规则的 least-conn 计数不能被干扰"
        );
        assert_eq!(supervisor.tracked_connection_count("keep"), Some(1));

        // 未移除规则的同一条连接仍可双向传输。
        keep_client.write_all(b"still").await.unwrap();
        let mut echoed = [0u8; 5];
        keep_client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"still");
        assert_eq!(
            supervisor.active_connections("keep"),
            Some(vec![1]),
            "正常连接保持期间 least-conn 计数仍为 1"
        );
    }

    /// 连接 task 结束后登记表必须自动清理；大量并发/连续连接不能累积句柄。
    #[tokio::test]
    async fn connection_registry_reaps_finished_tasks() {
        let target = spawn_tagged_echo(b'E').await;
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");
        supervisor.apply(&[rule("fwd", 0, target)]).await;
        let listen_port = supervisor.bound_port("fwd").unwrap();

        // 并发建立一批连接并保持打开：登记表大小应等于当前活跃连接数。
        const CONCURRENT: usize = 64;
        let mut clients = Vec::with_capacity(CONCURRENT);
        for _ in 0..CONCURRENT {
            let mut client = TcpStream::connect(("127.0.0.1", listen_port))
                .await
                .unwrap();
            let mut tag = [0u8; 1];
            client.read_exact(&mut tag).await.unwrap();
            assert_eq!(tag[0], b'E');
            clients.push(client);
        }
        wait_for_tracked_connections(&supervisor, "fwd", CONCURRENT).await;
        assert_eq!(
            supervisor.tracked_connection_count("fwd"),
            Some(CONCURRENT),
            "登记表只应包含当前活跃连接"
        );

        // 客户端全部断开后，连接任务自然结束并自行注销，不能留下句柄。
        drop(clients);
        wait_for_tracked_connections(&supervisor, "fwd", 0).await;
        wait_for_no_connections(&supervisor, "fwd").await;
        assert_eq!(supervisor.tracked_connection_count("fwd"), Some(0));

        // 再连续跑一批「建立 → 使用 → 关闭」，结束后登记表仍必须是 0。
        for _ in 0..64 {
            let (tag, echoed) = roundtrip(listen_port, b"reaped").await;
            assert_eq!(tag, b'E');
            assert_eq!(echoed, b"reaped");
        }
        wait_for_tracked_connections(&supervisor, "fwd", 0).await;
        wait_for_no_connections(&supervisor, "fwd").await;
        assert_eq!(
            supervisor.tracked_connection_count("fwd"),
            Some(0),
            "已结束的连接不能留在登记表里"
        );
    }

    #[tokio::test]
    async fn repeated_apply_is_idempotent() {
        let target = spawn_tagged_echo(b'E').await;
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");
        let spec = rule("fwd", 0, target);

        supervisor.apply(std::slice::from_ref(&spec)).await;
        let listen_port = supervisor.bound_port("fwd").unwrap();
        let started_at = supervisor.running.get("fwd").unwrap().started_at;
        let task_id = supervisor
            .running
            .get("fwd")
            .unwrap()
            .task
            .as_ref()
            .expect("TCP 任务")
            .id();

        // 同一份列表重复下发：不应重建监听。
        supervisor.apply(std::slice::from_ref(&spec)).await;
        supervisor.apply(std::slice::from_ref(&spec)).await;

        let running = supervisor.running.get("fwd").unwrap();
        assert_eq!(
            running.started_at, started_at,
            "重复下发同一份列表不能重建监听"
        );
        assert_eq!(
            running.task.as_ref().expect("TCP 任务").id(),
            task_id,
            "accept 任务不能被重启"
        );

        // 监听仍可用。
        let (tag, echoed) = roundtrip(listen_port, b"idempotent").await;
        assert_eq!(tag, b'E');
        assert_eq!(echoed, b"idempotent");
    }

    #[tokio::test]
    async fn occupied_port_fails_only_its_own_rule() {
        // 先占住一个固定段位的端口，且保持 listener 存活到断言结束。
        // 不能用 `bind(:0)`：释放后内核可能立刻把它分给并行用例，重放期望态
        // 时 `busy` 就永远等不到这个端口。
        let occupied_port = next_test_port();
        let occupied = std::net::TcpListener::bind(("127.0.0.1", occupied_port))
            .expect("固定段位的端口应能被测试占住");
        let target = spawn_tagged_echo(b'E').await;
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");
        let busy = rule("busy", occupied_port, target);
        let good = rule("good", 0, target);

        supervisor.apply(&[busy.clone(), good.clone()]).await;
        let good_port = supervisor.bound_port("good").unwrap();

        let status = supervisor.status_handle().snapshot();
        assert_eq!(status.len(), 2);
        let busy_status = status.iter().find(|s| s.id == "busy").unwrap();
        assert!(
            !busy_status.listening,
            "端口被占用时该条必须 listening=false"
        );
        assert!(!busy_status.error.is_empty(), "失败原因不能是空串");
        let good_status = status.iter().find(|s| s.id == "good").unwrap();
        assert!(good_status.listening, "单条绑定失败不影响其它规则");
        assert!(good_status.error.is_empty());

        // 另一条规则确实可用。
        let (tag, echoed) = roundtrip(good_port, b"unaffected").await;
        assert_eq!(tag, b'E');
        assert_eq!(echoed, b"unaffected");

        // 释放占用后重新下发，同一 id 应自动恢复。
        drop(occupied);
        assert!(
            wait_tcp_port_free(occupied_port).await,
            "释放占用后端口必须可绑定"
        );
        supervisor.apply(&[busy, good]).await;
        let status = supervisor.status_handle().snapshot();
        assert!(
            status.iter().find(|s| s.id == "busy").unwrap().listening,
            "端口释放后重放期望态应重试绑定并恢复: {status:?}"
        );
    }

    /// native 绑定失败必须接入心跳 reconcile：退避未到期不重试（不刷屏），
    /// 到期重试仍失败继续退避；端口释放后自动恢复，且不重建其它监听。
    #[tokio::test]
    async fn native_bind_failure_retries_with_backoff_on_reconcile() {
        let occupied_port = next_test_port();
        let occupied = std::net::TcpListener::bind(("127.0.0.1", occupied_port))
            .expect("固定段位的端口应能被测试占住");
        let target = spawn_tagged_echo(b'E').await;
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");
        let busy = rule("busy", occupied_port, target);
        let good = rule("good", 0, target);

        supervisor.apply(&[busy.clone(), good.clone()]).await;
        let good_task = supervisor
            .running
            .get("good")
            .unwrap()
            .task
            .as_ref()
            .expect("good TCP 任务")
            .id();
        let good_port = supervisor.bound_port("good").unwrap();
        assert_eq!(supervisor.retries.get("busy").map(|r| r.attempts), Some(1));

        // 退避未到期：心跳 reconcile 不能反复尝试绑定。
        supervisor.reconcile().await;
        assert_eq!(
            supervisor.retries.get("busy").map(|r| r.attempts),
            Some(1),
            "退避未到期时不应重试"
        );
        assert!(
            !supervisor
                .status_handle()
                .snapshot()
                .iter()
                .find(|s| s.id == "busy")
                .unwrap()
                .listening
        );

        // 到期但端口仍被占用：重试一次，失败后 attempts 增加且继续退避。
        supervisor.make_bind_retry_due("busy");
        supervisor.reconcile().await;
        assert_eq!(
            supervisor.retries.get("busy").map(|r| r.attempts),
            Some(2),
            "到期后心跳必须重试一次"
        );
        assert!(
            supervisor.retries.get("busy").unwrap().next_attempt > Instant::now(),
            "失败后必须设置下一次退避时间"
        );

        // 释放端口：未到期仍不尝试，到期后 reconcile 自动恢复。
        drop(occupied);
        assert!(
            wait_tcp_port_free(occupied_port).await,
            "释放占用后端口必须可绑定"
        );
        supervisor.reconcile().await;
        assert!(
            !supervisor
                .status_handle()
                .snapshot()
                .iter()
                .find(|s| s.id == "busy")
                .unwrap()
                .listening,
            "退避期内端口刚释放也不应抢占式重试"
        );
        supervisor.make_bind_retry_due("busy");
        supervisor.reconcile().await;
        let status = supervisor.status_handle().snapshot();
        assert!(
            status.iter().find(|s| s.id == "busy").unwrap().listening,
            "端口释放且退避到期后必须自动恢复: {status:?}"
        );
        assert!(
            !supervisor.retries.contains_key("busy"),
            "恢复成功后应清除退避状态"
        );
        let good_after = supervisor.running.get("good").unwrap();
        assert_eq!(
            good_after.task.as_ref().expect("good TCP 任务").id(),
            good_task,
            "重试一个失败规则不能重建其它已监听的规则"
        );
        let (tag, echoed) = roundtrip(good_port, b"still-good").await;
        assert_eq!(tag, b'E');
        assert_eq!(echoed, b"still-good");
    }

    /// TOGGLE UDP 失败同样接入 reconcile 退避；恢复时只在现有 TCP 监听上补 UDP。
    #[tokio::test]
    async fn udp_bind_failure_is_retried_on_reconcile_without_rebuilding_tcp() {
        let port = next_test_port();
        let occupied = tokio::net::UdpSocket::bind(("127.0.0.1", port))
            .await
            .expect("固定段位的 UDP 端口应能被测试占住");
        let target = spawn_dual_echo().await;
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");

        supervisor.apply(&[rule("fwd", port, target)]).await;
        let tcp_task = supervisor
            .running
            .get("fwd")
            .unwrap()
            .task
            .as_ref()
            .expect("TCP 任务")
            .id();
        supervisor.apply(&[udp_rule("fwd", port, target)]).await;
        assert!(
            supervisor.status_handle().snapshot()[0]
                .error
                .contains("UDP"),
            "UDP 绑定失败原因必须上报"
        );

        drop(occupied);
        assert!(
            wait_udp_port_free(port).await,
            "释放占用后 UDP 端口必须可绑定"
        );
        // 退避未到期，心跳不重试。
        supervisor.reconcile().await;
        assert!(supervisor.running.get("fwd").unwrap().udp.is_none());
        supervisor.make_bind_retry_due("fwd");
        supervisor.reconcile().await;
        let running = supervisor.running.get("fwd").unwrap();
        assert_eq!(
            running.task.as_ref().expect("TCP 任务").id(),
            tcp_task,
            "补 UDP 恢复不能重建 TCP 监听"
        );
        assert!(running.udp.is_some(), "到期 reconcile 后必须补上 UDP");
        assert!(supervisor.status_handle().snapshot()[0].listening);
    }

    #[test]
    fn bind_retry_backoff_doubles_and_caps() {
        let base = Duration::from_secs(5);
        let max = Duration::from_secs(300);
        assert_eq!(bind_retry_delay(base, max, 1), base);
        assert_eq!(bind_retry_delay(base, max, 2), Duration::from_secs(10));
        assert_eq!(bind_retry_delay(base, max, 4), Duration::from_secs(40));
        assert_eq!(bind_retry_delay(base, max, 10), max);
        assert_eq!(bind_retry_delay(base, max, u32::MAX), max);
    }

    #[tokio::test]
    async fn changing_target_or_port_rebinds_listener() {
        let echo_a = spawn_tagged_echo(b'A').await;
        let echo_b = spawn_tagged_echo(b'B').await;
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");

        // 两个端口都从固定段位取：旧端口在「关旧监听 → 绑新端口」之间必须
        // 保持对其它用例不可用，否则并行的 `bind(:0)` 会把它抢走。
        let old_spec_port = next_test_port();
        supervisor
            .apply(&[rule("fwd", old_spec_port, echo_a)])
            .await;
        let old_port = supervisor.bound_port("fwd").unwrap();
        assert_eq!(old_port, old_spec_port, "显式端口必须原样绑定");
        let (tag, _) = roundtrip(old_port, b"a").await;
        assert_eq!(tag, b'A');
        let old_task = supervisor
            .running
            .get("fwd")
            .unwrap()
            .task
            .as_ref()
            .expect("TCP 任务")
            .id();

        // 只换目标、监听端口不变：先关旧监听再绑同一端口，必须能重新绑上。
        // 先等上一条连接收尾；已 accept 的 socket 还占着端口时，
        // macOS 的同端口重绑会瞬时 EADDRINUSE。
        wait_for_no_connections(&supervisor, "fwd").await;
        supervisor.apply(&[rule("fwd", old_port, echo_b)]).await;
        assert_eq!(
            supervisor.bound_port("fwd"),
            Some(old_port),
            "同端口换目标必须重新绑上；当前状态: {:?}",
            supervisor.status_handle().snapshot()
        );
        let same_port_task = supervisor
            .running
            .get("fwd")
            .unwrap()
            .task
            .as_ref()
            .expect("TCP 任务")
            .id();
        assert_ne!(same_port_task, old_task, "参数变化必须重建 accept 任务");
        assert!(supervisor.status_handle().snapshot()[0].listening);

        let (tag, echoed) = roundtrip(old_port, b"b").await;
        assert_eq!(tag, b'B', "新连接必须走新的目标");
        assert_eq!(echoed, b"b");

        // 再换监听端口：旧监听关闭，新端口可用。
        let new_spec_port = next_test_port();
        supervisor
            .apply(&[rule("fwd", new_spec_port, echo_b)])
            .await;
        let new_port = supervisor.bound_port("fwd").unwrap();
        assert_eq!(new_port, new_spec_port, "显式端口必须原样绑定");
        assert_ne!(new_port, old_port, "换端口用例必须拿到两个不同端口");
        let new_task = supervisor
            .running
            .get("fwd")
            .unwrap()
            .task
            .as_ref()
            .expect("TCP 任务")
            .id();
        assert_ne!(new_task, same_port_task, "换端口必须重建 accept 任务");
        let (tag, echoed) = roundtrip(new_port, b"c").await;
        assert_eq!(tag, b'B');
        assert_eq!(echoed, b"c");
        assert!(
            wait_tcp_port_free(old_port).await,
            "换端口后旧端口必须被释放"
        );
        assert!(
            TcpStream::connect(("127.0.0.1", old_port)).await.is_err(),
            "换端口后旧端口不能再接受连接"
        );
    }

    /// 真跑 TCP：一条组规则两个 echo 目标，轮询游标必须跨连接保留。
    /// 两个 echo 各自先吐 tag 字节，用 tag 区分连接落到了哪个目标。
    #[tokio::test]
    async fn round_robin_group_sends_second_connection_to_second_target() {
        let (echo_a, _handle_a) = spawn_tagged_echo_with_handle(b'A').await;
        let (echo_b, _handle_b) = spawn_tagged_echo_with_handle(b'B').await;
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");

        supervisor
            .apply(&[grouped_rule(
                "group",
                0,
                vec![echo_a, echo_b],
                ForwardStrategy::RoundRobin,
            )])
            .await;
        let listen_port = supervisor.bound_port("group").unwrap();

        let (first_tag, first_echo) = roundtrip(listen_port, b"first").await;
        assert_eq!(first_tag, b'A', "第 1 条连接应落到第 1 个目标");
        assert_eq!(first_echo, b"first");

        let (second_tag, second_echo) = roundtrip(listen_port, b"second").await;
        assert_eq!(
            second_tag, b'B',
            "第 2 条连接必须落到第 2 个目标（轮询游标跨连接保留）"
        );
        assert_eq!(second_echo, b"second");

        // 第 3 条回到第 1 个目标，确认不是「永远第二个」。
        let (third_tag, _) = roundtrip(listen_port, b"third").await;
        assert_eq!(third_tag, b'A', "轮询应在 3 条连接上回到起点");
    }

    /// 全部目标不健康：新连接必须被立即关闭（不尝试连接、不 panic），
    /// 监听本身仍然完好，换回可达目标后能继续工作。
    #[tokio::test]
    async fn group_with_all_targets_down_closes_connections_without_panic() {
        let dead_a = SocketAddr::from(([127, 0, 0, 1], 0));
        let dead_b = SocketAddr::from(([127, 0, 0, 1], 0));
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");

        supervisor
            .apply(&[grouped_rule(
                "dead",
                0,
                vec![dead_a, dead_b],
                ForwardStrategy::RoundRobin,
            )])
            .await;
        let listen_port = supervisor.bound_port("dead").unwrap();

        // 等两个目标都完成首轮探测，且都为不健康。
        let health = wait_for_all_targets_probed(&supervisor, "dead").await;
        assert!(
            health.iter().all(|entry| !entry.unwrap().healthy),
            "两个目标都应探测为不健康：{health:?}"
        );
        let status = supervisor.status_handle().snapshot();
        assert_eq!(status.len(), 1);
        assert!(status[0].listening, "目标全挂不能影响监听");
        assert_eq!(
            status[0].target_ok,
            Some(false),
            "整体 target_ok = 是否存在任一健康目标"
        );

        // 连上后应立刻关闭：读到 EOF 或 RST 都算关闭，但绝不能回显数据。
        for _ in 0..2 {
            let mut client = TcpStream::connect(("127.0.0.1", listen_port))
                .await
                .unwrap();
            let _ = client.write_all(b"nobody home").await;
            let mut buf = [0u8; 16];
            let read = timeout(Duration::from_secs(3), client.read(&mut buf))
                .await
                .expect("目标全不健康时客户端不应被永久挂起");
            match read {
                Ok(0) => {}
                Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
                Ok(n) => panic!("不应转发任何字节，实际收到 {n} 字节"),
                Err(error) => panic!("应关闭连接，实际错误: {error}"),
            }
        }

        // 监听没坏：换成可达目标重新下发（用新端口避免 TIME_WAIT 干扰），
        // 同一条规则能立刻恢复服务。
        let echo = spawn_tagged_echo(b'R').await;
        supervisor
            .apply(&[grouped_rule(
                "dead",
                0,
                vec![echo],
                ForwardStrategy::RoundRobin,
            )])
            .await;
        assert!(
            supervisor.status_handle().snapshot()[0].listening,
            "换目标重新下发后应继续监听"
        );
        let recovered_port = supervisor.bound_port("dead").unwrap();
        let (tag, echoed) = roundtrip(recovered_port, b"recovered").await;
        assert_eq!(tag, b'R');
        assert_eq!(echoed, b"recovered");
    }

    /// 组内只要有一个健康目标，整体 `target_ok` 就是 true；
    /// 逐目标探测结果分别记录（这里用内部快照断言）。
    #[tokio::test]
    async fn group_target_ok_is_any_healthy_target() {
        let dead = SocketAddr::from(([127, 0, 0, 1], 0));
        let good = spawn_tagged_echo(b'G').await;
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");

        supervisor
            .apply(&[grouped_rule(
                "mixed",
                0,
                vec![dead, good],
                ForwardStrategy::Failover,
            )])
            .await;
        let listen_port = supervisor.bound_port("mixed").unwrap();

        let health = wait_for_all_targets_probed(&supervisor, "mixed").await;
        assert_eq!(health[0].map(|entry| entry.healthy), Some(false));
        assert_eq!(health[1].map(|entry| entry.healthy), Some(true));

        let status = supervisor.status_handle().snapshot();
        assert_eq!(
            status[0].target_ok,
            Some(true),
            "只要有一个健康成员，整体 target_ok 就应为 true"
        );

        // Failover 按顺序跳过错的主目标，选中第二个。
        let (tag, echoed) = roundtrip(listen_port, b"failover").await;
        assert_eq!(tag, b'G');
        assert_eq!(echoed, b"failover");
    }

    /// 选中的目标连接失败时：本次不换目标重试、失败计数 +1，
    /// 并且立即补测该目标，让下一条连接跳过它。
    #[tokio::test]
    async fn failed_target_is_probed_immediately_and_skipped_by_next_connection() {
        let (echo_a, handle_a) = spawn_tagged_echo_with_handle(b'A').await;
        let (echo_b, _handle_b) = spawn_tagged_echo_with_handle(b'B').await;
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");

        supervisor
            .apply(&[grouped_rule(
                "group",
                0,
                vec![echo_a, echo_b],
                ForwardStrategy::RoundRobin,
            )])
            .await;
        let listen_port = supervisor.bound_port("group").unwrap();

        // 先让两个目标都探测为健康，再把第一个目标下线。
        let health = wait_for_all_targets_probed(&supervisor, "group").await;
        assert!(health.iter().all(|entry| entry.unwrap().healthy));
        handle_a.abort();
        let _ = handle_a.await;

        // 第 1 条连接按轮询选中已下线的 A：连接失败并被关闭。
        let mut first = TcpStream::connect(("127.0.0.1", listen_port))
            .await
            .unwrap();
        let mut buf = [0u8; 16];
        let read = timeout(Duration::from_secs(3), first.read(&mut buf))
            .await
            .expect("目标下线时客户端不应被永久挂起");
        match read {
            Ok(0) => {}
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
            Ok(n) => panic!("目标已下线，不应有数据返回，实际 {n} 字节"),
            Err(error) => panic!("目标已下线时应关闭连接，实际错误: {error}"),
        }

        // 失败计数 +1，且目标 A 在 30 秒周期探测之前就被立即复测为不健康。
        let failures = supervisor
            .running
            .get("group")
            .unwrap()
            .runtime
            .connect_failures
            .clone();
        let deadline = Instant::now() + Duration::from_secs(2);
        while failures.load(Ordering::Relaxed) == 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            failures.load(Ordering::Relaxed),
            1,
            "连接失败必须计数，且本次连接不重试其它目标"
        );
        assert!(
            !wait_for_target_health(&supervisor, "group", 0, false)
                .await
                .healthy,
            "连接失败后目标 A 必须被立即探测为不健康"
        );

        // 下一条连接跳过不健康的 A，落到 B；游标也只在成功挑选时推进。
        let (tag, echoed) = roundtrip(listen_port, b"next").await;
        assert_eq!(tag, b'B', "下一条连接应跳过刚失败的目标");
        assert_eq!(echoed, b"next");
    }

    // ---- UDP 转发（真跑 socket）----

    /// 同一个端口号上的 TCP + UDP echo：UDP 原样回显，TCP 先吐 tag 'D' 再回显。
    /// 一条 `udp = true` 的规则要能把两种协议同时转给同一个目标。
    async fn spawn_dual_echo() -> SocketAddr {
        // UDP 先拿随机端口，再在同一个端口号上绑 TCP。并行测试里那个 TCP 端口
        // 可能刚好被别人占着（UDP/TCP 端口空间独立），撞了就换一个端口重试。
        let (udp, listener, addr) = loop {
            let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = udp.local_addr().unwrap();
            match TcpListener::bind(addr).await {
                // 同一端口号再绑 TCP：两种协议互不影响。
                Ok(listener) => break (udp, listener, addr),
                Err(_) => continue,
            }
        };

        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            while let Ok((size, peer)) = udp.recv_from(&mut buf).await {
                if udp.send_to(&buf[..size], peer).await.is_err() {
                    break;
                }
            }
        });

        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    if stream.write_all(b"D").await.is_err() {
                        return;
                    }
                    let mut buf = [0u8; 4096];
                    while let Ok(size) = stream.read(&mut buf).await {
                        if size == 0 {
                            break;
                        }
                        if stream.write_all(&buf[..size]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        addr
    }

    /// 同一客户端 socket 连发三个包，全部回显；TCP 那一半也照常可用。
    #[tokio::test]
    async fn udp_rule_forwards_datagrams_and_keeps_tcp_working() {
        let target = spawn_dual_echo().await;
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");
        // TCP 与 UDP 同号：只探 TCP 的 `:0` 可能让 UDP 那一半撞上并行用例。
        let spec_port = next_test_port();
        supervisor
            .apply(&[udp_rule("fwd-udp", spec_port, target)])
            .await;
        let port = supervisor
            .bound_port("fwd-udp")
            .expect("UDP 规则同样要能被内核分配端口");
        assert_eq!(port, spec_port, "显式端口必须原样绑定");

        let status = supervisor.status_handle().snapshot();
        assert_eq!(status.len(), 1);
        assert!(status[0].listening, "UDP 规则绑定成功后必须 listening=true");
        assert!(
            status[0].target_ok.is_none(),
            "UDP 规则不做 TCP 目标探测，target_ok 应为未知"
        );

        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 64];
        for payload in [b"one".as_slice(), b"two", b"three"] {
            client.send_to(payload, ("127.0.0.1", port)).await.unwrap();
            let (size, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buf))
                .await
                .expect("UDP 回显超时")
                .expect("UDP 回显失败");
            assert_eq!(&buf[..size], payload, "三个包都必须原样回显");
        }

        // 回归红线：开 UDP 不能改变同一条规则的 TCP 行为。
        let (tag, echoed) = roundtrip(port, b"tcp still works").await;
        assert_eq!(tag, b'D');
        assert_eq!(echoed, b"tcp still works");
    }

    /// `udp = false` 的规则不能绑 UDP 端口（回归红线：升级前只有 TCP）。
    #[tokio::test]
    async fn rule_without_udp_does_not_listen_on_udp_port() {
        let target = spawn_tagged_echo(b'E').await;
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");
        // 固定段位：UDP 探针要绑同一个号，不能被并行用例的 UDP `:0` 占住。
        let port = next_test_port();
        supervisor.apply(&[rule("tcp-only", port, target)]).await;
        let port = supervisor.bound_port("tcp-only").unwrap();

        // UDP 端口应该是空的：探针自己能绑上就说明没人监听。
        let probe = tokio::net::UdpSocket::bind(("127.0.0.1", port)).await;
        assert!(
            probe.is_ok(),
            "udp=false 的规则不能监听 UDP 端口，否则就是回归"
        );
    }

    /// 仅 UDP 模式：只绑 UDP，TCP 端口必须空着（bind 探针能绑上）。
    #[tokio::test]
    async fn udp_only_mode_binds_udp_and_leaves_tcp_free() {
        let target = spawn_dual_echo().await;
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");
        let spec_port = next_test_port();
        let mut spec = rule("fwd-udp-only", spec_port, target);
        spec.protocol = pierwave_proto::ForwardProtocol::Udp;
        spec.udp = false;
        supervisor.apply(&[spec]).await;

        let port = supervisor
            .bound_port("fwd-udp-only")
            .expect("UDP 端口必须绑定");
        assert_eq!(port, spec_port, "显式端口必须原样绑定");
        let status = supervisor.status_handle().snapshot();
        assert_eq!(status.len(), 1);
        assert!(status[0].listening, "仅 UDP 模式 UDP 绑定成功即 listening");
        assert_eq!(status[0].target_ok, None, "UDP 规则不做 TCP 目标探测");
        assert_eq!(
            (status[0].traffic_in, status[0].traffic_out),
            (Some(0), Some(0)),
            "UDP-only 也有字节统计源：无流量时必须上报 0"
        );

        assert!(
            tokio::net::UdpSocket::bind(("127.0.0.1", port))
                .await
                .is_err(),
            "UDP 端口必须已被规则占住"
        );
        assert!(
            wait_tcp_port_free(port).await,
            "仅 UDP 模式不能占用 TCP 端口"
        );
        assert!(
            TcpStream::connect(("127.0.0.1", port)).await.is_err(),
            "仅 UDP 模式不提供 TCP 服务"
        );

        // UDP 数据报真的被转发并回显。
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(b"udp only", ("127.0.0.1", port))
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let (size, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .expect("UDP 回显超时")
            .expect("UDP 回显失败");
        assert_eq!(&buf[..size], b"udp only");
        let status = wait_for_traffic_exact(
            &supervisor,
            "fwd-udp-only",
            b"udp only".len() as u64,
            b"udp only".len() as u64,
        )
        .await;
        assert_eq!(status.traffic_in, Some(b"udp only".len() as u64));
    }

    /// both 模式：同端口 TCP 与 UDP 都必须被占住，TCP 与 UDP 都能转发。
    #[tokio::test]
    async fn both_mode_binds_tcp_and_udp_on_the_same_port() {
        let target = spawn_dual_echo().await;
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");
        // both 模式要求同号 TCP/UDP 都空闲；`bind(:0)` 只保证 TCP。
        let spec_port = next_test_port();
        let mut spec = rule("fwd-both", spec_port, target);
        spec.protocol = pierwave_proto::ForwardProtocol::Both;
        spec.udp = true;
        supervisor.apply(&[spec]).await;

        let port = supervisor.bound_port("fwd-both").unwrap();
        assert_eq!(port, spec_port, "显式端口必须原样绑定");
        let status = supervisor.status_handle().snapshot();
        assert!(status[0].listening);
        assert!(
            TcpListener::bind(("127.0.0.1", port)).await.is_err(),
            "both 模式必须占用 TCP 端口"
        );
        assert!(
            tokio::net::UdpSocket::bind(("127.0.0.1", port))
                .await
                .is_err(),
            "both 模式必须占用 UDP 端口"
        );

        let (tag, echoed) = roundtrip(port, b"both tcp").await;
        assert_eq!(tag, b'D');
        assert_eq!(echoed, b"both tcp");
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(b"both udp", ("127.0.0.1", port))
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let (size, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .expect("UDP 回显超时")
            .expect("UDP 回显失败");
        assert_eq!(&buf[..size], b"both udp");
    }

    /// UDP 转发按每个数据报的 payload 字节累计入 / 出方向：N 个包各计一次，
    /// 不重复、不漏包，心跳快照只是读原子量。
    #[tokio::test]
    async fn udp_forward_counts_each_datagram_payload_once() {
        let target = spawn_dual_echo().await;
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");
        let spec_port = next_test_port();
        let mut spec = rule("fwd-udp-traffic", spec_port, target);
        spec.protocol = pierwave_proto::ForwardProtocol::Udp;
        spec.udp = false;
        supervisor.apply(std::slice::from_ref(&spec)).await;
        let port = supervisor.bound_port("fwd-udp-traffic").unwrap();

        let zero = supervisor.status_handle().snapshot();
        assert_eq!(
            (zero[0].traffic_in, zero[0].traffic_out),
            (Some(0), Some(0)),
            "无流量时必须上报 0，而不是 null"
        );

        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let payloads: [&[u8]; 4] = [b"a", b"bb", b"ccc", b"dddd"];
        let expected: u64 = payloads.iter().map(|payload| payload.len() as u64).sum();
        let mut buf = [0u8; 64];
        for payload in payloads {
            client.send_to(payload, ("127.0.0.1", port)).await.unwrap();
            let (size, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buf))
                .await
                .expect("UDP 回显超时")
                .expect("UDP 回显失败");
            assert_eq!(&buf[..size], payload);
        }
        let status =
            wait_for_traffic_exact(&supervisor, "fwd-udp-traffic", expected, expected).await;
        let before = (status.traffic_in, status.traffic_out);

        // 快照只是读取累计值；重复读取不能让计数翻倍。
        assert_eq!(
            {
                let repeat = supervisor.status_handle().snapshot();
                (repeat[0].traffic_in, repeat[0].traffic_out)
            },
            before
        );
        // 重放同一份期望态是幂等的，不能清零也不能重复累计。
        supervisor.apply(&[spec]).await;
        let replay = supervisor.status_handle().snapshot();
        assert_eq!((replay[0].traffic_in, replay[0].traffic_out), before);
    }

    /// both 规则：UDP 与 TCP 共用一组计数器，上报的是两种协议的合计，
    /// 重放期望态 / 重复快照不会重复累计。
    #[tokio::test]
    async fn both_mode_traffic_is_the_sum_of_tcp_and_udp_bytes() {
        let target = spawn_dual_echo().await;
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");
        let spec_port = next_test_port();
        let spec = udp_rule("fwd-both-traffic", spec_port, target);
        supervisor.apply(std::slice::from_ref(&spec)).await;
        let port = supervisor.bound_port("fwd-both-traffic").unwrap();

        let (tag, echoed) = roundtrip(port, b"both tcp").await;
        assert_eq!(tag, b'D');
        assert_eq!(echoed, b"both tcp");
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_payload = b"both udp!";
        client
            .send_to(udp_payload, ("127.0.0.1", port))
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let (size, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .expect("UDP 回显超时")
            .expect("UDP 回显失败");
        assert_eq!(&buf[..size], udp_payload);

        let tcp_in = b"both tcp".len() as u64;
        let tcp_out = tcp_in + 1; // 目标在 TCP 回显前先写一个 tag 字节
        let udp_in = udp_payload.len() as u64;
        let status = wait_for_traffic_exact(
            &supervisor,
            "fwd-both-traffic",
            tcp_in + udp_in,
            tcp_out + udp_in,
        )
        .await;
        let snapshot_before = (status.traffic_in, status.traffic_out);

        // 重复快照、重放同一份期望态（无变化）都不能让计数翻倍或归零。
        let again = supervisor.status_handle().snapshot();
        assert_eq!((again[0].traffic_in, again[0].traffic_out), snapshot_before);
        supervisor.apply(&[spec]).await;
        let after_replay = supervisor.status_handle().snapshot();
        assert_eq!(
            (after_replay[0].traffic_in, after_replay[0].traffic_out),
            snapshot_before,
            "重放期望态不得重复累计"
        );
    }

    // ---- 累计计数跨监听生命周期（审计 P1-1）----

    /// 同一个 rule id 重复注册必须返回同一组计数器：停用/重建后再注册不能归零。
    #[test]
    fn traffic_register_reuses_same_counters_for_same_rule_id() {
        let handle = ForwardStatusHandle::default();
        let first = handle.register_traffic("fwd-cumulative");
        first.inbound.fetch_add(1_000, Ordering::Relaxed);
        first.outbound.fetch_add(2_000, Ordering::Relaxed);

        let again = handle.register_traffic("fwd-cumulative");
        assert!(
            Arc::ptr_eq(&first.inbound, &again.inbound)
                && Arc::ptr_eq(&first.outbound, &again.outbound),
            "同 id 再次注册必须复用同一组原子计数器"
        );
        assert_eq!(again.inbound.load(Ordering::Relaxed), 1_000);
        assert_eq!(again.outbound.load(Ordering::Relaxed), 2_000);
    }

    /// `store` 只决定当前上报哪些规则：规则暂时不在期望态时必须保留累计，
    /// 只把旧值从 snapshot 里隐藏；没有 data source 的规则仍然是 None。
    #[test]
    fn traffic_store_keeps_counters_for_absent_rules() {
        let handle = ForwardStatusHandle::default();
        let counters = handle.register_traffic("fwd-cumulative");
        counters.inbound.fetch_add(300, Ordering::Relaxed);
        counters.outbound.fetch_add(500, Ordering::Relaxed);

        let status = |id: &str| ForwardStatus {
            id: id.to_string(),
            listening: true,
            ..ForwardStatus::default()
        };

        handle.store(vec![status("fwd-cumulative")]);
        let snapshot = handle.snapshot();
        assert_eq!(
            (snapshot[0].traffic_in, snapshot[0].traffic_out),
            (Some(300), Some(500))
        );

        // 停用/删除：snapshot 不再包含该规则（旧累计不会当成当前流量上报），
        // 但累计值必须留在 handle 里。
        handle.store(Vec::new());
        assert!(handle.snapshot().is_empty());
        let kept = handle.register_traffic("fwd-cumulative");
        assert_eq!(kept.inbound.load(Ordering::Relaxed), 300);
        assert_eq!(kept.outbound.load(Ordering::Relaxed), 500);

        // 同一 id 重新出现：从旧值继续，而不是从 0 开始。
        handle.store(vec![status("fwd-cumulative")]);
        let snapshot = handle.snapshot();
        assert_eq!(
            (snapshot[0].traffic_in, snapshot[0].traffic_out),
            (Some(300), Some(500)),
            "store 不能因为规则暂时消失就删掉累计"
        );

        // 没有 data source 的规则（realm / nftables / tunnel 等）保持 traffic=None。
        handle.store(vec![status("realm-rule")]);
        let snapshot = handle.snapshot();
        assert_eq!(
            (snapshot[0].traffic_in, snapshot[0].traffic_out),
            (None, None),
            "没有注册过计数器的规则不能被填成 0"
        );
    }

    /// 审计 P1-1：停用再启用同一条规则，累计不能归零；停用期间心跳不能上报旧值。
    #[tokio::test]
    async fn traffic_accumulates_across_disable_and_reenable() {
        let target = spawn_tagged_echo(b'E').await;
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");
        let spec = rule("fwd-cumulative", 0, target);

        supervisor.apply(std::slice::from_ref(&spec)).await;
        let first_port = supervisor.bound_port("fwd-cumulative").unwrap();
        let (tag, echoed) = roundtrip(first_port, b"first download").await;
        assert_eq!(tag, b'E');
        assert_eq!(echoed, b"first download");
        let first_in = b"first download".len() as u64;
        let first_out = first_in + 1;
        wait_for_traffic_exact(&supervisor, "fwd-cumulative", first_in, first_out).await;

        // 停用（规则从期望态消失）：心跳不再上报这条规则，旧累计不能冒充当前值。
        supervisor.apply(&[]).await;
        let disabled = supervisor.status_handle().snapshot();
        assert!(
            disabled.iter().all(|status| status.id != "fwd-cumulative"),
            "停用后 snapshot 不能再报告该规则: {disabled:?}"
        );
        assert!(disabled.is_empty(), "期望态为空时不能有状态");

        // 重新启用同 id：从停用前的值继续，而不是从 0 重新开始。
        supervisor.apply(std::slice::from_ref(&spec)).await;
        let second_port = supervisor.bound_port("fwd-cumulative").unwrap();
        let resumed = supervisor.status_handle().snapshot();
        assert!(resumed[0].listening);
        assert_eq!(
            (resumed[0].traffic_in, resumed[0].traffic_out),
            (Some(first_in), Some(first_out)),
            "重新启用必须接着停用前的累计"
        );

        let (tag, echoed) = roundtrip(second_port, b"more").await;
        assert_eq!(tag, b'E');
        assert_eq!(echoed, b"more");
        let second_in = first_in + b"more".len() as u64;
        let second_out = first_out + b"more".len() as u64 + 1;
        let after =
            wait_for_traffic_exact(&supervisor, "fwd-cumulative", second_in, second_out).await;
        assert_eq!(
            (after.traffic_in, after.traffic_out),
            (Some(second_in), Some(second_out)),
            "重新启用后的新流量必须在旧累计上继续增加"
        );
    }

    /// 参数变化（换目标、换监听端口）会重建监听，但同 id 的累计必须继续。
    #[tokio::test]
    async fn traffic_accumulates_across_spec_rebuild() {
        let echo_a = spawn_tagged_echo(b'A').await;
        let echo_b = spawn_tagged_echo(b'B').await;
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");

        // 先 listen_port=0 跑通并留下累计。
        supervisor.apply(&[rule("fwd-rebuild", 0, echo_a)]).await;
        let first_port = supervisor.bound_port("fwd-rebuild").unwrap();
        let (tag, echoed) = roundtrip(first_port, b"first").await;
        assert_eq!(tag, b'A');
        assert_eq!(echoed, b"first");
        let first_in = b"first".len() as u64;
        let first_out = first_in + 1;
        wait_for_traffic_exact(&supervisor, "fwd-rebuild", first_in, first_out).await;

        // 换目标（监听端口不变，仍由内核分配）：重建 accept 任务，累计接着走。
        supervisor.apply(&[rule("fwd-rebuild", 0, echo_b)]).await;
        let second_port = supervisor.bound_port("fwd-rebuild").unwrap();
        let after_target = supervisor.status_handle().snapshot();
        assert!(after_target[0].listening);
        assert_eq!(
            (after_target[0].traffic_in, after_target[0].traffic_out),
            (Some(first_in), Some(first_out)),
            "换目标重建后累计不能归零"
        );
        let (tag, echoed) = roundtrip(second_port, b"second").await;
        assert_eq!(tag, b'B', "换目标后必须走新目标");
        assert_eq!(echoed, b"second");
        let second_in = first_in + b"second".len() as u64;
        let second_out = first_out + b"second".len() as u64 + 1;
        wait_for_traffic_exact(&supervisor, "fwd-rebuild", second_in, second_out).await;

        // 换监听端口：同样必须保留累计。
        let new_port = next_test_port();
        supervisor
            .apply(&[rule("fwd-rebuild", new_port, echo_b)])
            .await;
        assert_eq!(supervisor.bound_port("fwd-rebuild"), Some(new_port));
        let after_port = supervisor.status_handle().snapshot();
        assert!(after_port[0].listening);
        assert_eq!(
            (after_port[0].traffic_in, after_port[0].traffic_out),
            (Some(second_in), Some(second_out)),
            "换端口重建后累计不能归零"
        );
        let (tag, echoed) = roundtrip(new_port, b"third").await;
        assert_eq!(tag, b'B');
        assert_eq!(echoed, b"third");
        wait_for_traffic_exact(
            &supervisor,
            "fwd-rebuild",
            second_in + b"third".len() as u64,
            second_out + b"third".len() as u64 + 1,
        )
        .await;
    }

    /// 已经跑过流量的规则重建时绑定失败：累计不能清；失败期间 current 持平，
    /// 主控不会重复计费；端口释放后恢复并继续在旧值上累计。
    #[tokio::test]
    async fn traffic_preserved_when_rebind_fails_and_resumes() {
        let target = spawn_tagged_echo(b'E').await;
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");
        supervisor.apply(&[rule("fwd-bind-fail", 0, target)]).await;
        let first_port = supervisor.bound_port("fwd-bind-fail").unwrap();
        let (tag, echoed) = roundtrip(first_port, b"before").await;
        assert_eq!(tag, b'E');
        assert_eq!(echoed, b"before");
        let before_in = b"before".len() as u64;
        let before_out = before_in + 1;
        wait_for_traffic_exact(&supervisor, "fwd-bind-fail", before_in, before_out).await;

        // 把监听端口改到一个被占住的端口：重建时绑定失败，旧累计必须保留。
        let busy_port = next_test_port();
        let occupied = std::net::TcpListener::bind(("127.0.0.1", busy_port)).unwrap();
        let failed_spec = rule("fwd-bind-fail", busy_port, target);
        supervisor.apply(std::slice::from_ref(&failed_spec)).await;
        let status = supervisor.status_handle().snapshot();
        assert_eq!(status.len(), 1);
        assert!(!status[0].listening, "端口被占时规则必须如实报失败");
        assert!(!status[0].error.is_empty());
        assert!(
            !supervisor.running.contains_key("fwd-bind-fail"),
            "绑定失败时不应留下运行态"
        );
        assert_eq!(
            (status[0].traffic_in, status[0].traffic_out),
            (Some(before_in), Some(before_out)),
            "绑定失败不能清掉之前已运行规则的累计"
        );

        // 释放端口后重放期望态：恢复监听并从旧值继续累计。
        drop(occupied);
        assert!(
            wait_tcp_port_free(busy_port).await,
            "释放占用后端口必须可绑定"
        );
        supervisor.apply(std::slice::from_ref(&failed_spec)).await;
        let recovered = supervisor.status_handle().snapshot();
        assert!(
            recovered[0].listening,
            "端口释放后重放期望态应恢复: {recovered:?}"
        );
        assert_eq!(
            (recovered[0].traffic_in, recovered[0].traffic_out),
            (Some(before_in), Some(before_out)),
            "恢复监听后累计必须从失败前的值继续"
        );

        let (tag, echoed) = roundtrip(busy_port, b"after").await;
        assert_eq!(tag, b'E');
        assert_eq!(echoed, b"after");
        wait_for_traffic_exact(
            &supervisor,
            "fwd-bind-fail",
            before_in + b"after".len() as u64,
            before_out + b"after".len() as u64 + 1,
        )
        .await;
    }

    /// TCP → UDP-only 的整条重建里 UDP 绑定失败（旧 TCP 已拆）：累计同样不能清，
    /// 释放端口后 UDP-only 恢复并在旧值上继续累计。
    #[tokio::test]
    async fn traffic_preserved_when_udp_only_switch_bind_fails() {
        let target = spawn_dual_echo().await;
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");
        let port = next_test_port();
        supervisor
            .apply(&[rule("fwd-udp-switch", port, target)])
            .await;
        let port = supervisor.bound_port("fwd-udp-switch").unwrap();
        let (tag, echoed) = roundtrip(port, b"tcp before").await;
        assert_eq!(tag, b'D');
        assert_eq!(echoed, b"tcp before");
        let before_in = b"tcp before".len() as u64;
        let before_out = before_in + 1;
        wait_for_traffic_exact(&supervisor, "fwd-udp-switch", before_in, before_out).await;

        // 切到 UDP-only 前先占住 UDP 端口：旧 TCP 监听被拆掉后 UDP 绑定失败。
        let occupied = tokio::net::UdpSocket::bind(("127.0.0.1", port))
            .await
            .expect("固定段位的 UDP 端口应能被测试占住");
        let mut udp_only = rule("fwd-udp-switch", port, target);
        udp_only.protocol = pierwave_proto::ForwardProtocol::Udp;
        supervisor.apply(std::slice::from_ref(&udp_only)).await;
        let status = supervisor.status_handle().snapshot();
        assert!(
            !status[0].listening,
            "UDP-only 绑定失败必须 listening=false"
        );
        assert!(
            status[0].error.contains("UDP"),
            "失败原因必须说明是 UDP：{:?}",
            status[0].error
        );
        assert_eq!(
            (status[0].traffic_in, status[0].traffic_out),
            (Some(before_in), Some(before_out)),
            "UDP-only 切换绑定失败也不能清掉之前 TCP 的累计"
        );
        assert!(
            wait_tcp_port_free(port).await,
            "切到 UDP-only 失败后旧 TCP 监听也必须释放"
        );

        // 释放占用后重放期望态：UDP-only 起来并从旧值继续累计。
        drop(occupied);
        assert!(
            wait_udp_port_free(port).await,
            "释放占用后 UDP 端口必须可绑定"
        );
        supervisor.apply(std::slice::from_ref(&udp_only)).await;
        let recovered = supervisor.status_handle().snapshot();
        assert!(
            recovered[0].listening,
            "UDP-only 应在端口释放后恢复: {recovered:?}"
        );
        assert_eq!(
            (recovered[0].traffic_in, recovered[0].traffic_out),
            (Some(before_in), Some(before_out)),
            "UDP-only 恢复后累计必须接着之前的 TCP 流量"
        );

        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_payload = b"udp after";
        client
            .send_to(udp_payload, ("127.0.0.1", port))
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let (size, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .expect("UDP 回显超时")
            .expect("UDP 回显失败");
        assert_eq!(&buf[..size], udp_payload);
        wait_for_traffic_exact(
            &supervisor,
            "fwd-udp-switch",
            before_in + udp_payload.len() as u64,
            before_out + udp_payload.len() as u64,
        )
        .await;
    }

    /// TCP → 仅 UDP 的协议切换：旧 TCP 端口必须释放，新端口只开 UDP。
    #[tokio::test]
    async fn switching_to_udp_only_releases_the_tcp_listener() {
        let target = spawn_dual_echo().await;
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");
        let port = next_test_port();
        supervisor.apply(&[rule("fwd", port, target)]).await;
        let old_port = supervisor.bound_port("fwd").unwrap();
        assert_eq!(old_port, port, "显式端口必须原样绑定");
        assert!(TcpStream::connect(("127.0.0.1", old_port)).await.is_ok());

        let mut udp_only = rule("fwd", port, target);
        udp_only.protocol = pierwave_proto::ForwardProtocol::Udp;
        supervisor.apply(&[udp_only]).await;

        let new_port = supervisor.bound_port("fwd").unwrap();
        // 切换后旧 TCP 监听必须释放。关闭与内核收尾之间可能有窗口，
        // 先等端口真正可绑定（等待不会让「仍被监听」的情况变绿）。
        assert!(
            wait_tcp_port_free(old_port).await,
            "切到仅 UDP 后旧 TCP 监听必须释放"
        );
        assert!(
            TcpStream::connect(("127.0.0.1", old_port)).await.is_err(),
            "切到仅 UDP 后旧 TCP 端口不能再接受连接"
        );
        assert!(
            wait_tcp_port_free(new_port).await,
            "仅 UDP 模式不能占用 TCP 端口"
        );
        assert!(supervisor.status_handle().snapshot()[0].listening);
    }

    /// 等一条规则的所有连接任务收尾。
    ///
    /// 连接任务结束前，已 accept 的 socket 还占着监听端口；macOS 在
    /// 「关闭监听后立刻绑同一端口」时可能瞬时 EADDRINUSE。换同端口之前先等
    /// 连接归零，再让调度器跑一轮把 socket 真正 drop。
    async fn wait_for_no_connections(supervisor: &ForwardSupervisor, id: &str) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if supervisor.active_connections(id) == Some(vec![0]) {
                break;
            }
            assert!(Instant::now() < deadline, "等待 {id} 的连接收尾超时");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    /// 等一条规则的连接登记表达到期望数量。
    async fn wait_for_tracked_connections(
        supervisor: &ForwardSupervisor,
        id: &str,
        expected: usize,
    ) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if supervisor.tracked_connection_count(id) == Some(expected) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "等待 {id} 的连接登记表达到 {expected} 超时，当前 {:?}",
                supervisor.tracked_connection_count(id)
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// 断言客户端连接已被关闭：干净 EOF 或 RST 都算关闭，收到数据则失败。
    async fn assert_client_closed(client: &mut TcpStream) {
        let mut buf = [0u8; 16];
        let read = timeout(Duration::from_secs(3), client.read(&mut buf))
            .await
            .expect("客户端连接应被关闭，不能永久挂起");
        match read {
            Ok(0) => {}
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
            Ok(n) => panic!("连接关闭后不应再收到数据，实际收到 {n} 字节"),
            Err(error) => panic!("客户端应读到 EOF / 连接重置，实际错误: {error}"),
        }
    }

    /// 取一个**不在内核 ephemeral 段**、且同号 TCP + UDP 都空闲的端口。
    ///
    /// 为什么不能只 `bind(:0)` 再读回：内核随时会把刚释放的 ephemeral 端口
    /// 分给并行的其它用例。`--test-threads=32` 下实测：
    ///
    /// * 删除规则后 `connect` 反而连上了（端口被另一个用例的 echo/转发占了）；
    /// * 释放占用后重放期望态，`busy` 仍绑不上（端口被并行用例抢走）；
    /// * 同端口换目标时旧监听一关，新绑定 EADDRINUSE。
    ///
    /// 固定段位 + 递增 + 同时探测 TCP/UDP 从根上避开这些共享假设：
    ///
    /// * 20000..32000 低于 Linux(32768+) 与 macOS(49152+) 的 ephemeral 段；
    /// * 基址按进程号打散（每组 40 个号），`make check` 并行跑多个测试二进制
    ///   时不会两个进程抢同一段；
    /// * UDP 与 TCP 是两套端口空间：有的用例要求同号（both / UDP 切换），
    ///   只探 TCP 会漏掉已被占住的 UDP。
    ///
    /// 探测后会释放端口；同进程没有别的用例会再用这个号，所以「探测→绑定」
    /// 之间不存在竞争。
    fn next_test_port() -> u16 {
        use std::sync::atomic::{AtomicU16, Ordering};
        static NEXT: AtomicU16 = AtomicU16::new(0);
        let base = 20_000u16 + (std::process::id() % 256) as u16 * 40;
        loop {
            let candidate = base + NEXT.fetch_add(1, Ordering::Relaxed);
            assert!(
                candidate < 32_000,
                "测试端口段耗尽（每个进程预留 20 个号），请检查 next_test_port 的调用数"
            );
            if test_port_pair_free(candidate) {
                return candidate;
            }
        }
    }

    /// 同号 TCP + UDP 都能绑定成功才算空闲；两个 socket 同时持有再一起释放。
    fn test_port_pair_free(port: u16) -> bool {
        let tcp = std::net::TcpListener::bind(("127.0.0.1", port));
        let udp = std::net::UdpSocket::bind(("127.0.0.1", port));
        tcp.is_ok() && udp.is_ok()
    }

    /// 等 UDP 端口可绑定（最多 2 秒）。关闭监听与内核释放之间有窗口。
    async fn wait_tcp_port_free(port: u16) -> bool {
        for _ in 0..100 {
            if let Ok(socket) = tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
                drop(socket);
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        false
    }

    /// 等端口真正可绑：关闭监听与内核释放之间有窗口，并行测试也可能短暂占用。
    /// 直接 bind 一次就断言会偶发失败；这里最多等 2 秒再判定。
    async fn wait_udp_port_free(port: u16) -> bool {
        for _ in 0..100 {
            if let Ok(socket) = tokio::net::UdpSocket::bind(("127.0.0.1", port)).await {
                drop(socket);
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        false
    }

    /// 运行期间 UDP 端口被占住，删除规则后必须释放。
    #[tokio::test]
    async fn removing_udp_rule_releases_udp_port() {
        let target = spawn_dual_echo().await;
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");
        let spec_port = next_test_port();
        supervisor
            .apply(&[udp_rule("fwd-udp", spec_port, target)])
            .await;
        let port = supervisor.bound_port("fwd-udp").unwrap();
        assert_eq!(port, spec_port, "显式端口必须原样绑定");

        assert!(
            tokio::net::UdpSocket::bind(("127.0.0.1", port))
                .await
                .is_err(),
            "运行期间 UDP 端口必须被规则占住"
        );

        supervisor.apply(&[]).await;
        assert!(
            wait_udp_port_free(port).await,
            "删除规则后 UDP 端口必须释放，否则同端口改配置会撞自己"
        );
    }

    /// 只把 udp 关掉（端口/目标不变）：TCP 监听必须完全不动，UDP 端口释放。
    #[tokio::test]
    async fn turning_udp_off_releases_only_the_udp_port() {
        let target = spawn_dual_echo().await;
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");
        let spec_port = next_test_port();
        supervisor
            .apply(&[udp_rule("fwd", spec_port, target)])
            .await;
        let port = supervisor.bound_port("fwd").unwrap();
        assert_eq!(port, spec_port, "显式端口必须原样绑定");
        let tcp_task = supervisor
            .running
            .get("fwd")
            .unwrap()
            .task
            .as_ref()
            .expect("TCP 任务")
            .id();
        let started_at = supervisor.running.get("fwd").unwrap().started_at;

        // listen_port 保持同一个值（期望态与运行时一致），只有 udp 位变化。
        supervisor.apply(&[rule("fwd", spec_port, target)]).await;

        let running = supervisor.running.get("fwd").unwrap();
        assert_eq!(
            running.task.as_ref().expect("TCP 任务").id(),
            tcp_task,
            "关 UDP 不能重建 TCP accept 任务"
        );
        assert_eq!(running.started_at, started_at, "TCP 监听不能被重启");
        assert!(running.udp.is_none());
        assert!(
            supervisor.status_handle().snapshot()[0].listening,
            "关掉 UDP 后 TCP 监听必须仍在"
        );
        assert!(
            wait_udp_port_free(port).await,
            "udp 位变化必须触发重建并释放 UDP 端口"
        );

        // TCP 那一半完全没退化。
        let (tag, echoed) = roundtrip(port, b"tcp-only").await;
        assert_eq!(tag, b'D');
        assert_eq!(echoed, b"tcp-only");
    }

    /// 只把 udp 打开（同端口已在 TCP 监听）：必须只补 UDP 监听，不重建 TCP。
    #[tokio::test]
    async fn turning_udp_on_adds_udp_without_interrupting_tcp() {
        let target = spawn_dual_echo().await;
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");
        let spec_port = next_test_port();
        supervisor.apply(&[rule("fwd", spec_port, target)]).await;
        let port = supervisor.bound_port("fwd").unwrap();
        assert_eq!(port, spec_port, "显式端口必须原样绑定");
        let tcp_task = supervisor
            .running
            .get("fwd")
            .unwrap()
            .task
            .as_ref()
            .expect("TCP 任务")
            .id();

        // 先建立一条连接并保持打开：切换过程中它不能断。
        let mut long_lived = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut tag = [0u8; 1];
        timeout(Duration::from_secs(2), long_lived.read_exact(&mut tag))
            .await
            .expect("读取 tag 超时")
            .expect("读取 tag 失败");
        assert_eq!(tag[0], b'D');

        supervisor
            .apply(&[udp_rule("fwd", spec_port, target)])
            .await;

        let running = supervisor.running.get("fwd").unwrap();
        assert_eq!(
            running.task.as_ref().expect("TCP 任务").id(),
            tcp_task,
            "补 UDP 不能重建 TCP accept 任务"
        );
        assert!(running.udp.is_some(), "UDP 监听必须补上");
        assert!(supervisor.status_handle().snapshot()[0].listening);

        // 已建立的 TCP 连接继续可用。
        long_lived.write_all(b"still here").await.unwrap();
        let mut echoed = [0u8; 10];
        timeout(Duration::from_secs(2), long_lived.read_exact(&mut echoed))
            .await
            .expect("旧连接读取超时")
            .expect("旧连接读取失败");
        assert_eq!(&echoed, b"still here", "切换期间旧 TCP 连接不能断");

        // 新连接与 UDP 都可用。
        let (tag, _) = roundtrip(port, b"new tcp").await;
        assert_eq!(tag, b'D');
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 64];
        client
            .send_to(b"udp on", ("127.0.0.1", port))
            .await
            .unwrap();
        let (size, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .expect("UDP 回显超时")
            .expect("UDP 回显失败");
        assert_eq!(&buf[..size], b"udp on");
    }

    /// 补 UDP 时端口被占用：TCP 必须继续服务，状态如实报 UDP 失败；
    /// 占用释放后下一轮 apply 自动补上 UDP。
    #[tokio::test]
    async fn udp_bind_failure_while_toggling_keeps_tcp_alive() {
        let target = spawn_dual_echo().await;
        // 同号 UDP 被占住、TCP 仍空闲：固定段位保证「释放后」不会被并行用例抢走。
        let port = next_test_port();
        let occupied = tokio::net::UdpSocket::bind(("127.0.0.1", port))
            .await
            .expect("固定段位的 UDP 端口应能被测试占住");
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");

        supervisor.apply(&[rule("fwd", port, target)]).await;
        let tcp_task = supervisor
            .running
            .get("fwd")
            .unwrap()
            .task
            .as_ref()
            .expect("TCP 任务")
            .id();
        let (tag, _) = roundtrip(port, b"tcp first").await;
        assert_eq!(tag, b'D');

        supervisor.apply(&[udp_rule("fwd", port, target)]).await;

        let running = supervisor.running.get("fwd").unwrap();
        assert_eq!(
            running.task.as_ref().expect("TCP 任务").id(),
            tcp_task,
            "UDP 绑定失败也不能拆掉 TCP 监听"
        );
        assert!(running.udp.is_none());
        let status = supervisor.status_handle().snapshot();
        assert!(
            !status[0].listening,
            "UDP 没绑上时不能报整体 listening=true"
        );
        assert!(
            status[0].error.contains("UDP"),
            "失败原因必须说明是 UDP：{:?}",
            status[0].error
        );

        // TCP 仍然可用。
        let (tag, echoed) = roundtrip(port, b"tcp survives").await;
        assert_eq!(tag, b'D');
        assert_eq!(echoed, b"tcp survives");

        // 释放占用后重放期望态：只补 UDP，TCP 任务仍不重建。
        drop(occupied);
        assert!(
            wait_udp_port_free(port).await,
            "释放占用后 UDP 端口必须可绑定"
        );
        supervisor.apply(&[udp_rule("fwd", port, target)]).await;
        let running = supervisor.running.get("fwd").unwrap();
        assert_eq!(running.task.as_ref().expect("TCP 任务").id(), tcp_task);
        assert!(
            running.udp.is_some(),
            "端口释放后必须自动补上 UDP（port={port}, pid={}, status={:?}）",
            std::process::id(),
            supervisor.status_handle().snapshot()
        );
        assert!(supervisor.status_handle().snapshot()[0].listening);

        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 64];
        client
            .send_to(b"udp later", ("127.0.0.1", port))
            .await
            .unwrap();
        let (size, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .expect("UDP 回显超时")
            .expect("UDP 回显失败");
        assert_eq!(&buf[..size], b"udp later");
    }

    /// UDP 端口被别人占着：这条规则必须 listening=false 且带原因，
    /// 已经绑上的 TCP 监听也要一起释放；其它规则不受影响。
    #[tokio::test]
    async fn occupied_udp_port_fails_only_its_own_rule() {
        // UDP 占住固定段位的号；TCP 那一半必须空出来，断言才不受并行用例影响。
        let busy_port = next_test_port();
        let occupied = tokio::net::UdpSocket::bind(("127.0.0.1", busy_port))
            .await
            .expect("固定段位的 UDP 端口应能被测试占住");
        let busy_port = i64::from(busy_port);
        let target = spawn_dual_echo().await;
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");

        let mut busy = udp_rule("busy-udp", 0, target);
        busy.listen_port = busy_port;
        let good = udp_rule("good-udp", 0, target);
        supervisor.apply(&[busy, good]).await;

        let status = supervisor.status_handle().snapshot();
        let busy = status.iter().find(|s| s.id == "busy-udp").unwrap();
        assert!(!busy.listening, "UDP 端口被占用时该条必须 listening=false");
        assert!(
            busy.error.contains("UDP"),
            "失败原因必须说明是 UDP 端口，实际：{}",
            busy.error
        );
        assert!(
            wait_tcp_port_free(busy_port as u16).await,
            "UDP 绑定失败时已绑上的 TCP 监听必须释放"
        );
        let good = status.iter().find(|s| s.id == "good-udp").unwrap();
        assert!(good.listening, "单条失败不能影响其它规则");

        drop(occupied);
    }

    /// 逐目标 RTT：成功探测必须带毫秒数，失败必须是 `ok=false` + `latency=None`。
    #[tokio::test]
    async fn status_snapshot_reports_probe_latency_for_every_target() {
        let live = spawn_tagged_echo(b'L').await;
        let refused = {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            listener.local_addr().unwrap()
            // listener drop 后端口无人监听，握手必然失败。
        };
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");

        let spec = grouped_rule(
            "fwd-latency",
            0,
            vec![live, refused],
            ForwardStrategy::RoundRobin,
        );
        supervisor.apply(&[spec]).await;

        let health = wait_for_all_targets_probed(&supervisor, "fwd-latency").await;
        assert!(health[0].is_some() && health[1].is_some());

        let status = supervisor
            .status_handle()
            .snapshot()
            .into_iter()
            .find(|status| status.id == "fwd-latency")
            .expect("规则必须有状态");
        assert_eq!(status.targets.len(), 2, "每个候选目标都要上报一条探测结果");

        let ok = &status.targets[0];
        assert_eq!(ok.server_id, format!("srv-{}", live.port()));
        assert!(ok.ok);
        let latency = ok.latency_ms.expect("成功探测必须记录毫秒数");
        assert!(
            (1..=5_000).contains(&latency),
            "本机回环 RTT 必须落在合理范围，实际 {latency}ms"
        );

        let failed = &status.targets[1];
        assert_eq!(failed.server_id, format!("srv-{}", refused.port()));
        assert!(!failed.ok, "连不上的目标必须 ok=false");
        assert_eq!(failed.latency_ms, None, "失败不能写成 0ms");
    }

    /// 探测窗口计数：累计次数随每轮探测增长，失败数只数失败的目标；
    /// 不跑探测的规则（带 UDP / UDP-only）必须上报 None 而不是 0。
    #[tokio::test]
    async fn status_snapshot_reports_probe_window_counters() {
        let live = spawn_tagged_echo(b'P').await;
        let refused = {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            listener.local_addr().unwrap()
        };
        let mut supervisor = ForwardSupervisor::new("127.0.0.1");
        let spec = grouped_rule(
            "fwd-probes",
            0,
            vec![live, refused],
            ForwardStrategy::RoundRobin,
        );
        supervisor.apply(&[spec]).await;
        wait_for_all_targets_probed(&supervisor, "fwd-probes").await;

        let status = supervisor
            .status_handle()
            .snapshot()
            .into_iter()
            .find(|status| status.id == "fwd-probes")
            .expect("规则必须有状态");
        let attempts = status.probe_attempts.expect("跑探测的规则必须上报累计次数");
        let failures = status.probe_failures.expect("跑探测的规则必须上报失败次数");
        assert!(attempts >= 2, "两个目标至少各探一次，实际 {attempts}");
        assert!(failures >= 1, "连不上的目标必须计入失败，实际 {failures}");
        assert!(failures <= attempts);

        // 带 UDP 的规则不做 TCP 目标探测：不能把「没探测」写成 0 次。
        let mut udp = udp_rule("fwd-udp-probes", 0, live);
        udp.listen_host = Some("127.0.0.1".into());
        supervisor.apply(&[udp]).await;
        let udp_status = supervisor
            .status_handle()
            .snapshot()
            .into_iter()
            .find(|status| status.id == "fwd-udp-probes")
            .expect("UDP 规则必须有状态");
        assert_eq!(udp_status.probe_attempts, None);
        assert_eq!(udp_status.probe_failures, None);
    }

    // ---- 心跳的 active 标记（协议 30） ----

    fn health_targets(server_ids: &[&str]) -> Vec<ForwardTarget> {
        server_ids
            .iter()
            .map(|server_id| ForwardTarget {
                host: "127.0.0.1".into(),
                port: 9,
                server_id: (*server_id).to_string(),
                resolved_ip: None,
                weight: 1,
            })
            .collect()
    }

    /// 直接构造一个只跑探测状态的心跳句柄（不建真实监听）。
    fn probe_status_handle(
        id: &str,
        server_ids: &[&str],
        strategy: ForwardStrategy,
    ) -> ForwardStatusHandle {
        let handle = ForwardStatusHandle::default();
        handle.store(vec![ForwardStatus {
            id: id.to_string(),
            listening: true,
            ..ForwardStatus::default()
        }]);
        handle.init_target_health(id, &health_targets(server_ids), strategy);
        handle
    }

    fn probes_of(handle: &ForwardStatusHandle, id: &str) -> Vec<TargetProbe> {
        handle
            .snapshot()
            .into_iter()
            .find(|status| status.id == id)
            .expect("规则必须有状态")
            .targets
    }

    /// failover：只有第一个健康目标带 `active=true`，其余已探测目标显式 false。
    #[test]
    fn failover_heartbeat_marks_the_first_healthy_target_active() {
        let handle = probe_status_handle("f1", &["a", "b"], ForwardStrategy::Failover);
        handle.set_target_health("f1", 0, TargetHealth::down());
        handle.set_target_health("f1", 1, TargetHealth::up());

        let probes = probes_of(&handle, "f1");
        assert_eq!(probes.len(), 2);
        assert_eq!(probes[0].active, Some(false));
        assert_eq!(probes[1].active, Some(true), "主目标不可达时备选是当前选中");

        // 主目标恢复后必须切回 true，旧选中变 false。
        handle.set_target_health("f1", 0, TargetHealth::up());
        let probes = probes_of(&handle, "f1");
        assert_eq!(probes[0].active, Some(true));
        assert_eq!(probes[1].active, Some(false));
    }

    /// lowest_latency：延迟最低的健康目标带 `active=true`；失败目标不参与。
    #[test]
    fn lowest_latency_heartbeat_marks_the_fastest_healthy_target_active() {
        let handle = probe_status_handle("f2", &["a", "b", "c"], ForwardStrategy::LowestLatency);
        handle.set_target_health("f2", 0, TargetHealth::with_latency(50));
        handle.set_target_health("f2", 1, TargetHealth::down());
        handle.set_target_health("f2", 2, TargetHealth::with_latency(5));

        let probes = probes_of(&handle, "f2");
        assert_eq!(
            probes.iter().map(|probe| probe.active).collect::<Vec<_>>(),
            vec![Some(false), Some(false), Some(true)]
        );
    }

    /// 轮询等没有单一选中项的策略：所有目标的 active 都是 None（不输出 true，
    /// 也不能把「没有答案」写成 false）。
    #[test]
    fn strategies_without_a_single_selection_leave_active_unknown() {
        for strategy in [
            ForwardStrategy::RoundRobin,
            ForwardStrategy::IpHashed,
            ForwardStrategy::Weighted,
            ForwardStrategy::LeastConn,
        ] {
            let handle = probe_status_handle("f3", &["a", "b"], strategy);
            handle.set_target_health("f3", 0, TargetHealth::up());
            handle.set_target_health("f3", 1, TargetHealth::up());
            let probes = probes_of(&handle, "f3");
            assert!(
                probes.iter().all(|probe| probe.active.is_none()),
                "{strategy:?} 不应报告当前选中：{probes:?}"
            );
        }
    }

    /// 全部不健康时没有当前选中：不能出现 `active=true`。
    #[test]
    fn all_targets_unhealthy_means_no_active_target() {
        let handle = probe_status_handle("f4", &["a", "b"], ForwardStrategy::Failover);
        handle.set_target_health("f4", 0, TargetHealth::down());
        handle.set_target_health("f4", 1, TargetHealth::down());
        let probes = probes_of(&handle, "f4");
        assert_eq!(probes.len(), 2);
        assert!(probes.iter().all(|probe| probe.active.is_none()));

        // lowest_latency 同样没有答案。
        let handle = probe_status_handle("f5", &["a", "b"], ForwardStrategy::LowestLatency);
        handle.set_target_health("f5", 0, TargetHealth::down());
        handle.set_target_health("f5", 1, TargetHealth::down());
        assert!(probes_of(&handle, "f5")
            .iter()
            .all(|probe| probe.active.is_none()));
    }

    /// 未探测目标被过滤时不能打乱原始下标：过滤器只影响输出条目，不影响
    /// `active` 对应的是哪个槽位。这里 0 不健康、1 未探测（按健康处理）、
    /// 2 健康，完整列表的选中是 1；1 被过滤后不能把 true 错标到 2 上。
    #[test]
    fn unprobed_targets_do_not_shift_active_indices() {
        let handle = probe_status_handle("f6", &["a", "b", "c"], ForwardStrategy::Failover);
        handle.set_target_health("f6", 0, TargetHealth::down());
        handle.set_target_health("f6", 2, TargetHealth::up());

        let probes = probes_of(&handle, "f6");
        assert_eq!(probes.len(), 2, "未探测目标不应出现在心跳里");
        assert_eq!(probes[0].server_id, "a");
        assert_eq!(probes[1].server_id, "c");
        assert_eq!(probes[0].active, Some(false));
        assert_eq!(
            probes[1].active,
            Some(false),
            "当前选中是未探测的 b，不能错标到 c"
        );
        assert!(!probes.iter().any(|probe| probe.active == Some(true)));
    }

    /// 每条规则可以自带监听地址；空白值回落全局 forward_bind。
    #[test]
    fn per_rule_listen_host_overrides_global_bind() {
        let supervisor = ForwardSupervisor::new("0.0.0.0");
        let mut spec = rule("fwd", 0, "127.0.0.1:9".parse().unwrap());
        assert_eq!(supervisor.bind_host_for(&spec), "0.0.0.0");

        spec.listen_host = Some("127.0.0.1".into());
        assert_eq!(supervisor.bind_host_for(&spec), "127.0.0.1");

        spec.listen_host = Some("  ".into());
        assert_eq!(supervisor.bind_host_for(&spec), "0.0.0.0");

        assert_eq!(
            ForwardSupervisor::host_port("2001:db8::2", 8443),
            "[2001:db8::2]:8443",
            "IPv6 日志地址必须加方括号"
        );
    }

    /// 带 listen_host 的规则实际绑定到该地址（而不是 0.0.0.0）。
    #[tokio::test]
    async fn rule_with_listen_host_binds_specific_address() {
        let mut supervisor = ForwardSupervisor::new("0.0.0.0");
        let mut spec = rule("fwd-listen-host", 0, "127.0.0.1:9".parse().unwrap());
        spec.listen_host = Some("127.0.0.1".into());
        supervisor.apply(std::slice::from_ref(&spec)).await;

        let status = supervisor.status_handle().snapshot();
        assert_eq!(status.len(), 1);
        assert!(
            status[0].listening,
            "必须能在 127.0.0.1 上绑定：{:?}",
            status[0].error
        );
        supervisor.apply(&[]).await;
    }

    /// 连上目标后、转发首字节前，只写一次 PROXY v2 头；客户端载荷紧跟其后。
    #[tokio::test]
    async fn proxy_protocol_header_is_written_once_before_payload() {
        // 目标端：先读固定长度的 v2 头，再读客户端载荷；中间不再出现第二个头。
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let target_task = tokio::spawn(async move {
            let (mut upstream, _) = target.accept().await.unwrap();
            let mut header = vec![0u8; 28];
            upstream.read_exact(&mut header).await.unwrap();
            let mut payload = [0u8; 5];
            upstream.read_exact(&mut payload).await.unwrap();
            (header, payload)
        });

        // 模拟入口侧连接：gateway 的 accept 端交给 proxy，测试持有另一端写载荷。
        let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gateway_addr = gateway.local_addr().unwrap();
        let mut client_end = TcpStream::connect(gateway_addr).await.unwrap();
        let (accepted, _) = gateway.accept().await.unwrap();
        let traffic = TrafficCounters::default();
        let traffic_for_proxy = traffic.clone();
        let proxy_task = tokio::spawn(async move {
            proxy(
                accepted,
                "127.0.0.1",
                i64::from(target_addr.port()),
                true,
                &traffic_for_proxy,
            )
            .await
        });

        client_end.write_all(b"hello").await.unwrap();
        let (header, payload) = tokio::time::timeout(Duration::from_secs(3), target_task)
            .await
            .expect("目标端必须收到头与载荷")
            .unwrap();
        assert_eq!(&header[..12], b"\r\n\r\n\0\r\nQUIT\n", "必须是 v2 签名");
        assert_eq!(header[12], 0x21, "version 2 + PROXY");
        assert_eq!(header[13], 0x11, "IPv4 + TCP");
        assert_eq!(&payload, b"hello", "载荷必须紧跟唯一一个头");
        // src = 客户端 peer；dst = 客户端连接的 local_addr（入口监听地址），
        // 不是后端 target_addr。
        assert_eq!(&header[16..20], &[127, 0, 0, 1], "src = 客户端 peer");
        assert_eq!(&header[20..24], &[127, 0, 0, 1], "dst = 入口监听地址");
        assert_eq!(
            u16::from_be_bytes([header[26], header[27]]),
            gateway_addr.port(),
            "dst port 必须是入口端口"
        );
        assert_ne!(
            u16::from_be_bytes([header[26], header[27]]),
            target_addr.port(),
            "dst 不能是后端端口"
        );

        drop(client_end);
        let _ = tokio::time::timeout(Duration::from_secs(3), proxy_task)
            .await
            .expect("proxy 应在客户端关闭后结束");
        assert_eq!(
            traffic.inbound.load(Ordering::Relaxed),
            (header.len() + payload.len()) as u64,
            "inbound 必须计入 PROXY v2 头 + 成功写出的载荷"
        );
        assert_eq!(
            traffic.outbound.load(Ordering::Relaxed),
            0,
            "目标没有回写时 outbound 应为 0"
        );
    }

    /// B5 golden（IPv4，真实 socket）：后端与入口端口不同，dst 必须等于
    /// 客户端连接的 local_addr（入口端口），而不是 upstream 的后端端口。
    #[tokio::test]
    async fn proxy_v2_ipv4_destination_is_entry_local_addr_not_backend() {
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            let (mut upstream, _) = backend.accept().await.unwrap();
            let mut header = vec![0u8; 28];
            upstream.read_exact(&mut header).await.unwrap();
            header
        });

        let entry = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let entry_addr = entry.local_addr().unwrap();
        assert_ne!(
            entry_addr.port(),
            backend_addr.port(),
            "用例要求入口与后端是两个不同的真实端口"
        );
        let mut client = TcpStream::connect(entry_addr).await.unwrap();
        let (accepted, peer) = entry.accept().await.unwrap();
        let proxy_task = tokio::spawn(async move {
            let traffic = TrafficCounters::default();
            proxy(
                accepted,
                "127.0.0.1",
                i64::from(backend_addr.port()),
                true,
                &traffic,
            )
            .await
        });

        client.write_all(b"x").await.unwrap();
        let header = tokio::time::timeout(Duration::from_secs(3), backend_task)
            .await
            .expect("后端必须收到 PROXY 头")
            .unwrap();

        assert_eq!(header[13], 0x11, "IPv4 + TCP");
        assert_eq!(&header[16..20], &[127, 0, 0, 1], "src = 客户端 peer");
        assert_eq!(
            &header[20..24],
            &[127, 0, 0, 1],
            "dst = 入口监听地址（不是后端）"
        );
        assert_eq!(
            u16::from_be_bytes([header[24], header[25]]),
            peer.port(),
            "src port = 客户端端口"
        );
        assert_eq!(
            u16::from_be_bytes([header[26], header[27]]),
            entry_addr.port(),
            "dst port 必须是入口端口"
        );
        assert_ne!(
            u16::from_be_bytes([header[26], header[27]]),
            backend_addr.port(),
            "dst 不能是后端端口"
        );

        drop(client);
        let _ = tokio::time::timeout(Duration::from_secs(3), proxy_task).await;
    }

    /// B5 golden（IPv6，真实 socket）：dst 同样是入口 `local_addr()`，
    /// 不是后端的 peer 地址；family 必须是 TCP6。
    #[tokio::test]
    async fn proxy_v2_ipv6_destination_is_entry_local_addr_not_backend() {
        let backend = TcpListener::bind("[::1]:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            let (mut upstream, _) = backend.accept().await.unwrap();
            let mut header = vec![0u8; 52];
            upstream.read_exact(&mut header).await.unwrap();
            header
        });

        let entry = TcpListener::bind("[::1]:0").await.unwrap();
        let entry_addr = entry.local_addr().unwrap();
        assert_ne!(
            entry_addr.port(),
            backend_addr.port(),
            "用例要求入口与后端是两个不同的真实端口"
        );
        let mut client = TcpStream::connect(entry_addr).await.unwrap();
        let (accepted, peer) = entry.accept().await.unwrap();
        let proxy_task = tokio::spawn(async move {
            let traffic = TrafficCounters::default();
            proxy(
                accepted,
                "::1",
                i64::from(backend_addr.port()),
                true,
                &traffic,
            )
            .await
        });

        client.write_all(b"x").await.unwrap();
        let header = tokio::time::timeout(Duration::from_secs(3), backend_task)
            .await
            .expect("后端必须收到 PROXY 头")
            .unwrap();

        assert_eq!(header[13], 0x21, "IPv6 + TCP");
        let IpAddr::V6(peer_ip) = peer.ip() else {
            unreachable!("入口监听 ::1，客户端 peer 必须是 IPv6");
        };
        let IpAddr::V6(entry_ip) = entry_addr.ip() else {
            unreachable!("入口监听 ::1");
        };
        assert_eq!(&header[16..32], &peer_ip.octets(), "src = 客户端 peer");
        assert_eq!(&header[32..48], &entry_ip.octets(), "dst = 入口监听地址");
        assert_eq!(
            u16::from_be_bytes([header[48], header[49]]),
            peer.port(),
            "src port = 客户端端口"
        );
        assert_eq!(
            u16::from_be_bytes([header[50], header[51]]),
            entry_addr.port(),
            "dst port 必须是入口端口"
        );
        assert_ne!(
            u16::from_be_bytes([header[50], header[51]]),
            backend_addr.port(),
            "dst 不能是后端端口"
        );

        drop(client);
        let _ = tokio::time::timeout(Duration::from_secs(3), proxy_task).await;
    }

    /// 边界：入口连接的 `local_addr()` 取不到时必须返回 Err（fail-closed），
    /// 由调用方关闭连接；不能跳过头发送、把载荷裸转给要求 PROXY 头的落地端。
    #[test]
    fn proxy_v2_header_fails_closed_when_entry_local_addr_is_unavailable() {
        let source: SocketAddr = "192.0.2.1:12345".parse().unwrap();
        let error = io::Error::new(io::ErrorKind::NotConnected, "local_addr 不可用");
        let error = proxy_v2_header(source, Err(error)).expect_err("必须返回错误并关闭连接");
        assert!(error.to_string().contains("local_addr"), "{error}");
    }

    /// P2 回归：`local_addr()` 失败时连接必须直接关闭，目标端收到 0 字节。
    #[tokio::test]
    async fn local_addr_failure_closes_without_writing_to_target() {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let target_task = tokio::spawn(async move {
            let (mut upstream, _) = target.accept().await.unwrap();
            let mut buf = [0u8; 32];
            match tokio::time::timeout(Duration::from_millis(300), upstream.read(&mut buf)).await {
                Ok(Ok(read)) => read,
                _ => 0,
            }
        });

        let mut upstream = TcpStream::connect(target_addr).await.unwrap();
        let source: SocketAddr = "192.0.2.1:12345".parse().unwrap();
        let error = io::Error::new(io::ErrorKind::NotConnected, "local_addr 不可用");
        let result = write_proxy_header(source, Err(error), &mut upstream).await;
        assert!(
            result.is_err(),
            "local_addr 失败必须让连接失败，不能静默跳过"
        );
        drop(upstream);

        let received = tokio::time::timeout(Duration::from_secs(3), target_task)
            .await
            .expect("目标端应在连接关闭后返回")
            .unwrap();
        assert_eq!(received, 0, "fail-closed 时目标必须收到 0 字节");
    }

    /// 正常路径：dst 由传入的入口 local_addr 决定，与源地址相互独立。
    #[test]
    fn proxy_v2_header_uses_entry_local_addr_as_destination() {
        let source: SocketAddr = "192.0.2.1:12345".parse().unwrap();
        let entry: SocketAddr = "203.0.113.9:8443".parse().unwrap();
        let header = proxy_v2_header(source, Ok(entry)).expect("local_addr 可见时必须生成头");
        assert_eq!(&header[20..24], &[203, 0, 113, 9]);
        assert_eq!(
            u16::from_be_bytes([header[26], header[27]]),
            entry.port(),
            "dst port 必须取自入口 local_addr"
        );
    }

    /// 关闭开关时一个头字节也不发：目标收到的第一个字节就是客户端载荷。
    #[tokio::test]
    async fn proxy_protocol_off_sends_no_header() {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let target_task = tokio::spawn(async move {
            let (mut upstream, _) = target.accept().await.unwrap();
            let mut first = [0u8; 5];
            upstream.read_exact(&mut first).await.unwrap();
            first
        });

        let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gateway_addr = gateway.local_addr().unwrap();
        let mut client_end = TcpStream::connect(gateway_addr).await.unwrap();
        let (accepted, _) = gateway.accept().await.unwrap();
        let proxy_task = tokio::spawn(async move {
            let traffic = TrafficCounters::default();
            proxy(
                accepted,
                "127.0.0.1",
                i64::from(target_addr.port()),
                false,
                &traffic,
            )
            .await
        });

        client_end.write_all(b"hello").await.unwrap();
        let first = tokio::time::timeout(Duration::from_secs(3), target_task)
            .await
            .expect("目标端必须收到载荷")
            .unwrap();
        assert_eq!(&first, b"hello", "关闭时不能多发任何头字节");

        drop(client_end);
        let _ = tokio::time::timeout(Duration::from_secs(3), proxy_task).await;
    }

    /// 等某条规则的活跃连接数达到期望值（最多等 2 秒）。
    async fn wait_for_active_connections(
        supervisor: &ForwardSupervisor,
        id: &str,
        expected: usize,
    ) {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let active = supervisor
                .active_connections(id)
                .map(|slots| slots.iter().sum::<usize>())
                .unwrap_or(0);
            if active == expected {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "等待 {id} 活跃连接数达到 {expected} 超时（当前 {active}）"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// 建立一条能通过回显验证的转发连接；返回 (client, 读 tag 后回显成功)。
    async fn open_echo_connection(port: u16) -> TcpStream {
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut tag = [0u8; 1];
        timeout(Duration::from_secs(2), client.read_exact(&mut tag))
            .await
            .expect("读取 upstream tag 超时")
            .expect("读取 upstream tag 失败");
        assert_eq!(tag[0], b'L');
        client.write_all(b"ping").await.unwrap();
        let mut echoed = [0u8; 4];
        timeout(Duration::from_secs(2), client.read_exact(&mut echoed))
            .await
            .expect("读取回显超时")
            .expect("读取回显失败");
        assert_eq!(&echoed, b"ping");
        client
    }

    /// 第 4 轮 P1：native TCP 单规则并发上限——第 N+1 条连接被快速关闭，
    /// 前 N 条仍正常转发；关闭一条后名额释放，新连接可以建立。
    #[tokio::test]
    async fn tcp_forward_enforces_per_rule_connection_limit_and_releases_slots() {
        let target = spawn_tagged_echo(b'L').await;
        let limits = TcpForwardLimits {
            max_connections: 10,
            max_connections_per_rule: 2,
            idle_timeout: Duration::from_secs(30),
            max_lifetime: None,
        };
        let mut supervisor = ForwardSupervisor::new("127.0.0.1").with_tcp_limits(limits);
        supervisor.apply(&[rule("limit", 0, target)]).await;
        let port = supervisor.bound_port("limit").unwrap();

        let mut held = Vec::new();
        for _ in 0..2 {
            held.push(open_echo_connection(port).await);
        }
        wait_for_active_connections(&supervisor, "limit", 2).await;

        // 第 3 条：必须被 accept 处直接关闭（读写很快返回 EOF / 错误），不能转发。
        let mut rejected = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut buf = [0u8; 16];
        let read = timeout(Duration::from_secs(2), rejected.read(&mut buf))
            .await
            .expect("超限连接必须被快速关闭，不能挂住");
        assert!(
            matches!(read, Ok(0) | Err(_)),
            "第 N+1 条连接必须被拒绝，实际读到 {read:?}"
        );

        // 前 N 条仍能正常转发。
        held[0].write_all(b"still-alive").await.unwrap();
        let mut echoed = [0u8; 11];
        timeout(Duration::from_secs(2), held[0].read_exact(&mut echoed))
            .await
            .expect("已有连接不能被限额误伤")
            .unwrap();
        assert_eq!(&echoed, b"still-alive");

        // 关闭一条：名额释放后新连接可以建立。
        drop(held.remove(0));
        wait_for_active_connections(&supervisor, "limit", 1).await;
        let (tag, echoed) = roundtrip(port, b"released").await;
        assert_eq!(tag, b'L');
        assert_eq!(echoed, b"released");
    }

    /// 第 4 轮 P1：native TCP 全局限额跨规则生效——两条规则合计达到全局上限后，
    /// 另一条规则的新连接也被拒绝；任一连接关闭后全局名额归还。
    #[tokio::test]
    async fn tcp_forward_enforces_global_connection_limit_across_rules() {
        let target = spawn_tagged_echo(b'L').await;
        let limits = TcpForwardLimits {
            max_connections: 2,
            max_connections_per_rule: 2,
            idle_timeout: Duration::from_secs(30),
            max_lifetime: None,
        };
        let mut supervisor = ForwardSupervisor::new("127.0.0.1").with_tcp_limits(limits);
        supervisor
            .apply(&[rule("a", 0, target), rule("b", 0, target)])
            .await;
        let port_a = supervisor.bound_port("a").unwrap();
        let port_b = supervisor.bound_port("b").unwrap();

        let first = open_echo_connection(port_a).await;
        let _second = open_echo_connection(port_a).await;
        wait_for_active_connections(&supervisor, "a", 2).await;

        // 规则 b 自身没到单规则上限，但全局名额已用完。
        let mut rejected = TcpStream::connect(("127.0.0.1", port_b)).await.unwrap();
        let mut buf = [0u8; 8];
        let read = timeout(Duration::from_secs(2), rejected.read(&mut buf))
            .await
            .expect("全局超限连接必须被快速关闭");
        assert!(
            matches!(read, Ok(0) | Err(_)),
            "全局超限时规则 b 的新连接必须被拒绝，实际 {read:?}"
        );

        drop(first);
        wait_for_active_connections(&supervisor, "a", 1).await;
        let (tag, echoed) = roundtrip(port_b, b"global").await;
        assert_eq!(tag, b'L');
        assert_eq!(echoed, b"global");
    }

    /// 第 4 轮 P1：native TCP 空闲超时——连接在预算内没有转发任何字节时被关闭，
    /// 不再长期占用 fd / 连接名额。
    #[tokio::test]
    async fn tcp_forward_closes_idle_connections_after_idle_timeout() {
        let target = spawn_tagged_echo(b'L').await;
        let limits = TcpForwardLimits {
            max_connections: 10,
            max_connections_per_rule: 2,
            idle_timeout: Duration::from_millis(150),
            max_lifetime: None,
        };
        let mut supervisor = ForwardSupervisor::new("127.0.0.1").with_tcp_limits(limits);
        supervisor.apply(&[rule("idle", 0, target)]).await;
        let port = supervisor.bound_port("idle").unwrap();

        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        // 先读 target 的 tag（算一次活动），之后保持完全静默。
        let mut tag = [0u8; 1];
        timeout(Duration::from_secs(2), client.read_exact(&mut tag))
            .await
            .expect("读取 tag 超时")
            .unwrap();
        let started = Instant::now();
        let mut buf = [0u8; 4];
        let read = timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("空闲连接必须在超时后被关闭");
        assert!(
            matches!(read, Ok(0) | Err(_)),
            "空闲连接应被关闭，实际 {read:?}"
        );
        assert!(
            started.elapsed() >= Duration::from_millis(60),
            "不能刚建连就误杀：{:?}",
            started.elapsed()
        );
        wait_for_active_connections(&supervisor, "idle", 0).await;
    }
}
