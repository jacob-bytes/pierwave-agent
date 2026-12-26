//! Xray 流量采样：执行 `xray api statsquery`、解析 email 维度计数器、算增量。
//!
//! 基线（`last`）只在本进程内保存，跨重连保留：断线重连不能把「已上报的累计值」
//! 再报一遍，否则主控会重复计费。
//!
//! 新进程的**第一次成功采样只对齐基线、不上报任何 delta**：Xray 的累计计数
//! 自它启动以来一直存在，Agent 重启不会让它归零；首轮按增量上报会把整段历史
//! 重复计费，而主控那边的 `boot_id` 是新的，去重键挡不住。空快照同样算
//! 「基线已建立」，避免下一轮又退回首轮语义或把历史整份上报。
//!
//! 建立基线后，Xray 重启会让计数器归零，表现为 `now < last`，此时按整份新
//! 计数上报并 warn。
//!
//! 基线建立后才第一次出现的 email（新建用户，或建立基线时计数为 0 / 快照
//! 未列出的存量用户）从 0 起算：把当前累计值整段作为 delta 上报，不能吞掉
//! 第一段流量。此前没有任何报告覆盖这些字节，因此不会重复计费；没有观察到
//! 计数器倒退，不置 `reset`。已存在于基线的 email 仍按差分 / 归零语义处理。
//!
//! # 统计命令超时 / 端口不可达
//!
//! 每次采样前，如果命令里有 `--server=<host:port>`，先做一次短超时 TCP
//! 探测；端口不可达时立即返回错误并跳过本轮，不再等 `xray api statsquery`
//! 内部约 3s 的 dial 超时。实际命令还有可配置的执行超时
//! （`stats_query_timeout_ms`，默认 2s）；超时或探测失败都按采样失败处理：
//! 不推进基线、不丢已有 pending / 冻结快照，下一轮重试。
//!
//! # pending / ack（审计 A7，协议 35 起由主控确认）
//!
//! 采样得到的增量先暂存成一份**未确认报告**（带 `seq`；大报告会拆成多个
//! 分块，见下文）。协议 35 起，只有主控回 `TrafficAck { boot_id, seq }`
//! （事务提交成功后才会发）才 `ack` 提交基线；发送成功本身不再代表落库成功。
//! 发送失败/未确认时报告原样保留，下一次（重连后）重试同一个 `seq`：主控按
//! `(server_id, boot_id, seq)` 幂等去重，重复投递不会重复计费。
//!
//! 主控协议 < 35 时没有确认消息，保持旧行为：发送成功即 `ack`，否则会永远
//! 停在 pending。见 [`TrafficSampler::sent`]。
//!
//! 未确认期间**不再采样**：否则新快照会混进同一个 `seq`，而主控可能已经
//! 记录过这个 `seq`，多出来的字节会被去重键静默丢掉。代价是积压的报告要等
//! 确认/下一次发送成功后才继续推进基线，但流量计数是累计值，慢一轮不会少算。
//!
//! 但「不再采样」不能覆盖重启前的冻结：Agent 在 apply（可能重启 xray）或
//! 升级退出前，如果上一份报告还在等 ack，就要用 [`TrafficSampler::freeze`]
//! 把当前累计计数另存进冻结队列。pending 本身绝不覆盖；等它被 ack 后，冻结的
//! 快照再按顺序生成后续 `seq` 的报告。这样即使 xray 在确认前被重启、计数器
//! 归零，这段增量也不会丢。
//!
//! # 原子采样：generation 前后各读一次（第 17 轮审计）
//!
//! 读取 stats 前后各读一次 xray 进程 generation，只有两次都成功且相同才接受
//! 该快照。xray 恰在两次读取之间重启时，旧进程的计数配上新 generation 的
//! 组合会被丢弃（不修改基线 / pending），下一轮重试。配置了 generation 探针
//! 但任一次返回 `None` 时同样跳过本轮，绝不当成「同一 generation」继续，
//! 否则下一次读到新 generation 时会把新进程的整份计数再计一次。探针没装配
//! （平台不支持 systemd）时保持旧行为：用计数器回退判断重启。
//!
//! # 分块上报（第 17 轮审计）
//!
//! 主控 WS 单帧 / 单消息上限 1 MiB。单份报告按完整 `AgentMessage::Traffic`
//! JSON 序列化后超过 512 KiB（留一半余量）时，拆成多个独立 `TrafficReport`：
//! 每块分配新的 `seq`、沿用同一个 `boot_id`，没有新增协议字段，主控现有
//! `(server_id, boot_id, seq)` 幂等照常工作。每块的确认状态独立落盘，**所有
//! 分块都 Ack 后**才把该快照提交为基线；任一块未确认都保留 pending，崩溃 /
//! 重连后只补发未确认的块（同一 `seq`）。确认可以乱序、重复，重复确认幂等。
//! 分块绝不拆开单条 `TrafficDelta`：单条 delta 自身超过一帧预算时本轮报错、
//! 不改任何状态，绝不生成永远超过主控上限的帧。
//!
//! # 持久化（state_dir 0600 JSON）
//!
//! pending、冻结队列与**已确认基线**都保存在 `state_dir/traffic-state.json`：
//! 记录 `boot_id`、`seq`、分块 `deltas`（含逐块是否已确认）、`reset`、对应
//! 快照与基线。状态文件版本 2 引入分块；版本 1 的单块 pending 文件仍可读
//! （加载时按一个未确认分块处理）。文件绑定 token 指纹（以及注册 Ack 后的
//! `server_id`），换 token / 换服务器时丢弃，不把旧服务器的未确认增量报给新
//! 服务器。进程重启后用**同一个 `boot_id` / `seq`** 重发未确认报告，主控按
//! `(server_id, boot_id, seq)` 幂等去重；全部 ack 后 pending 从文件里清掉并
//! 推进基线，所以重启后不会重复计费。文件损坏、版本不认识或身份不匹配时按
//! 降级处理：丢弃状态、重新生成 `boot_id`，下一轮采样只建立基线、不上报历史
//! 累计值。

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use pierwave_proto::{AgentMessage, TrafficDelta, TrafficReport};
use serde::{Deserialize, Serialize};

use crate::{command_output, run_program_bounded};

/// `stats_query_timeout_ms` 的默认值：单次 statsquery 命令最多等 2s。
pub const DEFAULT_STATS_QUERY_TIMEOUT_MS: u64 = 2_000;

/// 执行 statsquery 命令前的 TCP 探测预算（与健康恢复探测一致）。
const STATS_TCP_PROBE_TIMEOUT: Duration = Duration::from_millis(300);

/// 单条 `AgentMessage::Traffic` 完整 JSON（含 `type` / `seq` / `boot_id` /
/// `deltas` 标点）的最大字节数。主控的 WS 消息 / 帧上限是 1 MiB，这里取一半
/// 留足余量；分块按这个预算切，任何一块都不会触发主控断开。
pub const TRAFFIC_REPORT_MAX_FRAME_BYTES: usize = 512 * 1024;

/// 每个 email 的 (uplink, downlink) 累计计数。
pub type Snapshot = HashMap<String, (u64, u64)>;

/// 一轮采样的结果。
#[derive(Debug, Clone, Default)]
pub struct Sample {
    /// 只包含非零增量，按 email 排序，保证上报 JSON 稳定。
    pub deltas: Vec<TrafficDelta>,
    /// 本轮是否检测到计数器归零（Xray 重启）。
    pub reset: bool,
}

/// 一份等待主控确认的流量报告。
///
/// `seq` 在暂存时分配，重试沿用同一个值；只有 `ack` 之后才会为新报告分配
/// 下一个序号，因此主控看到的序列不会出现空洞，也不会因重试产生重复计费。
#[derive(Debug, Clone)]
pub struct PendingReport {
    pub seq: u64,
    pub deltas: Vec<TrafficDelta>,
    pub reset: bool,
}

/// 一次采样得到的累计快照 + 产生它的 xray 进程 generation。
///
/// generation 是 pid + 启动时间（或 systemd 的 MainPID + 启动时间），每个
/// xray 进程不同；变化就说明计数器从 0 重新开始，即使新值已经超过旧基线
/// 也必须按整份新值上报，不能拿旧基线做差分。`None` = 当前平台读不到进程
/// 身份（例如 macOS 测试机），退回旧的「计数器回退 = 重启」判断。
#[derive(Debug, Clone)]
pub struct Captured {
    snapshot: Snapshot,
    generation: Option<String>,
    /// 采样开始时的状态代次；若期间发生 reset（换服务器 / token），结果必须
    /// 丢弃，绝不把旧服务器的计数写进新服务器刚刚清空的基线。
    epoch: u64,
}

#[derive(Debug)]
struct Staged {
    captured: Captured,
    /// 同一份快照拆出的分块（按 seq 升序）；每块独立记录是否已确认。
    /// 全部 `acked` 后才提交 `captured` 到基线并清空整个 `Staged`。
    chunks: Vec<StagedChunk>,
}

#[derive(Debug, Clone)]
struct StagedChunk {
    report: PendingReport,
    acked: bool,
}

impl Staged {
    /// 最早仍未确认的分块（没有 pending 时只剩已确认块，理论上不会出现）。
    fn next_unacked(&self) -> Option<&StagedChunk> {
        self.chunks.iter().find(|chunk| !chunk.acked)
    }

    /// 所有未确认分块，按 seq 升序；已确认的块不再重发。
    fn unacked_reports(&self) -> Vec<PendingReport> {
        self.chunks
            .iter()
            .filter(|chunk| !chunk.acked)
            .map(|chunk| chunk.report.clone())
            .collect()
    }

    fn all_acked(&self) -> bool {
        self.chunks.iter().all(|chunk| chunk.acked)
    }
}

/// `TrafficSampler` 里保存的「读取当前 xray 进程 generation」探针。
///
/// 用闭包而不是每次传入有两个好处：所有采样入口（周期采样 / 发送前 /
/// apply / 升级 / 看门狗冻结 / 重启后结算）自动带同一份判断，且单测可以
/// 注入一个可变的 generation 模拟进程重启。手写 Debug，避免把闭包状态
/// 误打出来。
#[derive(Clone)]
struct GenerationProbe(Arc<dyn Fn() -> Option<String> + Send + Sync>);

impl std::fmt::Debug for GenerationProbe {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("GenerationProbe")
    }
}

/// 可以在锁外（`spawn_blocking`）执行的一次采样入口：只克隆了只读探针与
/// 超时配置，不持有任何可变采样状态，因此子进程不会在采样锁内同步阻塞。
#[derive(Clone)]
pub struct TrafficProbe {
    generation_probe: Option<GenerationProbe>,
    query_timeout: Duration,
    epoch: u64,
    /// 是否已经建立过已知 generation。探针在「从未成功读到 generation」的
    /// 环境（如 CI/非 systemd 管理 xray 的 Linux）不能把每次 None 都当成
    /// 采样失败而永久停采；退回旧的计数器回退判断。
    generation_required: bool,
}

impl TrafficProbe {
    /// 执行 statsquery 与 generation 探测并返回一份快照。
    ///
    /// generation 在读取 stats **前后各读一次**：只有两次都读到值且相同才
    /// 接受这份快照。xray 在两步之间重启时，旧进程的计数配上新 generation
    /// 会被丢弃（返回可重试错误）；配置了探针但任一次返回 `None` 也按失败
    /// 处理，绝不当成「同一 generation」继续。未配置探针时 generation 恒为
    /// `None`，由调用方退回旧的计数器回退判断。
    ///
    /// 不修改采样器状态；调用方在锁外拿到结果后再用它推进 pending / 基线。
    pub fn capture(&self, command: &str) -> Result<Captured> {
        let generation_before = self.read_generation();
        // 已知 generation 后，读 stats 前探针失败：这一轮的计数可能来自新进程，
        // 不能继续；也不能把 None 当同 generation 继续。
        if self.generation_required && generation_before.is_none() {
            anyhow::bail!(
                "Xray generation 探针读取失败（before stats），跳过本轮 / failed to read the xray generation (before stats); skipping this sample"
            );
        }
        let snapshot = query_stats(command, self.query_timeout)?;
        let generation_after = self.read_generation();
        match (generation_before, generation_after) {
            (Some(before), Some(after)) if before == after => Ok(Captured {
                snapshot,
                generation: Some(before),
                epoch: self.epoch,
            }),
            (Some(_), Some(_)) => anyhow::bail!(
                "Xray generation 在读取统计期间发生变化（可能已重启），丢弃本轮快照 / xray generation changed while reading stats (restart in progress); discarding this sample"
            ),
            (None, None) if !self.generation_required => {
                // 探针从未成功过（平台不支持或 xray 不由 systemd 管理）：保持
                // 旧行为，由计数器回退（现在 < last → 当重启全量）判断。
                Ok(Captured {
                    snapshot,
                    generation: None,
                    epoch: self.epoch,
                })
            }
            _ => anyhow::bail!(
                "Xray generation 探针读取失败（after stats），跳过本轮 / failed to read the xray generation (after stats); skipping this sample"
            ),
        }
    }

    /// 读一次 generation；配置了探针但读不到时返回 `None`，由 `capture` 结合
    /// 是否已有已知 generation 决定是回退旧行为还是跳过本轮。
    fn read_generation(&self) -> Option<String> {
        self.generation_probe.as_ref().and_then(|probe| (probe.0)())
    }
}

/// 流量待确认状态在 state_dir 下的文件名。
pub const TRAFFIC_STATE_FILE: &str = "traffic-state.json";
/// 状态文件当前版本。版本 2 起 `staged` 用 `chunks` 保存分块及逐块确认状态；
/// 版本 1 的单块文件仍可读取（加载时视为一个未确认分块）。
const TRAFFIC_STATE_VERSION: u32 = 2;
const LEGACY_TRAFFIC_STATE_VERSION: u32 = 1;

/// 落盘的单个未确认分块。
#[derive(Debug, Serialize, Deserialize)]
struct PersistedChunk {
    seq: u64,
    deltas: Vec<TrafficDelta>,
    #[serde(default)]
    reset: bool,
    /// 该分块是否已收到主控确认（确认后可跳过重发，但仍需等其余分块）。
    #[serde(default)]
    acked: bool,
}

/// 落盘的未确认报告（分块列表 + 批次对应的累计快照）。
///
/// 版本 1 的旧文件只有 `seq` / `deltas` / `reset`；版本 2 写入 `chunks`，
/// 旧字段保留为第一块 seq 便于阅读，加载时以 `chunks` 为准。
#[derive(Debug, Serialize, Deserialize)]
struct PersistedStaged {
    #[serde(default)]
    seq: u64,
    #[serde(default)]
    deltas: Vec<TrafficDelta>,
    #[serde(default)]
    reset: bool,
    snapshot: Snapshot,
    /// 产生这份快照的 xray 进程 generation（旧文件 / 未知时为 None）。
    #[serde(default)]
    generation: Option<String>,
    /// 版本 2 的分块列表；空 = 版本 1 的单块格式（用上面的 `seq` / `deltas`）。
    #[serde(default)]
    chunks: Vec<PersistedChunk>,
}

/// `traffic-state.json` 的完整内容。
#[derive(Debug, Serialize, Deserialize)]
struct PersistedTraffic {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    boot_id: String,
    #[serde(default)]
    token_fingerprint: String,
    #[serde(default)]
    server_id: String,
    #[serde(default)]
    seq: u64,
    #[serde(default)]
    baseline_established: bool,
    #[serde(default)]
    last: Snapshot,
    #[serde(default)]
    staged: Option<PersistedStaged>,
    #[serde(default)]
    last_generation: Option<String>,
    #[serde(default)]
    frozen: Vec<Snapshot>,
    /// 与 `frozen` 一一对应的 generation；旧状态文件没有该字段，按 None 处理。
    #[serde(default)]
    frozen_generations: Vec<Option<String>>,
}

impl PersistedTraffic {
    /// 结构/语义校验：损坏或自相矛盾的文件整份丢弃，绝不带着半截状态计费。
    fn is_consistent(&self) -> bool {
        if self.boot_id.is_empty()
            || (self.version != TRAFFIC_STATE_VERSION
                && self.version != LEGACY_TRAFFIC_STATE_VERSION)
        {
            return false;
        }
        if !self.baseline_established {
            return self.staged.is_none()
                && self.frozen.is_empty()
                && self.last.is_empty()
                && self.seq == 0;
        }
        let Some(staged) = &self.staged else {
            return true;
        };
        if self.version == LEGACY_TRAFFIC_STATE_VERSION {
            return staged.chunks.is_empty() && staged.seq > 0 && staged.seq <= self.seq;
        }
        // 版本 2：分块 seq 必须非零、严格递增、不超过已分配的最大 seq；每块
        // 必须有增量；全部已确认的 staged 不应该留在文件里（提交时会清空）。
        !staged.chunks.is_empty()
            && staged
                .chunks
                .iter()
                .all(|chunk| chunk.seq > 0 && !chunk.deltas.is_empty() && chunk.seq <= self.seq)
            && staged
                .chunks
                .windows(2)
                .all(|pair| pair[0].seq < pair[1].seq)
            && !staged.chunks.iter().all(|chunk| chunk.acked)
    }
}

/// 流量状态文件的完整路径（`state_dir/traffic-state.json`）。
pub fn state_path(state_dir: &Path) -> PathBuf {
    state_dir.join(TRAFFIC_STATE_FILE)
}

/// 跨重连、跨进程保留的采样器：已确认基线 + 一批未确认分块 + 冻结队列。
#[derive(Debug)]
pub struct TrafficSampler {
    last: Snapshot,
    /// 是否已经成功建立过基线。空快照也算建立，所以不能用 `last.is_empty()` 代替。
    baseline_established: bool,
    /// 已确认基线（`last`）对应的 xray 进程 generation。
    last_generation: Option<String>,
    /// 每次采样时读取当前 xray 进程 generation；`None` = 未配置（纯测试默认）。
    generation_probe: Option<GenerationProbe>,
    /// 已发送、尚未全部确认（或尚未发送成功）的一批分块。
    staged: Option<Staged>,
    /// 等当前 pending 被确认后才能分配 `seq` 的冻结快照，按时间先后排队。
    ///
    /// 只用于重启/升级前的 [`TrafficSampler::freeze`]：绝不能把新快照混进
    /// 已发出的 `seq`，也不能在未 ack 时覆盖 `staged`。
    frozen: VecDeque<Captured>,
    /// 已分配的最大报告序号；未确认期间不分配新号（重试复用同一批 seq），
    /// 当前批全部确认后才为下一批继续递增。
    seq: u64,
    /// 进程/持久身份；主控用 `(server_id, boot_id, seq)` 去重。
    boot_id: String,
    /// `None` = 纯内存（单测默认），不读写 state_dir。
    state_path: Option<PathBuf>,
    token_fingerprint: String,
    /// 注册 Ack 后的服务器 id；空 = 还没绑定（或旧文件没有该字段）。
    server_id: String,
    /// 单次统计命令的执行超时；在 TCP 探测之后生效。
    query_timeout: Duration,
    /// 串行化「锁外采样」：保证快照的先后顺序，且绝不把统计子进程放在
    /// 采样状态锁内执行。状态锁只用于短暂读取 / 应用结果。
    capture_gate: Arc<tokio::sync::Mutex<()>>,
    /// 状态代次：reset（换服务器 / token）时递增，用于丢弃 reset 之前开始、
    /// reset 之后才返回的锁外采样结果。
    state_epoch: u64,
}

impl Default for TrafficSampler {
    fn default() -> Self {
        Self::new()
    }
}

impl TrafficSampler {
    /// 只在内存里的采样器（单测 / 无 state_dir 的调用方）。
    pub fn new() -> Self {
        Self {
            last: Snapshot::new(),
            baseline_established: false,
            last_generation: None,
            generation_probe: None,
            staged: None,
            frozen: VecDeque::new(),
            seq: 0,
            boot_id: uuid::Uuid::new_v4().to_string(),
            state_path: None,
            token_fingerprint: String::new(),
            server_id: String::new(),
            query_timeout: Duration::from_millis(DEFAULT_STATS_QUERY_TIMEOUT_MS),
            capture_gate: Arc::new(tokio::sync::Mutex::new(())),
            state_epoch: 0,
        }
    }

    /// 设置单次 statsquery 命令的超时（0 或极小值按 1ms 下限处理）。
    pub fn with_query_timeout(mut self, timeout: Duration) -> Self {
        self.query_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    /// 注入「读取 xray 进程 generation」的探针（生产由主控用 systemd 读取
    /// MainPID + 启动时间；测试可注入可变值模拟进程重启）。
    pub fn with_generation_probe<F>(mut self, probe: F) -> Self
    where
        F: Fn() -> Option<String> + Send + Sync + 'static,
    {
        self.generation_probe = Some(GenerationProbe(Arc::new(probe)));
        self
    }

    /// 本轮采样使用的只读探针（generation 闭包 + 查询超时）；在锁内短暂
    /// 取一份 clone，随后在 `spawn_blocking` 里执行。
    pub fn capture_probe(&self) -> TrafficProbe {
        TrafficProbe {
            generation_probe: self.generation_probe.clone(),
            query_timeout: self.query_timeout,
            epoch: self.state_epoch,
            generation_required: self.last_generation.is_some(),
        }
    }

    /// 串行化锁外采样的异步锁；调用方必须在状态锁之外持有它。
    pub fn capture_gate(&self) -> Arc<tokio::sync::Mutex<()>> {
        self.capture_gate.clone()
    }

    /// 从 `state_dir/traffic-state.json` 恢复待确认报告、冻结队列、基线与
    /// `boot_id`。文件不存在、损坏、版本不兼容或 token 不匹配都按「没有状态」
    /// 降级（只 warn），不会阻止 Agent 启动。
    pub fn load(state_dir: &Path, token_fingerprint: &str) -> Self {
        let path = state_path(state_dir);
        let mut sampler = Self {
            state_path: Some(path.clone()),
            token_fingerprint: token_fingerprint.to_string(),
            ..Self::new()
        };
        let raw = match std::fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return sampler,
            Err(error) => {
                tracing::warn!(
                    path = %path.display(),
                    %error,
                    "读取流量待确认状态失败，按没有缓存处理 / failed to read the traffic pending state; treating it as absent"
                );
                return sampler;
            }
        };
        let persisted: PersistedTraffic = match serde_json::from_str(&raw) {
            Ok(value) => value,
            Err(error) => {
                tracing::warn!(
                    path = %path.display(),
                    %error,
                    "流量待确认状态损坏，按没有缓存处理 / traffic pending state is corrupt; treating it as absent"
                );
                return sampler;
            }
        };
        if persisted.token_fingerprint.is_empty()
            || persisted.token_fingerprint != token_fingerprint
        {
            tracing::warn!(
                path = %path.display(),
                "流量待确认状态不属于当前 token，丢弃 / traffic pending state belongs to another token; discarding it"
            );
            return sampler;
        }
        if !persisted.is_consistent() {
            tracing::warn!(
                path = %path.display(),
                "流量待确认状态不一致，丢弃 / traffic pending state is inconsistent; discarding it"
            );
            return sampler;
        }
        sampler.boot_id = persisted.boot_id;
        sampler.server_id = persisted.server_id;
        sampler.seq = persisted.seq;
        sampler.baseline_established = persisted.baseline_established;
        sampler.last = persisted.last;
        sampler.last_generation = persisted.last_generation;
        sampler.staged = persisted.staged.map(|staged| {
            let PersistedStaged {
                seq,
                deltas,
                reset,
                snapshot,
                generation,
                chunks,
            } = staged;
            // 版本 1 的单块文件没有 chunks：按一个未确认分块恢复，后续确认 /
            // 持久化自动升级成版本 2。
            let chunks = if chunks.is_empty() {
                vec![PersistedChunk {
                    seq,
                    deltas,
                    reset,
                    acked: false,
                }]
            } else {
                chunks
            };
            Staged {
                captured: Captured {
                    snapshot,
                    generation,
                    epoch: 0,
                },
                chunks: chunks
                    .into_iter()
                    .map(|chunk| StagedChunk {
                        report: PendingReport {
                            seq: chunk.seq,
                            deltas: chunk.deltas,
                            reset: chunk.reset,
                        },
                        acked: chunk.acked,
                    })
                    .collect(),
            }
        });
        sampler.frozen = persisted
            .frozen
            .into_iter()
            .enumerate()
            .map(|(index, snapshot)| Captured {
                snapshot,
                generation: persisted.frozen_generations.get(index).cloned().flatten(),
                epoch: 0,
            })
            .collect();
        if sampler.has_pending() || sampler.has_frozen() || sampler.baseline_established {
            tracing::info!(
                seq = sampler.seq,
                pending = ?sampler.pending_seq(),
                frozen = sampler.frozen.len(),
                "已恢复流量待确认状态 / restored the pending traffic state"
            );
        }
        sampler
    }

    /// 本进程/持久身份使用的 boot_id（持久化恢复后与上次相同）。
    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    /// 注册 Ack 拿到服务器身份后绑定；持久化状态属于另一台服务器时丢弃。
    ///
    /// 返回 `false` 表示丢弃了旧服务器的未确认状态（调用方只记日志）。
    pub fn bind_server(&mut self, server_id: &str) -> bool {
        if self.server_id == server_id {
            return true;
        }
        if self.server_id.is_empty() {
            self.server_id = server_id.to_string();
            self.persist();
            return true;
        }
        tracing::warn!(
            saved = %self.server_id,
            current = server_id,
            "流量待确认状态属于其它服务器，丢弃 / pending traffic state belongs to another server; discarding it"
        );
        self.reset();
        self.server_id = server_id.to_string();
        self.persist();
        false
    }

    /// 清空内存状态与磁盘文件（换服务器 / 撤销）。`boot_id` 保持当前值不变。
    pub fn reset(&mut self) {
        self.state_epoch = self.state_epoch.wrapping_add(1);
        self.last.clear();
        self.baseline_established = false;
        self.last_generation = None;
        self.staged = None;
        self.frozen.clear();
        self.seq = 0;
        self.server_id.clear();
        if let Some(path) = &self.state_path {
            match std::fs::remove_file(path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => tracing::warn!(
                    path = %path.display(),
                    %error,
                    "删除流量待确认状态失败 / failed to remove the traffic pending state"
                ),
            }
        }
    }

    /// 把当前内存状态原子写回 `traffic-state.json`（0600）。失败只 warn：
    /// 采样与上报仍继续，不能因为 state_dir 只读把计费卡死。
    fn persist(&self) {
        let Some(path) = &self.state_path else {
            return;
        };
        let persisted = PersistedTraffic {
            version: TRAFFIC_STATE_VERSION,
            boot_id: self.boot_id.clone(),
            token_fingerprint: self.token_fingerprint.clone(),
            server_id: self.server_id.clone(),
            seq: self.seq,
            baseline_established: self.baseline_established,
            last: self.last.clone(),
            last_generation: self.last_generation.clone(),
            staged: self.staged.as_ref().map(|staged| PersistedStaged {
                seq: staged
                    .chunks
                    .first()
                    .map(|chunk| chunk.report.seq)
                    .unwrap_or(0),
                deltas: Vec::new(),
                reset: staged
                    .chunks
                    .first()
                    .map(|chunk| chunk.report.reset)
                    .unwrap_or(false),
                snapshot: staged.captured.snapshot.clone(),
                generation: staged.captured.generation.clone(),
                chunks: staged
                    .chunks
                    .iter()
                    .map(|chunk| PersistedChunk {
                        seq: chunk.report.seq,
                        deltas: chunk.report.deltas.clone(),
                        reset: chunk.report.reset,
                        acked: chunk.acked,
                    })
                    .collect(),
            }),
            frozen: self
                .frozen
                .iter()
                .map(|captured| captured.snapshot.clone())
                .collect(),
            frozen_generations: self
                .frozen
                .iter()
                .map(|captured| captured.generation.clone())
                .collect(),
        };
        let bytes = match serde_json::to_vec_pretty(&persisted) {
            Ok(bytes) => bytes,
            Err(error) => {
                tracing::warn!(%error, "序列化流量待确认状态失败 / failed to serialize the traffic pending state");
                return;
            }
        };
        if let Err(error) = crate::state::write_atomic(path, &bytes) {
            tracing::warn!(
                path = %path.display(),
                %error,
                "写入流量待确认状态失败（继续运行）/ failed to persist the traffic pending state; continuing"
            );
        }
    }

    /// 取下一份要发送的报告（单个分块；测试 / 单块路径用）。
    ///
    /// * 已有未确认报告 → 原样返回（同 `seq`、同增量），**不重新采样**；
    /// * 没有未确认报告 → 执行采样；没有增量就立刻对齐基线并返回 `None`；
    /// * 有增量 → 暂存并分配新 `seq`，返回报告。
    ///
    /// 命令失败或输出不是合法 JSON 时返回 `Err`，**不修改基线 / 未确认报告**，
    /// 下一轮重新采样；调用方只记 warn，不能把失败当成「没有流量」。
    #[cfg(test)]
    pub fn next_report(&mut self, command: &str) -> Result<Option<PendingReport>> {
        if let Some(report) = self.take_ready_report()? {
            return Ok(Some(report));
        }
        let captured = self.capture(command)?;
        self.next_report_from_captured(captured)
    }

    /// 不启动任何子进程，返回当前 pending 批中**所有未确认分块**（按 seq 升序）；
    /// 没有 staged 时先把最老的冻结快照转成一批。锁外采样路径用它先走无采样
    /// 快路径，也用来在拿到快照后重新确认竞争结果。
    ///
    /// 单条 delta 超大等分块错误会返回 `Err`，且不改动任何状态（冻结快照也
    /// 保留在队首，下一轮可重试）。
    pub fn take_ready_reports(&mut self) -> Result<Vec<PendingReport>> {
        if let Some(staged) = &self.staged {
            return Ok(staged.unacked_reports());
        }
        self.stage_next_frozen()?;
        Ok(self
            .staged
            .as_ref()
            .map(Staged::unacked_reports)
            .unwrap_or_default())
    }

    /// [`Self::take_ready_reports`] 的单块形式（测试 / 旧调用方）。
    #[cfg(test)]
    pub fn take_ready_report(&mut self) -> Result<Option<PendingReport>> {
        Ok(self.take_ready_reports()?.into_iter().next())
    }

    /// 用锁外采到的快照完成 `next_report` 的暂存语义，返回全部未确认分块。
    ///
    /// 如果等待采样期间别的路径已经产生了 pending 或冻结队列（它们也必须
    /// 先拿到采样 gate，所以只可能来自 ack 后解冻等状态推进），优先返回
    /// 已有报告、丢弃这次的快照，绝不把两份快照混进同一批 `seq`。
    pub fn next_reports_from_captured(&mut self, captured: Captured) -> Result<Vec<PendingReport>> {
        if captured.epoch != self.state_epoch {
            return self.take_ready_reports();
        }
        let ready = self.take_ready_reports()?;
        if !ready.is_empty() {
            return Ok(ready);
        }
        self.stage_captured(captured)?;
        Ok(self
            .staged
            .as_ref()
            .map(Staged::unacked_reports)
            .unwrap_or_default())
    }

    /// [`Self::next_reports_from_captured`] 的单块形式（测试 / 旧调用方）。
    #[cfg(test)]
    pub fn next_report_from_captured(
        &mut self,
        captured: Captured,
    ) -> Result<Option<PendingReport>> {
        Ok(self
            .next_reports_from_captured(captured)?
            .into_iter()
            .next())
    }

    /// 在 apply（可能重启 xray）或升级退出前冻结当前累计计数。
    ///
    /// * 没有 pending / 冻结队列：与 [`Self::next_report`] 一样采样并暂存；
    /// * 已有待确认报告：把新快照追加到 `frozen` 队列，**不改** pending 的
    ///   `seq` 与增量；等 pending 被 ack 后，下一次 `next_report` 按顺序把
    ///   冻结快照变成新的报告；
    /// * 采样失败不改任何状态，错误交给调用方 warn。
    ///
    /// 没有新字节（与最近一次快照相同）时不入队，避免重复空快照。
    #[cfg(test)]
    pub fn freeze(&mut self, command: &str) -> Result<()> {
        let captured = self.capture(command)?;
        self.freeze_from_captured(captured)
    }

    /// 用锁外采到的快照完成 `freeze` 的队列语义（不启动子进程）。
    pub fn freeze_from_captured(&mut self, captured: Captured) -> Result<()> {
        if captured.epoch != self.state_epoch {
            return Ok(());
        }
        let latest = self
            .frozen
            .back()
            .or_else(|| self.staged.as_ref().map(|staged| &staged.captured));
        if latest.is_some_and(|latest| latest.snapshot == captured.snapshot) {
            return Ok(());
        }
        if self.staged.is_none() && self.frozen.is_empty() {
            self.stage_captured(captured)?;
        } else {
            self.frozen.push_back(captured);
            self.persist();
        }
        Ok(())
    }

    /// 独立采样循环（连接无关的周期采样）使用的入口。
    ///
    /// 与 [`Self::freeze`] 相同：没有 pending 时暂存报告，已有 pending 时
    /// 把新快照排进冻结队列，绝不覆盖已发出的 `seq`。区别是队列里已有
    /// 多个快照时，如果队尾到新快照之间所有计数器只增不减（没有 Xray
    /// 重启 / 计数归零），就用最新快照替换队尾——两次快照之间的增量总和
    /// 不变，但长期断线时缓存不会随采样周期无限增长。检测到计数器回退 /
    /// email 消失时保留旧队尾并追加，确保重启前的增量不会丢。
    #[cfg(test)]
    pub fn sample_periodic(&mut self, command: &str) -> Result<()> {
        let captured = self.capture(command)?;
        self.sample_periodic_from_captured(captured)
    }

    /// 用锁外采到的快照完成 `sample_periodic` 的合并 / 入队语义。
    pub fn sample_periodic_from_captured(&mut self, captured: Captured) -> Result<()> {
        if captured.epoch != self.state_epoch {
            return Ok(());
        }
        let latest = self
            .frozen
            .back()
            .or_else(|| self.staged.as_ref().map(|staged| &staged.captured));
        if latest.is_some_and(|latest| latest.snapshot == captured.snapshot) {
            return Ok(());
        }
        if self.staged.is_none() && self.frozen.is_empty() {
            self.stage_captured(captured)?;
            return Ok(());
        }
        if let Some(previous) = self.frozen.back() {
            // 只有同一个 xray 进程的单调增长才能合并；generation 变化
            // 代表计数器从 0 重新开始，必须保留边界以免吞掉重启前的增量。
            if previous.generation == captured.generation
                && counters_monotonic(&previous.snapshot, &captured.snapshot)
            {
                self.frozen.pop_back();
                self.frozen.push_back(captured);
                self.persist();
                return Ok(());
            }
        }
        self.frozen.push_back(captured);
        self.persist();
        Ok(())
    }

    /// 是否还有已冻结、等 pending ack 后待转成报告的计数快照。
    pub fn has_frozen(&self) -> bool {
        !self.frozen.is_empty()
    }

    /// 提交当前 pending 批的全部未确认分块到基线（发送成功即确认的旧语义）。
    ///
    /// 协议 35 起由 [`Self::confirm`] 在收到主控 `TrafficAck` 后调用；旧主控
    /// （< 35）没有确认消息，由 [`Self::sent`] 在发送成功后直接调用。分块报告
    /// 只在所有分块都已确认（或旧主控整批发送成功）后才会走到这里。
    pub fn ack(&mut self) {
        if let Some(staged) = self.staged.take() {
            self.commit(staged.captured);
            self.persist();
        }
    }

    /// 报告已经**成功写进连接**之后的本地状态推进。
    ///
    /// * `requires_ack = true`（主控协议 >= 35）：保留 pending，返回最早未确认
    ///   分块的 `seq`；只有 [`Self::confirm`] 收到该批**所有**分块的
    ///   `TrafficAck` 才推进基线。
    /// * `requires_ack = false`（旧主控 < 35）：没有确认消息，发送成功即 `ack`，
    ///   否则 pending 永远无人确认、Agent 会一直卡住。返回 `None`。
    ///
    /// 发送失败时调用方**不会**走到这里，pending 原样保留。
    pub fn sent(&mut self, requires_ack: bool) -> Option<u64> {
        if requires_ack {
            return self.pending_seq();
        }
        self.ack();
        None
    }

    /// 收到主控确认：`seq` 必须是当前 pending 批里尚未确认的某个分块。
    ///
    /// 分块确认可以乱序，重复确认幂等返回 `false`；只有该批**所有**分块都
    /// 确认后才提交快照到基线。未知 / 过期 `seq` 返回 `false`，pending 不受
    /// 影响，避免迟到或串线的确认把别的报告提前提交。
    pub fn confirm(&mut self, seq: u64) -> bool {
        let Some(staged) = self.staged.as_mut() else {
            return false;
        };
        let Some(chunk) = staged
            .chunks
            .iter_mut()
            .find(|chunk| chunk.report.seq == seq)
        else {
            return false;
        };
        if chunk.acked {
            return false;
        }
        chunk.acked = true;
        if staged.all_acked() {
            if let Some(staged) = self.staged.take() {
                self.commit(staged.captured);
            }
        }
        self.persist();
        true
    }

    /// 最早仍未确认分块的 `seq`（没有 pending 时 `None`）。
    pub fn pending_seq(&self) -> Option<u64> {
        self.staged
            .as_ref()
            .and_then(Staged::next_unacked)
            .map(|chunk| chunk.report.seq)
    }

    /// 是否有等待确认的报告；重连后据此决定要不要立刻补发。
    pub fn has_pending(&self) -> bool {
        self.staged.is_some()
    }

    /// 采样：执行 statsquery 并在读取前后各读一次当前 xray 进程 generation。
    ///
    /// 命令失败 / 输出非法 / generation 前后不一致 / 探针返回 None 时直接
    /// 返回错误，不修改任何状态。
    #[cfg(test)]
    fn capture(&self, command: &str) -> Result<Captured> {
        self.capture_probe().capture(command)
    }

    /// 用一份新快照推进/暂存，拆出来便于纯逻辑单测。
    ///
    /// 首次成功采样只建立基线；已有未确认报告时直接返回它，绝不把新快照
    /// 合并进同一批 `seq`。有增量时按帧预算拆成若干分块，每块分配独立
    /// `seq`；单条 delta 自身超限时返回错误且不改任何状态。
    fn stage_captured(&mut self, now: Captured) -> Result<Sample> {
        if let Some(staged) = &self.staged {
            return Ok(staged
                .next_unacked()
                .map(|chunk| chunk.report.sample())
                .unwrap_or_default());
        }
        if !self.baseline_established {
            self.baseline_established = true;
            self.last = now.snapshot;
            self.last_generation = now.generation;
            self.persist();
            return Ok(Sample::default());
        }

        let sample = self.compute(&now);
        if sample.deltas.is_empty() {
            // 没有要上报的字节：不需要占用 seq，直接对齐基线。
            self.commit(now);
            self.persist();
            return Ok(sample);
        }

        let first_seq = self.seq.wrapping_add(1);
        let chunks = split_into_chunks(
            &self.boot_id,
            first_seq,
            sample.deltas.clone(),
            sample.reset,
        )?;
        let last_seq = chunks.last().map(|chunk| chunk.seq).unwrap_or(self.seq);
        self.seq = last_seq;
        self.staged = Some(Staged {
            captured: now,
            chunks: chunks
                .into_iter()
                .map(|report| StagedChunk {
                    report,
                    acked: false,
                })
                .collect(),
        });
        self.persist();
        Ok(sample)
    }

    /// 把最早的冻结快照按已确认基线转成报告；空增量直接对齐基线并继续。
    ///
    /// 分块失败（单条 delta 超限等）时把该冻结快照留在队首并返回错误，绝不
    /// 丢弃或改动基线。
    fn stage_next_frozen(&mut self) -> Result<Option<PendingReport>> {
        while let Some(captured) = self.frozen.front().cloned() {
            self.stage_captured(captured)?;
            self.frozen.pop_front();
            if let Some(staged) = &self.staged {
                return Ok(staged.next_unacked().map(|chunk| chunk.report.clone()));
            }
        }
        Ok(None)
    }

    /// 对照**已确认**基线计算增量；不修改任何状态。
    fn compute(&self, now: &Captured) -> Sample {
        let mut deltas = Vec::new();
        let mut reset = false;

        // 已知 xray 进程 generation 且发生变化：新进程的计数器从 0 开始，
        // 整份新值都是新流量，即使它已经超过旧基线也不能拿来减旧基线。
        let generation_changed = match (&self.last_generation, &now.generation) {
            (Some(previous), Some(current)) => previous != current,
            _ => false,
        };

        for (email, &(uplink, downlink)) in &now.snapshot {
            let (delta_up, delta_down) = if generation_changed {
                reset = true;
                (uplink, downlink)
            } else {
                match self.last.get(email) {
                    // 正常情况：计数器只增不减。
                    Some(&(last_up, last_down)) if uplink >= last_up && downlink >= last_down => {
                        (uplink - last_up, downlink - last_down)
                    }
                    // 任一方向变小 = Xray 重启后计数器归零，按当前值全量算。
                    Some(_) => {
                        reset = true;
                        (uplink, downlink)
                    }
                    // 基线建立后才第一次出现的 email：可能是刚创建的用户，也可能
                    // 是建立基线时计数为 0 / 快照里没有的存量用户。两者此前都
                    // 没有任何已上报的字节，这段累计值应完整计入（从 0 起算），
                    // 不能吞掉第一段；不是计数器倒退，不置 reset。
                    None => (uplink, downlink),
                }
            };
            if delta_up > 0 || delta_down > 0 {
                deltas.push(TrafficDelta {
                    email: email.clone(),
                    uplink: delta_up,
                    downlink: delta_down,
                });
            }
        }

        deltas.sort_by(|left, right| left.email.cmp(&right.email));
        Sample { deltas, reset }
    }

    /// 提交快照到基线。
    ///
    /// 同一 xray 进程（generation 相同或未知）时只增不删：快照里暂时缺某个
    /// email 时保留旧基线，等它重新出现且计数更小才会按「计数器归零」全量
    /// 上报。generation 变化时旧进程的 email 集合已经作废，整份替换基线，
    /// 否则旧进程残留的较大计数会让新进程里重新出现的 email 被错误差分。
    fn commit(&mut self, now: Captured) {
        let generation_changed = match (&self.last_generation, &now.generation) {
            (Some(previous), Some(current)) => previous != current,
            _ => false,
        };
        if generation_changed {
            self.last = now.snapshot;
        } else {
            for (email, counters) in now.snapshot {
                self.last.insert(email, counters);
            }
        }
        // 探针失败（None）不能抹掉已知的 generation，否则下一轮读到同一个
        // 旧值会被误当作「没变化」。只有读到新值时才更新身份。
        if now.generation.is_some() {
            self.last_generation = now.generation;
        }
    }

    #[cfg(test)]
    pub(crate) fn baseline(&self) -> &Snapshot {
        &self.last
    }

    #[cfg(test)]
    fn pending(&self) -> Option<&PendingReport> {
        self.staged
            .as_ref()
            .and_then(Staged::next_unacked)
            .map(|chunk| &chunk.report)
    }

    #[cfg(test)]
    pub(crate) fn stage(&mut self, now: Snapshot) -> Sample {
        self.stage_captured(Captured {
            snapshot: now,
            generation: None,
            epoch: self.state_epoch,
        })
        .expect("test snapshot must fit the traffic frame budget")
    }

    #[cfg(test)]
    fn stage_report(&mut self, now: Snapshot) -> Option<PendingReport> {
        self.stage(now);
        self.pending().cloned()
    }
}

/// `next` 相对 `previous` 是否只增不减（含 email 未消失）。
///
/// 用于周期采样时判断能否合并冻结快照：只要有一个方向回退或某个非零
/// email 消失，就视为可能发生了 Xray 重启，不能覆盖旧快照。
fn counters_monotonic(previous: &Snapshot, next: &Snapshot) -> bool {
    previous
        .iter()
        .all(|(email, &(up, down))| match next.get(email) {
            Some(&(next_up, next_down)) => next_up >= up && next_down >= down,
            None => up == 0 && down == 0,
        })
}

impl PendingReport {
    fn sample(&self) -> Sample {
        Sample {
            deltas: self.deltas.clone(),
            reset: self.reset,
        }
    }
}

/// 空 `deltas` 的 `AgentMessage::Traffic` 完整 JSON 长度；用于按块累计预算。
fn traffic_frame_len_without_deltas(seq: u64, boot_id: &str) -> Result<usize> {
    let message = AgentMessage::Traffic(TrafficReport {
        seq,
        boot_id: boot_id.to_string(),
        deltas: Vec::new(),
    });
    Ok(serde_json::to_vec(&message)?.len())
}

/// 校验并构造一个分块：完整 `AgentMessage::Traffic` 序列化后不得超过
/// [`TRAFFIC_REPORT_MAX_FRAME_BYTES`]。
fn finish_traffic_chunk(
    boot_id: &str,
    seq: u64,
    deltas: Vec<TrafficDelta>,
    reset: bool,
) -> Result<PendingReport> {
    let message = AgentMessage::Traffic(TrafficReport {
        seq,
        boot_id: boot_id.to_string(),
        deltas,
    });
    let bytes = serde_json::to_vec(&message)?.len();
    if bytes > TRAFFIC_REPORT_MAX_FRAME_BYTES {
        anyhow::bail!(
            "流量分块 seq={seq} 序列化后 {bytes} 字节超过单帧预算 {} / traffic chunk seq={seq} serializes to {bytes} bytes, exceeding the per-frame budget {}",
            TRAFFIC_REPORT_MAX_FRAME_BYTES,
            TRAFFIC_REPORT_MAX_FRAME_BYTES
        );
    }
    let AgentMessage::Traffic(report) = message else {
        unreachable!("just built an AgentMessage::Traffic");
    };
    Ok(PendingReport {
        seq: report.seq,
        deltas: report.deltas,
        reset,
    })
}

/// 把一份快照的完整增量切成若干独立分块。
///
/// 每块分配新的 `seq`（从 `first_seq` 起连续）、沿用相同 `boot_id`，完整
/// `AgentMessage::Traffic` JSON 不超过 [`TRAFFIC_REPORT_MAX_FRAME_BYTES`]。
/// 分块**不拆开单条 [`TrafficDelta`]**：单条 delta 自身放不进一帧时返回错误
/// （调用方保持基线 / pending 不变，下一轮重试），绝不生成永远超限的帧。
/// 同一批分块共享原快照的 `reset` 标记（仅用于日志提示，不上线协议）。
fn split_into_chunks(
    boot_id: &str,
    first_seq: u64,
    deltas: Vec<TrafficDelta>,
    reset: bool,
) -> Result<Vec<PendingReport>> {
    let mut reports = Vec::new();
    let mut current: Vec<TrafficDelta> = Vec::new();
    let mut current_serialized_len = 0usize;
    let mut chunk_seq = first_seq;
    let mut base_len = traffic_frame_len_without_deltas(chunk_seq, boot_id)?;

    let oversized = |email_len: usize| {
        anyhow::anyhow!(
            "单条 TrafficDelta 序列化后超过单帧预算 {} 字节（email 长度 {email_len}），拒绝生成永远超限的帧 / a single TrafficDelta exceeds the per-frame budget of {} bytes (email length {email_len}); refusing to emit an oversized frame",
            TRAFFIC_REPORT_MAX_FRAME_BYTES,
            TRAFFIC_REPORT_MAX_FRAME_BYTES
        )
    };

    for delta in deltas {
        let delta_len = serde_json::to_vec(&delta)?.len();
        // 当前块有 n 条 delta 时再加一条：base + 已有长度 + 新条长度 + n 个逗号。
        let projected = if current.is_empty() {
            base_len + delta_len
        } else {
            base_len + current_serialized_len + delta_len + current.len()
        };
        if projected <= TRAFFIC_REPORT_MAX_FRAME_BYTES {
            current.push(delta);
            current_serialized_len += delta_len;
            continue;
        }
        if current.is_empty() {
            return Err(oversized(delta.email.len()));
        }
        reports.push(finish_traffic_chunk(
            boot_id,
            chunk_seq,
            std::mem::take(&mut current),
            reset,
        )?);
        chunk_seq = chunk_seq.wrapping_add(1);
        base_len = traffic_frame_len_without_deltas(chunk_seq, boot_id)?;
        if base_len + delta_len > TRAFFIC_REPORT_MAX_FRAME_BYTES {
            return Err(oversized(delta.email.len()));
        }
        current.push(delta);
        current_serialized_len = delta_len;
    }
    if !current.is_empty() {
        reports.push(finish_traffic_chunk(boot_id, chunk_seq, current, reset)?);
    }
    Ok(reports)
}

/// 解析 `xray api statsquery` 的 JSON：
/// `{"stat":[{"name":"user>>>a@b>>>traffic>>>uplink","value":"123"}]}`。
///
/// 只认 `user>>>` 前缀（计费口径）；`inbound>>>` 等其它维度忽略。
/// 无法识别的条目跳过而不是整份失败，避免一条脏数据让整轮流量丢失。
pub fn parse_snapshot(raw: &str) -> Result<Snapshot> {
    let value: serde_json::Value =
        serde_json::from_str(raw).context("Xray statsquery 输出不是 JSON")?;
    let stats = value
        .get("stat")
        .and_then(serde_json::Value::as_array)
        .context("Xray statsquery 输出缺少 stat 数组")?;

    let mut snapshot = Snapshot::new();
    for stat in stats {
        let Some(name) = stat.get("name").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let Some(value) = stat.get("value").and_then(stat_value) else {
            continue;
        };
        let Some((email, direction)) = parse_name(name) else {
            continue;
        };
        let entry = snapshot.entry(email.to_string()).or_insert((0, 0));
        match direction {
            "uplink" => entry.0 = entry.0.saturating_add(value),
            "downlink" => entry.1 = entry.1.saturating_add(value),
            _ => {}
        }
    }
    Ok(snapshot)
}

fn stat_value(value: &serde_json::Value) -> Option<u64> {
    match value {
        serde_json::Value::String(text) => text.trim().parse::<u64>().ok(),
        serde_json::Value::Number(number) => number.as_u64(),
        _ => None,
    }
}

/// `user>>>{email}>>>traffic>>>uplink` → `(email, "uplink")`。
fn parse_name(name: &str) -> Option<(&str, &str)> {
    let rest = name.strip_prefix("user>>>")?;
    let (email, direction) = rest.rsplit_once(">>>traffic>>>")?;
    if email.is_empty() {
        return None;
    }
    Some((email, direction))
}

/// 执行统计命令前，对命令里的 `--server=<host:port>` 做短超时 TCP 探测。
///
/// 返回 `None` 表示命令里没有可解析地址 / 主机名解析失败，沿用原命令路径；
/// `Some(Ok(()))` 表示端口可连，继续执行 statsquery；`Some(Err)` 表示端口
/// 不可达，立即按采样失败跳过，不再等 CLI 内部约 3s 的 dial 超时。
fn probe_stats_server_tcp(command: &str, timeout: Duration) -> Option<Result<(), String>> {
    let (host, port) = crate::parse_health_server_target(command)?;
    let addresses: Vec<SocketAddr> = match host.parse::<IpAddr>() {
        Ok(ip) => vec![SocketAddr::new(ip, port)],
        Err(_) => {
            let addresses: Vec<SocketAddr> =
                (host.as_str(), port).to_socket_addrs().ok()?.collect();
            if addresses.is_empty() {
                return None;
            }
            addresses
        }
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
    Some(Err(detail))
}

/// 执行命令并解析 stdout；失败（含超时 / 端口不可达）时返回错误，不推进基线。
fn query_stats(command: &str, timeout: Duration) -> Result<Snapshot> {
    if command.trim().is_empty() {
        anyhow::bail!("stats_query_command 为空，跳过流量采样");
    }
    let probe_timeout = STATS_TCP_PROBE_TIMEOUT.min(timeout);
    if let Some(Err(detail)) = probe_stats_server_tcp(command, probe_timeout) {
        anyhow::bail!(
            "stats API 端口不可达，跳过本轮流量采样（未执行命令，保留基线 / pending）/ stats API port unreachable; skipped this sample without running the command: {detail}"
        );
    }
    let output = run_program_bounded(command, None, timeout).with_context(|| {
        format!(
            "执行 statsquery 命令失败或超时（{}ms）/ statsquery command failed or timed out after {}ms",
            timeout.as_millis(),
            timeout.as_millis()
        )
    })?;
    if !output.status.success() {
        let detail = command_output(&output);
        anyhow::bail!("statsquery 命令失败（{}）{detail}", output.status);
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_snapshot(&stdout)
}

/// 读取 systemd unit 主进程的 generation：`MainPID` + 启动时间。
///
/// 用 `ExecMainStartTimestampMonotonic`（单调时钟，进程启动时确定）区分同一
/// pid 的复用；读不到时退回 `/proc/<pid>/stat` 的 starttime；再读 `/proc/
/// sys/kernel/random/boot_id` 防主机重启后 pid + 单调时间恰好撞上。
///
/// 命令不可用（macOS 测试机、容器里没有 systemd）、unit 未运行或输出不完整
/// 时返回 `None` —— 调用方视为「generation 未知」，退回旧的计数器判断。
///
/// 注意：装配了本探针后，运行期任何一次返回 `None` 都表示「本轮无法确认
/// generation」，[`TrafficProbe::capture`] 会跳过本轮而不是退回计数器判断。
/// 因此生产代码只在 [`generation_probe_available`] 为真时装配探针。
pub fn generation_probe_available() -> bool {
    Path::new("/run/systemd/system").is_dir()
}

pub fn probe_systemd_generation(unit: &str) -> Option<String> {
    let unit = unit.trim();
    if unit.is_empty() {
        return None;
    }
    let command = format!(
        "systemctl show {unit} --property=MainPID --property=ExecMainStartTimestampMonotonic"
    );
    let output = crate::run_program_bounded(&command, None, Duration::from_millis(800)).ok()?;
    if !output.status.success() {
        return None;
    }
    parse_process_generation(&String::from_utf8_lossy(&output.stdout))
}

/// 解析 `systemctl show` 的 `MainPID=` / `ExecMainStartTimestampMonotonic=` 输出。
fn parse_process_generation(raw: &str) -> Option<String> {
    let mut pid = None;
    let mut start = None;
    for line in raw.lines() {
        if let Some(value) = line.strip_prefix("MainPID=") {
            pid = value.trim().parse::<u32>().ok();
        } else if let Some(value) = line.strip_prefix("ExecMainStartTimestampMonotonic=") {
            let value = value.trim();
            if !value.is_empty() {
                start = Some(value.to_string());
            }
        }
    }
    let pid = pid?;
    if pid == 0 {
        // 没有主进程（unit 未运行 / 已退出）：不能把 0 当成 generation。
        return None;
    }
    let start = start
        .or_else(|| process_start_ticks(pid).map(|ticks| ticks.to_string()))
        .unwrap_or_else(|| "unknown".to_string());
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    Some(match boot {
        Some(boot) => format!("{boot}:{pid}:{start}"),
        None => format!("{pid}:{start}"),
    })
}

/// `/proc/<pid>/stat` 的第 22 个字段（进程启动后的时钟滴答数）。
///
/// comm 字段可能包含空格 / 括号，必须从最后一个 `)` 之后再切分。
fn process_start_ticks(pid: u32) -> Option<u64> {
    let raw = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, after_comm) = raw.rsplit_once(')')?;
    // field 3 (state) 是 `)` 后的第 0 项，field 22 (starttime) 是第 19 项。
    after_comm.split_whitespace().nth(19)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::*;

    const EMAIL: &str = "user-1@hk-1";

    fn json(uplink: u64, downlink: u64) -> String {
        format!(
            r#"{{"stat":[
                {{"name":"user>>>{EMAIL}>>>traffic>>>uplink","value":"{uplink}"}},
                {{"name":"user>>>{EMAIL}>>>traffic>>>downlink","value":"{downlink}"}}
            ]}}"#
        )
    }

    fn delta_of(sample: &Sample, email: &str) -> (u64, u64) {
        sample
            .deltas
            .iter()
            .find(|delta| delta.email == email)
            .map(|delta| (delta.uplink, delta.downlink))
            .unwrap_or((0, 0))
    }

    fn pending_delta_of(report: &PendingReport, email: &str) -> (u64, u64) {
        report
            .deltas
            .iter()
            .find(|delta| delta.email == email)
            .map(|delta| (delta.uplink, delta.downlink))
            .unwrap_or((0, 0))
    }

    fn snap(entries: &[(&str, (u64, u64))]) -> Snapshot {
        entries
            .iter()
            .map(|(email, counters)| ((*email).to_string(), *counters))
            .collect()
    }

    #[test]
    fn parses_user_counters_and_ignores_other_dimensions() {
        let raw = r#"{"stat":[
            {"name":"user>>>alice@node-a>>>traffic>>>uplink","value":"123"},
            {"name":"user>>>alice@node-a>>>traffic>>>downlink","value":"456"},
            {"name":"user>>>bob@node-b>>>traffic>>>uplink","value":789},
            {"name":"inbound>>>node-a>>>traffic>>>uplink","value":"9999"},
            {"name":"user>>>broken","value":"1"},
            {"name":"user>>>weird@x>>>traffic>>>uplink","value":"not-a-number"}
        ]}"#;
        let snapshot = parse_snapshot(raw).unwrap();

        assert_eq!(snapshot.get("alice@node-a"), Some(&(123, 456)));
        // value 也接受 JSON 数字，便于兼容不同版本输出。
        assert_eq!(snapshot.get("bob@node-b"), Some(&(789, 0)));
        assert!(!snapshot.contains_key("weird@x"));
        assert_eq!(snapshot.len(), 2);
    }

    #[test]
    fn parses_both_directions_of_the_same_user() {
        let snapshot = parse_snapshot(&json(1000, 500)).unwrap();
        assert_eq!(snapshot.get(EMAIL), Some(&(1000, 500)));
    }

    #[test]
    fn rejects_non_json_and_missing_stat() {
        assert!(parse_snapshot("not-json").is_err());
        assert!(parse_snapshot("{}").is_err());
        assert!(parse_snapshot(r#"{"stat":[]}"#).unwrap().is_empty());
    }

    #[test]
    fn first_advance_only_establishes_baseline() {
        let mut sampler = TrafficSampler::new();

        let first = sampler.stage(snap(&[("a@n", (1000, 500))]));
        assert!(first.deltas.is_empty(), "新进程首轮不能上报任何 delta");
        assert!(!first.reset, "首轮不是计数器重置");
        assert_eq!(sampler.baseline().get("a@n"), Some(&(1000, 500)));
        assert!(sampler.pending().is_none(), "首轮不应该产生待发送报告");
    }

    #[test]
    fn second_advance_reports_increment_since_baseline() {
        let mut sampler = TrafficSampler::new();
        sampler.stage(snap(&[("a@n", (1000, 500))]));

        let second = sampler.stage(snap(&[("a@n", (3000, 1500))]));
        assert_eq!(delta_of(&second, "a@n"), (2000, 1000));
        assert!(!second.reset);
        // 还没 ack：基线仍然是已确认的旧值。
        assert_eq!(sampler.baseline().get("a@n"), Some(&(1000, 500)));
        sampler.ack();
        assert_eq!(sampler.baseline().get("a@n"), Some(&(3000, 1500)));
    }

    #[test]
    fn increments_are_relative_to_the_previous_snapshot() {
        let mut sampler = TrafficSampler::new();

        let first = sampler.stage(snap(&[("a@n", (1000, 500))]));
        assert!(first.deltas.is_empty(), "首轮只建立基线");
        assert!(!first.reset);

        let second = sampler.stage(snap(&[("a@n", (3000, 1500))]));
        assert_eq!(delta_of(&second, "a@n"), (2000, 1000));
        assert!(!second.reset);
        sampler.ack();

        // 计数不变 → 不上报，也不占用 seq。
        let third = sampler.stage(snap(&[("a@n", (3000, 1500))]));
        assert!(third.deltas.is_empty());
        assert!(!third.reset);
        assert!(sampler.pending().is_none());
    }

    #[test]
    fn empty_first_snapshot_still_establishes_baseline() {
        let mut sampler = TrafficSampler::new();

        let empty = sampler.stage(Snapshot::new());
        assert!(empty.deltas.is_empty());
        assert!(!empty.reset);

        // 基线建立后才第一次出现的用户（空快照时计数为 0 的存量用户，或新建
        // 用户）：此前没有被上报过，当前累计值必须从 0 起算整段上报，
        // 否则第一段流量会被吞掉。
        let first_seen = sampler.stage(snap(&[("new@n", (1000, 500))]));
        assert_eq!(
            delta_of(&first_seen, "new@n"),
            (1000, 500),
            "首次出现的用户必须从 0 起算上报当前累计值"
        );
        assert!(!first_seen.reset);
        sampler.ack();

        // 从下一轮起正常差分，只报增量。
        let grown = sampler.stage(snap(&[("new@n", (1500, 800))]));
        assert_eq!(delta_of(&grown, "new@n"), (500, 300));
        assert!(!grown.reset);
    }

    /// 真实回归：基线只有旧用户，新用户首次 snapshot 是 100/200 → 必须上报
    /// 100/200；下一轮只报增量；完全不变的快照不产生 pending。
    #[test]
    fn new_email_absent_from_baseline_reports_its_first_segment_once() {
        let mut sampler = TrafficSampler::new();
        sampler.stage(snap(&[("old@n", (1000, 500))]));

        let first = sampler.stage(snap(&[("old@n", (1000, 500)), ("new@n", (100, 200))]));
        assert_eq!(delta_of(&first, "new@n"), (100, 200));
        assert_eq!(delta_of(&first, "old@n"), (0, 0));
        assert!(!first.reset, "新 email 不是计数器倒退");
        assert_eq!(sampler.pending_seq(), Some(1));
        sampler.ack();

        let unchanged = sampler.stage(snap(&[("old@n", (1000, 500)), ("new@n", (100, 200))]));
        assert!(unchanged.deltas.is_empty());
        assert!(sampler.pending().is_none(), "空增量不能产生 pending / seq");
        assert_eq!(sampler.pending_seq(), None);

        let grown = sampler.stage(snap(&[("old@n", (1000, 500)), ("new@n", (140, 250))]));
        assert_eq!(delta_of(&grown, "new@n"), (40, 50));
        assert!(!grown.reset);
    }

    /// Xray 重启后旧用户名下暂时缺失：旧基线必须保留（重新出现且更小时按
    /// reset 全量上报），同时新用户在缺失期间首次出现的第一段仍要计入。
    #[test]
    fn restart_with_missing_old_user_still_counts_new_email_and_preserves_old_baseline() {
        let mut sampler = TrafficSampler::new();
        sampler.stage(snap(&[("old@n", (1000, 500))]));

        let new_only = sampler.stage(snap(&[("new@n", (100, 200))]));
        assert_eq!(delta_of(&new_only, "new@n"), (100, 200));
        assert!(!new_only.reset);
        sampler.ack();
        assert_eq!(
            sampler.baseline().get("old@n"),
            Some(&(1000, 500)),
            "快照缺失不能丢掉旧用户的已确认基线"
        );

        let reappeared = sampler.stage(snap(&[("old@n", (300, 100)), ("new@n", (100, 200))]));
        assert!(reappeared.reset, "旧用户重新出现且计数更小 = 计数器归零");
        assert_eq!(delta_of(&reappeared, "old@n"), (300, 100));
        assert_eq!(delta_of(&reappeared, "new@n"), (0, 0));
    }

    #[test]
    fn only_non_zero_deltas_are_reported() {
        let mut sampler = TrafficSampler::new();
        // 首轮只建立基线；先让三个用户以 0 计数进入基线。
        sampler.stage(snap(&[
            ("zero@n", (0, 0)),
            ("up@n", (0, 0)),
            ("down@n", (0, 0)),
        ]));

        let sample = sampler.stage(snap(&[
            ("zero@n", (0, 0)),
            ("up@n", (10, 0)),
            ("down@n", (0, 10)),
        ]));

        let emails: Vec<&str> = sample.deltas.iter().map(|d| d.email.as_str()).collect();
        assert_eq!(emails, vec!["down@n", "up@n"], "按 email 排序且不含零项");
    }

    #[test]
    fn counter_reset_reports_full_values() {
        let mut sampler = TrafficSampler::new();
        sampler.stage(snap(&[("a@n", (5000, 3000))]));

        let reset = sampler.stage(snap(&[("a@n", (800, 200))]));
        assert!(reset.reset, "now < last 应识别为 Xray 重启");
        assert_eq!(delta_of(&reset, "a@n"), (800, 200));
    }

    #[test]
    fn one_direction_reset_also_counts_as_reset() {
        let mut sampler = TrafficSampler::new();
        sampler.stage(snap(&[("a@n", (1000, 1000))]));

        // 上行变大、下行归零：任一方向倒退就按重置处理。
        let sample = sampler.stage(snap(&[("a@n", (2000, 10))]));
        assert!(sample.reset);
        assert_eq!(delta_of(&sample, "a@n"), (2000, 10));
    }

    #[test]
    fn empty_snapshot_does_not_drop_existing_baseline() {
        let mut sampler = TrafficSampler::new();
        sampler.stage(snap(&[("a@n", (1000, 500))]));

        // Xray 刚重启时可能短暂查不到任何用户；旧基线必须保留，
        // 等用户重新出现且计数更小时才能识别成「计数器归零」。
        assert!(sampler.stage(Snapshot::new()).deltas.is_empty());
        let reset = sampler.stage(snap(&[("a@n", (300, 100))]));
        assert!(reset.reset);
        assert_eq!(delta_of(&reset, "a@n"), (300, 100));
    }

    /// A7 核心：发送失败（没有 ack）时报告原样保留，重试沿用同一个 seq。
    #[test]
    fn unacked_report_is_retried_with_the_same_seq_and_no_new_sampling() {
        let mut sampler = TrafficSampler::new();
        sampler.stage(snap(&[("a@n", (1000, 500))]));

        let created = sampler
            .stage_report(snap(&[("a@n", (1500, 700))]))
            .expect("有增量必须产生待发送报告");
        assert_eq!(created.seq, 1);
        assert_eq!(pending_delta_of(&created, "a@n"), (500, 200));

        // 模拟 ws.send 失败：不调用 ack，直接进入下一轮。新快照不能混进同一
        // 个 seq，否则主控按 (boot_id, seq) 去重会丢掉后加的那部分字节。
        let retried = sampler
            .stage_report(snap(&[("a@n", (9000, 9000))]))
            .expect("未确认报告必须继续重试");
        assert_eq!(retried.seq, created.seq, "重试必须复用同一个 seq");
        assert_eq!(
            pending_delta_of(&retried, "a@n"),
            (500, 200),
            "未确认期间不能把新快照合并进同一个 seq"
        );

        // 发送成功后 ack：基线推进到报告对应快照，之后只报新的增量。
        sampler.ack();
        assert!(sampler.pending().is_none());
        let next = sampler
            .stage_report(snap(&[("a@n", (9000, 9000))]))
            .expect("ack 之后新快照才有增量");
        assert_eq!(next.seq, 2, "ack 之后才分配下一个序号");
        assert_eq!(pending_delta_of(&next, "a@n"), (7500, 8300));
    }

    /// 协议 35：发送成功 ≠ 落库成功。确认模式保留 pending，只有匹配的
    /// `TrafficAck` 才推进基线；错误 seq / 迟到重复确认都不能提前提交。
    #[test]
    fn confirmation_only_advances_the_matching_seq() {
        let mut sampler = TrafficSampler::new();
        sampler.stage(snap(&[("a@n", (1000, 500))]));
        let report = sampler
            .stage_report(snap(&[("a@n", (1500, 700))]))
            .expect("有增量必须产生待确认报告");

        // 发送成功：等待确认，基线仍是已确认的旧值。
        assert_eq!(sampler.sent(true), Some(report.seq));
        assert_eq!(sampler.pending_seq(), Some(report.seq));
        assert_eq!(
            sampler.baseline().get("a@n"),
            Some(&(1000, 500)),
            "未收到确认前不能推进基线"
        );

        // 错误 seq：忽略，pending 与基线都不变。
        assert!(!sampler.confirm(report.seq + 1), "错误 seq 必须忽略");
        assert!(sampler.has_pending());
        assert_eq!(sampler.baseline().get("a@n"), Some(&(1000, 500)));

        // 匹配 seq：提交基线，之后才允许分配下一个 seq。
        assert!(sampler.confirm(report.seq));
        assert!(!sampler.has_pending());
        assert_eq!(sampler.baseline().get("a@n"), Some(&(1500, 700)));

        // 迟到的重复确认没有副作用。
        assert!(!sampler.confirm(report.seq));
        assert_eq!(sampler.baseline().get("a@n"), Some(&(1500, 700)));
    }

    /// 协议 35：未确认期间重连/重试必须重发同一个 `seq` 和同一份增量，
    /// 主控按幂等键去重，既不丢字节也不重复计费。
    #[test]
    fn unconfirmed_report_replays_the_same_seq_after_reconnect() {
        let mut sampler = TrafficSampler::new();
        sampler.stage(snap(&[("a@n", (1000, 500))]));
        let created = sampler
            .stage_report(snap(&[("a@n", (1500, 700))]))
            .expect("待发送报告");
        assert_eq!(sampler.sent(true), Some(created.seq));

        // 模拟重连：新的等待状态，但 sampler 里 pending 仍在，直接重发。
        let replay = sampler
            .next_report("   ")
            .expect("pending 存在时不应执行采样命令")
            .expect("未确认报告必须重发");
        assert_eq!(replay.seq, created.seq, "重连后必须复用同一个 seq");
        assert_eq!(
            pending_delta_of(&replay, "a@n"),
            (500, 200),
            "重发必须是同一份增量"
        );
        assert_eq!(sampler.sent(true), Some(created.seq));

        assert!(sampler.confirm(created.seq));
        assert!(!sampler.has_pending());
    }

    /// 旧主控（协议 < 35）没有 `TrafficAck`：发送成功即推进基线，避免永远卡住。
    #[test]
    fn old_master_without_ack_advances_on_send() {
        let mut sampler = TrafficSampler::new();
        sampler.stage(snap(&[("a@n", (1000, 500))]));
        let report = sampler
            .stage_report(snap(&[("a@n", (1500, 700))]))
            .expect("待发送报告");

        assert_eq!(sampler.sent(false), None, "旧主控没有等待确认的 seq");
        assert!(
            !sampler.has_pending(),
            "旧主控不会回 ack，发送成功必须直接推进，否则永远停在 pending"
        );
        assert_eq!(sampler.baseline().get("a@n"), Some(&(1500, 700)));
        assert_eq!(sampler.pending_seq(), None);
        assert_eq!(report.seq, 1);
    }

    /// 未确认报告存在时，采样失败（命令坏掉）也不能把 pending 丢掉。
    #[test]
    fn failed_query_keeps_the_unacked_report() {
        let mut sampler = TrafficSampler::new();
        sampler.stage(snap(&[("a@n", (1000, 500))]));
        let created = sampler
            .stage_report(snap(&[("a@n", (1500, 700))]))
            .expect("待发送报告");

        // 空命令会失败；已有 pending 时根本不该去采样。
        let retried = sampler
            .next_report("   ")
            .expect("pending 存在时不应执行采样命令")
            .expect("必须返回未确认报告");
        assert_eq!(retried.seq, created.seq);
        assert_eq!(pending_delta_of(&retried, "a@n"), (500, 200));
    }

    /// 每个用例独立临时目录，Drop 时清理。
    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let dir =
                std::env::temp_dir().join(format!("pierwave-stats-test-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn script(&self) -> PathBuf {
            self.0.join("stats.sh")
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    fn write_script(path: &Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;

        std::fs::write(path, body).unwrap();
        let mut perms = std::fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(path, perms).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn failed_sample_does_not_overwrite_baseline() {
        let dir = TempDir::new();
        let script = dir.script();
        let command = format!("sh {}", script.display());
        let mut sampler = TrafficSampler::new();

        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(1000, 500)),
        );
        assert!(
            sampler.next_report(&command).unwrap().is_none(),
            "首轮只建立基线"
        );
        assert_eq!(sampler.baseline().get(EMAIL), Some(&(1000, 500)));

        // 输出不是 JSON：本轮失败，但基线保持 1000/500。
        write_script(&script, "#!/bin/sh\necho not-json\n");
        assert!(sampler.next_report(&command).is_err());
        assert_eq!(
            sampler.baseline().get(EMAIL),
            Some(&(1000, 500)),
            "失败轮次不能覆盖上一轮基线"
        );

        // 命令非零退出：同样不算基线。
        write_script(&script, "#!/bin/sh\necho boom >&2\nexit 1\n");
        assert!(sampler.next_report(&command).is_err());
        assert_eq!(sampler.baseline().get(EMAIL), Some(&(1000, 500)));

        // 恢复后应从旧基线继续，而不是把 3000 全量重报。
        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(3000, 1500)),
        );
        let report = sampler
            .next_report(&command)
            .unwrap()
            .expect("恢复后必须生成报告");
        assert_eq!(pending_delta_of(&report, EMAIL), (2000, 1000));
        assert!(!report.reset);
        assert!(sampler.baseline().get(EMAIL) == Some(&(1000, 500)));
        sampler.ack();
        assert_eq!(sampler.baseline().get(EMAIL), Some(&(3000, 1500)));
    }

    /// 已有 pending 等 ack 时，重启前仍要冻结新计数，但绝不能覆盖 pending。
    /// ack 后冻结快照按原顺序生成后续 seq，xray 重启/计数归零也不丢这段增量。
    #[cfg(unix)]
    #[test]
    fn freeze_while_pending_queues_snapshots_without_overwriting_the_pending_report() {
        let dir = TempDir::new();
        let script = dir.script();
        let command = format!("sh {}", script.display());
        let mut sampler = TrafficSampler::new();

        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(1000, 500)),
        );
        assert!(sampler.next_report(&command).unwrap().is_none());

        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(1500, 700)),
        );
        let first = sampler.next_report(&command).unwrap().unwrap();
        assert_eq!(first.seq, 1);
        assert_eq!(sampler.sent(true), Some(1));

        // 第一份报告还在等 ack 时执行 apply：冻结 4500/4500，不改 pending。
        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(4500, 4500)),
        );
        sampler.freeze(&command).unwrap();
        assert_eq!(sampler.pending_seq(), Some(1), "未 ack 时不得覆盖 pending");
        assert_eq!(
            pending_delta_of(sampler.pending().unwrap(), EMAIL),
            (500, 200),
            "pending 必须原样保留同一份增量"
        );
        assert!(sampler.has_frozen());
        assert_eq!(sampler.baseline().get(EMAIL), Some(&(1000, 500)));

        // 同一快照重复冻结不重复入队。
        sampler.freeze(&command).unwrap();
        assert_eq!(sampler.frozen.len(), 1);

        // 再来一次重启前的增量：继续排在队列后面。
        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(5000, 4600)),
        );
        sampler.freeze(&command).unwrap();
        assert_eq!(sampler.frozen.len(), 2);
        assert_eq!(sampler.pending_seq(), Some(1));

        // 采样命令坏掉也不能丢掉已冻结快照。
        write_script(&script, "#!/bin/sh\necho not-json\n");
        assert!(sampler.freeze(&command).is_err());
        assert_eq!(sampler.frozen.len(), 2);
        assert_eq!(sampler.pending_seq(), Some(1));

        // ack 后不再查询当前（可能已重启归零的）计数，先用冻结快照生成 seq=2。
        assert!(sampler.confirm(1));
        assert!(!sampler.has_pending());
        assert!(sampler.has_frozen());
        assert_eq!(
            sampler.baseline().get(EMAIL),
            Some(&(1500, 700)),
            "确认后基线推进到第一份报告的 snapshot"
        );
        let second = sampler
            .next_report("   ")
            .expect("有冻结快照时不应执行采样命令")
            .expect("ack 后必须把冻结快照变成下一份报告");
        assert_eq!(second.seq, 2);
        assert_eq!(pending_delta_of(&second, EMAIL), (3000, 3800));
        assert!(!second.reset);

        assert!(sampler.confirm(2));
        let third = sampler
            .next_report("   ")
            .unwrap()
            .expect("第二份冻结快照也要按顺序上报");
        assert_eq!(third.seq, 3);
        assert_eq!(pending_delta_of(&third, EMAIL), (500, 100));
        assert!(!sampler.has_frozen());
        assert!(sampler.confirm(3));
        assert_eq!(sampler.baseline().get(EMAIL), Some(&(5000, 4600)));
    }

    /// 独立周期采样：pending 期间单调增长的快照可以合并进队尾（总量不变、
    /// 长期断线队列不无限增长）；遇到计数器回退 / email 消失必须保留边界，
    /// ack 后按顺序上报，重启前的增量仍被计费。
    #[cfg(unix)]
    #[test]
    fn periodic_sampling_coalesces_monotonic_snapshots_and_keeps_reset_boundaries() {
        let dir = TempDir::new();
        let script = dir.script();
        let command = format!("sh {}", script.display());
        let mut sampler = TrafficSampler::new();

        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(1000, 500)),
        );
        assert!(sampler.next_report(&command).unwrap().is_none());
        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(1500, 700)),
        );
        let first = sampler.next_report(&command).unwrap().unwrap();
        assert_eq!(first.seq, 1);
        assert_eq!(sampler.sent(true), Some(1));

        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(2000, 800)),
        );
        sampler.sample_periodic(&command).unwrap();
        assert_eq!(sampler.frozen.len(), 1);
        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(3000, 900)),
        );
        sampler.sample_periodic(&command).unwrap();
        assert_eq!(
            sampler.frozen.len(),
            1,
            "单调增长的快照应合并进队尾，断线期间缓存不能无限堆积"
        );

        // 计数器回退（Xray 重启）必须作为新边界追加，不能覆盖队尾。
        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(100, 50)),
        );
        sampler.sample_periodic(&command).unwrap();
        assert_eq!(
            sampler.frozen.len(),
            2,
            "计数器回退必须保留旧快照，重启前增量不能丢"
        );

        assert!(sampler.confirm(1));
        let second = sampler
            .next_report("   ")
            .expect("有冻结快照时不应执行采样命令")
            .expect("ack 后必须生成下一份报告");
        assert_eq!(second.seq, 2);
        assert_eq!(pending_delta_of(&second, EMAIL), (1500, 200));
        assert!(!second.reset);
        assert!(sampler.confirm(2));
        let third = sampler
            .next_report("   ")
            .expect("有冻结快照时不应执行采样命令")
            .expect("回退边界必须产生 reset 报告");
        assert_eq!(third.seq, 3);
        assert_eq!(pending_delta_of(&third, EMAIL), (100, 50));
        assert!(third.reset);
    }

    /// 没有 pending 时 freeze 等价于采样暂存，供 apply/升级前立刻发送。
    #[cfg(unix)]
    #[test]
    fn freeze_without_pending_stages_a_report_for_immediate_send() {
        let dir = TempDir::new();
        let script = dir.script();
        let command = format!("sh {}", script.display());
        let mut sampler = TrafficSampler::new();

        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(1000, 500)),
        );
        sampler.freeze(&command).unwrap();
        assert!(!sampler.has_pending(), "首轮 freeze 只建立基线");

        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(1800, 900)),
        );
        sampler.freeze(&command).unwrap();
        assert_eq!(sampler.pending_seq(), Some(1));
        assert_eq!(
            pending_delta_of(sampler.pending().unwrap(), EMAIL),
            (800, 400)
        );
        // 发送路径取到的就是刚冻结的报告，不会再采一次。
        let replay = sampler.next_report("   ").unwrap().unwrap();
        assert_eq!(replay.seq, 1);
        assert_eq!(pending_delta_of(&replay, EMAIL), (800, 400));
    }

    #[cfg(unix)]
    #[test]
    fn empty_command_fails_without_touching_baseline() {
        let mut sampler = TrafficSampler::new();
        assert!(sampler.next_report("   ").is_err());
        assert!(sampler.baseline().is_empty());
    }

    /// P0：进程重启后必须用**同一个 boot_id / seq / 增量**重发 pending；
    /// ack 后 pending 从磁盘清掉、基线推进，重启也不会重复计费。
    #[test]
    fn persisted_pending_replays_same_boot_id_and_seq_after_restart() {
        let dir = TempDir::new();
        let token = "token-a";
        let mut first = TrafficSampler::load(&dir.0, token);
        first.stage(snap(&[("a@n", (1000, 500))]));
        let report = first
            .stage_report(snap(&[("a@n", (1500, 700))]))
            .expect("有增量必须产生待发送报告");
        let boot_id = first.boot_id().to_string();
        assert!(!boot_id.is_empty());
        drop(first);

        // 重启：同 token 读取 state_dir，pending 与 boot_id 原样恢复。
        let mut restarted = TrafficSampler::load(&dir.0, token);
        assert_eq!(restarted.boot_id(), boot_id, "重启后必须沿用同一个 boot_id");
        assert_eq!(restarted.pending_seq(), Some(report.seq));
        assert_eq!(
            pending_delta_of(restarted.pending().unwrap(), "a@n"),
            (500, 200)
        );
        // pending 存在时重发不执行采样，seq/增量都不变。
        let replay = restarted
            .next_report("   ")
            .expect("pending 存在时不应执行采样命令")
            .expect("持久化的未确认报告必须重发");
        assert_eq!(replay.seq, report.seq);
        assert_eq!(pending_delta_of(&replay, "a@n"), (500, 200));

        // ack 后 pending 清理并持久化基线；再次「重启」不能重发旧报告。
        assert!(restarted.confirm(report.seq));
        assert!(!restarted.has_pending());
        let after_ack: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(state_path(&dir.0)).unwrap()).unwrap();
        assert!(
            after_ack["staged"].is_null(),
            "ack 后文件里不能还有 pending"
        );
        drop(restarted);

        let mut third = TrafficSampler::load(&dir.0, token);
        assert_eq!(third.boot_id(), boot_id);
        assert!(!third.has_pending(), "ack 成功后磁盘里的 pending 必须清掉");
        assert_eq!(third.pending_seq(), None);
        assert_eq!(third.baseline().get("a@n"), Some(&(1500, 700)));

        // 相同计数不再产生报告（不重复计费）；新增量从已确认基线继续。
        assert!(third.stage_report(snap(&[("a@n", (1500, 700))])).is_none());
        let next = third
            .stage_report(snap(&[("a@n", (1800, 800))]))
            .expect("ack 后的新增量必须生成下一份报告");
        assert_eq!(next.seq, report.seq + 1);
        assert_eq!(pending_delta_of(&next, "a@n"), (300, 100));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(state_path(&dir.0))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "traffic-state.json 必须是 0600");
        }
        let raw = std::fs::read_to_string(state_path(&dir.0)).unwrap();
        let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(value["boot_id"], boot_id);
        assert_eq!(value["server_id"].as_str(), Some(""));
        assert_eq!(value["staged"]["seq"], report.seq + 1);
    }

    /// 损坏 / 语义不一致 / 换 token 的持久化文件都必须降级成「没有基线」：
    /// 不重发旧 seq，下一轮只建立基线，不会把历史累计值当成增量上报。
    #[test]
    fn corrupt_or_foreign_state_degrades_to_a_fresh_baseline() {
        let dir = TempDir::new();
        let mut valid = TrafficSampler::load(&dir.0, "token-a");
        valid.stage(snap(&[("a@n", (1000, 500))]));
        let report = valid.stage_report(snap(&[("a@n", (1500, 700))])).unwrap();
        let valid_raw = std::fs::read_to_string(state_path(&dir.0)).unwrap();
        assert_eq!(report.seq, 1);

        // 1) 根本不是 JSON。
        std::fs::write(state_path(&dir.0), "not-json").unwrap();
        let mut corrupt = TrafficSampler::load(&dir.0, "token-a");
        assert!(!corrupt.has_pending());
        assert_eq!(corrupt.pending_seq(), None);
        let first = corrupt.stage(snap(&[("a@n", (9000, 9000))]));
        assert!(first.deltas.is_empty(), "损坏后首轮只能建立基线");
        assert!(corrupt.pending().is_none());

        // 2) 合法 JSON 但语义不一致：baseline_established=false 却带 staged。
        let bad = serde_json::json!({
            "version": 1,
            "boot_id": "old-boot",
            "token_fingerprint": "token-a",
            "server_id": "",
            "seq": 9,
            "baseline_established": false,
            "last": {"a@n": [1000, 500]},
            "staged": {
                "seq": 9,
                "deltas": [{"email": "a@n", "uplink": 500, "downlink": 200}],
                "reset": false,
                "snapshot": {"a@n": [1500, 700]}
            },
            "frozen": []
        });
        std::fs::write(state_path(&dir.0), bad.to_string()).unwrap();
        let mut inconsistent = TrafficSampler::load(&dir.0, "token-a");
        assert!(!inconsistent.has_pending());
        assert_eq!(inconsistent.pending_seq(), None);
        let first = inconsistent.stage(snap(&[("a@n", (200, 100))]));
        assert!(first.deltas.is_empty());
        assert!(inconsistent.pending().is_none());

        // 3) 旧 token 的状态：即使文件完好也不能拿来上报。
        std::fs::write(state_path(&dir.0), &valid_raw).unwrap();
        let mut foreign = TrafficSampler::load(&dir.0, "token-b");
        assert!(!foreign.has_pending());
        assert_eq!(foreign.pending_seq(), None);
        let first = foreign.stage(snap(&[("a@n", (1000, 500))]));
        assert!(first.deltas.is_empty(), "换 token 后首轮只能建立基线");
    }

    /// reset（换服务器 / token）之前开始、reset 之后才返回的锁外采样必须
    /// 丢弃，不能把旧服务器的计数写进刚刚清空的基线。
    #[cfg(unix)]
    #[test]
    fn capture_started_before_reset_is_discarded_after_reset() {
        let dir = TempDir::new();
        let script = dir.script();
        let command = format!("sh {}", script.display());
        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(1000, 500)),
        );
        let mut sampler = TrafficSampler::new();
        let probe = sampler.capture_probe();
        let captured = probe.capture(&command).unwrap();
        sampler.reset();
        sampler
            .sample_periodic_from_captured(captured.clone())
            .unwrap();
        assert!(!sampler.has_pending());
        assert!(
            !sampler.baseline_established && sampler.baseline().is_empty(),
            "reset 前的旧采样不能重新建立基线"
        );
        assert!(
            sampler
                .next_report_from_captured(captured)
                .unwrap()
                .is_none(),
            "reset 前的旧采样不能再变成新服务器的报告"
        );

        // reset 后新开始的采样（新代次）必须正常建立基线。
        let fresh = sampler.capture_probe().capture(&command).unwrap();
        sampler.sample_periodic_from_captured(fresh).unwrap();
        assert!(sampler.baseline_established);
        assert_eq!(sampler.baseline().get(EMAIL), Some(&(1000, 500)));
    }

    /// 另一台服务器留下的 pending 在注册 Ack 绑定时必须丢弃，不能错账。
    #[test]
    fn binding_a_different_server_discards_persisted_pending() {
        let dir = TempDir::new();
        let mut sampler = TrafficSampler::load(&dir.0, "token-a");
        sampler.stage(snap(&[("a@n", (1000, 500))]));
        assert!(sampler.bind_server("srv-a"));
        let report = sampler.stage_report(snap(&[("a@n", (1500, 700))])).unwrap();
        drop(sampler);

        let mut rebound = TrafficSampler::load(&dir.0, "token-a");
        assert_eq!(rebound.pending_seq(), Some(report.seq));
        assert!(
            !rebound.bind_server("srv-b"),
            "服务器不同必须丢弃旧 pending"
        );
        assert!(!rebound.has_pending());
        assert!(rebound.baseline().is_empty());
        drop(rebound);
        let reloaded = TrafficSampler::load(&dir.0, "token-a");
        assert!(!reloaded.has_pending(), "丢弃后磁盘里也不能残留 pending");
    }

    /// 冻结队列也落盘：重启后先确认旧 seq，再按顺序转成后续 seq。
    #[cfg(unix)]
    #[test]
    fn persisted_frozen_queue_survives_restart_in_order() {
        let dir = TempDir::new();
        let script = dir.script();
        let command = format!("sh {}", script.display());
        let token = "token-a";

        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(1000, 500)),
        );
        let mut first = TrafficSampler::load(&dir.0, token);
        assert!(first.next_report(&command).unwrap().is_none());
        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(1500, 700)),
        );
        let report = first.next_report(&command).unwrap().unwrap();
        assert_eq!(first.sent(true), Some(report.seq));
        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(4500, 4500)),
        );
        first.freeze(&command).unwrap();
        assert!(first.has_frozen());
        drop(first);

        let mut restarted = TrafficSampler::load(&dir.0, token);
        assert_eq!(restarted.pending_seq(), Some(report.seq));
        assert!(restarted.has_frozen(), "冻结队列也必须跨进程恢复");
        assert!(restarted.confirm(report.seq));
        let second = restarted
            .next_report("   ")
            .expect("有冻结快照时不应执行采样命令")
            .expect("ack 后必须把冻结快照变成下一份报告");
        assert_eq!(second.seq, 2);
        assert_eq!(pending_delta_of(&second, EMAIL), (3000, 3800));
        assert!(restarted.confirm(2));
        assert_eq!(restarted.baseline().get(EMAIL), Some(&(4500, 4500)));
    }

    #[cfg(unix)]
    fn closed_local_port() -> u16 {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        port
    }

    /// 端口不可达时 TCP 探测必须快速失败：不执行（更不等待）原命令，不改
    /// 基线、不产生 pending；已有 pending 时 freeze 失败也不能丢掉它。
    #[cfg(unix)]
    #[test]
    fn unreachable_stats_port_fails_fast_without_running_command_or_touching_state() {
        let dir = TempDir::new();
        let script = dir.script();
        let log = dir.0.join("stats.ran");
        write_script(
            &script,
            &format!("#!/bin/sh\necho ran >> \"{}\"\nsleep 5\n", log.display()),
        );
        let port = closed_local_port();
        let command = format!("sh {} --server=127.0.0.1:{port}", script.display());
        let mut sampler = TrafficSampler::new();

        let started = Instant::now();
        assert!(
            sampler.next_report(&command).is_err(),
            "端口不可达必须按采样失败处理"
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(1),
            "TCP 探测失败必须快速返回，不能等命令的 3s dial 超时，实际 {elapsed:?}"
        );
        assert!(!log.exists(), "TCP 探测失败后不能执行原 statsquery 命令");
        assert!(sampler.baseline().is_empty());
        assert!(sampler.pending().is_none());

        sampler.stage(snap(&[("a@n", (1000, 500))]));
        let started = Instant::now();
        assert!(sampler.next_report(&command).is_err());
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(
            sampler.baseline().get("a@n"),
            Some(&(1000, 500)),
            "端口不可达不能推进/覆盖基线"
        );
        assert!(sampler.pending().is_none());

        let pending = sampler
            .stage_report(snap(&[("a@n", (1500, 700))]))
            .expect("有增量必须产生待发送报告");
        assert!(sampler.freeze(&command).is_err());
        assert_eq!(
            sampler.pending_seq(),
            Some(pending.seq),
            "端口不可达不能吞掉已有 pending"
        );
        assert_eq!(
            pending_delta_of(sampler.pending().unwrap(), "a@n"),
            (500, 200)
        );
        assert!(!sampler.has_frozen());
    }

    /// 端口能连上时必须继续执行原 statsquery 命令，不能误伤正常采样。
    #[cfg(unix)]
    #[test]
    fn open_stats_port_still_runs_stats_command() {
        let dir = TempDir::new();
        let script = dir.script();
        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(1000, 500)),
        );
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let command = format!("sh {} --server=127.0.0.1:{port}", script.display());
        let mut sampler = TrafficSampler::new();

        assert!(sampler.next_report(&command).unwrap().is_none());
        assert_eq!(sampler.baseline().get(EMAIL), Some(&(1000, 500)));
        drop(listener);
    }

    /// 命令卡住时按配置的超时（这里 200ms）结束，按采样失败处理，不推进
    /// 基线；已有 pending 时 freeze 超时同样不能吞掉 pending。
    #[cfg(unix)]
    #[test]
    fn hanging_stats_command_times_out_fast_without_touching_baseline_or_pending() {
        let dir = TempDir::new();
        let script = dir.script();
        write_script(&script, "#!/bin/sh\nexec sleep 5\n");
        let command = format!("sh {}", script.display());
        let mut sampler = TrafficSampler::new().with_query_timeout(Duration::from_millis(200));
        sampler.stage(snap(&[("a@n", (1000, 500))]));

        let started = Instant::now();
        let error = sampler.next_report(&command).unwrap_err();
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "超时后必须快速返回，实际 {elapsed:?}"
        );
        assert!(
            error.to_string().contains("超时") || error.to_string().contains("timed out"),
            "{error:#}"
        );
        assert_eq!(sampler.baseline().get("a@n"), Some(&(1000, 500)));
        assert!(sampler.pending().is_none());

        let pending = sampler
            .stage_report(snap(&[("a@n", (1500, 700))]))
            .expect("有增量必须产生待发送报告");
        let started = Instant::now();
        assert!(sampler.freeze(&command).is_err());
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(sampler.pending_seq(), Some(pending.seq));
        assert!(!sampler.has_frozen());
        assert_eq!(
            pending_delta_of(sampler.pending().unwrap(), "a@n"),
            (500, 200)
        );
    }

    /// 解析 systemd 的 MainPID + 启动时间；MainPID=0（未运行）不算 generation。
    #[test]
    fn parses_systemd_process_generation() {
        let generation =
            parse_process_generation("MainPID=12345\nExecMainStartTimestampMonotonic=987654321\n")
                .expect("有 pid 与启动时间时必须得到 generation");
        assert!(
            generation.ends_with("12345:987654321"),
            "generation 必须包含 pid 与启动时间: {generation}"
        );
        assert_eq!(
            parse_process_generation("MainPID=0\nExecMainStartTimestampMonotonic=987\n"),
            None,
            "没有主进程时不能把 0 当成 generation"
        );
        assert_eq!(parse_process_generation("garbage\n"), None);
    }

    /// generation 变化（xray 重启）且新计数已经超过旧基线：必须整份上报新值，
    /// 不能拿旧基线做差分；同一 generation 仍按正常差分，不重复。
    #[cfg(unix)]
    #[test]
    fn generation_change_reports_full_new_counters_even_above_old_baseline() {
        let dir = TempDir::new();
        let script = dir.script();
        let command = format!("sh {}", script.display());
        let generation = Arc::new(std::sync::Mutex::new("g1".to_string()));
        let probe_generation = Arc::clone(&generation);
        let mut sampler = TrafficSampler::new().with_generation_probe(move || {
            Some(
                probe_generation
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone(),
            )
        });

        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(1000, 500)),
        );
        assert!(sampler.next_report(&command).unwrap().is_none());
        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(1300, 600)),
        );
        let first = sampler.next_report(&command).unwrap().unwrap();
        assert_eq!(pending_delta_of(&first, EMAIL), (300, 100));
        assert!(sampler.confirm(first.seq));

        // xray 被看门狗 / 外部重启：新进程的计数从 0 涨到超过旧基线 1300/600。
        *generation.lock().unwrap() = "g2".to_string();
        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(5000, 4000)),
        );
        let restarted = sampler.next_report(&command).unwrap().unwrap();
        assert!(restarted.reset, "generation 变化必须标记 reset");
        assert_eq!(
            pending_delta_of(&restarted, EMAIL),
            (5000, 4000),
            "新进程的整份计数都是新流量，不能被旧基线减掉"
        );
        assert!(sampler.confirm(restarted.seq));

        // 同一 generation 的后续采样仍按正常差分，不会重复上报整份值。
        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(5200, 4100)),
        );
        let next = sampler.next_report(&command).unwrap().unwrap();
        assert!(!next.reset);
        assert_eq!(pending_delta_of(&next, EMAIL), (200, 100));
    }

    /// pending 未确认期间 xray 重启：旧 pending 原样保留，重启前冻结的旧段
    /// 与重启后的新段按顺序用后续 seq 上报；总和 = 重启前 + 重启后，不丢不重。
    #[cfg(unix)]
    #[test]
    fn pending_generation_change_keeps_old_report_and_queues_new_segments() {
        let dir = TempDir::new();
        let script = dir.script();
        let command = format!("sh {}", script.display());
        let generation = Arc::new(std::sync::Mutex::new("g1".to_string()));
        let probe_generation = Arc::clone(&generation);
        let mut sampler = TrafficSampler::new().with_generation_probe(move || {
            Some(
                probe_generation
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone(),
            )
        });

        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(1000, 500)),
        );
        assert!(sampler.next_report(&command).unwrap().is_none());
        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(1500, 700)),
        );
        let first = sampler.next_report(&command).unwrap().unwrap();
        assert_eq!(first.seq, 1);
        assert!(sampler.sent(true) == Some(1));

        // 看门狗重启前冻结：旧进程还多出了 300/200 未上报。
        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(1800, 900)),
        );
        sampler.freeze(&command).unwrap();
        assert_eq!(sampler.pending_seq(), Some(1), "未确认 pending 不得被覆盖");
        assert_eq!(
            pending_delta_of(sampler.pending().unwrap(), EMAIL),
            (500, 200)
        );
        assert_eq!(sampler.frozen.len(), 1);

        // 重启后新进程计数器从 0 涨到超过旧基线（1800/900）。
        *generation.lock().unwrap() = "g2".to_string();
        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(3000, 2000)),
        );
        sampler.sample_periodic(&command).unwrap();
        assert_eq!(sampler.pending_seq(), Some(1));
        assert_eq!(
            sampler.frozen.len(),
            2,
            "generation 变化不能把重启前后两段合并成一份"
        );

        assert!(sampler.confirm(1));
        let second = sampler.next_report("   ").unwrap().unwrap();
        assert_eq!(second.seq, 2);
        assert_eq!(pending_delta_of(&second, EMAIL), (300, 200));
        assert!(!second.reset);
        assert!(sampler.confirm(2));
        let third = sampler.next_report("   ").unwrap().unwrap();
        assert_eq!(third.seq, 3);
        assert!(third.reset, "新 generation 的下一段必须整份上报");
        assert_eq!(pending_delta_of(&third, EMAIL), (3000, 2000));
        assert!(sampler.confirm(3));

        // 总上报量 =（1800-1000）+ 3000 = 3800 /（900-500）+ 2000 = 2400。
        let total: (u64, u64) = [first, second, third]
            .iter()
            .fold((0, 0), |(up, down), report| {
                let (shift_up, shift_down) = pending_delta_of(report, EMAIL);
                (up + shift_up, down + shift_down)
            });
        assert_eq!(total, (3800, 2400));

        // 重启后同一 generation 继续正常差分。
        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(3200, 2100)),
        );
        let next = sampler.next_report(&command).unwrap().unwrap();
        assert!(!next.reset);
        assert_eq!(pending_delta_of(&next, EMAIL), (200, 100));
    }

    /// 冻结队列里快照的 generation 必须落盘：Agent 进程在 pending 未确认时
    /// 重启后仍能识别 frozen 快照来自 xray 新进程，按整份值而不是旧基线差分。
    #[cfg(unix)]
    #[test]
    fn frozen_generation_survives_sampler_reload() {
        let dir = TempDir::new();
        let script = dir.script();
        let command = format!("sh {}", script.display());
        let token = "token-fp";

        let generation = Arc::new(std::sync::Mutex::new("g1".to_string()));
        let probe_generation = Arc::clone(&generation);
        let mut sampler = TrafficSampler::load(&dir.0, token).with_generation_probe(move || {
            Some(
                probe_generation
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone(),
            )
        });
        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(1000, 500)),
        );
        assert!(sampler.next_report(&command).unwrap().is_none());
        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(1500, 700)),
        );
        let first = sampler.next_report(&command).unwrap().unwrap();
        *generation.lock().unwrap() = "g2".to_string();
        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(4000, 3000)),
        );
        sampler.sample_periodic(&command).unwrap();
        assert_eq!(sampler.frozen.len(), 1);
        drop(sampler);

        let mut reloaded =
            TrafficSampler::load(&dir.0, token).with_generation_probe(|| Some("g2".to_string()));
        assert_eq!(reloaded.pending_seq(), Some(first.seq));
        assert!(reloaded.confirm(first.seq));
        let second = reloaded.next_report("   ").unwrap().unwrap();
        assert!(second.reset, "持久化的 generation 必须让重启后的段整份上报");
        assert_eq!(pending_delta_of(&second, EMAIL), (4000, 3000));
    }

    /// 生成一个足够大的快照：每条 email 约 200 字节，5000 个用户完整 JSON
    /// 超过主控 1 MiB 上限，必须触发分块。
    fn large_snapshot(users: usize) -> Snapshot {
        (0..users)
            .map(|index| {
                let email = format!("user-{index:05}-{}.example.test", "x".repeat(180));
                (email, (1_000_000 + index as u64, 2_000_000 + index as u64))
            })
            .collect()
    }

    fn expected_deltas(snapshot: &Snapshot) -> Vec<TrafficDelta> {
        let mut deltas: Vec<TrafficDelta> = snapshot
            .iter()
            .map(|(email, &(uplink, downlink))| TrafficDelta {
                email: email.clone(),
                uplink,
                downlink,
            })
            .collect();
        deltas.sort_by(|left, right| left.email.cmp(&right.email));
        deltas
    }

    fn delta_keys(deltas: &[TrafficDelta]) -> Vec<(String, u64, u64)> {
        deltas
            .iter()
            .map(|delta| (delta.email.clone(), delta.uplink, delta.downlink))
            .collect()
    }

    /// 注入可变 generation 序列：每次 capture 消耗两次（采样前 / 采样后），
    /// 队列为空时返回 None，测试末尾断言全部读完以证明两次都读了。
    type GenerationReads = Arc<std::sync::Mutex<std::collections::VecDeque<Option<String>>>>;

    fn scripted_generation(values: &[Option<&str>]) -> GenerationReads {
        Arc::new(std::sync::Mutex::new(
            values
                .iter()
                .map(|value| value.map(str::to_string))
                .collect(),
        ))
    }

    fn generation_probe(
        reads: &GenerationReads,
    ) -> impl Fn() -> Option<String> + Send + Sync + 'static {
        let reads = Arc::clone(reads);
        move || {
            reads
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .pop_front()
                .flatten()
        }
    }

    /// 第 17 轮审计 A：xray 恰在「读 stats」期间重启（g_before != g_after）时，
    /// 旧快照必须被丢弃，不产生报告、不改基线；下一轮新进程的整份计数只计一次。
    #[cfg(unix)]
    #[test]
    fn generation_change_during_stats_read_discards_sample_and_counts_new_process_once() {
        let dir = TempDir::new();
        let script = dir.script();
        let command = format!("sh {}", script.display());
        let reads = scripted_generation(&[
            Some("g0"),
            Some("g0"), // 建立基线
            Some("g0"),
            Some("g1"), // 读 stats 期间 xray 重启
            Some("g1"),
            Some("g1"), // 新进程快照：两次都 g1
            Some("g1"),
            Some("g1"), // 同 generation 不变
        ]);
        let mut sampler = TrafficSampler::new().with_generation_probe(generation_probe(&reads));

        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(1000, 500)),
        );
        assert!(sampler.next_report(&command).unwrap().is_none());
        assert_eq!(sampler.baseline().get(EMAIL), Some(&(1000, 500)));

        // 旧进程的最后一份快照（1500/700），但读 stats 前后 generation 变了。
        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(1500, 700)),
        );
        let error = sampler.next_report(&command).unwrap_err();
        assert!(
            format!("{error:#}").contains("generation"),
            "错误必须说明 generation 变化: {error:#}"
        );
        assert!(sampler.pending().is_none());
        assert_eq!(sampler.pending_seq(), None);
        assert_eq!(sampler.seq, 0, "丢弃的采样不能占用 seq");
        assert_eq!(
            sampler.baseline().get(EMAIL),
            Some(&(1000, 500)),
            "丢弃的采样不能推进 / 覆盖基线"
        );

        // 新进程计数从 0 涨到 3000/2000（已超过旧基线）：整份只报一次。
        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(3000, 2000)),
        );
        let restarted = sampler.next_report(&command).unwrap().unwrap();
        assert!(restarted.reset, "新 generation 必须标记 reset");
        assert_eq!(pending_delta_of(&restarted, EMAIL), (3000, 2000));
        assert!(sampler.confirm(restarted.seq));
        assert_eq!(sampler.baseline().get(EMAIL), Some(&(3000, 2000)));

        // 同一 generation 的下一轮没有新增量：不能再把整份新值重复上报。
        assert!(sampler.next_report(&command).unwrap().is_none());
        assert_eq!(sampler.pending_seq(), None);
        assert!(
            reads
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .is_empty(),
            "每次 capture 必须恰好读两次 generation"
        );
    }

    /// 第 17 轮审计 A：配置了探针但「读 stats 后」返回 None 时，不能当成同一
    /// generation 继续；跳过本轮且不推进基线，下一轮恢复后只正常计一次。
    #[cfg(unix)]
    #[test]
    fn generation_probe_none_after_stats_skips_without_double_counting() {
        let dir = TempDir::new();
        let script = dir.script();
        let command = format!("sh {}", script.display());
        let reads = scripted_generation(&[
            Some("g0"),
            Some("g0"), // 基线
            Some("g0"),
            None, // 读 stats 之后探针失败
            Some("g0"),
            Some("g0"), // 恢复：仍同一 generation
            Some("g0"),
            Some("g0"), // 计数不变
        ]);
        let mut sampler = TrafficSampler::new().with_generation_probe(generation_probe(&reads));

        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(1000, 500)),
        );
        assert!(sampler.next_report(&command).unwrap().is_none());

        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(1500, 700)),
        );
        let error = sampler.next_report(&command).unwrap_err();
        assert!(format!("{error:#}").contains("generation"), "{error:#}");
        assert!(sampler.pending().is_none());
        assert_eq!(sampler.seq, 0);
        assert_eq!(
            sampler.baseline().get(EMAIL),
            Some(&(1000, 500)),
            "None 轮次不能更新基线 / pending"
        );

        // 恢复后从旧基线正常差分，只报 500/200 一次。
        let recovered = sampler.next_report(&command).unwrap().unwrap();
        assert_eq!(recovered.seq, 1);
        assert_eq!(pending_delta_of(&recovered, EMAIL), (500, 200));
        assert!(!recovered.reset);
        assert!(sampler.confirm(recovered.seq));
        assert_eq!(sampler.baseline().get(EMAIL), Some(&(1500, 700)));
        assert!(sampler.next_report(&command).unwrap().is_none());
        assert!(reads
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_empty());
    }

    /// 第 17 轮审计 A：读 stats **之前**探针返回 None 时连命令都不能执行，
    /// 本轮直接跳过且不动任何状态。
    #[cfg(unix)]
    #[test]
    fn generation_probe_none_before_stats_skips_without_running_query() {
        let dir = TempDir::new();
        let script = dir.script();
        let marker = dir.0.join("stats.ran");
        let command = format!("sh {}", script.display());
        let reads = scripted_generation(&[
            Some("g0"),
            Some("g0"), // 基线
            None,       // 读 stats 之前探针失败：不执行命令，也不读第二次
            Some("g0"),
            Some("g0"), // 恢复
        ]);
        let mut sampler = TrafficSampler::new().with_generation_probe(generation_probe(&reads));

        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(1000, 500)),
        );
        assert!(sampler.next_report(&command).unwrap().is_none());

        write_script(
            &script,
            &format!(
                "#!/bin/sh\ntouch \"{}\"\ncat <<'JSON'\n{}\nJSON\n",
                marker.display(),
                json(1500, 700)
            ),
        );
        let error = sampler.next_report(&command).unwrap_err();
        assert!(format!("{error:#}").contains("generation"), "{error:#}");
        assert!(
            !marker.exists(),
            "采样前 generation 读取失败时不能执行 statsquery"
        );
        assert_eq!(sampler.baseline().get(EMAIL), Some(&(1000, 500)));
        assert!(sampler.pending().is_none());

        let report = sampler.next_report(&command).unwrap().unwrap();
        assert_eq!(pending_delta_of(&report, EMAIL), (500, 200));
        assert!(marker.exists());
        assert!(reads
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_empty());
    }

    /// 探针从未成功过（Linux 上 xray 不由 systemd 管理 / CI e2e）：两次读
    /// 都为 None 时退回旧的计数器差分逻辑，不能永久停采、让流量一直为 0。
    #[cfg(unix)]
    #[test]
    fn generation_probe_that_never_works_falls_back_to_counter_logic() {
        let dir = TempDir::new();
        let script = dir.script();
        let command = format!("sh {}", script.display());
        let reads = scripted_generation(&[
            None, None, // 从未读到 generation：建立基线（旧行为）
            None, None, // 后续仍读不到：用计数器差分
        ]);
        let mut sampler = TrafficSampler::new().with_generation_probe(generation_probe(&reads));

        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(1000, 500)),
        );
        assert!(sampler.next_report(&command).unwrap().is_none());
        assert_eq!(sampler.baseline().get(EMAIL), Some(&(1000, 500)));
        assert!(sampler.last_generation.is_none());

        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(1500, 700)),
        );
        let report = sampler.next_report(&command).unwrap().unwrap();
        assert_eq!(pending_delta_of(&report, EMAIL), (500, 200));
        assert!(!report.reset, "从未读过 generation 时走计数器差分");
        assert!(sampler.confirm(report.seq));
        assert_eq!(sampler.baseline().get(EMAIL), Some(&(1500, 700)));
        assert!(reads
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_empty());
    }

    /// 第 17 轮审计 A：探针一次 None 不能抹掉已知 generation；之后读到新
    /// generation 时新进程的整份计数只报一次，不能重复计。
    #[cfg(unix)]
    #[test]
    fn generation_probe_none_does_not_swallow_a_new_generation() {
        let dir = TempDir::new();
        let script = dir.script();
        let command = format!("sh {}", script.display());
        let reads = scripted_generation(&[
            Some("g0"),
            Some("g0"), // 基线 g0
            Some("g1"),
            None, // 读 stats 后失败；此时 stats 已来自新进程
            Some("g1"),
            Some("g1"), // 新 generation 被完整接受一次
            Some("g1"),
            Some("g1"), // 同 generation 不变
        ]);
        let mut sampler = TrafficSampler::new().with_generation_probe(generation_probe(&reads));

        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(1000, 500)),
        );
        assert!(sampler.next_report(&command).unwrap().is_none());

        // 新进程计数 3000/2000，但本轮探针返回 None -> 丢弃。
        write_script(
            &script,
            &format!("#!/bin/sh\ncat <<'JSON'\n{}\nJSON\n", json(3000, 2000)),
        );
        assert!(sampler.next_report(&command).is_err());
        assert!(sampler.pending().is_none());
        assert_eq!(sampler.baseline().get(EMAIL), Some(&(1000, 500)));

        // 下一轮两次都读到 g1：对比保留的旧 generation g0 → 整份 3000/2000。
        let restarted = sampler.next_report(&command).unwrap().unwrap();
        assert!(restarted.reset);
        assert_eq!(pending_delta_of(&restarted, EMAIL), (3000, 2000));
        assert!(sampler.confirm(restarted.seq));
        assert_eq!(sampler.baseline().get(EMAIL), Some(&(3000, 2000)));
        // 同 generation + 同计数：不能再次全量。
        assert!(sampler.next_report(&command).unwrap().is_none());
        assert!(reads
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_empty());
    }

    /// 分块预算估算必须与真实 `AgentMessage::Traffic` 序列化长度一致。
    #[test]
    fn chunk_frame_size_estimate_matches_serialized_agent_message() {
        let deltas = vec![
            TrafficDelta {
                email: "a@n".into(),
                uplink: 1,
                downlink: 2,
            },
            TrafficDelta {
                email: "b@n".into(),
                uplink: 3,
                downlink: 4,
            },
            TrafficDelta {
                email: "c@n".into(),
                uplink: 5,
                downlink: 6,
            },
        ];
        let seq = 42;
        let base = traffic_frame_len_without_deltas(seq, "boot-x").unwrap();
        let actual = serde_json::to_vec(&AgentMessage::Traffic(TrafficReport {
            seq,
            boot_id: "boot-x".into(),
            deltas: deltas.clone(),
        }))
        .unwrap()
        .len();
        let estimated = base
            + deltas
                .iter()
                .map(|delta| serde_json::to_vec(delta).unwrap().len())
                .sum::<usize>()
            + deltas.len()
            - 1;
        assert_eq!(actual, estimated);
    }

    /// 第 17 轮审计 B：>1 MiB 的增量拆成多个完整 JSON < 1 MiB 的分块，
    /// 每块独立 seq / 相同 boot_id；不丢不重不拆单条 delta；所有块都确认后
    /// 才提交基线。
    #[test]
    fn large_report_splits_into_sub_limit_frames_and_requires_all_chunk_acks() {
        let mut sampler = TrafficSampler::new();
        sampler.stage(Snapshot::new());
        let snapshot = large_snapshot(5000);
        let expected = expected_deltas(&snapshot);
        let full_len = serde_json::to_vec(&AgentMessage::Traffic(TrafficReport {
            seq: 1,
            boot_id: sampler.boot_id().to_string(),
            deltas: expected.clone(),
        }))
        .unwrap()
        .len();
        assert!(
            full_len > 1024 * 1024,
            "测试夹具必须超过 1 MiB 主控上限，实际 {full_len}"
        );

        let sample = sampler.stage(snapshot.clone());
        assert_eq!(delta_keys(&sample.deltas), delta_keys(&expected));
        let chunks: Vec<PendingReport> = sampler
            .staged
            .as_ref()
            .expect("大报告必须产生 pending")
            .chunks
            .iter()
            .map(|chunk| chunk.report.clone())
            .collect();
        assert!(chunks.len() >= 2, "超过 1 MiB 必须拆成多块");
        assert_eq!(
            chunks.iter().map(|chunk| chunk.seq).collect::<Vec<_>>(),
            (1..=chunks.len() as u64).collect::<Vec<_>>(),
            "每块必须分配唯一且连续的新 seq"
        );
        assert!(sampler.has_pending());
        assert!(sampler.baseline().is_empty());
        assert_eq!(sampler.pending_seq(), Some(1));

        let mut collected = Vec::new();
        for chunk in &chunks {
            assert!(!chunk.deltas.is_empty());
            let frame_len = serde_json::to_vec(&AgentMessage::Traffic(TrafficReport {
                seq: chunk.seq,
                boot_id: sampler.boot_id().to_string(),
                deltas: chunk.deltas.clone(),
            }))
            .unwrap()
            .len();
            assert!(
                frame_len <= TRAFFIC_REPORT_MAX_FRAME_BYTES,
                "分块 seq={} 是 {frame_len} 字节，超过单帧预算",
                chunk.seq
            );
            assert!(
                frame_len < 1024 * 1024,
                "分块 seq={} 是 {frame_len} 字节，会触发主控 1 MiB 断连",
                chunk.seq
            );
            collected.extend(chunk.deltas.iter().cloned());
        }
        collected.sort_by(|left, right| left.email.cmp(&right.email));
        assert_eq!(
            delta_keys(&collected),
            delta_keys(&expected),
            "分块必须完整覆盖原增量：不丢、不重、不拆开单条 TrafficDelta"
        );

        // 逐块确认：只要还有未确认块，基线绝不能推进。
        for (index, chunk) in chunks.iter().enumerate() {
            assert!(sampler.confirm(chunk.seq));
            if index + 1 < chunks.len() {
                assert!(sampler.has_pending());
                assert!(
                    sampler.baseline().is_empty(),
                    "还有分块未确认时不得提交完整快照"
                );
                assert_eq!(sampler.pending_seq(), Some(chunks[index + 1].seq));
            }
        }
        assert!(!sampler.has_pending());
        assert_eq!(sampler.pending_seq(), None);
        assert_eq!(sampler.baseline(), &snapshot, "全部确认后才提交完整快照");
        assert_eq!(sampler.seq, chunks.last().unwrap().seq);
    }

    /// 第 17 轮审计 B：分块确认可以乱序；重复 / 未知确认幂等且不影响 pending。
    #[test]
    fn out_of_order_and_duplicate_chunk_acks_commit_only_after_all_chunks() {
        let mut sampler = TrafficSampler::new();
        sampler.stage(Snapshot::new());
        let snapshot = large_snapshot(5000);
        sampler.stage(snapshot.clone());
        let seqs: Vec<u64> = sampler
            .staged
            .as_ref()
            .unwrap()
            .chunks
            .iter()
            .map(|chunk| chunk.report.seq)
            .collect();
        assert!(seqs.len() >= 2);
        let last = *seqs.last().unwrap();

        assert!(!sampler.confirm(0), "未知 seq 必须忽略");
        assert!(!sampler.confirm(last + 100), "未来 seq 必须忽略");
        assert!(sampler.confirm(last), "最后一块可以先确认（乱序）");
        assert!(!sampler.confirm(last), "重复确认必须幂等返回 false");
        assert!(sampler.has_pending());
        assert!(
            sampler.baseline().is_empty(),
            "只确认一部分分块不能提交快照"
        );
        assert_eq!(sampler.pending_seq(), Some(seqs[0]));

        // 其余块倒序确认；只留第一块最后确认。
        for seq in seqs[1..seqs.len() - 1].iter().rev() {
            assert!(sampler.confirm(*seq));
            assert!(sampler.has_pending());
            assert!(sampler.baseline().is_empty());
        }
        if seqs.len() > 2 {
            assert!(!sampler.confirm(seqs[1]), "已确认块的重复确认同样幂等");
        }
        assert!(sampler.has_pending());
        assert!(sampler.baseline().is_empty());

        assert!(sampler.confirm(seqs[0]));
        assert!(!sampler.has_pending());
        assert_eq!(sampler.baseline(), &snapshot);
        assert!(!sampler.confirm(seqs[0]), "全部确认后的迟到确认无副作用");
        assert_eq!(sampler.baseline(), &snapshot);
    }

    /// 第 17 轮审计 B：部分分块确认后崩溃 / 重启，重载只补发未确认块（同
    /// boot_id / seq）；全部（倒序）确认后才提交基线；再次重启不重发。
    #[test]
    fn partially_acked_chunks_survive_reload_and_only_unacked_chunks_replay() {
        let dir = TempDir::new();
        let token = "token-chunk";
        let mut sampler = TrafficSampler::load(&dir.0, token);
        sampler.stage(Snapshot::new());
        let snapshot = large_snapshot(5000);
        let expected = expected_deltas(&snapshot);
        sampler.stage(snapshot.clone());
        let chunks: Vec<PendingReport> = sampler
            .staged
            .as_ref()
            .unwrap()
            .chunks
            .iter()
            .map(|chunk| chunk.report.clone())
            .collect();
        assert!(chunks.len() >= 3, "测试需要至少 3 块");
        let boot_id = sampler.boot_id().to_string();
        let acked = [chunks[0].seq, chunks[2].seq];
        assert!(sampler.confirm(chunks[0].seq));
        assert!(sampler.confirm(chunks[2].seq), "乱序确认也要能落盘");
        drop(sampler);

        // 「崩溃后」重载：已确认块保留为已确认，基线仍未提交。
        let mut reloaded = TrafficSampler::load(&dir.0, token);
        assert_eq!(reloaded.boot_id(), boot_id);
        assert_eq!(reloaded.seq, chunks.last().unwrap().seq);
        assert!(reloaded.has_pending());
        assert!(
            reloaded.baseline().is_empty(),
            "部分确认的崩溃恢复不能提交完整快照"
        );
        let remaining: Vec<PendingReport> = reloaded
            .staged
            .as_ref()
            .unwrap()
            .chunks
            .iter()
            .filter(|chunk| !chunk.acked)
            .map(|chunk| chunk.report.clone())
            .collect();
        let expected_remaining: Vec<PendingReport> = chunks
            .iter()
            .filter(|chunk| !acked.contains(&chunk.seq))
            .cloned()
            .collect();
        assert_eq!(
            remaining.iter().map(|chunk| chunk.seq).collect::<Vec<_>>(),
            expected_remaining
                .iter()
                .map(|chunk| chunk.seq)
                .collect::<Vec<_>>(),
            "重载后只能补发未确认块，且沿用原 seq"
        );
        assert_eq!(reloaded.pending_seq(), Some(expected_remaining[0].seq));
        let ready = reloaded.take_ready_reports().unwrap();
        assert_eq!(
            ready.iter().map(|chunk| chunk.seq).collect::<Vec<_>>(),
            expected_remaining
                .iter()
                .map(|chunk| chunk.seq)
                .collect::<Vec<_>>(),
            "发送路径只能取到未确认分块"
        );

        // 未确认块倒序确认；仍然全部确认后才提交基线。
        for (index, chunk) in expected_remaining.iter().rev().enumerate() {
            assert!(reloaded.confirm(chunk.seq));
            if index + 1 < expected_remaining.len() {
                assert!(reloaded.has_pending());
                assert!(reloaded.baseline().is_empty());
            }
        }
        assert!(!reloaded.has_pending());
        assert_eq!(reloaded.baseline(), &snapshot);
        // 已确认块 + 未确认块合起来正好是完整增量（没有漏计 / 重复计）。
        let mut all = Vec::new();
        for chunk in chunks.iter().filter(|chunk| acked.contains(&chunk.seq)) {
            all.extend(chunk.deltas.iter().cloned());
        }
        for chunk in &expected_remaining {
            all.extend(chunk.deltas.iter().cloned());
        }
        all.sort_by(|left, right| left.email.cmp(&right.email));
        assert_eq!(delta_keys(&all), delta_keys(&expected));
        drop(reloaded);

        // 再次重启：所有分块都确认过，基线已落盘，不再重发任何块。
        let mut restarted = TrafficSampler::load(&dir.0, token);
        assert!(!restarted.has_pending());
        assert_eq!(restarted.baseline(), &snapshot);
        assert!(restarted.take_ready_reports().unwrap().is_empty());
        let persisted: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(state_path(&dir.0)).unwrap()).unwrap();
        assert_eq!(persisted["version"], 2, "分块状态写回版本 2");
    }

    /// 第 17 轮审计 B：单条 delta 自身超过一帧预算时必须安全报错——不生成
    /// 永远超限的帧、不修改基线 / pending / seq，后续正常增量仍可上报。
    #[test]
    fn oversized_single_delta_is_rejected_without_touching_state() {
        let mut sampler = TrafficSampler::new();
        sampler.stage(Snapshot::new());
        let huge_email = format!("{}@example.test", "z".repeat(600 * 1024));
        let oversized = snap(&[(huge_email.as_str(), (10, 20))]);
        let captured = Captured {
            snapshot: oversized,
            generation: None,
            epoch: sampler.state_epoch,
        };
        let error = sampler.next_reports_from_captured(captured).unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("TrafficDelta") || message.contains("单帧"),
            "必须明确报出单条 delta 超限: {message}"
        );
        assert!(sampler.staged.is_none());
        assert!(!sampler.has_pending());
        assert_eq!(sampler.seq, 0, "失败的轮次不能占用 seq");
        assert!(sampler.baseline().is_empty());

        // 状态未被污染：紧接着的正常快照仍从同一基线出报告。
        let normal = sampler
            .stage_report(snap(&[("ok@n", (5, 7))]))
            .expect("正常增量必须还能上报");
        assert_eq!(normal.seq, 1);
        assert_eq!(pending_delta_of(&normal, "ok@n"), (5, 7));
        assert!(sampler.confirm(normal.seq));
        assert_eq!(sampler.baseline().get("ok@n"), Some(&(5, 7)));
    }

    /// 小报告仍然是单条（一个分块），seq / 确认 / 基线行为不变。
    #[test]
    fn small_report_stays_a_single_chunk() {
        let mut sampler = TrafficSampler::new();
        sampler.stage(snap(&[("a@n", (10, 20))]));
        let report = sampler
            .stage_report(snap(&[("a@n", (15, 30))]))
            .expect("小报告必须产生 pending");
        assert_eq!(
            sampler.staged.as_ref().unwrap().chunks.len(),
            1,
            "小报告不得被拆块"
        );
        assert_eq!(report.seq, 1);
        assert_eq!(pending_delta_of(&report, "a@n"), (5, 10));
        assert!(sampler.confirm(report.seq));
        assert_eq!(sampler.baseline().get("a@n"), Some(&(15, 30)));
    }

    /// 旧版（v1）单块 `traffic-state.json` 必须可读：按一个未确认分块恢复，
    /// 确认后正常提交基线并写回版本 2。
    #[test]
    fn legacy_v1_single_chunk_state_still_loads() {
        let dir = TempDir::new();
        let legacy = serde_json::json!({
            "version": 1,
            "boot_id": "legacy-boot",
            "token_fingerprint": "token-a",
            "server_id": "",
            "seq": 3,
            "baseline_established": true,
            "last": {"a@n": [1000, 500]},
            "last_generation": null,
            "staged": {
                "seq": 3,
                "deltas": [{"email": "a@n", "uplink": 500, "downlink": 200}],
                "reset": false,
                "snapshot": {"a@n": [1500, 700]},
                "generation": null
            },
            "frozen": [],
            "frozen_generations": []
        });
        std::fs::write(state_path(&dir.0), legacy.to_string()).unwrap();

        let mut sampler = TrafficSampler::load(&dir.0, "token-a");
        assert_eq!(sampler.boot_id(), "legacy-boot");
        assert_eq!(sampler.pending_seq(), Some(3));
        assert_eq!(
            pending_delta_of(sampler.pending().unwrap(), "a@n"),
            (500, 200)
        );
        assert!(sampler.confirm(3));
        assert_eq!(sampler.baseline().get("a@n"), Some(&(1500, 700)));
        assert!(!sampler.has_pending());
        drop(sampler);

        let reloaded = TrafficSampler::load(&dir.0, "token-a");
        assert_eq!(reloaded.boot_id(), "legacy-boot");
        assert!(!reloaded.has_pending());
        assert_eq!(reloaded.baseline().get("a@n"), Some(&(1500, 700)));
        let value: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(state_path(&dir.0)).unwrap()).unwrap();
        assert_eq!(value["version"], 2, "确认后写回版本 2");
    }
}
