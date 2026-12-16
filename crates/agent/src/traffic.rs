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
//! # pending / ack（审计 A7，协议 35 起由主控确认）
//!
//! 采样得到的增量先暂存成一份**未确认报告**（带 `seq`）。协议 35 起，只有
//! 主控回 `TrafficAck { boot_id, seq }`（事务提交成功后才会发）才 `ack` 提交
//! 基线；发送成功本身不再代表落库成功。发送失败/未确认时报告原样保留，下一次
//! （重连后）重试同一个 `seq`：主控按 `(server_id, boot_id, seq)` 幂等去重，
//! 重复投递不会重复计费。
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
//! 归零，这段增量也不会丢。冻结队列只在进程内存里，升级退出仍可能丢掉尚未
//! 送出的队列（见 docs/AGENT-STATE.md 的剩余窗口说明）。

use std::collections::{HashMap, VecDeque};

use anyhow::{Context, Result};
use pierwave_proto::TrafficDelta;

use crate::{command_output, run_program};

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

#[derive(Debug)]
struct Staged {
    snapshot: Snapshot,
    report: PendingReport,
}

/// 跨重连保留的采样器：内存里保存已确认基线 + 一份未确认报告。
#[derive(Debug, Default)]
pub struct TrafficSampler {
    last: Snapshot,
    /// 是否已经成功建立过基线。空快照也算建立，所以不能用 `last.is_empty()` 代替。
    baseline_established: bool,
    /// 已发送、尚未确认（或尚未发送成功）的报告。
    staged: Option<Staged>,
    /// 等当前 pending 被确认后才能分配 `seq` 的冻结快照，按时间先后排队。
    ///
    /// 只用于重启/升级前的 [`TrafficSampler::freeze`]：绝不能把新快照混进
    /// 已发出的 `seq`，也不能在未 ack 时覆盖 `staged`。
    frozen: VecDeque<Snapshot>,
    /// 已分配的最大报告序号；只在 `ack` 之后继续递增。
    seq: u64,
}

impl TrafficSampler {
    pub fn new() -> Self {
        Self::default()
    }

    /// 取下一份要发送的报告。
    ///
    /// * 已有未确认报告 → 原样返回（同 `seq`、同增量），**不重新采样**；
    /// * 没有未确认报告 → 执行采样；没有增量就立刻对齐基线并返回 `None`；
    /// * 有增量 → 暂存并分配新 `seq`，返回报告。
    ///
    /// 命令失败或输出不是合法 JSON 时返回 `Err`，**不修改基线 / 未确认报告**，
    /// 下一轮重新采样；调用方只记 warn，不能把失败当成「没有流量」。
    pub fn next_report(&mut self, command: &str) -> Result<Option<PendingReport>> {
        if let Some(staged) = &self.staged {
            return Ok(Some(staged.report.clone()));
        }
        if let Some(report) = self.stage_next_frozen() {
            return Ok(Some(report));
        }
        let snapshot = query_stats(command)?;
        self.stage(snapshot);
        Ok(self.staged.as_ref().map(|staged| staged.report.clone()))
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
    pub fn freeze(&mut self, command: &str) -> Result<()> {
        let snapshot = query_stats(command)?;
        let latest = self
            .frozen
            .back()
            .or_else(|| self.staged.as_ref().map(|staged| &staged.snapshot));
        if latest == Some(&snapshot) {
            return Ok(());
        }
        if self.staged.is_none() && self.frozen.is_empty() {
            self.stage(snapshot);
        } else {
            self.frozen.push_back(snapshot);
        }
        Ok(())
    }

    /// 是否还有已冻结、等 pending ack 后待转成报告的计数快照。
    pub fn has_frozen(&self) -> bool {
        !self.frozen.is_empty()
    }

    /// 发送成功后提交基线：只有主控能看到的增量才推进 `last`。
    ///
    /// 协议 35 起由 [`Self::confirm`] 在收到主控 `TrafficAck` 后调用；旧主控
    /// （< 35）没有确认消息，由 [`Self::sent`] 在发送成功后直接调用。
    pub fn ack(&mut self) {
        if let Some(staged) = self.staged.take() {
            self.commit(staged.snapshot);
        }
    }

    /// 报告已经**成功写进连接**之后的本地状态推进。
    ///
    /// * `requires_ack = true`（主控协议 >= 35）：保留 pending，返回等待确认的
    ///   `seq`；只有 [`Self::confirm`] 收到匹配的 `TrafficAck` 才推进基线。
    /// * `requires_ack = false`（旧主控 < 35）：没有确认消息，发送成功即 `ack`，
    ///   否则 pending 永远无人确认、Agent 会一直卡住。返回 `None`。
    ///
    /// 发送失败时调用方**不会**走到这里，pending 原样保留。
    pub fn sent(&mut self, requires_ack: bool) -> Option<u64> {
        if requires_ack {
            return self.staged.as_ref().map(|staged| staged.report.seq);
        }
        self.ack();
        None
    }

    /// 收到主控确认：只有 `seq` 与当前未确认报告一致才推进基线。
    ///
    /// 返回 `true` 表示已推进；未知/过期 `seq` 返回 `false`，pending 不受影响，
    /// 避免一个迟到或串线的确认把别的报告提前提交。
    pub fn confirm(&mut self, seq: u64) -> bool {
        match &self.staged {
            Some(staged) if staged.report.seq == seq => {
                self.ack();
                true
            }
            _ => false,
        }
    }

    /// 当前未确认报告的 `seq`（没有 pending 时 `None`）。
    pub fn pending_seq(&self) -> Option<u64> {
        self.staged.as_ref().map(|staged| staged.report.seq)
    }

    /// 是否有等待确认的报告；重连后据此决定要不要立刻补发。
    pub fn has_pending(&self) -> bool {
        self.staged.is_some()
    }

    /// 用一份新快照推进/暂存，拆出来便于纯逻辑单测。
    ///
    /// 首次成功采样只建立基线；已有未确认报告时直接返回它，绝不把新快照
    /// 合并进同一个 `seq`。
    fn stage(&mut self, now: Snapshot) -> Sample {
        if let Some(staged) = &self.staged {
            return staged.report.sample();
        }
        if !self.baseline_established {
            self.baseline_established = true;
            self.last = now;
            return Sample::default();
        }

        let sample = self.compute(&now);
        if sample.deltas.is_empty() {
            // 没有要上报的字节：不需要占用 seq，直接对齐基线。
            self.commit(now);
            return sample;
        }

        self.seq = self.seq.wrapping_add(1);
        self.staged = Some(Staged {
            snapshot: now,
            report: PendingReport {
                seq: self.seq,
                deltas: sample.deltas.clone(),
                reset: sample.reset,
            },
        });
        sample
    }

    /// 把最早的冻结快照按已确认基线转成报告；空增量直接对齐基线并继续。
    fn stage_next_frozen(&mut self) -> Option<PendingReport> {
        while let Some(snapshot) = self.frozen.pop_front() {
            self.stage(snapshot);
            if let Some(staged) = &self.staged {
                return Some(staged.report.clone());
            }
        }
        None
    }

    /// 对照**已确认**基线计算增量；不修改任何状态。
    fn compute(&self, now: &Snapshot) -> Sample {
        let mut deltas = Vec::new();
        let mut reset = false;

        for (email, &(uplink, downlink)) in now {
            let (delta_up, delta_down) = match self.last.get(email) {
                // 正常情况：计数器只增不减。
                Some(&(last_up, last_down)) if uplink >= last_up && downlink >= last_down => {
                    (uplink - last_up, downlink - last_down)
                }
                // 任一方向变小 = Xray 重启后计数器归零，按当前值全量算。
                Some(_) => {
                    reset = true;
                    (uplink, downlink)
                }
                // 基线建立后才第一次出现的 email：可能是刚创建的用户，也可能是
                // 建立基线时那一刻快照里没有的存量用户，两者无法区分。
                // 按「不重复计费」优先：只对齐基线，不把累计值当增量上报；
                // 从下一轮起正常差分。
                None => (0, 0),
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

    /// 提交快照到基线。只增不删：快照里暂时缺某个 email（例如 Xray 刚重启）
    /// 时保留旧基线，等它重新出现且计数更小，才会按「计数器归零」全量上报。
    fn commit(&mut self, now: Snapshot) {
        for (email, counters) in now {
            self.last.insert(email, counters);
        }
    }

    #[cfg(test)]
    fn baseline(&self) -> &Snapshot {
        &self.last
    }

    #[cfg(test)]
    fn pending(&self) -> Option<&PendingReport> {
        self.staged.as_ref().map(|staged| &staged.report)
    }

    #[cfg(test)]
    fn stage_report(&mut self, now: Snapshot) -> Option<PendingReport> {
        self.stage(now);
        self.pending().cloned()
    }
}

impl PendingReport {
    fn sample(&self) -> Sample {
        Sample {
            deltas: self.deltas.clone(),
            reset: self.reset,
        }
    }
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

/// 执行命令并解析 stdout；失败时把 stderr 带进错误信息，便于排查。
fn query_stats(command: &str) -> Result<Snapshot> {
    if command.trim().is_empty() {
        anyhow::bail!("stats_query_command 为空，跳过流量采样");
    }
    let output = run_program(command, None)?;
    if !output.status.success() {
        let detail = command_output(&output);
        anyhow::bail!("statsquery 命令失败（{}）{detail}", output.status);
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_snapshot(&stdout)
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

        // 基线建立后才第一次出现的用户：不能把 Xray 自启动以来的累计值
        // 当成增量整份上报，这一轮只给该用户对齐基线。
        let first_seen = sampler.stage(snap(&[("new@n", (1000, 500))]));
        assert!(
            first_seen.deltas.is_empty(),
            "首次出现的用户只建立基线，不报全量"
        );
        assert!(!first_seen.reset);

        // 从下一轮起正常差分，只报增量。
        let grown = sampler.stage(snap(&[("new@n", (1500, 800))]));
        assert_eq!(delta_of(&grown, "new@n"), (500, 300));
        assert!(!grown.reset);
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
        let command = script.to_str().unwrap().to_string();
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
        let command = script.to_str().unwrap().to_string();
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

    /// 没有 pending 时 freeze 等价于采样暂存，供 apply/升级前立刻发送。
    #[cfg(unix)]
    #[test]
    fn freeze_without_pending_stages_a_report_for_immediate_send() {
        let dir = TempDir::new();
        let script = dir.script();
        let command = script.to_str().unwrap().to_string();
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
}
