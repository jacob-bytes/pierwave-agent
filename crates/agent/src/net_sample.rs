//! 每秒一次的实时网卡采样（协议 33）。
//!
//! 与 15 秒心跳里的 `net_rx_bytes` / `net_tx_bytes` / `net_at` 同源：都调用
//! [`crate::network::collect_net_counters`] 读 `/proc/net/dev` 的非 `lo` 网卡
//! 累计字节。这里只负责「什么时候发」与「发什么」，不写数据库、不采 CPU。
//!
//! * 读取失败（macOS 没有 `/proc/net/dev`、权限、解析失败）→ **不发帧**，
//!   绝不发 0：0 会被读成「确实没有流量」。
//! * 断线期间 `run_once` 整体退出，计时器随之停止；重连后从新一次读取重新
//!   建立节奏。主控侧也会因为首帧没有上一份基线而只记录、不出速率。
//! * 心跳可以复用最近 2 秒内的每秒采样，避免同一时刻重复读 `/proc/net/dev`；
//!   超过这个窗口就自己重读，保证心跳里的累计计数不会太旧。

use std::time::{Duration, Instant};

use pierwave_proto::{AgentMessage, NetSample};

use crate::network::NetCounters;

/// 实时网卡帧的发送间隔（协议要求 1 秒）。
pub const NET_SAMPLE_INTERVAL: Duration = Duration::from_secs(1);

/// 心跳复用最近一次每秒采样的最大年龄。
///
/// 心跳 15 秒一次，正常情况下总能在 1 秒内找到一帧；2 秒窗口只是给调度抖动
/// 留余量。超出窗口就重新读，避免把过期的累计值写进心跳基线。
pub const HEARTBEAT_REUSE_WINDOW: Duration = Duration::from_secs(2);

/// 下一次采样的截止时间。
///
/// 生产代码用 `tokio::time::sleep_until(schedule.deadline())`，本类型只做纯逻辑
/// 计时，方便单测断言 1 秒 cadence：首次立即到期，之后每次 `advance` 都从
/// **本次实际发出时刻**重新计时，慢一轮不会导致下一轮连发两帧。
#[derive(Debug, Clone, Copy)]
pub struct NetSampleSchedule {
    next_at: Instant,
}

impl NetSampleSchedule {
    pub fn new(now: Instant) -> Self {
        Self { next_at: now }
    }

    /// 当前这一轮应当醒来的时刻。
    pub fn deadline(&self) -> Instant {
        self.next_at
    }

    /// 一轮发送结束后调用：下一轮从现在起 1 秒。
    pub fn advance(&mut self, now: Instant) {
        self.next_at = now + NET_SAMPLE_INTERVAL;
    }
}

/// 由一次采集结果构造发送帧；读取失败时返回 `None`（调用方直接跳过）。
///
/// `at` 必须与 `counters` 来自同一次读取，否则主控差分会被采样间隔误差放大。
pub fn frame(counters: Option<NetCounters>, at: i64) -> Option<AgentMessage> {
    let counters = counters?;
    Some(AgentMessage::NetSample(NetSample {
        at,
        rx_bytes: counters.rx_bytes,
        tx_bytes: counters.tx_bytes,
    }))
}

/// 心跳要用的网卡计数：优先复用最近 2 秒内的每秒帧。
///
/// 返回 `Some` 时心跳直接使用这三个值，不再读 `/proc/net/dev`；返回 `None`
/// 表示没有可复用的新帧（刚启动、断线重连、每秒采样持续失败），由心跳自己
/// 调用采集函数兜底。旧行为（macOS 上始终读不到）因此完全不变。
pub fn heartbeat_sample(last: Option<NetSample>, now: i64) -> Option<NetSample> {
    let last = last?;
    let age = now.saturating_sub(last.at);
    (age >= 0 && age <= HEARTBEAT_REUSE_WINDOW.as_secs() as i64).then_some(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counters(rx: u64, tx: u64) -> NetCounters {
        NetCounters {
            rx_bytes: rx,
            tx_bytes: tx,
        }
    }

    #[test]
    fn frame_carries_counters_and_timestamp() {
        let message = frame(Some(counters(9_876_543, 1_234_567)), 1_763_000_042)
            .expect("有采集结果就必须发帧");
        let json = serde_json::to_value(&message).unwrap();
        assert_eq!(json["type"], "net_sample");
        assert_eq!(json["at"], 1_763_000_042);
        assert_eq!(json["rx_bytes"], 9_876_543);
        assert_eq!(json["tx_bytes"], 1_234_567);
    }

    #[test]
    fn read_failure_emits_no_frame() {
        assert!(
            frame(None, 1_763_000_042).is_none(),
            "读取失败必须跳过本轮，不能发 0"
        );
    }

    /// 1 秒 cadence：首次立即到期，之后每一轮从实际发送时刻重新计时。
    #[test]
    fn schedule_ticks_once_per_second() {
        let start = Instant::now();
        let mut schedule = NetSampleSchedule::new(start);
        assert_eq!(schedule.deadline(), start, "连接建立后先发首帧建立基线");

        // 第一轮因为读取耗时在 start + 3ms 才结束，下一轮也应以它为起点，
        // 而不是以固定的 wall clock 对齐（否则会追帧连发）。
        let first_done = start + Duration::from_millis(3);
        schedule.advance(first_done);
        assert_eq!(schedule.deadline(), first_done + NET_SAMPLE_INTERVAL);

        let second_done = first_done + NET_SAMPLE_INTERVAL + Duration::from_millis(7);
        schedule.advance(second_done);
        assert_eq!(schedule.deadline(), second_done + NET_SAMPLE_INTERVAL);
        assert_eq!(
            schedule.deadline().duration_since(second_done),
            Duration::from_secs(1),
            "相邻两轮固定相差 1 秒"
        );
    }

    #[test]
    fn heartbeat_reuses_only_recent_samples() {
        let sample = NetSample {
            at: 1_763_000_000,
            rx_bytes: 10,
            tx_bytes: 20,
        };
        assert_eq!(
            heartbeat_sample(Some(sample), 1_763_000_001),
            Some(sample),
            "1 秒内的帧可以直接复用，避免重复读 /proc/net/dev"
        );
        assert_eq!(
            heartbeat_sample(Some(sample), 1_763_000_002),
            Some(sample),
            "2 秒窗口边界内仍可复用"
        );
        assert_eq!(
            heartbeat_sample(Some(sample), 1_763_000_003),
            None,
            "超过窗口必须让心跳重新读取"
        );
        assert_eq!(heartbeat_sample(None, 1_763_000_003), None);
    }
}
