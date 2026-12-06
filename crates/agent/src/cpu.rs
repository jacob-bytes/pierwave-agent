//! CPU 使用率采集：Linux 上对 `/proc/stat` 的聚合 `cpu` 行做两次采样取差值。
//!
//! 口径（同时写在 `docs/TELEMETRY.md`）：
//! * 只取第一行聚合 `cpu`，不按核心平均（多核 = 所有核心时间的合并）；
//! * `total = user + nice + system + idle + iowait + irq + softirq + steal`；
//! * `idle_total = idle + iowait`，使用率 = `(total_delta - idle_delta) / total_delta * 100`；
//! * `guest` / `guest_nice` **不计入**：内核已经把客户机时间算进 `user` / `nice`，
//!   再加一次会把使用率算高。
//!
//! 读不到 / 解析失败 / 平台不支持（macOS 没有 `/proc/stat`）一律返回 `None`：
//! 心跳照常发送，主控保持 NULL，前端显示 `—`。**未知不是 0**。
//!
//! 快照状态由 [`CpuSampler`] 跨心跳保存：进程启动后的第一次采样只能建立基线，
//! 没有差值可算，因此返回 `None`；第二次心跳起才有使用率。

#[cfg(target_os = "linux")]
use std::io::ErrorKind;

/// `/proc/stat` 里聚合 CPU 行的字段名。
#[cfg(target_os = "linux")]
const PROC_STAT: &str = "/proc/stat";

/// 采集失败只提醒一次：心跳每 15 秒一次，失败时不能刷日志。
#[cfg(target_os = "linux")]
static WARN_ONCE: std::sync::Once = std::sync::Once::new();

/// 一次聚合 CPU 计数器快照（`/proc/stat` 第一行的前 8 列）。
///
/// 数值单位是内核的 USER_HZ 累计 tick；这里只关心两次采样的差值，
/// 不把它换算成秒，也不依赖具体频率。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CpuTimes {
    /// 用户态时间（已含 guest 时间）。
    pub user: u64,
    /// nice 用户态时间（已含 guest_nice 时间）。
    pub nice: u64,
    /// 内核态时间。
    pub system: u64,
    /// 空闲时间。
    pub idle: u64,
    /// 等待 I/O 的时间（内核从 2.5.41 起提供，旧内核缺省按 0）。
    pub iowait: u64,
    /// 硬中断时间。
    pub irq: u64,
    /// 软中断时间。
    pub softirq: u64,
    /// 被虚拟化偷走的时间。
    pub steal: u64,
}

impl CpuTimes {
    /// 全部非空闲时间的分母：前 8 列之和（不含 guest / guest_nice）。
    pub fn total(self) -> u64 {
        [
            self.user,
            self.nice,
            self.system,
            self.idle,
            self.iowait,
            self.irq,
            self.softirq,
            self.steal,
        ]
        .into_iter()
        .fold(0u64, u64::saturating_add)
    }

    /// 空闲时间之和（`idle + iowait`）。
    pub fn idle_total(self) -> u64 {
        self.idle.saturating_add(self.iowait)
    }

    /// 当前快照的每个计数器都不小于上一份（用于识别计数回绕 / 机器重启）。
    fn covers(self, previous: CpuTimes) -> bool {
        self.user >= previous.user
            && self.nice >= previous.nice
            && self.system >= previous.system
            && self.idle >= previous.idle
            && self.iowait >= previous.iowait
            && self.irq >= previous.irq
            && self.softirq >= previous.softirq
            && self.steal >= previous.steal
    }
}

/// 解析 `/proc/stat` 的聚合 `cpu` 行。
///
/// 只认第一列名字**恰好**是 `cpu` 的行（`cpu0` / `cpu1` 等逐核心行跳过）。
/// 前 4 列（user / nice / system / idle）是内核一直提供的；后 4 列在旧内核上
/// 可能缺失，按 0 处理。出现非数字字段时整行按异常丢弃，绝不猜。
pub fn parse_proc_stat(raw: &str) -> Option<CpuTimes> {
    for line in raw.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some("cpu") {
            continue;
        }
        let mut values = [0u64; 8];
        let mut count = 0usize;
        for field in fields.take(values.len()) {
            values[count] = field.parse::<u64>().ok()?;
            count += 1;
        }
        if count < 4 {
            return None;
        }
        return Some(CpuTimes {
            user: values[0],
            nice: values[1],
            system: values[2],
            idle: values[3],
            iowait: values[4],
            irq: values[5],
            softirq: values[6],
            steal: values[7],
        });
    }
    None
}

/// 由前后两份快照算 CPU 使用率（百分比，0–100）。
///
/// 返回 `None` 的情况（都必须被主控当成「无数据」而不是 0）：
/// * 任一计数器变小——机器重启 / 计数器回绕，这次差值不可信；
/// * `total_delta == 0`——同一 tick 内的两次采样，没有可用的分母。
pub fn cpu_percent(previous: CpuTimes, current: CpuTimes) -> Option<f32> {
    if !current.covers(previous) {
        return None;
    }
    let total_delta = current.total().saturating_sub(previous.total());
    if total_delta == 0 {
        return None;
    }
    let idle_delta = current.idle_total().saturating_sub(previous.idle_total());
    // `idle_delta > total_delta` 只可能来自脏数据；饱和到 0，绝不产生负数。
    let busy_delta = total_delta.saturating_sub(idle_delta);
    let percent = busy_delta as f64 / total_delta as f64 * 100.0;
    Some(percent.clamp(0.0, 100.0) as f32)
}

/// 把一份新快照推入采样器，返回相对上一份的使用率。
///
/// 抽成纯函数是为了单测：第一次（`previous == None`）只建立基线并返回 `None`；
/// 无论本次能否算出使用率，基线都会更新——回绕后下一次采样从新基线继续。
fn advance(previous: &mut Option<CpuTimes>, current: CpuTimes) -> Option<f32> {
    let percent = previous.and_then(|previous| cpu_percent(previous, current));
    *previous = Some(current);
    percent
}

/// 跨心跳保存上一次快照的采样器。
#[derive(Debug, Default)]
pub struct CpuSampler {
    previous: Option<CpuTimes>,
}

impl CpuSampler {
    pub fn new() -> Self {
        Self::default()
    }

    /// 读取一次 `/proc/stat` 并计算相对上一次采样的使用率。
    ///
    /// * 第一次调用 / 平台不支持 / 读取失败 → `None`；
    /// * 第二次起返回 0–100 的百分比；回绕或零差值的那一轮返回 `None`。
    pub fn sample(&mut self) -> Option<f32> {
        let raw = read_proc_stat()?;
        let current = parse_proc_stat(&raw)?;
        advance(&mut self.previous, current)
    }
}

/// 读取 `/proc/stat` 的原文；平台不支持 / 读失败都是 `None`。
#[cfg(target_os = "linux")]
fn read_proc_stat() -> Option<String> {
    match std::fs::read_to_string(PROC_STAT) {
        Ok(raw) => Some(raw),
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => {
            WARN_ONCE.call_once(|| {
                tracing::warn!(%error, "读取 /proc/stat 失败，本轮心跳不带 CPU 使用率");
            });
            None
        }
    }
}

/// macOS 等平台没有 `/proc/stat`：安静地返回 `None`，心跳照常发送。
#[cfg(not(target_os = "linux"))]
fn read_proc_stat() -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn times([user, nice, system, idle, iowait, irq, softirq, steal]: [u64; 8]) -> CpuTimes {
        CpuTimes {
            user,
            nice,
            system,
            idle,
            iowait,
            irq,
            softirq,
            steal,
        }
    }

    #[test]
    fn parses_aggregate_cpu_line_and_skips_per_core_lines() {
        let raw = "\
cpu  100 20 30 400 50 5 5 10 0 0
cpu0 50 10 15 200 25 2 3 5 0 0
cpu1 50 10 15 200 25 3 2 5 0 0
intr 12345 0 0 0
";
        let cpu = parse_proc_stat(raw).expect("聚合 cpu 行必须能解析");
        assert_eq!(
            cpu,
            times([100, 20, 30, 400, 50, 5, 5, 10]),
            "只取聚合行，不能按核心平均"
        );
        assert_eq!(cpu.total(), 620);
        assert_eq!(cpu.idle_total(), 450);
    }

    #[test]
    fn missing_optional_columns_are_zero() {
        let cpu = parse_proc_stat("cpu 1 2 3 4\n").expect("老内核只有前 4 列");
        assert_eq!(cpu, times([1, 2, 3, 4, 0, 0, 0, 0]));
    }

    #[test]
    fn guest_columns_are_ignored_because_user_already_includes_them() {
        // 第 9 / 10 列是 guest / guest_nice：它们已经包含在 user / nice 里。
        let cpu = parse_proc_stat("cpu 10 20 30 40 50 60 70 80 999 999\n").unwrap();
        assert_eq!(cpu, times([10, 20, 30, 40, 50, 60, 70, 80]));
        assert_eq!(cpu.total(), 360, "guest 不能重复计入分母");
    }

    #[test]
    fn empty_or_malformed_input_is_none() {
        assert_eq!(parse_proc_stat(""), None, "空文件不能当成 0%");
        assert_eq!(parse_proc_stat("cpu\n"), None, "没有数字的行是异常行");
        assert_eq!(parse_proc_stat("cpu 1 2 3\n"), None, "少于 4 列不能瞎猜");
        assert_eq!(parse_proc_stat("cpu 1 x 3 4\n"), None, "非数字字段整行丢弃");
        assert_eq!(
            parse_proc_stat("cpu0 1 2 3 4\ncpu1 5 6 7 8\n"),
            None,
            "只有逐核心行、没有聚合行时无法得到整机使用率"
        );
        assert_eq!(parse_proc_stat("intr 1 2 3\nctxt 4\n"), None);
    }

    #[test]
    fn normal_delta_computes_busy_share() {
        let previous = times([100, 0, 100, 800, 0, 0, 0, 0]);
        // 100 个 tick 内：用户态 +50、内核态 +25、空闲 +25。
        let current = times([150, 0, 125, 825, 0, 0, 0, 0]);
        let percent = cpu_percent(previous, current).expect("正常差值应能算出使用率");
        assert!((percent - 75.0).abs() < 1e-4, "实际 {percent}");
    }

    #[test]
    fn idle_only_and_full_busy_are_zero_and_hundred() {
        let previous = times([0, 0, 0, 0, 0, 0, 0, 0]);
        let idle = times([0, 0, 0, 100, 0, 0, 0, 0]);
        assert_eq!(cpu_percent(previous, idle), Some(0.0), "全空闲是 0%");

        let busy = times([70, 10, 20, 0, 0, 0, 0, 0]);
        assert_eq!(cpu_percent(previous, busy), Some(100.0), "全忙是 100%");
    }

    #[test]
    fn iowait_counts_as_idle() {
        let previous = times([0, 0, 0, 0, 0, 0, 0, 0]);
        let current = times([0, 0, 0, 50, 50, 0, 0, 0]);
        assert_eq!(
            cpu_percent(previous, current),
            Some(0.0),
            "iowait 属于空闲时间（与 top 的口径一致）"
        );
    }

    #[test]
    fn first_sample_has_no_delta_then_the_second_does() {
        let mut previous = None;
        assert_eq!(
            advance(&mut previous, times([100, 0, 100, 800, 0, 0, 0, 0])),
            None,
            "进程启动后的第一次采样只能建立基线"
        );
        assert_eq!(
            advance(&mut previous, times([150, 0, 125, 825, 0, 0, 0, 0])),
            Some(75.0),
            "第二次采样必须能算出使用率"
        );
        assert!(previous.is_some());
    }

    #[test]
    fn counter_wraparound_is_none_and_rebaselines() {
        let mut previous = None;
        let baseline = times([9_000, 1_000, 3_000, 20_000, 500, 100, 100, 50]);
        assert_eq!(advance(&mut previous, baseline), None);

        // 机器重启：所有计数器归零后重新累计。
        let rebooted = times([10, 0, 5, 100, 0, 0, 0, 0]);
        assert_eq!(
            advance(&mut previous, rebooted),
            None,
            "回绕时必须丢弃差值，不能算出负数或巨大尖峰"
        );

        // 回绕后的下一轮以新基线继续算：15 tick 里 10 个忙 / 5 个空闲。
        let next = times([15, 0, 10, 105, 0, 0, 0, 0]);
        let percent = advance(&mut previous, next).expect("回绕后必须恢复");
        assert!(
            (percent - 200.0 / 3.0).abs() < 1e-4,
            "回绕只影响那一轮，之后必须恢复，实际 {percent}"
        );
    }

    #[test]
    fn single_counter_regression_is_treated_as_wraparound() {
        let previous = times([100, 100, 100, 100, 100, 100, 100, 100]);
        // 只有 steal 变小：同样不可信（任一列回绕都丢弃）。
        let current = times([200, 200, 200, 200, 200, 200, 200, 99]);
        assert_eq!(cpu_percent(previous, current), None);
    }

    #[test]
    fn zero_total_delta_is_none() {
        let snapshot = times([10, 20, 30, 40, 50, 60, 70, 80]);
        assert_eq!(
            cpu_percent(snapshot, snapshot),
            None,
            "同一 tick 的两次采样没有分母"
        );
    }

    /// macOS / 无 `/proc/stat` 的环境必须安静地返回 None，而不是 panic 或 0。
    #[test]
    fn unsupported_platform_returns_none() {
        if std::path::Path::new("/proc/stat").exists() {
            // Linux 测试机上只验证真实采集不 panic；数值随机器负载变化，不断言。
            let _ = CpuSampler::new().sample();
        } else {
            let mut sampler = CpuSampler::new();
            assert_eq!(sampler.sample(), None);
            assert_eq!(sampler.sample(), None);
        }
    }
}
