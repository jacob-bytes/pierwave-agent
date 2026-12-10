//! 连接数与进程数采集（协议 32）。
//!
//! 口径（同时写在 `docs/TELEMETRY.md`）：
//! * `conn_count`：Linux 上 `/proc/net/tcp` + `/proc/net/tcp6` 里状态列为 `01`
//!   （`TCP_ESTABLISHED`）的条目数，IPv4 与 IPv6 分别统计后相加；
//! * `process_count`：`/proc/loadavg` 第 4 列 `running/total` 里的 `total`，
//!   与心跳里的 `load1` 是同一个文件、同一次系统采样。
//!
//! 读不到 / 解析失败 / 平台不支持（macOS 没有 `/proc/net/tcp`、`/proc/loadavg`）
//! 一律返回 `None`：心跳照常发送，主控保持 NULL，前端显示 `—`。**未知不是 0**。
//! 反过来，读取成功但计数确实是 0（没有 ESTABLISHED 连接）会如实返回 `Some(0)`，
//! 主控与前端都不得把它折叠成 NULL。

/// 纯解析：数一份 `/proc/net/tcp` 风格文本里状态为 `01` 的行。
///
/// `/proc/net/tcp` 每行 12 个空白分隔列，第 4 列是状态（十六进制，两位）：
/// `01` = ESTABLISHED、`02` = SYN_SENT、`06` = TIME_WAIT……表头行第 4 列是
/// `st`，不会命中。空行、字段不足的坏行一律跳过，绝不猜。
#[cfg(any(target_os = "linux", test))]
pub fn count_established(raw: &str) -> u32 {
    raw.lines()
        .filter(|line| {
            let mut fields = line.split_whitespace();
            // sl / local_address / rem_address / st
            let _ = fields.next();
            let _ = fields.next();
            let _ = fields.next();
            fields.next() == Some("01")
        })
        .count()
        .try_into()
        .unwrap_or(u32::MAX)
}

/// 纯解析：从 `/proc/loadavg` 取 `running/total` 的 `total`。
///
/// 文件形如 `0.52 0.44 0.38 3/512 12345`：第 1–3 列是 1/5/15 分钟负载，
/// 第 4 列是 `running/total`，第 5 列是最近分配的 PID。缺列、缺 `/`、
/// 非数字都返回 `None`。
#[cfg(any(target_os = "linux", test))]
pub fn parse_process_count(raw: &str) -> Option<u32> {
    let field = raw.split_whitespace().nth(3)?;
    let (_, total) = field.split_once('/')?;
    total.parse().ok()
}

/// 读取两个 `/proc/net/tcp*` 文件并按 ESTABLISHED 计数。
///
/// 任一文件读失败都返回 `None`：只报 IPv4 一半会让「连接数」看起来突然腰斩，
/// 比未知更糟。非 Linux 平台直接 `None`。
#[cfg(target_os = "linux")]
pub fn conn_count() -> Option<u32> {
    let tcp = std::fs::read_to_string("/proc/net/tcp").ok()?;
    let tcp6 = std::fs::read_to_string("/proc/net/tcp6").ok()?;
    Some(count_established(&tcp).saturating_add(count_established(&tcp6)))
}

#[cfg(not(target_os = "linux"))]
pub fn conn_count() -> Option<u32> {
    None
}

/// 读取 `/proc/loadavg` 取系统进程总数；失败/非 Linux → `None`。
#[cfg(target_os = "linux")]
pub fn process_count() -> Option<u32> {
    let raw = std::fs::read_to_string("/proc/loadavg").ok()?;
    parse_process_count(&raw)
}

#[cfg(not(target_os = "linux"))]
pub fn process_count() -> Option<u32> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 一条 `/proc/net/tcp` 行：sl、local、rem、st、队列、定时器、重试、uid……
    fn row(local: &str, st: &str) -> String {
        format!("  42: {local} 00000000:0000 {st} 00000000:00000000 00:00000000 00000000     0        0")
    }

    #[test]
    fn counts_only_established_rows_including_ipv4_and_ipv6() {
        let raw = format!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n{}\n{}\n{}\n{}\n",
            row("0100007F:1F90", "01"),
            row("00000000000000000000000001000000:1F90", "01"),
            row("0100007F:1F91", "0A"), // LISTEN，不计
            row("0100007F:1F92", "06"), // TIME_WAIT，不计
        );
        assert_eq!(count_established(&raw), 2, "IPv4 + IPv6 各一条 ESTABLISHED");
    }

    #[test]
    fn empty_and_malformed_rows_are_ignored() {
        assert_eq!(count_established(""), 0, "空文件是 0 条，不是 None");
        assert_eq!(
            count_established("  sl  local_address rem_address   st\n"),
            0
        );
        // 字段不足 / 非十六进制状态：跳过，绝不 panic 或猜一个状态。
        assert_eq!(count_established("1: 0100007F:1F90\n"), 0);
        assert_eq!(count_established("1: a b st\n"), 0);
        assert_eq!(count_established("garbage\n\n\n"), 0);
        // 状态只认两位的 01；`1` / `010` 都不是内核格式。
        assert_eq!(count_established("1: a b 1\n"), 0);
        assert_eq!(count_established("1: a b 010\n"), 0);
    }

    #[test]
    fn parses_total_process_count_from_loadavg() {
        assert_eq!(
            parse_process_count("0.52 0.44 0.38 3/512 12345\n"),
            Some(512),
            "只取 running/total 里的 total"
        );
        assert_eq!(parse_process_count("0.00 0.00 0.00 1/1 1"), Some(1));
        assert_eq!(
            parse_process_count("0.00 0.00 0.00 7/0 1"),
            Some(0),
            "解析成功且内核报告 0 时是 Some(0)，不是 None"
        );
    }

    #[test]
    fn missing_or_bad_process_fields_are_none() {
        assert_eq!(parse_process_count(""), None);
        assert_eq!(
            parse_process_count("0.52 0.44 0.38\n"),
            None,
            "缺 running/total 列"
        );
        assert_eq!(
            parse_process_count("0.52 0.44 0.38 3 12345\n"),
            None,
            "缺 /"
        );
        assert_eq!(
            parse_process_count("0.52 0.44 0.38 3/abc 12345\n"),
            None,
            "total 非数字"
        );
        assert_eq!(parse_process_count("0.52 0.44 0.38 3/ 12345\n"), None);
    }

    /// macOS / 无 `/proc` 的环境必须安静地返回 None，而不是 panic 或 0。
    #[test]
    fn unsupported_platform_returns_none() {
        if std::path::Path::new("/proc/loadavg").exists() {
            // Linux 测试机上只验证真实采集不 panic；数值随机器状态变化，不断言。
            let _ = process_count();
        } else {
            assert_eq!(process_count(), None);
        }
        if std::path::Path::new("/proc/net/tcp").exists() {
            let _ = conn_count();
        } else {
            assert_eq!(conn_count(), None);
        }
    }
}
