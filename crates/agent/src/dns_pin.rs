//! Agent 侧 DNS pin 的校验与连接地址选择。
//!
//! 主控在期望态里把解析好的 IP 写进 `resolved_ip`（协议 36）。Agent 必须
//! 把这里当成**不可信输入**：只有合法 IPv4/IPv6 字面量才生效，空串/非法值
//! 一律按 `None` 回退到原 host 自行解析，不能因为一个坏 pin 让连接变成 DNS
//! 查询一个奇怪的字符串。状态回报与日志里的 host 仍用原值，不把 pin 写回
//! 配置、订阅或状态。

use std::net::IpAddr;

use pierwave_proto::{DesiredForward, ForwardTarget};

/// 严格解析 pin：仅接受合法 IPv4/IPv6 字面量，空串/带方括号/主机名都按 None。
pub(crate) fn pinned_ip(raw: Option<&str>) -> Option<IpAddr> {
    let raw = raw?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    trimmed.parse::<IpAddr>().ok()
}

/// 实际用于连接的 host：合法 pin 优先，否则回退原 host。
///
/// 返回的引用来自 `host` 或 `resolved` 本身，调用方日志应继续使用 `host`。
pub(crate) fn connect_host<'a>(host: &'a str, resolved: Option<&'a str>) -> &'a str {
    if let Some(raw) = resolved {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && trimmed.parse::<IpAddr>().is_ok() {
            return trimmed;
        }
    }
    host
}

/// 多目标里一个 `ForwardTarget` 的连接 host（校验后的 pin 优先）。
pub(crate) fn target_connect_host(target: &ForwardTarget) -> &str {
    connect_host(&target.host, target.resolved_ip.as_deref())
}

/// 单目标兼容字段的连接 host（`DesiredForward.resolved_ip` 优先）。
pub(crate) fn single_target_connect_host(spec: &DesiredForward) -> &str {
    connect_host(&spec.target_host, spec.resolved_ip.as_deref())
}

/// 把运行期目标的 `resolved_ip` 规范化：非法/空值清成 None，合法 IP 用
/// canonical 字面量，保证后续 `ForwardTarget::connect_host()` 直接安全可用。
pub(crate) fn normalize_target(target: &mut ForwardTarget) {
    target.resolved_ip = pinned_ip(target.resolved_ip.as_deref()).map(|ip| ip.to_string());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(host: &str, resolved: Option<&str>) -> ForwardTarget {
        ForwardTarget {
            host: host.into(),
            port: 443,
            server_id: "srv".into(),
            resolved_ip: resolved.map(str::to_string),
            weight: 1,
        }
    }

    #[test]
    fn only_valid_ip_literals_are_accepted() {
        assert_eq!(
            pinned_ip(Some("203.0.113.10")).unwrap().to_string(),
            "203.0.113.10"
        );
        assert_eq!(
            pinned_ip(Some("2001:db8::10")).unwrap().to_string(),
            "2001:db8::10"
        );
        assert_eq!(
            pinned_ip(Some("  203.0.113.10  ")).unwrap().to_string(),
            "203.0.113.10"
        );
        assert_eq!(pinned_ip(None), None);
        assert_eq!(pinned_ip(Some("")), None);
        assert_eq!(pinned_ip(Some("   ")), None);
        assert_eq!(pinned_ip(Some("not-an-ip")), None);
        assert_eq!(pinned_ip(Some("[2001:db8::10]")), None);
        assert_eq!(pinned_ip(Some("example.com")), None);
    }

    #[test]
    fn connect_host_prefers_valid_pin_and_falls_back_to_host() {
        assert_eq!(
            connect_host("example.com", Some("203.0.113.10")),
            "203.0.113.10"
        );
        assert_eq!(
            connect_host("example.com", Some("2001:db8::10")),
            "2001:db8::10"
        );
        assert_eq!(connect_host("example.com", None), "example.com");
        assert_eq!(connect_host("example.com", Some("")), "example.com");
        assert_eq!(connect_host("example.com", Some("bad-ip")), "example.com");
    }

    #[test]
    fn proto_helper_agrees_after_normalization() {
        let mut t = target("example.com", Some("203.0.113.10"));
        normalize_target(&mut t);
        assert_eq!(t.connect_host(), "203.0.113.10");
        assert_eq!(t.host, "example.com", "状态/日志仍保留原 host");

        let mut invalid = target("example.com", Some("bad-ip"));
        normalize_target(&mut invalid);
        assert_eq!(invalid.resolved_ip, None);
        assert_eq!(invalid.connect_host(), "example.com");

        let mut empty = target("example.com", Some(""));
        normalize_target(&mut empty);
        assert_eq!(empty.resolved_ip, None);
        assert_eq!(empty.connect_host(), "example.com");
    }

    #[test]
    fn forward_target_and_single_target_helpers_validate_pins() {
        assert_eq!(
            target_connect_host(&target("example.com", Some("203.0.113.10"))),
            "203.0.113.10"
        );
        assert_eq!(
            target_connect_host(&target("example.com", Some("bad"))),
            "example.com"
        );

        let mut spec = DesiredForward {
            id: "f".into(),
            listen_port: 80,
            target_host: "example.com".into(),
            target_port: 443,
            resolved_ip: Some("203.0.113.10".into()),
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
        assert_eq!(single_target_connect_host(&spec), "203.0.113.10");
        spec.resolved_ip = Some("bad".into());
        assert_eq!(single_target_connect_host(&spec), "example.com");
        assert_eq!(
            spec.single_target_connect_host(),
            "bad",
            "proto 原始 helper 不校验，Agent 侧必须自己校验"
        );
    }
}
