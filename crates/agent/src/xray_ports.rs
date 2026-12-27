//! xray 入站监听端口预检 / Xray inbound listener port preflight。
//!
//! 在写入新配置 / 重启 xray 之前，把新配置 `inbounds[].listen` / `port`
//! 解析成实际监听地址并尝试 bind（成功或失败都立即释放），以便在「端口已被
//! 外部占用」时提前失败：不写配置、不重启、不回滚，运行中的节点不中断。
//!
//! 旧配置（[`preflight`] 的 `old_config`）里已经在监听的同端口、同传输层
//! （`port` + `tcp` / `udp`）跳过——当前 xray 还占着它，检查必然误报。
//!
//! 预检不是保证：探测用的 socket 释放到 xray 真正 bind 之间存在竞态，端口
//! 可能在这段时间被别的进程抢走；那种情况仍走原有的校验 / 重启 / 健康检查
//! 失败回滚路径。这里只覆盖可确定的冲突（对某个地址的 bind 已经失败）。

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, ToSocketAddrs, UdpSocket};
use std::path::Path;

use serde_json::Value;

/// 一个入站可能监听的传输层。xray 的 `settings.network` 决定 `tcp` / `udp`；
/// 缺省（以及不支持的取值）按 `tcp` 处理，与 Xray 缺省行为一致。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum ListenerTransport {
    Tcp,
    Udp,
}

impl ListenerTransport {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// 一条要真正监听（或当前正在监听）的地址。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct InboundListener {
    pub(crate) port: u16,
    pub(crate) transport: ListenerTransport,
    pub(crate) address: IpAddr,
    /// 是否来自统计 API 入站（`tag == "api"` 或 `protocol == "dokodemo-door"`）。
    /// 只用于端口冲突报错里提示角色，不依赖固定端口号。
    pub(crate) stats_api: bool,
}

/// 一次入站槽位最多展开这么多个端口，避免恶意/手滑写 `1-65535` 卡住应用。
const MAX_PORTS_PER_INBOUND: usize = 1024;

/// 读取 `<xray_config_path>` 上的旧配置，对 `new_config` 做端口预检。
///
/// 旧文件缺失、不可读或不是合法 JSON 时按「旧配置没有端口」处理：所有新配置
/// 的监听端口都会被检查（全新部署也一样）。
pub(crate) fn preflight_path(xray_config_path: &Path, new_config: &Value) -> Result<(), String> {
    let old_config = std::fs::read(xray_config_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
    preflight(new_config, old_config.as_ref())
}

/// 解析两份配置并检查新配置里「新出现 / 变化」的监听端口。
pub(crate) fn preflight(new_config: &Value, old_config: Option<&Value>) -> Result<(), String> {
    let current: HashSet<(u16, ListenerTransport)> =
        old_config.map(parse_port_keys).unwrap_or_default();

    let mut checked = HashSet::new();
    for listener in parse_inbound_listeners(new_config) {
        // 当前 xray 正在用同一端口、同一传输层：真正重启时会先停掉旧进程再
        // 绑定，这里探测必然冲突（例如旧配置 listen 0.0.0.0、新配置
        // 127.0.0.1 也是如此）。按 (port, transport) 跳过而不是按地址比较。
        if current.contains(&(listener.port, listener.transport)) {
            continue;
        }
        if !checked.insert(listener) {
            continue;
        }
        if let Err(error) = probe_bind(listener) {
            // 只有 AddrInUse 才是确定的端口冲突。非 root 绑定 443 会得到
            // PermissionDenied，这不能说明端口被占用；真实 Xray 可能以 root 或
            // capability 运行。其它错误交给 Xray 自身校验，预检不误杀。
            if error.kind() == std::io::ErrorKind::AddrInUse {
                return Err(format_preflight_error(listener, &error));
            }
            tracing::warn!(
                port = listener.port,
                transport = listener.transport.label(),
                error = %error,
                "xray 端口预检无法判定占用（非 AddrInUse），跳过该端口 / port preflight inconclusive; skipping"
            );
        }
    }
    Ok(())
}

/// 解析 `inbounds` 数组为实际监听地址。`listen` 缺省 / 为空按 `0.0.0.0`
/// 处理（Xray 入站的默认监听地址）；IPv6 字面量（含 `[::]` 写法）直接解析。
pub(crate) fn parse_inbound_listeners(config: &Value) -> Vec<InboundListener> {
    let Some(inbounds) = config.get("inbounds").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut listeners = Vec::new();
    for inbound in inbounds {
        let Some(object) = inbound.as_object() else {
            continue;
        };
        let ports = parse_ports(object.get("port"));
        if ports.is_empty() {
            continue;
        }
        let addresses = resolve_listen(object.get("listen"));
        if addresses.is_empty() {
            continue;
        }
        let transports = inbound_transports(object);
        let stats_api = is_stats_api_inbound(object);
        for port in ports {
            for transport in &transports {
                for address in &addresses {
                    listeners.push(InboundListener {
                        port,
                        transport: *transport,
                        address: *address,
                        stats_api,
                    });
                }
            }
        }
    }
    listeners.sort_unstable();
    listeners.dedup();
    listeners
}

/// 识别 Xray 的统计 API 入站：`tag == "api"` 或 `protocol == "dokodemo-door"`。
/// 不依赖 10085 之类的固定端口号。
fn is_stats_api_inbound(object: &serde_json::Map<String, Value>) -> bool {
    let tag = object
        .get("tag")
        .and_then(Value::as_str)
        .map(str::trim)
        .is_some_and(|tag| tag == "api");
    let protocol = object
        .get("protocol")
        .and_then(Value::as_str)
        .map(str::trim)
        .is_some_and(|protocol| protocol.eq_ignore_ascii_case("dokodemo-door"));
    tag || protocol
}

/// 只提取旧配置的 `(port, transport)`，不解析 `listen` 地址。
///
/// 跳过集合只需要知道「当前 xray 是否占着这个端口+传输层」；旧配置里的
/// `listen` 主机名此刻解析不了（DNS 抖动）也不该把正在运行的端口当成新端口。
fn parse_port_keys(config: &Value) -> HashSet<(u16, ListenerTransport)> {
    let Some(inbounds) = config.get("inbounds").and_then(Value::as_array) else {
        return HashSet::new();
    };
    let mut keys = HashSet::new();
    for inbound in inbounds {
        let Some(object) = inbound.as_object() else {
            continue;
        };
        let transports = inbound_transports(object);
        for port in parse_ports(object.get("port")) {
            for transport in &transports {
                keys.insert((port, *transport));
            }
        }
    }
    keys
}

fn parse_ports(value: Option<&Value>) -> Vec<u16> {
    match value {
        Some(Value::Number(number)) => number
            .as_u64()
            .and_then(|port| u16::try_from(port).ok())
            .filter(|port| *port != 0)
            .into_iter()
            .collect(),
        Some(Value::String(text)) => parse_port_list(text),
        _ => Vec::new(),
    }
}

/// Xray 的端口可以是数字，也可以写成 `"443"` / `"443,8443"` / `"443-445"`。
fn parse_port_list(text: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for part in text.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((start, end)) = part.split_once('-') {
            let (Ok(start), Ok(end)) = (start.trim().parse::<u16>(), end.trim().parse::<u16>())
            else {
                continue;
            };
            if start == 0 || end < start {
                continue;
            }
            for port in start..=end {
                if ports.len() >= MAX_PORTS_PER_INBOUND {
                    break;
                }
                ports.push(port);
            }
        } else if let Ok(port) = part.parse::<u16>() {
            if port != 0 {
                ports.push(port);
            }
        }
        if ports.len() >= MAX_PORTS_PER_INBOUND {
            break;
        }
    }
    ports
}

/// `listen` 缺省是 Xray 入站的 `0.0.0.0`；支持 IPv4 / IPv6 字面量与可解析的
/// 主机名。解析不了的地址只告警并跳过，不能凭猜测把合法端口判成冲突。
fn resolve_listen(value: Option<&Value>) -> Vec<IpAddr> {
    let Some(raw) = value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|raw| !raw.is_empty())
    else {
        return vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)];
    };
    let stripped = raw
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(raw);
    if let Ok(ip) = stripped.parse::<IpAddr>() {
        return vec![ip];
    }
    if let Ok(addrs) = (stripped, 0u16).to_socket_addrs() {
        let mut ips: Vec<IpAddr> = addrs.map(|addr| addr.ip()).collect();
        ips.sort_unstable();
        ips.dedup();
        if !ips.is_empty() {
            return ips;
        }
    }
    tracing::warn!(
        listen = %raw,
        "xray 入站监听地址无法解析，跳过该地址的端口预检 / cannot resolve this xray inbound listen address; skipping its port preflight"
    );
    Vec::new()
}

/// `settings.network` 控制原生 UDP 监听（`tcp,udp` / `udp` / `tcp`）；缺省是
/// `tcp`。VMess / VLESS / Trojan 这些把 UDP 复用进同一连接的协议不写该字段，
/// 只需要检查 TCP 监听本身。API 入站也写了 `settings.network: "tcp"`。
fn inbound_transports(inbound: &serde_json::Map<String, Value>) -> Vec<ListenerTransport> {
    let network = inbound
        .get("settings")
        .and_then(Value::as_object)
        .and_then(|settings| settings.get("network"))
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if network.is_empty() {
        return vec![ListenerTransport::Tcp];
    }
    let mut tcp = false;
    let mut udp = false;
    for part in network.split(',') {
        match part.trim().to_ascii_lowercase().as_str() {
            "tcp" => tcp = true,
            "udp" => udp = true,
            _ => {}
        }
    }
    let mut transports = Vec::new();
    // 只写了不认识的 network 值时按 Xray 缺省的 tcp 处理。
    if tcp || !udp {
        transports.push(ListenerTransport::Tcp);
    }
    if udp {
        transports.push(ListenerTransport::Udp);
    }
    transports
}

/// 真正尝试绑定一次：成功立刻 drop 释放，失败把错误交回调用方。TCP 与 UDP
/// 各用对应类型的 socket，地址用入站实际的 `listen`（不是写死的回环）。
fn probe_bind(listener: InboundListener) -> std::io::Result<()> {
    let address = SocketAddr::new(listener.address, listener.port);
    match listener.transport {
        ListenerTransport::Tcp => {
            let socket = TcpListener::bind(address)?;
            drop(socket);
        }
        ListenerTransport::Udp => {
            let socket = UdpSocket::bind(address)?;
            drop(socket);
        }
    }
    Ok(())
}

fn format_endpoint(listener: InboundListener) -> String {
    match listener.address {
        IpAddr::V4(ip) => format!("{ip}:{}", listener.port),
        IpAddr::V6(ip) => format!("[{ip}]:{}", listener.port),
    }
}

fn format_preflight_error(listener: InboundListener, error: &std::io::Error) -> String {
    let endpoint = format_endpoint(listener);
    let transport = listener.transport.label();
    let port = listener.port;
    let port_label = if listener.stats_api {
        format!("端口 {port}（统计 API / stats API）")
    } else {
        format!("端口 {port} ")
    };
    if error.kind() == std::io::ErrorKind::AddrInUse {
        format!(
            "[agent.apply.port_preflight] xray 入站端口预检失败 / xray inbound port preflight failed: {port_label}已被占用 / address in use（{transport} {endpoint}）：{error}"
        )
    } else {
        format!(
            "[agent.apply.port_preflight] xray 入站端口预检失败 / xray inbound port preflight failed: {port_label}无法绑定 / bind failed（{transport} {endpoint}）：{error}"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn inbound(port: u16, listen: &str) -> Value {
        json!({ "listen": listen, "port": port, "protocol": "vless", "settings": {} })
    }

    fn free_tcp_port() -> u16 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        port
    }

    #[test]
    fn parses_listen_port_udp_and_api_inbounds() {
        let config = json!({
            "inbounds": [
                { "listen": "127.0.0.1", "port": 10001, "settings": { "network": "tcp" } },
                { "port": 10002 },
                { "listen": "::", "port": "10003", "settings": { "network": "tcp,udp" } },
                { "listen": "[::1]", "port": 10004, "settings": { "network": "udp" } },
                {
                    "tag": "api",
                    "listen": "127.0.0.1",
                    "port": 10085,
                    "protocol": "dokodemo-door",
                    "settings": { "network": "tcp" }
                }
            ]
        });
        let listeners = parse_inbound_listeners(&config);

        assert!(listeners.contains(&InboundListener {
            port: 10001,
            transport: ListenerTransport::Tcp,
            address: "127.0.0.1".parse().unwrap(),
            stats_api: false,
        }));
        assert!(listeners.contains(&InboundListener {
            port: 10002,
            transport: ListenerTransport::Tcp,
            address: "0.0.0.0".parse().unwrap(),
            stats_api: false,
        }));
        assert!(listeners.contains(&InboundListener {
            port: 10003,
            transport: ListenerTransport::Tcp,
            address: "::".parse().unwrap(),
            stats_api: false,
        }));
        assert!(listeners.contains(&InboundListener {
            port: 10003,
            transport: ListenerTransport::Udp,
            address: "::".parse().unwrap(),
            stats_api: false,
        }));
        assert!(listeners.contains(&InboundListener {
            port: 10004,
            transport: ListenerTransport::Udp,
            address: "::1".parse().unwrap(),
            stats_api: false,
        }));
        assert!(
            !listeners
                .iter()
                .any(|listener| listener.port == 10004
                    && listener.transport == ListenerTransport::Tcp),
            "只声明 udp 的入站不应产生 TCP 预检"
        );
        assert!(
            listeners.contains(&InboundListener {
                port: 10085,
                transport: ListenerTransport::Tcp,
                address: "127.0.0.1".parse().unwrap(),
                stats_api: true,
            }),
            "API 入站的端口也必须解析出来"
        );
    }

    #[test]
    fn occupied_new_tcp_port_reports_marker_port_and_address_in_use() {
        let occupied = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = occupied.local_addr().unwrap().port();
        let config = json!({ "inbounds": [inbound(port, "127.0.0.1")] });

        let error = preflight(&config, None).expect_err("占用端口必须被预检发现");
        assert!(error.contains("[agent.apply.port_preflight]"), "{error}");
        assert!(error.contains("port_preflight"), "{error}");
        assert!(error.contains(&port.to_string()), "{error}");
        assert!(error.contains("address in use"), "{error}");
        assert!(error.contains("tcp"), "{error}");
        assert!(error.contains("127.0.0.1"), "{error}");
        assert!(
            !error.contains("统计 API"),
            "普通节点端口不能误标统计 API：{error}"
        );
        assert!(
            !error.contains("stats API"),
            "普通节点端口不能误标统计 API：{error}"
        );
        assert!(
            error.contains(&format!("端口 {port} 已被占用 / address in use")),
            "普通端口的原前缀与端口文案必须保持不变：{error}"
        );
    }

    #[test]
    fn free_new_port_passes_and_the_probe_socket_is_released() {
        let port = free_tcp_port();
        let config = json!({ "inbounds": [inbound(port, "127.0.0.1")] });
        preflight(&config, None).expect("空闲端口必须通过预检");
        let rebind = TcpListener::bind(("127.0.0.1", port))
            .expect("预检绑定后必须立即释放，端口应可再次绑定");
        drop(rebind);
    }

    #[test]
    fn current_xray_port_is_skipped_even_when_listen_address_changed() {
        let occupied = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = occupied.local_addr().unwrap().port();
        let old = json!({ "inbounds": [inbound(port, "127.0.0.1")] });
        // 同一个端口、同一传输层；新配置换了 listen 地址（127.0.0.1 → 0.0.0.0）。
        let new = json!({ "inbounds": [inbound(port, "0.0.0.0")] });

        preflight(&new, Some(&old)).expect("当前 xray 正在用的同端口必须跳过，不能误报");
    }

    #[test]
    fn newly_added_udp_on_an_existing_tcp_port_is_still_checked() {
        let occupied = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        let port = occupied.local_addr().unwrap().port();
        let old = json!({
            "inbounds": [{
                "listen": "127.0.0.1", "port": port,
                "settings": { "network": "tcp" }
            }]
        });
        let new = json!({
            "inbounds": [{
                "listen": "127.0.0.1", "port": port,
                "settings": { "network": "tcp,udp" }
            }]
        });

        let error = preflight(&new, Some(&old))
            .expect_err("同一端口的 TCP 可跳过，但新增的 UDP 监听仍必须检查");
        assert!(error.contains(&port.to_string()), "{error}");
        assert!(error.contains("address in use"), "{error}");
        assert!(error.contains("udp"), "{error}");
    }

    #[test]
    fn udp_is_checked_only_when_the_inbound_supports_it() {
        // 这是进程内并行测试：仅用 UDP 绑定取得端口后，TCP 可能恰好被另一个
        // 测试占用，导致「只支持 TCP 的入站不应探测 UDP」这一前提不成立。
        // 每次换一个 UDP 端口重试，直到 TCP 也确实空闲；UDP 仍由本测试占用。
        for _ in 0..50 {
            let Ok(occupied) = UdpSocket::bind(("127.0.0.1", 0)) else {
                continue;
            };
            let port = occupied.local_addr().unwrap().port();
            let Ok(tcp_probe) = TcpListener::bind(("127.0.0.1", port)) else {
                continue;
            };
            drop(tcp_probe);

            let tcp_only = json!({
                "inbounds": [{
                    "listen": "127.0.0.1", "port": port,
                    "settings": { "network": "tcp" }
                }]
            });
            if preflight(&tcp_only, None).is_err() {
                // 释放 TCP 后又被并行测试抢占；换一个端口重来。
                continue;
            }

            let with_udp = json!({
                "inbounds": [{
                    "listen": "127.0.0.1", "port": port,
                    "settings": { "network": "tcp,udp" }
                }]
            });
            let error = preflight(&with_udp, None).expect_err("声明 udp 后必须检测 UDP 占用");
            assert!(error.contains(&port.to_string()), "{error}");
            assert!(error.contains("address in use"), "{error}");
            assert!(error.contains("udp"), "{error}");
            drop(occupied);
            return;
        }
        panic!("未能找到 TCP/UDP 同时空闲的测试端口");
    }

    #[test]
    fn api_inbound_port_is_checked_and_current_api_port_is_skipped() {
        let occupied = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = occupied.local_addr().unwrap().port();
        let api = |listen: &str| {
            json!({
                "inbounds": [{
                    "tag": "api",
                    "listen": listen,
                    "port": port,
                    "protocol": "dokodemo-door",
                    "settings": { "network": "tcp" }
                }]
            })
        };

        let error = preflight(&api("127.0.0.1"), None).expect_err("API 端口被占用必须提前失败");
        assert!(error.contains(&port.to_string()), "{error}");
        assert!(error.contains("address in use"), "{error}");
        assert!(error.contains("统计 API / stats API"), "{error}");

        preflight(&api("127.0.0.1"), Some(&api("0.0.0.0")))
            .expect("当前 xray 正在用的 API 端口必须跳过");
    }

    /// `tag == "api"` 或 `protocol == "dokodemo-door"` 任一命中的端口冲突都要
    /// 在错误端口后提示统计 API 角色，且不依赖固定端口号。
    #[test]
    fn stats_api_inbound_conflict_mentions_stats_api_role() {
        for (tag, protocol) in [("api", "vless"), ("node", "dokodemo-door")] {
            let occupied = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let port = occupied.local_addr().unwrap().port();
            let config = json!({
                "inbounds": [{
                    "tag": tag,
                    "protocol": protocol,
                    "listen": "127.0.0.1",
                    "port": port,
                    "settings": {}
                }]
            });
            let error = preflight(&config, None).expect_err("统计 API 端口占用必须提前失败");
            assert!(error.contains("[agent.apply.port_preflight]"), "{error}");
            assert!(
                error.contains(&format!(
                    "端口 {port}（统计 API / stats API）已被占用 / address in use"
                )),
                "错误端口后必须带双语统计 API 角色提示：{error}"
            );
            assert!(error.contains("address in use"), "{error}");
            assert!(error.contains("127.0.0.1"), "{error}");
        }
    }

    /// 普通节点端口（非 api tag / 非 dokodemo-door）冲突保持原样，不误标。
    #[test]
    fn ordinary_node_port_conflict_keeps_original_message() {
        let occupied = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = occupied.local_addr().unwrap().port();
        let config = json!({
            "inbounds": [{
                "tag": "node-hk",
                "protocol": "vless",
                "listen": "127.0.0.1",
                "port": port,
                "settings": {}
            }]
        });
        let error = preflight(&config, None).expect_err("普通节点端口占用必须提前失败");
        assert!(error.contains("[agent.apply.port_preflight]"), "{error}");
        assert!(error.contains("address in use"), "{error}");
        assert!(error.contains(&port.to_string()), "{error}");
        assert!(
            error.contains(&format!("端口 {port} 已被占用 / address in use")),
            "普通端口不能插入角色提示：{error}"
        );
        assert!(!error.contains("统计 API"), "普通节点端口不能误标：{error}");
        assert!(
            !error.contains("stats API"),
            "普通节点端口不能误标：{error}"
        );
    }

    #[test]
    fn ipv6_loopback_is_parsed_and_checked() {
        let Ok(occupied) = TcpListener::bind(("::1", 0)) else {
            // 没有 IPv6 的测试环境：跳过绑定部分（解析已在上面覆盖）。
            return;
        };
        let port = occupied.local_addr().unwrap().port();
        let config = json!({
            "inbounds": [{ "listen": "::1", "port": port, "settings": { "network": "tcp" } }]
        });
        let error = preflight(&config, None).expect_err("IPv6 回环端口被占用必须被发现");
        assert!(error.contains(&port.to_string()), "{error}");
        assert!(error.contains("address in use"), "{error}");
        assert!(error.contains("[::1]"), "{error}");

        let old = json!({
            "inbounds": [{ "listen": "::", "port": port, "settings": { "network": "tcp" } }]
        });
        preflight(&config, Some(&old)).expect("IPv6 当前监听同端口也必须跳过");
    }

    #[test]
    fn wildcard_listen_matches_a_wildcard_listener() {
        let occupied = TcpListener::bind(("0.0.0.0", 0)).unwrap();
        let port = occupied.local_addr().unwrap().port();
        let config = json!({ "inbounds": [{ "port": port }] });
        let error = preflight(&config, None).expect_err("缺省 listen 按 0.0.0.0 检查");
        assert!(error.contains(&port.to_string()), "{error}");
        assert!(error.contains("address in use"), "{error}");
    }

    #[test]
    fn port_lists_and_ranges_are_expanded() {
        assert_eq!(parse_ports(Some(&json!(443))), vec![443]);
        assert_eq!(parse_ports(Some(&json!("443"))), vec![443]);
        assert_eq!(parse_ports(Some(&json!("443, 8443"))), vec![443, 8443]);
        assert_eq!(parse_ports(Some(&json!("443-445"))), vec![443, 444, 445]);
        assert!(parse_ports(Some(&json!(0))).is_empty());
        assert!(parse_ports(Some(&json!("not-a-port"))).is_empty());
    }
}
