//! TCP socket 选项的统一设置：`TCP_NODELAY` + keepalive。
//!
//! native 转发（入口 client 与出口 upstream）和 realm 探测连接都走这里，
//! 避免每个调用点各写一份（漏设、参数不一致）。不设置选项也不会让转发失败：
//! 某些平台 / 环境不支持 keepalive 时只 warn，数据面照常工作。
//!
//! * `TCP_NODELAY`：转发多是小的请求/响应帧，禁用 Nagle 避免与延迟 ACK
//!   叠加造成几十毫秒的额外延迟。
//! * keepalive：空闲连接上对端宕机/断网时，让内核在一段时间后探测并回收
//!   失效连接，避免半开连接长期占着上游与统计。

use std::io;
use std::time::Duration;

use tokio::net::TcpStream;

/// keepalive 空闲多久后开始探测。
pub const KEEPALIVE_IDLE: Duration = Duration::from_secs(60);
/// 探测失败后多久再探一次。
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
/// 连续探测失败多少次后判定连接失效。
pub const KEEPALIVE_RETRIES: u32 = 3;

/// 设置 `TCP_NODELAY` 与 keepalive；返回第一个失败原因（两者都会尝试）。
pub fn tune_tcp_stream(stream: &TcpStream) -> io::Result<()> {
    let nodelay = stream.set_nodelay(true);
    let keepalive = set_keepalive(stream);
    nodelay?;
    keepalive
}

/// 尽力而为版：失败只 warn，绝不影响已建立的转发连接。
pub fn tune_tcp_stream_best_effort(stream: &TcpStream, context: &str) {
    if let Err(error) = tune_tcp_stream(stream) {
        tracing::warn!(
            %error,
            context,
            "设置 TCP_NODELAY/keepalive 失败（继续转发）/ failed to tune TCP_NODELAY/keepalive; continuing to forward"
        );
    }
}

#[cfg(unix)]
fn set_keepalive(stream: &TcpStream) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    let fd = stream.as_raw_fd();
    setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1)?;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        #[cfg(target_os = "linux")]
        let idle_option = libc::TCP_KEEPIDLE;
        #[cfg(target_os = "macos")]
        let idle_option = libc::TCP_KEEPALIVE;
        let idle = i32::try_from(KEEPALIVE_IDLE.as_secs()).unwrap_or(i32::MAX);
        let interval = i32::try_from(KEEPALIVE_INTERVAL.as_secs()).unwrap_or(i32::MAX);
        let retries = i32::try_from(KEEPALIVE_RETRIES).unwrap_or(i32::MAX);
        setsockopt_int(fd, libc::IPPROTO_TCP, idle_option, idle)?;
        setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, interval)?;
        setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT, retries)?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn set_keepalive(_stream: &TcpStream) -> io::Result<()> {
    // 非 Unix 平台暂无稳定的 tokio keepalive 接口；TCP_NODELAY 仍然生效。
    Ok(())
}

#[cfg(unix)]
fn setsockopt_int(
    fd: std::os::fd::RawFd,
    level: libc::c_int,
    option: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    // SAFETY: fd 来自仍存活的 TcpStream，指针指向本栈上的 c_int 且长度正确。
    let result = unsafe {
        libc::setsockopt(
            fd,
            level,
            option,
            (&value as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// 创建一条 loopback TCP 连接（返回 client, server）。
    async fn loopback_pair() -> (TcpStream, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connect = TcpStream::connect(addr);
        let accept = listener.accept();
        let (client, server) = tokio::join!(connect, accept);
        (client.unwrap(), server.unwrap().0)
    }

    #[cfg(unix)]
    fn getsockopt_int(stream: &TcpStream, level: libc::c_int, option: libc::c_int) -> libc::c_int {
        use std::os::fd::AsRawFd;
        let mut value: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: 指针与长度都指向本栈上正确类型的局部变量。
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                level,
                option,
                (&mut value as *mut libc::c_int).cast(),
                &mut len,
            )
        };
        assert_eq!(result, 0, "getsockopt 失败: {}", io::Error::last_os_error());
        value
    }

    #[tokio::test]
    async fn tunes_nodelay_and_keepalive_and_keeps_data_flowing() {
        let (mut client, mut server) = loopback_pair().await;
        assert!(tune_tcp_stream(&client).is_ok());
        assert!(tune_tcp_stream(&server).is_ok());

        assert!(client.nodelay().unwrap(), "TCP_NODELAY 必须生效");
        assert!(server.nodelay().unwrap(), "TCP_NODELAY 必须生效");

        #[cfg(unix)]
        {
            assert_ne!(
                getsockopt_int(&client, libc::SOL_SOCKET, libc::SO_KEEPALIVE),
                0,
                "SO_KEEPALIVE 必须打开"
            );
            #[cfg(target_os = "linux")]
            assert_eq!(
                getsockopt_int(&client, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE),
                KEEPALIVE_IDLE.as_secs() as libc::c_int,
                "keepalive idle 必须按约定设置"
            );
            #[cfg(target_os = "macos")]
            assert_eq!(
                getsockopt_int(&client, libc::IPPROTO_TCP, libc::TCP_KEEPALIVE),
                KEEPALIVE_IDLE.as_secs() as libc::c_int,
                "keepalive idle 必须按约定设置"
            );
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                assert_eq!(
                    getsockopt_int(&client, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL),
                    KEEPALIVE_INTERVAL.as_secs() as libc::c_int,
                    "keepalive interval 必须按约定设置"
                );
                assert_eq!(
                    getsockopt_int(&client, libc::IPPROTO_TCP, libc::TCP_KEEPCNT),
                    KEEPALIVE_RETRIES as libc::c_int,
                    "keepalive 重试次数必须按约定设置"
                );
            }
        }

        // 设置 socket 选项不能破坏转发：双向各发一帧并读回。
        client.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        server.write_all(b"pong").await.unwrap();
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
    }
}
