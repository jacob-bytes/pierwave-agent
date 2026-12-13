//! 隧道握手：ClientHello / ServerHello 编解码、HMAC proof 与重放缓存。
//!
//! # 版本 2（当前默认）
//!
//! ```text
//! ClientHello v2 { version: 2, hop_id, timestamp_secs, nonce: [u8; 16], proof }
//! ServerHello    { version: 协商版本, ok, reason? }
//! proof = HMAC-SHA256(hop_secret, hop_id || timestamp_secs || nonce)
//! ```
//!
//! `nonce` 每次拨号重新生成（UUID v4 的 16 字节，约 122 位随机），所以同一秒
//! 内的多条连接得到不同 proof；服务端重放缓存按 proof 去重，同秒第二次连接
//! 不再被误判为重放。
//!
//! # 版本 1（升级期兼容）
//!
//! ```text
//! ClientHello v1 { version: 1, hop_id, timestamp_secs, proof }
//! proof = HMAC-SHA256(hop_secret, hop_id || timestamp_secs)
//! ```
//!
//! 布局与 proof 公式都与协议 33 及更早的 Agent 完全一致。服务端同时接受
//! v1 / v2；v1 的 proof 仍一秒只能产生一个，重放语义不变（同一秒第二次连接
//! 被拒，客户端跨秒重试兜底）。
//!
//! `hop_secret` 是每跳预共享的 32 字节密钥；`timestamp_secs` 是客户端当前
//! Unix 秒。服务端只接受 ±300 秒窗口内的 proof，并把验证通过的 proof 放进
//! 最近缓存，窗口内第二次出现即拒绝。
//!
//! 线上布局（大端）：
//!
//! ```text
//! ClientHello: [0x01][version u8][hop_len u16][hop_id][timestamp u64][nonce 16?][proof 32B]
//!              v1 没有 nonce 段，v2 有；其余字段顺序相同
//! ServerHello: [0x02][version u8][ok u8][reason_len u8][reason]
//! ```
//!
//! 失败一律 fail-closed：未知版本、缺 nonce 的 v2、proof 不匹配都拒绝。

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// 当前隧道握手版本。改线上布局必须同时加一；服务端仍接受
/// [`MIN_PROTOCOL_VERSION`]..=[`PROTOCOL_VERSION`] 的版本。
pub const PROTOCOL_VERSION: u8 = 2;

/// 本版本仍接受的**最低**握手版本（升级期的旧 Agent）。
///
/// v1 只是兼容入口：它没有 nonce，同一秒只能产生一个 proof。新客户端优先
/// v2，只有对端明确回 v1 版本拒绝时才回退一次。
pub const MIN_PROTOCOL_VERSION: u8 = 1;

/// 允许的时钟偏差：±300 秒（与 docs/PLAN.md 的 ±5 分钟一致）。
pub const CLOCK_SKEW: Duration = Duration::from_secs(300);

/// hop_id 上限；255 是为了和 u16 长度字段、UTF-8 站点标识留出余量。
const MAX_HOP_ID_LEN: usize = 255;
const MAX_REASON_LEN: usize = 255;
const PROOF_LEN: usize = 32;
/// v2 的随机 nonce 长度。
pub const NONCE_LEN: usize = 16;
const MSG_CLIENT_HELLO: u8 = 0x01;
const MSG_SERVER_HELLO: u8 = 0x02;

/// 重放缓存容量上限。正常规模下（每跳每秒最多几次重连）远达不到；
/// 达到后淘汰最旧的一条，保证内存有界。
const REPLAY_CACHE_CAPACITY: usize = 8192;

/// 当前 Unix 秒。测试通过显式传 timestamp 覆盖，不走全局时钟。
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// 这个版本号是否仍被服务端接受（v1 兼容 + 当前 v2）。
pub fn is_supported_version(version: u8) -> bool {
    (MIN_PROTOCOL_VERSION..=PROTOCOL_VERSION).contains(&version)
}

/// v1 proof：`HMAC-SHA256(hop_secret, hop_id || timestamp_secs)`。
///
/// v1 的线上布局与公式**不可变**，旧 Agent 仍按它计算。
pub fn compute_proof(hop_secret: &[u8], hop_id: &str, timestamp_secs: u64) -> [u8; PROOF_LEN] {
    let mut mac = hmac(hop_secret);
    mac.update(hop_id.as_bytes());
    mac.update(&timestamp_secs.to_be_bytes());
    finalize(mac)
}

/// v2 proof：`HMAC-SHA256(hop_secret, hop_id || timestamp_secs || nonce)`。
pub fn compute_proof_v2(
    hop_secret: &[u8],
    hop_id: &str,
    timestamp_secs: u64,
    nonce: &[u8; NONCE_LEN],
) -> [u8; PROOF_LEN] {
    let mut mac = hmac(hop_secret);
    mac.update(hop_id.as_bytes());
    mac.update(&timestamp_secs.to_be_bytes());
    mac.update(nonce);
    finalize(mac)
}

fn hmac(hop_secret: &[u8]) -> Hmac<Sha256> {
    Hmac::<Sha256>::new_from_slice(hop_secret)
        .expect("HMAC-SHA256 接受任意长度密钥 / HMAC accepts keys of any length")
}

fn finalize(mac: Hmac<Sha256>) -> [u8; PROOF_LEN] {
    let digest = mac.finalize().into_bytes();
    let mut proof = [0u8; PROOF_LEN];
    proof.copy_from_slice(&digest);
    proof
}

/// 常量时间校验 v1 proof（`Mac::verify_slice` 内部不提前返回）。
pub fn verify_proof(
    hop_secret: &[u8],
    hop_id: &str,
    timestamp_secs: u64,
    proof: &[u8; PROOF_LEN],
) -> bool {
    let mut mac = hmac(hop_secret);
    mac.update(hop_id.as_bytes());
    mac.update(&timestamp_secs.to_be_bytes());
    mac.verify_slice(proof).is_ok()
}

/// 常量时间校验 v2 proof。
pub fn verify_proof_v2(
    hop_secret: &[u8],
    hop_id: &str,
    timestamp_secs: u64,
    nonce: &[u8; NONCE_LEN],
    proof: &[u8; PROOF_LEN],
) -> bool {
    let mut mac = hmac(hop_secret);
    mac.update(hop_id.as_bytes());
    mac.update(&timestamp_secs.to_be_bytes());
    mac.update(nonce);
    mac.verify_slice(proof).is_ok()
}

/// 时间戳窗口校验（与 proof 分离，方便单独测试边界）。
pub fn check_timestamp(timestamp_secs: u64, now_secs: u64) -> Result<(), HandshakeError> {
    let skew = now_secs.abs_diff(timestamp_secs);
    if skew > CLOCK_SKEW.as_secs() {
        Err(HandshakeError::Expired { skew_secs: skew })
    } else {
        Ok(())
    }
}

/// 客户端第一条消息。
///
/// `nonce` 只在 v2 存在；v1 的布局里没有这段，所以用 `Option` 明确区分，
/// 而不是塞一个不会上线的全零占位。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHello {
    pub version: u8,
    pub hop_id: String,
    pub timestamp_secs: u64,
    pub nonce: Option<[u8; NONCE_LEN]>,
    pub proof: [u8; PROOF_LEN],
}

impl ClientHello {
    /// 当前版本（v2）：随机 nonce + v2 proof。每次拨号都不同。
    pub fn new(hop_secret: &[u8], hop_id: impl Into<String>, timestamp_secs: u64) -> Self {
        let nonce = *uuid::Uuid::new_v4().as_bytes();
        Self::with_nonce(hop_secret, hop_id, timestamp_secs, nonce)
    }

    /// 测试用：固定 nonce 构造 v2，避免依赖随机源或 sleep。
    #[cfg(test)]
    pub fn new_with_nonce(
        hop_secret: &[u8],
        hop_id: impl Into<String>,
        timestamp_secs: u64,
        nonce: [u8; NONCE_LEN],
    ) -> Self {
        Self::with_nonce(hop_secret, hop_id, timestamp_secs, nonce)
    }

    /// v1 兼容布局：没有 nonce，proof 用旧公式。既供升级期回退使用，
    /// 也供测试模拟旧 Agent。
    pub fn new_v1(hop_secret: &[u8], hop_id: impl Into<String>, timestamp_secs: u64) -> Self {
        let hop_id = hop_id.into();
        let proof = compute_proof(hop_secret, &hop_id, timestamp_secs);
        Self {
            version: MIN_PROTOCOL_VERSION,
            hop_id,
            timestamp_secs,
            nonce: None,
            proof,
        }
    }

    fn with_nonce(
        hop_secret: &[u8],
        hop_id: impl Into<String>,
        timestamp_secs: u64,
        nonce: [u8; NONCE_LEN],
    ) -> Self {
        let hop_id = hop_id.into();
        let proof = compute_proof_v2(hop_secret, &hop_id, timestamp_secs, &nonce);
        Self {
            version: PROTOCOL_VERSION,
            hop_id,
            timestamp_secs,
            nonce: Some(nonce),
            proof,
        }
    }

    /// 按 hello 自己声明的版本校验 proof；缺 nonce 的 v2 / 未知版本一律失败。
    pub fn verify(&self, hop_secret: &[u8]) -> bool {
        match self.version {
            MIN_PROTOCOL_VERSION => {
                verify_proof(hop_secret, &self.hop_id, self.timestamp_secs, &self.proof)
            }
            PROTOCOL_VERSION => self.nonce.as_ref().is_some_and(|nonce| {
                verify_proof_v2(
                    hop_secret,
                    &self.hop_id,
                    self.timestamp_secs,
                    nonce,
                    &self.proof,
                )
            }),
            _ => false,
        }
    }

    pub async fn write<W>(&self, writer: &mut W) -> io::Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        let hop = self.hop_id.as_bytes();
        if hop.is_empty() || hop.len() > MAX_HOP_ID_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "hop_id 长度非法 / invalid hop_id length",
            ));
        }

        let mut wire = Vec::with_capacity(2 + 2 + hop.len() + 8 + NONCE_LEN + PROOF_LEN);
        wire.push(MSG_CLIENT_HELLO);
        wire.push(self.version);
        wire.extend_from_slice(&(hop.len() as u16).to_be_bytes());
        wire.extend_from_slice(hop);
        wire.extend_from_slice(&self.timestamp_secs.to_be_bytes());
        match self.version {
            MIN_PROTOCOL_VERSION => {}
            PROTOCOL_VERSION => {
                let nonce = self.nonce.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "v2 ClientHello 缺少 nonce / v2 ClientHello is missing its nonce",
                    )
                })?;
                wire.extend_from_slice(&nonce);
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("不支持的隧道握手版本 / unsupported tunnel handshake version: {other}"),
                ));
            }
        }
        wire.extend_from_slice(&self.proof);
        writer.write_all(&wire).await?;
        writer.flush().await
    }

    pub async fn read<R>(reader: &mut R) -> Result<Self, HandshakeError>
    where
        R: AsyncRead + Unpin,
    {
        let mut head = [0u8; 4];
        reader.read_exact(&mut head).await?;
        if head[0] != MSG_CLIENT_HELLO {
            return Err(HandshakeError::Malformed(
                "首条消息不是 ClientHello / the first message is not ClientHello",
            ));
        }
        let version = head[1];
        if !is_supported_version(version) {
            // 未知版本连布局都不确定，直接拒绝，不猜剩余字段。
            return Err(HandshakeError::UnsupportedVersion(version));
        }
        let hop_len = u16::from_be_bytes([head[2], head[3]]) as usize;
        if hop_len == 0 || hop_len > MAX_HOP_ID_LEN {
            return Err(HandshakeError::Malformed(
                "ClientHello 的 hop_id 长度非法 / invalid hop_id length in ClientHello",
            ));
        }

        let mut hop = vec![0u8; hop_len];
        reader.read_exact(&mut hop).await?;
        let hop_id = String::from_utf8(hop).map_err(|_| {
            HandshakeError::Malformed("hop_id 不是合法 UTF-8 / hop_id is not valid UTF-8")
        })?;

        let mut timestamp = [0u8; 8];
        reader.read_exact(&mut timestamp).await?;
        let nonce = if version == PROTOCOL_VERSION {
            let mut nonce = [0u8; NONCE_LEN];
            reader.read_exact(&mut nonce).await?;
            Some(nonce)
        } else {
            None
        };
        let mut proof = [0u8; PROOF_LEN];
        reader.read_exact(&mut proof).await?;

        Ok(Self {
            version,
            hop_id,
            timestamp_secs: u64::from_be_bytes(timestamp),
            nonce,
            proof,
        })
    }
}

/// 服务端对 ClientHello 的应答；`version` 回显协商版本（v1 或 v2）。
/// `ok = false` 时 `reason` 是给客户端看的双语短句（不带内部状态/密钥）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHello {
    pub version: u8,
    pub ok: bool,
    pub reason: Option<String>,
}

impl ServerHello {
    /// 接受指定版本的握手。服务端回显客户端提议且自己支持的版本。
    pub fn accept_for(version: u8) -> Self {
        Self {
            version,
            ok: true,
            reason: None,
        }
    }

    /// 以指定版本拒绝。v1 服务端拒绝 v2 时也必须回 v1，客户端据此回退。
    pub fn reject_for(version: u8, reason: impl Into<String>) -> Self {
        Self {
            version,
            ok: false,
            reason: Some(reason.into()),
        }
    }

    pub async fn write<W>(&self, writer: &mut W) -> io::Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        let reason = self.reason.as_deref().unwrap_or("").as_bytes();
        if reason.len() > MAX_REASON_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "握手拒绝原因超过 255 字节 / handshake rejection reason exceeds 255 bytes",
            ));
        }

        let mut wire = Vec::with_capacity(4 + reason.len());
        wire.push(MSG_SERVER_HELLO);
        wire.push(self.version);
        wire.push(u8::from(self.ok));
        wire.push(reason.len() as u8);
        wire.extend_from_slice(reason);
        writer.write_all(&wire).await?;
        writer.flush().await
    }

    pub async fn read<R>(reader: &mut R) -> Result<Self, HandshakeError>
    where
        R: AsyncRead + Unpin,
    {
        let mut head = [0u8; 4];
        reader.read_exact(&mut head).await?;
        if head[0] != MSG_SERVER_HELLO {
            return Err(HandshakeError::Malformed(
                "首条应答不是 ServerHello / the first reply is not ServerHello",
            ));
        }
        let version = head[1];
        let ok = match head[2] {
            0 => false,
            1 => true,
            _ => {
                return Err(HandshakeError::Malformed(
                    "ServerHello 的 ok 字段非法 / invalid ok byte in ServerHello",
                ))
            }
        };
        let reason_len = head[3] as usize;
        let mut reason = vec![0u8; reason_len];
        reader.read_exact(&mut reason).await?;
        let reason = if reason.is_empty() {
            None
        } else {
            Some(String::from_utf8(reason).map_err(|_| {
                HandshakeError::Malformed(
                    "ServerHello 的 reason 不是合法 UTF-8 / reason in ServerHello is not valid UTF-8",
                )
            })?)
        };
        Ok(Self {
            version,
            ok,
            reason,
        })
    }
}

/// 握手错误。区分到能给出不同处置（重试 / 回退 v1 / 换密钥 / 报配置错误）
/// 的粒度，文案同时给中文与英文。
#[derive(Debug)]
pub enum HandshakeError {
    Io(io::Error),
    Malformed(&'static str),
    UnsupportedVersion(u8),
    /// 客户端专用：服务端回声的版本低于本地提议，应回退到服务端版本重试一次。
    VersionFallback {
        offered: u8,
        reply: u8,
    },
    UnknownHop,
    BadProof,
    Expired {
        skew_secs: u64,
    },
    Replayed,
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "握手 I/O 错误 / handshake I/O error: {error}"),
            Self::Malformed(detail) => write!(f, "握手消息格式错误 / malformed handshake: {detail}"),
            Self::UnsupportedVersion(version) => write!(
                f,
                "不支持的隧道版本 {version}（支持 {MIN_PROTOCOL_VERSION}–{PROTOCOL_VERSION}）/ unsupported tunnel version {version} (supported {MIN_PROTOCOL_VERSION}–{PROTOCOL_VERSION})"
            ),
            Self::VersionFallback { offered, reply } => write!(
                f,
                "服务端是旧版握手 v{reply}（本地提议 v{offered}），需要回退 / server speaks legacy handshake v{reply} (offered v{offered}); falling back"
            ),
            Self::UnknownHop => write!(
                f,
                "未知 hop_id（该跳没有预共享密钥）/ unknown hop_id (no pre-shared secret for this hop)"
            ),
            Self::BadProof => write!(
                f,
                "proof 校验失败（hop_secret 不匹配）/ proof verification failed (hop_secret mismatch)"
            ),
            Self::Expired { skew_secs } => write!(
                f,
                "时间戳超出 ±{}s 窗口（偏差 {skew_secs}s）/ timestamp outside the ±{}s window (skew {skew_secs}s)",
                CLOCK_SKEW.as_secs(),
                CLOCK_SKEW.as_secs()
            ),
            Self::Replayed => write!(
                f,
                "proof 已使用过（重放）/ proof has already been used (replay)"
            ),
        }
    }
}

impl std::error::Error for HandshakeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for HandshakeError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// 客户端判断：这个 anyhow 错误是不是「服务端回了更老的握手版本」。
///
/// `anyhow` 的 `downcast_ref` 能穿透 `context(...)` 找到它；不要改用
/// `chain()` + `dyn Error::downcast_ref`，后者看不到 anyhow 的内部包装类型。
pub fn is_version_fallback(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<HandshakeError>()
        .is_some_and(|error| matches!(error, HandshakeError::VersionFallback { .. }))
}

/// 最近 proof 缓存，按服务端本地时间过期。
///
/// 键就是 proof 本身：v2 的 proof 含随机 nonce，同一秒的每条连接都不同；
/// v1 的 proof 仍由 `(hop_secret, hop_id, 秒级时间戳)` 决定，所以 v1 仍是
/// 「一秒一次」。不需要额外的 nonce 表。
///
/// `ttl = 2 × CLOCK_SKEW`：proof 超过窗口后本来就会被时间戳校验拒绝，
/// 缓存留到那时即可；用 `Instant` 而不是客户端时间戳，避免客户端改本地
/// 时钟影响缓存生命周期。
#[derive(Debug)]
pub struct ReplayCache {
    seen: HashMap<[u8; PROOF_LEN], Instant>,
    ttl: Duration,
    capacity: usize,
}

impl Default for ReplayCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayCache {
    pub fn new() -> Self {
        Self {
            seen: HashMap::new(),
            ttl: CLOCK_SKEW * 2,
            capacity: REPLAY_CACHE_CAPACITY,
        }
    }

    /// 验证通过后调用：第一次插入返回 `Ok`，窗口内重复返回 `Replayed`。
    ///
    /// 调用方必须先校验 HMAC，再调用这里——否则任何未认证的字节都能
    /// 往缓存里塞条目。
    pub fn check_and_insert(
        &mut self,
        proof: [u8; PROOF_LEN],
        now: Instant,
    ) -> Result<(), HandshakeError> {
        self.seen
            .retain(|_, seen| now.saturating_duration_since(*seen) < self.ttl);

        if self.seen.contains_key(&proof) {
            return Err(HandshakeError::Replayed);
        }

        if self.seen.len() >= self.capacity {
            if let Some(oldest) = self
                .seen
                .iter()
                .min_by_key(|(_, seen)| **seen)
                .map(|(proof, _)| *proof)
            {
                self.seen.remove(&oldest);
            }
        }

        self.seen.insert(proof, now);
        Ok(())
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.seen.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"secret";
    const NONCE: [u8; NONCE_LEN] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ];

    #[test]
    fn v1_proof_matches_the_documented_construction() {
        // 与 Python hmac.new(secret, b"hop-1" + ts.to_bytes(8, "big"), sha256)
        // 对齐；改布局（顺序/端序/分隔符）会让这个向量失败。
        let proof = compute_proof(SECRET, "hop-1", 1_700_000_000);
        assert_eq!(
            hex::encode(proof),
            "2b482cbf8b34e4fb15127e36c02de8af515ac8d3656768e2a623c9b3b4013315"
        );
        assert!(verify_proof(SECRET, "hop-1", 1_700_000_000, &proof));
        assert!(!verify_proof(SECRET, "hop-2", 1_700_000_000, &proof));
        assert!(!verify_proof(SECRET, "hop-1", 1_700_000_001, &proof));
        assert!(!verify_proof(b"other", "hop-1", 1_700_000_000, &proof));

        let mut flipped = proof;
        flipped[0] ^= 0x01;
        assert!(!verify_proof(SECRET, "hop-1", 1_700_000_000, &flipped));
    }

    #[test]
    fn v2_proof_matches_the_documented_construction() {
        // HMAC(secret, b"hop-1" + ts.to_bytes(8, "big") + nonce)
        let proof = compute_proof_v2(SECRET, "hop-1", 1_700_000_000, &NONCE);
        assert_eq!(
            hex::encode(proof),
            "86866346ba7548cc3798f9c68d31c91a0aef92507acaf3db58466d268e27f0ca"
        );
        assert!(verify_proof_v2(
            SECRET,
            "hop-1",
            1_700_000_000,
            &NONCE,
            &proof
        ));

        // 任一段变化都必须失败。
        let mut other_nonce = NONCE;
        other_nonce[0] ^= 0x01;
        assert!(!verify_proof_v2(
            SECRET,
            "hop-1",
            1_700_000_000,
            &other_nonce,
            &proof
        ));
        assert!(!verify_proof_v2(
            SECRET,
            "hop-2",
            1_700_000_000,
            &NONCE,
            &proof
        ));
        assert!(!verify_proof_v2(
            SECRET,
            "hop-1",
            1_700_000_001,
            &NONCE,
            &proof
        ));
        assert!(!verify_proof_v2(
            b"other",
            "hop-1",
            1_700_000_000,
            &NONCE,
            &proof
        ));
    }

    #[test]
    fn v2_nonce_makes_same_second_proofs_unique() {
        let first = compute_proof_v2(SECRET, "hop-1", 1_700_000_000, &NONCE);
        let mut second_nonce = NONCE;
        second_nonce[NONCE_LEN - 1] ^= 0xff;
        let second = compute_proof_v2(SECRET, "hop-1", 1_700_000_000, &second_nonce);
        assert_ne!(first, second, "同一秒不同 nonce 必须得到不同 proof");

        // 默认构造器每次都用新的随机 nonce：即使时间戳不变，proof 也不同。
        let first = ClientHello::new(SECRET, "hop-1", 1_700_000_000);
        let second = ClientHello::new(SECRET, "hop-1", 1_700_000_000);
        assert_ne!(first.nonce, second.nonce, "nonce 必须来自随机源");
        assert_ne!(first.proof, second.proof, "同秒两次拨号 proof 必须不同");
    }

    #[test]
    fn timestamp_window_is_inclusive_at_300_seconds() {
        let now = 1_700_000_000;
        assert!(check_timestamp(now, now).is_ok());
        assert!(check_timestamp(now - 300, now).is_ok());
        assert!(check_timestamp(now + 300, now).is_ok());
        assert!(check_timestamp(now - 301, now).is_err());
        assert!(check_timestamp(now + 301, now).is_err());
        assert!(check_timestamp(0, now).is_err());
    }

    #[test]
    fn expired_error_reports_the_skew() {
        let error = check_timestamp(1_700_000_000 - 400, 1_700_000_000).unwrap_err();
        let text = error.to_string();
        assert!(text.contains("400"), "{text}");
        assert!(text.contains("时间戳"), "{text}");
        assert!(text.contains("timestamp"), "{text}");
    }

    #[test]
    fn hello_versions_cover_the_upgrade_window() {
        assert_eq!(PROTOCOL_VERSION, 2, "当前握手版本必须是 v2");
        assert_eq!(MIN_PROTOCOL_VERSION, 1, "升级期仍接受 v1");
        assert!(is_supported_version(1));
        assert!(is_supported_version(2));
        assert!(!is_supported_version(0));
        assert!(!is_supported_version(3));
    }

    #[tokio::test]
    async fn v2_client_and_server_hello_roundtrip() {
        let hello = ClientHello::new(SECRET, "hop-1", 1_700_000_000);
        assert_eq!(hello.version, 2);
        assert!(hello.nonce.is_some(), "v2 必须带 nonce");

        let mut wire = Vec::new();
        hello.write(&mut wire).await.unwrap();
        // [msg][version][hop_len][hop][ts][nonce][proof]
        assert_eq!(
            wire.len(),
            2 + 2 + "hop-1".len() + 8 + NONCE_LEN + PROOF_LEN
        );
        let decoded = ClientHello::read(&mut &wire[..]).await.unwrap();
        assert_eq!(decoded, hello);
        assert_eq!(decoded.nonce, hello.nonce);
        assert!(decoded.verify(SECRET));
        assert!(!decoded.verify(b"wrong"));

        // 两个「同一秒」的 hello 因 nonce 不同而 proof 不同。
        let second = ClientHello::new_with_nonce(SECRET, "hop-1", 1_700_000_000, [0x42; NONCE_LEN]);
        assert_ne!(hello.proof, second.proof);
    }

    #[tokio::test]
    async fn v1_wire_layout_is_unchanged() {
        let hello = ClientHello::new_v1(SECRET, "hop-1", 1_700_000_000);
        assert_eq!(hello.version, 1);
        assert_eq!(hello.nonce, None, "v1 没有 nonce 段");
        assert_eq!(
            hello.proof,
            compute_proof(SECRET, "hop-1", 1_700_000_000),
            "v1 必须继续用旧 proof 公式"
        );

        let mut wire = Vec::new();
        hello.write(&mut wire).await.unwrap();
        // 与协议 33 完全相同的字节数。
        assert_eq!(wire.len(), 2 + 2 + "hop-1".len() + 8 + PROOF_LEN);
        let decoded = ClientHello::read(&mut &wire[..]).await.unwrap();
        assert_eq!(decoded, hello);
        assert!(decoded.verify(SECRET));
    }

    #[test]
    fn v2_hello_without_nonce_fails_closed() {
        let mut hello =
            ClientHello::new_with_nonce(SECRET, "hop-1", 1_700_000_000, [0x11; NONCE_LEN]);
        hello.nonce = None;
        assert!(!hello.verify(SECRET));

        // 用 v1 proof 冒充 v2 也必须失败（版本与 proof 公式绑定）。
        let mut forged = hello;
        forged.version = 2;
        forged.nonce = Some([0x11; NONCE_LEN]);
        forged.proof = compute_proof(SECRET, "hop-1", 1_700_000_000);
        assert!(!forged.verify(SECRET));
    }

    #[tokio::test]
    async fn server_hello_echoes_the_negotiated_version() {
        for version in [1u8, 2] {
            let accept = ServerHello::accept_for(version);
            assert_eq!(accept.version, version);
            let mut wire = Vec::new();
            accept.write(&mut wire).await.unwrap();
            assert_eq!(ServerHello::read(&mut &wire[..]).await.unwrap(), accept);

            let reject = ServerHello::reject_for(version, "拒绝 / rejected");
            assert_eq!(reject.version, version);
            assert!(!reject.ok);
            let mut wire = Vec::new();
            reject.write(&mut wire).await.unwrap();
            assert_eq!(ServerHello::read(&mut &wire[..]).await.unwrap(), reject);
        }
    }

    #[tokio::test]
    async fn malformed_hellos_are_rejected() {
        // 首字节不是 ClientHello。
        let mut wire = vec![0x09u8, 0x02, 0x00, 0x05];
        wire.extend_from_slice(b"hop-1");
        wire.extend_from_slice(&[0u8; 8 + NONCE_LEN + PROOF_LEN]);
        assert!(matches!(
            ClientHello::read(&mut &wire[..]).await,
            Err(HandshakeError::Malformed(_))
        ));

        // 未知版本：不猜布局，直接 UnsupportedVersion。
        let wire = [0x01u8, 0x03, 0x00, 0x05];
        assert!(matches!(
            ClientHello::read(&mut &wire[..]).await,
            Err(HandshakeError::UnsupportedVersion(3))
        ));

        // hop_id 长度为 0。
        let wire = [0x01u8, 0x02, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(matches!(
            ClientHello::read(&mut &wire[..]).await,
            Err(HandshakeError::Malformed(_))
        ));

        // 截断的 v2 ClientHello 是 I/O 错误，不是「正常关闭」。
        let mut wire = Vec::new();
        ClientHello::new(SECRET, "hop-1", 1)
            .write(&mut wire)
            .await
            .unwrap();
        wire.truncate(wire.len() - 1);
        assert!(matches!(
            ClientHello::read(&mut &wire[..]).await,
            Err(HandshakeError::Io(_))
        ));

        // v2 只截到 nonce 之后、proof 之前，同样必须是 I/O 错误。
        let mut wire = Vec::new();
        ClientHello::new(SECRET, "hop-1", 1)
            .write(&mut wire)
            .await
            .unwrap();
        wire.truncate(PROOF_LEN);
        assert!(matches!(
            ClientHello::read(&mut &wire[..]).await,
            Err(HandshakeError::Io(_))
        ));
    }

    #[test]
    fn replay_cache_rejects_the_second_use_and_expires_old_entries() {
        let mut cache = ReplayCache::new();
        let now = Instant::now();
        let proof = compute_proof(SECRET, "hop-1", 1_700_000_000);

        assert!(cache.check_and_insert(proof, now).is_ok());
        assert_eq!(cache.len(), 1);
        assert!(matches!(
            cache.check_and_insert(proof, now + Duration::from_secs(1)),
            Err(HandshakeError::Replayed)
        ));

        // 另一个 proof 不受影响。
        let other = compute_proof(SECRET, "hop-1", 1_700_000_001);
        assert!(cache.check_and_insert(other, now).is_ok());
        assert_eq!(cache.len(), 2);

        // 超过 2 × CLOCK_SKEW 后旧条目被清掉，同一 proof 可再次插入（此时
        // 时间戳校验会先拒绝它，缓存只负责窗口内的重放）。
        let later = now + CLOCK_SKEW * 2 + Duration::from_secs(1);
        assert!(cache.check_and_insert(proof, later).is_ok());
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn replay_cache_distinguishes_v2_nonces_within_one_second() {
        let mut cache = ReplayCache::new();
        let now = Instant::now();
        let first = compute_proof_v2(SECRET, "hop-1", 1_700_000_000, &NONCE);
        let mut second_nonce = NONCE;
        second_nonce[0] ^= 0xff;
        let second = compute_proof_v2(SECRET, "hop-1", 1_700_000_000, &second_nonce);

        assert!(cache.check_and_insert(first, now).is_ok());
        assert!(
            cache.check_and_insert(second, now).is_ok(),
            "同一秒不同 nonce 的 v2 proof 不能互相挤掉"
        );
        assert!(matches!(
            cache.check_and_insert(first, now),
            Err(HandshakeError::Replayed)
        ));
    }

    #[test]
    fn version_fallback_error_is_recognizable_through_anyhow_context() {
        let error = anyhow::Error::new(HandshakeError::VersionFallback {
            offered: 2,
            reply: 1,
        })
        .context("等待 ServerHello 超时 / timed out waiting for ServerHello");
        assert!(is_version_fallback(&error), "{error:#}");
        assert!(!is_version_fallback(&anyhow::anyhow!("其它错误 / other")));

        let text = format!("{error:#}");
        assert!(text.contains("回退"), "{text}");
        assert!(text.contains("falling back"), "{text}");
    }
}
