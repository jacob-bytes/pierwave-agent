//! Agent 本地状态缓存：已应用的 xray 配置指纹 + 最近一次期望态里的本地规则。
//!
//! 进程内状态（`APPLIED_VERSION` 之类的原子量）在重启后归零，会带来两个问题：
//!
//! 1. 每次启动都无条件重启 xray，把正在服务的连接全部打断（审计 A4）；
//! 2. 主控不可达时，转发 / 隧道 / DNAT 规则只存在于内存里，重启后端口全断（审计 A6）。
//!
//! 这里把两份**可重建的缓存**写到 `state_dir`（目录 0700、文件 0600）：
//!
//! * [`APPLIED_FILE`]：上次成功应用后的 xray 配置哈希与版本，用来判断
//!   「配置没变就别重启」；
//! * [`DESIRED_FILE`]：上次收敛成功的本地规则（转发 / 节点限速），
//!   供启动时在主控连接之前先恢复监听。
//!
//! 只缓存**重建服务所必需的最小集合**：token、xray 的用户凭据和私钥内容都
//! 不落盘（xray 配置本身已经由主控单独下发并写在受管路径里），文件里只有
//! 哈希与规则参数；隧道规则里的 `hop_secret` 本来就在主控下发的期望态里，
//! 这里沿用 0600 + 0700 的权限契约，不额外扩大可见范围。
//!
//! 缓存损坏、版本不兼容、权限收紧失败都只 `warn` 并回退到「没有缓存」：
//! 缓存是加速与离线可用性优化，不能反过来让 Agent 起不来。

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use pierwave_common::fs_security;
use pierwave_proto::{DesiredForward, DesiredNode, DesiredState, ManagedFile};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// 已应用 xray 配置的缓存文件名。
pub(crate) const APPLIED_FILE: &str = "xray-applied.json";
/// 最近一次期望态里本地规则的缓存文件名。
pub(crate) const DESIRED_FILE: &str = "desired-state.json";
/// Agent 受管文件的历史清单文件名（路径 + 内容哈希，不存内容）。
pub(crate) const MANAGED_FILES_FILE: &str = "managed-files.json";
/// 持久化的 Agent 实例身份文件名（协议 38）。
pub(crate) const INSTANCE_ID_FILE: &str = "instance-id";

/// 已应用配置的指纹与版本。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedConfig {
    /// 产生这份配置的期望态版本。
    pub version: i64,
    /// 写进 `xray_config_path` 的字节的 SHA-256（十六进制）。
    pub config_sha256: String,
    /// xray 配置 + 受管文件的联合指纹；两边都没变就不需要重启。
    pub fingerprint: String,
    /// 受管文件的路径与内容哈希，启动时用来发现「文件被删/被改」。
    #[serde(default)]
    pub files: Vec<AppliedFile>,
    /// 这份配置属于哪台服务器（来自注册 Ack）。
    ///
    /// 空 = 旧版本写的缓存，没有身份信息，按「不可信」丢弃。
    #[serde(default)]
    pub server_id: String,
    /// 生成这份缓存时 Agent 使用的 token 指纹（不存明文 token）。
    #[serde(default)]
    pub token_fingerprint: String,
    /// 配置已写盘、但 `restart_command` 为空导致 xray 没有被重启。
    ///
    /// 下一次收敛必须重新尝试重启，不能因为指纹一致就永久跳过；否则新配置
    /// 永远不会被运行中的进程加载。
    #[serde(default)]
    pub restart_pending: bool,
}

/// 一个受管文件的内容哈希与期望权限。只存哈希、路径与 mode，不存内容
/// （证书/私钥不重复落盘）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedFile {
    pub path: String,
    pub sha256: String,
    /// 期望权限位（已把 `ManagedFile.mode == 0` 归一成 0600）。
    ///
    /// `0` = 旧版本写的缓存没有该字段：加载兼容，但无法据此校验权限漂移；
    /// 下一次成功 apply 会写回真实 mode。
    #[serde(default)]
    pub mode: u32,
}

/// 受管文件的生效 mode：旧主控 `mode == 0` 按最保守的 0600 处理。
pub fn managed_file_mode(mode: u32) -> u32 {
    if mode == 0 {
        0o600
    } else {
        mode
    }
}

/// Agent **曾经受管写入**过的文件清单。
///
/// 与 [`AppliedConfig::files`]（当前这份配置仍期望存在的文件）不同：这份清单
/// 跨版本保留历史路径，只有清理成功或确认文件已不再归 Agent 所有时才移除。
/// 清理旧证书/私钥只能以这份清单为候选集合，绝不按目录扫描或猜测。
///
/// 只保存路径与内容哈希，不保存证书/私钥内容。文件位于 state_dir（0600）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedFilesManifest {
    #[serde(default)]
    pub files: Vec<AppliedFile>,
    /// 这份清单属于哪个 token（不存明文）；不匹配时整份丢弃，绝不据此删文件。
    #[serde(default)]
    pub token_fingerprint: String,
    /// 这份清单属于哪台服务器；空 = 旧版本写的清单，由注册 Ack 补齐。
    #[serde(default)]
    pub server_id: String,
}

/// 最近一次期望态里 Agent 自己就能恢复的那部分规则。
///
/// 不含 `xray` / `files` / `agent_upgrade`：xray 配置在同一时刻已经写到
/// 受管路径，文件也还在原处；升级计划是一次性动作，重启后应由主控重新下发。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesiredLocalState {
    pub version: i64,
    #[serde(default)]
    pub forwards: Vec<DesiredForward>,
    #[serde(default)]
    pub nodes: Vec<DesiredNode>,
    /// 这份规则属于哪台服务器（来自注册 Ack）。
    ///
    /// 换 token/服务器后绝不能恢复旧转发；空 = 旧缓存，按「不可信」丢弃。
    #[serde(default)]
    pub server_id: String,
    /// 写入缓存时使用的 token 指纹（不存明文 token）。
    #[serde(default)]
    pub token_fingerprint: String,
}

impl DesiredLocalState {
    /// 从主控下发的期望态里截取本地规则。
    ///
    /// 身份字段留空，由 [`crate::LocalState`] 在写盘前补齐；这样调用方不需要
    /// 为了缓存身份而改动期望态结构。
    pub fn from_desired(state: &DesiredState) -> Self {
        Self {
            version: state.version,
            forwards: state.forwards.clone(),
            nodes: state.nodes.clone(),
            server_id: String::new(),
            token_fingerprint: String::new(),
        }
    }
}

impl AppliedConfig {
    /// 根据即将写入的 xray 配置与受管文件生成指纹。
    pub fn from_desired(state: &DesiredState, xray_content: &[u8]) -> Self {
        Self {
            version: state.version,
            config_sha256: sha256_hex(xray_content),
            fingerprint: fingerprint(xray_content, &state.files),
            files: state
                .files
                .iter()
                .map(|file| AppliedFile {
                    path: file.path.clone(),
                    sha256: sha256_hex(file.content.as_bytes()),
                    mode: managed_file_mode(file.mode),
                })
                .collect(),
            // 身份由 LocalState 写盘前补齐；这里保持纯函数语义。
            server_id: String::new(),
            token_fingerprint: String::new(),
            restart_pending: false,
        }
    }

    /// 缓存是否仍然描述磁盘上的真实状态。
    ///
    /// 校验 xray 配置内容、受管文件内容与受管文件权限。权限被 chmod 放宽
    /// （例如私钥 0600 → 0644）时缓存不再完整，下一次期望态会重新落盘并从
    /// 文件 mode 修复。旧缓存（`mode == 0`）只校验内容，保持升级兼容。
    /// 被手工改过的配置文件必须让「不重启」的判断失效，否则下一次期望态会
    /// 被误判成「已经应用」而永远修不回来。
    pub fn is_intact(&self, xray_config: &Path) -> bool {
        if file_sha256(xray_config).as_deref() != Some(self.config_sha256.as_str()) {
            return false;
        }
        self.files.iter().all(|file| {
            let path = Path::new(&file.path);
            file_sha256(path).as_deref() == Some(file.sha256.as_str())
                && (file.mode == 0 || file_mode(path) == Some(file.mode))
        })
    }
}

/// 文件权限位（只取低 12 位）；非 Unix 或读取失败返回 `None`。
pub fn file_mode(path: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::symlink_metadata(path)
            .ok()
            .filter(|metadata| !metadata.file_type().is_symlink())
            .map(|metadata| metadata.permissions().mode() & 0o7777)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// 已应用缓存文件的完整路径。
pub fn applied_path(state_dir: &Path) -> PathBuf {
    state_dir.join(APPLIED_FILE)
}

/// 受管文件历史清单的完整路径。
pub fn managed_files_path(state_dir: &Path) -> PathBuf {
    state_dir.join(MANAGED_FILES_FILE)
}

/// 本地规则缓存文件的完整路径。
pub fn desired_path(state_dir: &Path) -> PathBuf {
    state_dir.join(DESIRED_FILE)
}

/// `<state_dir>/instance-id` 的完整路径。
pub fn instance_id_path(state_dir: &Path) -> PathBuf {
    state_dir.join(INSTANCE_ID_FILE)
}

/// 读取或首次生成持久化的 Agent 实例 UUID（协议 38）。
///
/// * 合法 UUID：原样沿用（先把权限收紧到 0600），同一安装重启后保持不变；
/// * 文件不存在：生成新 UUID，原子写入 0600 文件；
/// * 空文件 / 损坏内容：先把旧文件备份为 `instance-id.corrupt-<unix_secs>[-N]`
///   （0600），再重建，绝不把无法解析的内容当成有效身份；
/// * 与 token 无关：换 token / 换服务器不会改变 `instance_id`；复制整个
///   `state_dir` 会复制它（视为同一实例，冲突由主控 Ping + `boot_id` 判定）。
///
/// 目录通过 [`fs_security::create_private_dir`] 创建为 0700，写入走
/// [`write_atomic`]（0600 + fsync + rename）。真正的 I/O 错误返回 `Err`；
/// 调用方记 error 后可回退到进程级随机值，不阻断 Agent 启动。
pub fn load_or_create_instance_id(state_dir: &Path) -> Result<String> {
    let path = instance_id_path(state_dir);
    match std::fs::read_to_string(&path) {
        Ok(raw) => {
            if let Ok(parsed) = uuid::Uuid::parse_str(raw.trim()) {
                if let Err(error) = fs_security::ensure_private_file(&path) {
                    tracing::warn!(
                        path = %path.display(),
                        %error,
                        "收紧 Agent 实例身份文件权限失败（继续运行）/ failed to tighten the agent instance id permissions"
                    );
                }
                return Ok(parsed.to_string());
            }
            let backup = backup_corrupt_instance_id(&path)?;
            tracing::warn!(
                path = %path.display(),
                backup = %backup.display(),
                "Agent 实例身份文件损坏，已备份并重建 / corrupt agent instance id was backed up and regenerated"
            );
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error)
                .with_context(|| format!("读取 Agent 实例身份失败: {}", path.display()));
        }
    }

    let id = uuid::Uuid::new_v4().to_string();
    write_atomic(&path, format!("{id}\n").as_bytes())
        .with_context(|| format!("写入 Agent 实例身份失败: {}", path.display()))?;
    if let Err(error) = fs_security::ensure_private_file(&path) {
        tracing::warn!(
            path = %path.display(),
            %error,
            "收紧 Agent 实例身份文件权限失败（继续运行）/ failed to tighten the agent instance id permissions"
        );
    }
    Ok(id)
}

/// 把损坏/空的 `instance-id` 重命名为同目录备份，返回备份路径。
///
/// 用单调时间戳 + 计数避免覆盖已有备份；备份保留原内容（便于排障）并尽量
/// 收紧到 0600。
fn backup_corrupt_instance_id(path: &Path) -> Result<PathBuf> {
    use std::time::{SystemTime, UNIX_EPOCH};

    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    for attempt in 0..100u32 {
        let name = if attempt == 0 {
            format!("{INSTANCE_ID_FILE}.corrupt-{stamp}")
        } else {
            format!("{INSTANCE_ID_FILE}.corrupt-{stamp}-{attempt}")
        };
        let backup = parent.join(name);
        if backup.exists() {
            continue;
        }
        std::fs::rename(path, &backup)
            .with_context(|| format!("备份损坏的 Agent 实例身份失败: {}", path.display()))?;
        if let Err(error) = fs_security::ensure_private_file(&backup) {
            tracing::warn!(
                path = %backup.display(),
                %error,
                "收紧实例身份备份权限失败（继续运行）/ failed to tighten the instance id backup permissions"
            );
        }
        if let Err(error) = fs_security::sync_dir(parent) {
            tracing::warn!(
                path = %parent.display(),
                %error,
                "同步状态目录失败（继续运行）/ failed to fsync the state directory"
            );
        }
        return Ok(backup);
    }
    anyhow::bail!(
        "无法为损坏的 Agent 实例身份找到备份文件名 / could not allocate a backup name for {}",
        path.display()
    )
}

/// 读取已应用配置缓存；不存在或损坏时返回 `None`（调用方回退到「没有缓存」）。
pub fn load_applied(state_dir: &Path) -> Option<AppliedConfig> {
    load_json(
        &applied_path(state_dir),
        "已应用配置缓存 / applied-config cache",
    )
}

/// 原子写入已应用配置缓存（0600）。
pub fn save_applied(state_dir: &Path, applied: &AppliedConfig) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(applied).context("序列化已应用配置缓存失败")?;
    write_atomic(&applied_path(state_dir), &bytes)
}

/// 读取受管文件历史清单；不存在或损坏时返回 `None`。
pub fn load_managed_files(state_dir: &Path) -> Option<ManagedFilesManifest> {
    load_json(
        &managed_files_path(state_dir),
        "受管文件历史清单 / managed-files manifest",
    )
}

/// 原子写入受管文件历史清单（0600）。
pub fn save_managed_files(state_dir: &Path, manifest: &ManagedFilesManifest) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(manifest).context("序列化受管文件历史清单失败")?;
    write_atomic(&managed_files_path(state_dir), &bytes)
}

/// 读取最近一次期望态的本地规则；不存在或损坏时返回 `None`。
pub fn load_desired(state_dir: &Path) -> Option<DesiredLocalState> {
    load_json(&desired_path(state_dir), "本地规则缓存 / local-rules cache")
}

/// 原子写入最近一次期望态的本地规则（0600）。
pub fn save_desired(state_dir: &Path, desired: &DesiredLocalState) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(desired).context("序列化本地规则缓存失败")?;
    write_atomic(&desired_path(state_dir), &bytes)
}

/// xray 配置字节的 SHA-256（十六进制小写）。
pub fn sha256_hex(content: &[u8]) -> String {
    let digest = Sha256::digest(content);
    hex_lower(&digest)
}

/// Agent token 的指纹：缓存文件只存这个值，不存明文 token。
///
/// 加域分隔前缀，避免同一个 SHA-256 原语在别处被当成别的用途复用。
pub fn token_fingerprint(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"pierwave-agent/token/v1");
    hasher.update(token.as_bytes());
    hex_lower(&hasher.finalize())
}

/// 文件内容的 SHA-256；文件不存在或读不了时返回 `None`。
pub fn file_sha256(path: &Path) -> Option<String> {
    std::fs::read(path).ok().map(|content| sha256_hex(&content))
}

/// 「配置 + 受管文件」的联合指纹。
///
/// 受管文件按路径排序后再喂进哈希，避免主控重启导致的下发顺序变化被误判成
/// 配置变化；文件模式也参与计算，因为权限变化（例如私钥从 0600 被放宽）
/// 必须触发一次重启让运维看到。
pub fn fingerprint(xray_content: &[u8], files: &[ManagedFile]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"pierwave-agent/applied/v1");
    hasher.update((xray_content.len() as u64).to_be_bytes());
    hasher.update(xray_content);

    let mut ordered: Vec<&ManagedFile> = files.iter().collect();
    ordered.sort_by(|left, right| left.path.cmp(&right.path));
    for file in ordered {
        hasher.update((file.path.len() as u64).to_be_bytes());
        hasher.update(file.path.as_bytes());
        hasher.update(file.mode.to_be_bytes());
        hasher.update((file.content.len() as u64).to_be_bytes());
        hasher.update(file.content.as_bytes());
    }
    hex_lower(&hasher.finalize())
}

fn load_json<T>(path: &Path, kind: &str) -> Option<T>
where
    T: for<'de> Deserialize<'de>,
{
    let raw = match std::fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => {
            tracing::warn!(
                path = %path.display(),
                %error,
                "读取{kind}失败，按「没有缓存」处理 / failed to read {kind}; treating it as absent"
            );
            return None;
        }
    };
    match serde_json::from_str(&raw) {
        Ok(value) => Some(value),
        Err(error) => {
            tracing::warn!(
                path = %path.display(),
                %error,
                "{kind}损坏，按「没有缓存」处理 / {kind} is corrupt; treating it as absent"
            );
            None
        }
    }
}

/// 先写同目录临时文件、`fsync` 后再 rename：崩溃时最多丢掉这份缓存，
/// 不会留下半截 JSON 被下一次启动当成有效状态。
pub(crate) fn write_atomic(path: &Path, content: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs_security::create_private_dir(parent)
        .with_context(|| format!("创建状态目录失败: {}", parent.display()))?;

    let tmp = with_suffix(path, ".tmp");
    fs_security::write_private_file(&tmp, content)
        .with_context(|| format!("写入状态缓存失败: {}", tmp.display()))?;
    if let Err(error) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(anyhow::anyhow!(
            "替换状态缓存失败 / failed to replace the state cache ({}): {error}",
            path.display()
        ));
    }
    if let Err(error) = fs_security::ensure_private_file(path) {
        tracing::warn!(
            path = %path.display(),
            %error,
            "收紧状态缓存权限失败（继续运行）/ failed to tighten the state cache permissions"
        );
    }
    if let Err(error) = fs_security::sync_dir(parent) {
        tracing::warn!(
            path = %parent.display(),
            %error,
            "同步状态目录失败（继续运行）/ failed to fsync the state directory"
        );
    }
    Ok(())
}

/// 在完整文件名后追加后缀（`x.json` → `x.json.tmp`），不替换扩展名。
fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

/// 小写十六进制；避免为几个状态文件引入独立依赖。
fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // `write!` 到 String 不会失败。
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("pierwave-state-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn managed(path: &str, content: &str, mode: u32) -> ManagedFile {
        ManagedFile {
            path: path.into(),
            content: content.into(),
            mode,
        }
    }

    #[test]
    fn fingerprint_is_stable_and_sensitive_to_both_inputs() {
        let files = vec![
            managed("/etc/pierwave/b.pem", "B", 0o600),
            managed("/etc/pierwave/a.pem", "A", 0o600),
        ];
        let base = fingerprint(b"{\"x\":1}", &files);
        assert_eq!(base.len(), 64, "SHA-256 十六进制必须是 64 字符");
        // 受管文件顺序不应影响指纹（主控重启可能改变下发顺序）。
        let reordered = vec![files[1].clone(), files[0].clone()];
        assert_eq!(base, fingerprint(b"{\"x\":1}", &reordered));

        assert_ne!(
            base,
            fingerprint(b"{\"x\":2}", &files),
            "xray 配置变化必须改指纹"
        );
        let mut changed = files.clone();
        changed[0].content = "B2".into();
        assert_ne!(
            base,
            fingerprint(b"{\"x\":1}", &changed),
            "证书内容变化必须改指纹"
        );
        let mut loosened = files.clone();
        loosened[0].mode = 0o644;
        assert_ne!(
            base,
            fingerprint(b"{\"x\":1}", &loosened),
            "文件模式变化必须改指纹"
        );
    }

    #[test]
    fn sha256_matches_known_vector() {
        // FIPS 180-4 的 "abc" 向量，防止误用非 SHA-256 实现。
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    /// token 指纹必须稳定、不可逆，并且换 token 后必须变化。
    #[test]
    fn token_fingerprint_is_stable_and_token_specific() {
        let a = token_fingerprint("token-a");
        assert_eq!(a, token_fingerprint("token-a"));
        assert_eq!(a.len(), 64);
        assert_ne!(a, token_fingerprint("token-b"));
        assert!(!a.contains("token-a"), "缓存里不能出现明文 token");
    }

    #[test]
    fn applied_cache_round_trips_and_detects_drift() {
        let dir = temp_dir();
        let xray = dir.join("config.json");
        let cert = dir.join("cert.pem");
        std::fs::write(&xray, "{\"x\":1}").unwrap();
        std::fs::write(&cert, "CERT").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // 受管文件权限也是完整性的一部分：夹具按期望的 0600 创建。
            std::fs::set_permissions(&cert, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let state = DesiredState {
            version: 7,
            xray: serde_json::json!({"x": 1}),
            files: vec![ManagedFile {
                path: cert.display().to_string(),
                content: "CERT".into(),
                mode: 0o600,
            }],
            agent_upgrade: None,
            forwards: Vec::new(),
            nodes: Vec::new(),
        };
        let content = b"{\"x\":1}";
        let applied = AppliedConfig::from_desired(&state, content);
        assert!(applied.is_intact(&xray));
        save_applied(&dir, &applied).unwrap();

        let loaded = load_applied(&dir).expect("必须能读回");
        assert_eq!(loaded, applied);
        assert!(loaded.is_intact(&xray));

        // xray 配置被手工改过：缓存必须失效，主控重发同一版本时也会重新应用。
        std::fs::write(&xray, "{\"x\":2}").unwrap();
        assert!(!loaded.is_intact(&xray), "线上配置变化必须让缓存失效");

        // 受管文件被删掉同样失效。
        std::fs::write(&xray, "{\"x\":1}").unwrap();
        std::fs::remove_file(&cert).unwrap();
        assert!(!loaded.is_intact(&xray), "受管文件缺失必须让缓存失效");
    }

    #[test]
    fn desired_cache_round_trips_forwards_and_nodes() {
        let dir = temp_dir();
        let forward = pierwave_proto::DesiredForward {
            id: "f1".into(),
            listen_port: 8443,
            target_host: "10.0.0.2".into(),
            target_port: 443,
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
        };
        let state = DesiredLocalState {
            version: 3,
            forwards: vec![forward],
            nodes: vec![DesiredNode {
                id: "n1".into(),
                tag: "node-a".into(),
                port: 443,
                bandwidth_kbps: 1024,
            }],
            server_id: "srv-a".into(),
            token_fingerprint: token_fingerprint("token-a"),
        };
        save_desired(&dir, &state).unwrap();
        assert_eq!(load_desired(&dir), Some(state));
    }

    #[test]
    fn corrupt_cache_is_ignored() {
        let dir = temp_dir();
        std::fs::write(applied_path(&dir), "not-json").unwrap();
        std::fs::write(desired_path(&dir), "[]").unwrap();
        assert!(load_applied(&dir).is_none());
        assert!(load_desired(&dir).is_none());
    }

    /// 状态文件里有隧道密钥与转发参数：必须是 0600，目录必须是 0700。
    #[cfg(unix)]
    #[test]
    fn state_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;

        save_applied(
            &dir,
            &AppliedConfig {
                version: 1,
                config_sha256: "a".into(),
                fingerprint: "b".into(),
                files: Vec::new(),
                server_id: "srv-a".into(),
                token_fingerprint: token_fingerprint("token-a"),
                restart_pending: false,
            },
        )
        .unwrap();
        save_desired(
            &dir,
            &DesiredLocalState {
                version: 1,
                forwards: Vec::new(),
                nodes: Vec::new(),
                server_id: "srv-a".into(),
                token_fingerprint: token_fingerprint("token-a"),
            },
        )
        .unwrap();

        assert_eq!(mode(&applied_path(&dir)), 0o600);
        assert_eq!(mode(&desired_path(&dir)), 0o600);
        assert_eq!(mode(&dir), 0o700);
        assert!(
            !with_suffix(&applied_path(&dir), ".tmp").exists(),
            "原子写入不能残留临时文件"
        );
    }

    /// 协议 38：instance-id 首次生成、重启沿用、不同 state_dir 不同，且
    /// 文件 0600 / 目录 0700。
    #[cfg(unix)]
    #[test]
    fn instance_id_is_persisted_private_and_stable_across_restarts() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir();
        let path = instance_id_path(&dir);
        assert!(!path.exists());

        let first = load_or_create_instance_id(&dir).unwrap();
        assert_eq!(
            uuid::Uuid::parse_str(&first).unwrap().to_string(),
            first,
            "instance_id 必须是规范 UUID"
        );
        assert_eq!(
            std::fs::read_to_string(&path).unwrap().trim(),
            first,
            "文件内容应与返回值一致"
        );
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            load_or_create_instance_id(&dir).unwrap(),
            first,
            "重启（再次加载）必须保持同一个 instance_id"
        );
        assert!(!with_suffix(&path, ".tmp").exists());

        let other = temp_dir();
        assert_ne!(
            load_or_create_instance_id(&other).unwrap(),
            first,
            "不同 state_dir 必须是不同实例"
        );
    }

    /// 空文件 / 损坏内容会被备份后重建，绝不当作有效身份；已有太宽权限的
    /// 合法文件只收紧权限、不改身份。
    #[cfg(unix)]
    #[test]
    fn instance_id_corruption_is_backed_up_and_rebuilt() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir();
        let path = instance_id_path(&dir);
        let existing = uuid::Uuid::new_v4().to_string();
        std::fs::write(&path, format!("{existing}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            load_or_create_instance_id(&dir).unwrap(),
            existing,
            "合法 UUID 重读取不能被替换"
        );
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600,
            "已存在的过宽权限必须收紧"
        );

        let backups = || {
            std::fs::read_dir(&dir)
                .unwrap()
                .filter_map(|entry| entry.ok())
                .filter(|entry| {
                    entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with("instance-id.corrupt-")
                })
                .map(|entry| entry.path())
                .collect::<Vec<_>>()
        };

        std::fs::write(&path, "not-a-uuid").unwrap();
        let rebuilt = load_or_create_instance_id(&dir).unwrap();
        assert_ne!(rebuilt, existing);
        assert_eq!(std::fs::read_to_string(&path).unwrap().trim(), rebuilt);
        let after_corrupt = backups();
        assert_eq!(after_corrupt.len(), 1, "损坏文件必须留一份备份");
        assert_eq!(
            std::fs::read_to_string(&after_corrupt[0]).unwrap(),
            "not-a-uuid"
        );
        assert_eq!(
            std::fs::metadata(&after_corrupt[0])
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // 空文件同样按损坏处理：备份旧内容并重建，重新启动仍沿用新值。
        std::fs::write(&path, "").unwrap();
        let rebuilt_again = load_or_create_instance_id(&dir).unwrap();
        assert_ne!(rebuilt_again, rebuilt);
        assert_eq!(backups().len(), 2);
        assert_eq!(load_or_create_instance_id(&dir).unwrap(), rebuilt_again);
    }

    /// 第 4 轮 P1：旧版 `xray-applied.json` / `managed-files.json` 没有 `mode`
    /// 字段，仍必须能反序列化加载；此时跳过权限校验（按内容哈希判断），
    /// 新缓存写入的 mode 则必须参与完整性判断。
    #[test]
    fn legacy_applied_cache_without_mode_loads_and_checks_mode_when_present() {
        let dir = temp_dir();
        let xray = dir.join("config.json");
        let key = dir.join("server.key");
        std::fs::write(&xray, "{}").unwrap();
        std::fs::write(&key, "KEY").unwrap();
        let applied = AppliedConfig {
            version: 3,
            config_sha256: sha256_hex(b"{}"),
            fingerprint: "fp".into(),
            files: vec![AppliedFile {
                path: key.display().to_string(),
                sha256: sha256_hex(b"KEY"),
                mode: 0o600,
            }],
            server_id: "srv-a".into(),
            token_fingerprint: "tok".into(),
            restart_pending: false,
        };
        // 序列化后删掉 mode 字段，模拟旧版本写的缓存。
        let json = serde_json::to_string(&applied).unwrap();
        let legacy_json = json.replace(",\"mode\":384", "");
        assert_ne!(legacy_json, json, "必须确实删掉了 mode 字段");
        let legacy: AppliedConfig = serde_json::from_str(&legacy_json).unwrap();
        assert_eq!(legacy.files[0].mode, 0, "缺省 mode 必须是 0（未知）");
        assert!(
            legacy.is_intact(&xray),
            "旧缓存只按内容哈希判断，必须能加载"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let set = |mode: u32| {
                std::fs::set_permissions(&key, std::fs::Permissions::from_mode(mode)).unwrap();
            };
            set(0o600);
            assert!(applied.is_intact(&xray), "新缓存 mode 一致时必须判完整");
            set(0o644);
            assert!(
                !applied.is_intact(&xray),
                "受管文件权限漂移必须让新缓存判不完整"
            );
            assert_eq!(file_mode(&key), Some(0o644));
        }
    }
}
