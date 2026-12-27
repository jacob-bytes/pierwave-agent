//! 自升级后的安装模板迁移：受管 systemd unit 与 config.toml。
//!
//! 自升级只替换二进制，主控安装脚本生成的 unit / config 不会跟着变。新版本
//! 启动时在这里做一次幂等检查：
//!
//! * **unit**：只比较内容。恰好是当前默认模板或已知旧默认模板时，才替换成
//!   当前模板；任何手改（与已知模板都不相同）一律保留，只打印提示。这样既
//!   能修好「旧节点升级后 unit 还是旧版」，又不会覆盖运维加的环境变量、
//!   自定义路径或 `LimitNOFILE`。
//! * **config**：只补当前版本新增、而本机缺失的字段；已有字段与注释原样保留。
//!   配置本身解析失败时不做任何修改，避免把坏文件改得更坏。
//!
//! 常量是主控 `routes/install.rs` 中安装脚本模板的快照：主控模板变化时，
//! 把新的默认模板挪到本文件的当前模板，并把旧模板保留在旧默认列表里，
//! 老节点才能在自升级后自动跟上。无法安全迁移的情况（手改 unit、坏配置）
//! 只提示不覆盖，并记录在本文档对应章节里。

use std::path::Path;

use anyhow::{anyhow, Context, Result};
use pierwave_common::fs_security;

/// 当前主控安装脚本生成的默认 unit（与 `crates/master/src/routes/install.rs` 同步）。
pub const CURRENT_UNIT_TEMPLATE: &str = r#"# Xray is external: install Xray-core and keep a service named xray running
# (Agent defaults: xray run -test -config / systemctl restart xray).
# geoip.dat / geosite.dat are not required (explicit CIDR rules are generated).
[Unit]
Description=pierwave Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/pierwave-agent -c /etc/pierwave-agent/config.toml
Restart=always
RestartSec=5
# native TCP 转发 / 隧道 / UDP 需要较多 fd（默认全局连接上限 8192）；
# 65535 给监听、UDP 会话与进程自身留出余量。
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
"#;

/// 仍可能出现在线上、需要自动替换的旧默认 unit。
///
/// 第一条是 0.19.x 之前的安装脚本默认值（没有顶部三行注释）；带注释的当前
/// 模板会和 `CURRENT_UNIT_TEMPLATE` 完全相等，走 `UpToDate`。
pub const LEGACY_UNIT_TEMPLATES: &[&str] = &[
    r#"[Unit]
Description=pierwave Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/pierwave-agent -c /etc/pierwave-agent/config.toml
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
"#,
    r#"# Xray is external: install Xray-core and keep a service named xray running
# (Agent defaults: xray run -test -config / systemctl restart xray).
# geoip.dat / geosite.dat are not required (explicit CIDR rules are generated).
[Unit]
Description=pierwave Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/pierwave-agent -c /etc/pierwave-agent/config.toml
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
"#,
];

/// 当前版本相对安装脚本基础配置新增的字段；升级时只补缺，不改已有值。
///
/// 字段值必须与该字段的 serde 默认值一致，这样老节点补上后行为不变。
pub const NEW_CONFIG_FIELDS: &str = r#"upgrade_state_dir = "/var/lib/pierwave-agent"
upgrade_restart_command = "systemctl restart pierwave-agent"
upgrade_watchdog_secs = 120
upgrade_systemd_run = "systemd-run"
xray_unit = "xray"
"#;

/// 受管 unit 的迁移结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitMigration {
    /// 文件不存在（非 systemd 安装 / 容器），不做任何事。
    Missing,
    /// 已经是当前默认模板。
    UpToDate,
    /// 是已知旧默认模板，已替换成当前模板。
    Refreshed,
    /// 含手改内容，保留原样并提示。
    Customized,
}

/// 受管 config 的迁移结论。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigMigration {
    /// 文件不存在或无法读取，不做任何事。
    Missing,
    /// 没有缺失字段。
    Unchanged,
    /// 已追加这些新增字段。
    Updated(Vec<String>),
}

/// 一次启动迁移的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationReport {
    pub unit: UnitMigration,
    pub config: ConfigMigration,
}

/// 规范化换行与行尾空白后比较，避免 CRLF / 末尾换行差异被误判成手改。
fn canonical(content: &str) -> String {
    let mut normalized = String::new();
    for line in content.replace("\r\n", "\n").lines() {
        normalized.push_str(line.trim_end());
        normalized.push('\n');
    }
    normalized
}

/// 纯逻辑：判断现有 unit 属于当前模板、旧默认模板还是手改内容。
pub fn classify_unit(existing: &str) -> UnitMigration {
    let current = canonical(existing);
    if current == canonical(CURRENT_UNIT_TEMPLATE) {
        return UnitMigration::UpToDate;
    }
    if LEGACY_UNIT_TEMPLATES
        .iter()
        .any(|legacy| current == canonical(legacy))
    {
        return UnitMigration::Refreshed;
    }
    UnitMigration::Customized
}

/// config 合并结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigMerge {
    pub content: String,
    pub added: Vec<String>,
}

/// 纯逻辑：把 `additions` 里出现、但 `existing` 里没有的顶层键追加进去。
///
/// 已有键、值和注释逐字节保留；缺失字段插到第一个 `[table]` 之前，避免它们
/// 意外落进某个表里。任一输入无法解析为 TOML 时返回错误、不改写内容。
pub fn merge_config(existing: &str, additions: &str) -> Result<Option<ConfigMerge>> {
    let existing_table: toml::Table =
        toml::from_str(existing).context("现有 config.toml 不是合法 TOML，拒绝自动改写")?;
    let addition_table: toml::Table =
        toml::from_str(additions).context("内置新增配置模板不是合法 TOML")?;

    let mut missing = Vec::new();
    for key in addition_table.keys() {
        if existing_table.contains_key(key) {
            continue;
        }
        let raw = raw_top_level_line(additions, key)
            .ok_or_else(|| anyhow!("新增配置模板里找不到键 {key} 的原始行"))?;
        missing.push((key.clone(), raw));
    }
    if missing.is_empty() {
        return Ok(None);
    }
    let keys: Vec<String> = missing.iter().map(|(key, _)| key.clone()).collect();

    let mut content = String::with_capacity(existing.len() + additions.len());
    let mut inserted = false;
    for line in existing.split_inclusive('\n') {
        if !inserted && line.trim_start().starts_with('[') {
            ensure_trailing_newline(&mut content);
            for (_, raw) in &missing {
                content.push_str(raw);
                content.push('\n');
            }
            inserted = true;
        }
        content.push_str(line);
    }
    if !inserted {
        ensure_trailing_newline(&mut content);
        for (_, raw) in &missing {
            content.push_str(raw);
            content.push('\n');
        }
    }

    // 再解析一次，确认合并后仍然是合法 TOML。
    let parsed: toml::Table =
        toml::from_str(&content).context("合并后的 config.toml 不是合法 TOML，拒绝写入")?;
    for key in &keys {
        if !parsed.contains_key(key) {
            return Err(anyhow!("合并后仍缺少配置键 {key}"));
        }
    }
    Ok(Some(ConfigMerge {
        content,
        added: keys,
    }))
}

fn raw_top_level_line(source: &str, key: &str) -> Option<String> {
    for line in source.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('[') {
            continue;
        }
        let Some((left, _right)) = trimmed.split_once('=') else {
            continue;
        };
        if left.trim() == key {
            return Some(trimmed.to_string());
        }
    }
    None
}

fn ensure_trailing_newline(content: &mut String) {
    if !content.is_empty() && !content.ends_with('\n') {
        content.push('\n');
    }
}

/// 读取并迁移受管 unit / config；只做文件操作，不触发 systemd reload。
///
/// 任何一个文件出错只返回错误，由调用方 warn 后继续启动；迁移失败绝不能
/// 让 Agent 起不来。
pub fn migrate_files(config_path: &Path, unit_path: &Path) -> Result<MigrationReport> {
    let config = migrate_config_file(config_path);
    let unit = migrate_unit_file(unit_path);
    match (config, unit) {
        (Ok(config), Ok(unit)) => Ok(MigrationReport { unit, config }),
        (Err(config), Ok(_)) => Err(config),
        (Ok(_), Err(unit)) => Err(unit),
        (Err(config), Err(unit)) => Err(anyhow!(
            "受管配置与 systemd unit 迁移均失败 / both managed config and unit migrations failed: {config:#}; {unit:#}"
        )),
    }
}

fn migrate_config_file(config_path: &Path) -> Result<ConfigMigration> {
    let config = match std::fs::read_to_string(config_path) {
        Ok(content) => match merge_config(&content, NEW_CONFIG_FIELDS)? {
            Some(merged) => {
                write_config_atomic(config_path, &merged.content)?;
                ConfigMigration::Updated(merged.added)
            }
            None => ConfigMigration::Unchanged,
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => ConfigMigration::Missing,
        Err(error) => {
            return Err(anyhow!(
                "读取受管配置失败 / failed to read the managed config ({}): {error}",
                config_path.display()
            ))
        }
    };
    Ok(config)
}

fn migrate_unit_file(unit_path: &Path) -> Result<UnitMigration> {
    let unit = match std::fs::read_to_string(unit_path) {
        Ok(content) => match classify_unit(&content) {
            UnitMigration::Refreshed => {
                write_unit_atomic(unit_path, CURRENT_UNIT_TEMPLATE)?;
                UnitMigration::Refreshed
            }
            other => other,
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => UnitMigration::Missing,
        Err(error) => {
            return Err(anyhow!(
            "读取受管 systemd unit 失败 / failed to read the managed systemd unit ({}): {error}",
                unit_path.display()
            ))
        }
    };
    Ok(unit)
}

/// 启动时调用：执行迁移、打印提示，必要时 `systemctl daemon-reload`。
pub fn run_startup_migration(config_path: &Path, unit_path: &Path) {
    let report = match migrate_files(config_path, unit_path) {
        Ok(report) => report,
        Err(error) => {
            tracing::warn!(
                error = %error,
                config = %config_path.display(),
                unit = %unit_path.display(),
                "安装模板迁移失败（保留现有文件继续启动）/ install template migration failed; keeping the existing files and continuing"
            );
            return;
        }
    };
    match &report.config {
        ConfigMigration::Updated(added) => tracing::info!(
            config = %config_path.display(),
            added = %added.join(", "),
            "已补齐 config.toml 的新增配置字段（保留现有值）/ added new config fields while keeping existing values"
        ),
        ConfigMigration::Unchanged | ConfigMigration::Missing => {}
    }
    match report.unit {
        UnitMigration::Refreshed => {
            tracing::info!(
                unit = %unit_path.display(),
                "已将旧默认 systemd unit 刷新为当前模板 / refreshed the legacy default systemd unit"
            );
            reload_systemd();
        }
        UnitMigration::Customized => tracing::warn!(
            unit = %unit_path.display(),
            "systemd unit 含自定义改动，未自动覆盖；如需新版模板请对比当前安装脚本生成的 unit 后手工更新（保留你的自定义项）/ \
             the systemd unit contains local changes and was not overwritten; compare it with the unit generated by the current installer and update it manually while keeping your changes"
        ),
        UnitMigration::UpToDate | UnitMigration::Missing => {}
    }
}

fn write_config_atomic(path: &Path, content: &str) -> Result<()> {
    let tmp = temp_path(path);
    fs_security::write_private_file(&tmp, content.as_bytes()).with_context(|| {
        format!(
            "写入临时 config.toml 失败 / failed to write the staged config: {}",
            tmp.display()
        )
    })?;
    if let Err(error) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(anyhow!(
            "替换 config.toml 失败 / failed to replace the config ({}): {error}",
            path.display()
        ));
    }
    if let Err(error) = fs_security::ensure_private_file(path) {
        tracing::warn!(
            path = %path.display(),
            error = %error,
            "收紧迁移后的 config.toml 权限失败（继续运行）/ failed to tighten permissions on the migrated config"
        );
    }
    Ok(())
}

fn write_unit_atomic(path: &Path, content: &str) -> Result<()> {
    let tmp = temp_path(path);
    if let Err(error) = std::fs::write(&tmp, content) {
        let _ = std::fs::remove_file(&tmp);
        return Err(anyhow!(
            "写入临时 systemd unit 失败 / failed to write the staged systemd unit ({}): {error}",
            tmp.display()
        ));
    }
    if let Err(error) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(anyhow!(
            "替换 systemd unit 失败 / failed to replace the systemd unit ({}): {error}",
            path.display()
        ));
    }
    Ok(())
}

fn temp_path(path: &Path) -> std::path::PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".tmp");
    std::path::PathBuf::from(name)
}

fn reload_systemd() {
    if !Path::new("/run/systemd/system").is_dir() {
        return;
    }
    match crate::run_program_bounded(
        "systemctl daemon-reload",
        None,
        std::time::Duration::from_secs(30),
    ) {
        Ok(out) if out.status.success() => {
            tracing::info!(
                "systemd unit 已刷新并执行 daemon-reload / unit refreshed and systemd reloaded"
            )
        }
        Ok(out) => tracing::warn!(
            detail = %crate::command_output(&out),
            "迁移 systemd unit 后 daemon-reload 失败 / daemon-reload failed after refreshing the unit"
        ),
        Err(error) => tracing::warn!(
            error = %error,
            "迁移 systemd unit 后 daemon-reload 失败 / failed to run daemon-reload after refreshing the unit"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!(
                "pierwave-install-migrate-test-{}",
                uuid::Uuid::new_v4()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const BASE_CONFIG: &str = "mode = \"remote\"\nmaster_url = \"https://panel.example.com\"\ntoken = \"tok-custom\"\nconnection_mode = \"websocket\"\nxray_mode = \"external\"\n";

    #[test]
    fn legacy_default_unit_is_refreshed_but_current_is_untouched() {
        assert_eq!(
            classify_unit(LEGACY_UNIT_TEMPLATES[0]),
            UnitMigration::Refreshed
        );
        assert_eq!(
            classify_unit(CURRENT_UNIT_TEMPLATE),
            UnitMigration::UpToDate
        );
        // CRLF 与行尾空白不应被误判成手改。
        assert_eq!(
            classify_unit(&LEGACY_UNIT_TEMPLATES[0].replace('\n', "\r\n")),
            UnitMigration::Refreshed
        );
    }

    /// 新模板必须带 LimitNOFILE，且之前不带该字段的默认模板（含顶部注释版本）
    /// 要被识别为可自动刷新，旧节点升级后无需手工编辑 unit。
    #[test]
    fn unit_template_sets_nofile_and_previous_default_is_refreshed() {
        assert!(
            CURRENT_UNIT_TEMPLATE.contains("LimitNOFILE=65535"),
            "新默认 unit 必须提高 fd 上限"
        );
        assert!(
            CURRENT_UNIT_TEMPLATE.contains("[Service]")
                && CURRENT_UNIT_TEMPLATE.find("LimitNOFILE=65535").unwrap()
                    > CURRENT_UNIT_TEMPLATE.find("[Service]").unwrap(),
            "LimitNOFILE 必须位于 [Service] 段内"
        );
        assert!(
            LEGACY_UNIT_TEMPLATES
                .iter()
                .all(|legacy| !legacy.contains("LimitNOFILE")),
            "旧模板列表必须只包含没有 LimitNOFILE 的历史默认值（否则无法触发刷新）"
        );
        assert!(
            LEGACY_UNIT_TEMPLATES
                .iter()
                .any(|legacy| legacy.contains("# Xray is external")),
            "上一版带注释的默认模板也要列入迁移列表"
        );
        for legacy in LEGACY_UNIT_TEMPLATES {
            assert_eq!(
                classify_unit(legacy),
                UnitMigration::Refreshed,
                "已有旧默认模板必须被刷新"
            );
        }
    }

    #[test]
    fn customized_unit_is_preserved_not_overwritten() {
        let custom =
            format!("{CURRENT_UNIT_TEMPLATE}Environment=PIERWAVE_AGENT_ALLOW_INSECURE=1\n");
        assert_eq!(classify_unit(&custom), UnitMigration::Customized);
        let added = CURRENT_UNIT_TEMPLATE.replace("RestartSec=5", "RestartSec=10");
        assert_eq!(classify_unit(&added), UnitMigration::Customized);
    }

    #[test]
    fn config_merge_adds_only_missing_fields_and_preserves_existing_text() {
        let existing = format!("# 运维注释\n{BASE_CONFIG}\n[extra]\nkey = 1\n");
        let merged = merge_config(&existing, NEW_CONFIG_FIELDS)
            .unwrap()
            .expect("应追加新增字段");
        assert_eq!(
            merged.added,
            vec![
                "upgrade_restart_command",
                "upgrade_state_dir",
                "upgrade_systemd_run",
                "upgrade_watchdog_secs",
                "xray_unit",
            ]
        );
        assert!(
            merged.content.contains("token = \"tok-custom\""),
            "已有 token 必须保留：{}",
            merged.content
        );
        assert!(merged.content.contains("# 运维注释"));
        for line in NEW_CONFIG_FIELDS.lines() {
            assert!(merged.content.contains(line), "缺少新增字段：{line}");
        }
        // 新字段必须插在 [extra] 之前，不能跑进表里。
        let extra = merged.content.find("[extra]").unwrap();
        let added = merged.content.find("upgrade_state_dir").unwrap();
        assert!(added < extra, "新增顶层字段不能落到 [extra] 表里");
        // 合并结果必须仍是合法 TOML。
        let parsed: toml::Table = toml::from_str(&merged.content).unwrap();
        assert_eq!(parsed["token"].as_str(), Some("tok-custom"));
        assert_eq!(parsed["extra"]["key"].as_integer(), Some(1));
    }

    #[test]
    fn config_merge_is_idempotent_and_keeps_existing_new_field_values() {
        let existing = format!(
            "{BASE_CONFIG}upgrade_watchdog_secs = 7\nupgrade_state_dir = \"/custom/state\"\n"
        );
        let merged = merge_config(&existing, NEW_CONFIG_FIELDS)
            .unwrap()
            .expect("还缺三个字段");
        assert_eq!(
            merged.added,
            vec![
                "upgrade_restart_command",
                "upgrade_systemd_run",
                "xray_unit"
            ]
        );
        assert!(merged.content.contains("upgrade_watchdog_secs = 7"));
        assert!(merged
            .content
            .contains("upgrade_state_dir = \"/custom/state\""));

        let again = merge_config(&merged.content, NEW_CONFIG_FIELDS).unwrap();
        assert!(again.is_none(), "第二次合并必须无变化");
    }

    #[test]
    fn config_merge_refuses_invalid_existing_file() {
        let err = merge_config("this is not = [valid toml", NEW_CONFIG_FIELDS).unwrap_err();
        assert!(format!("{err:#}").contains("TOML"), "{err:#}");
    }

    #[test]
    fn files_are_migrated_idempotently_and_custom_unit_is_kept() {
        let dir = TempDir::new();
        let config = dir.path().join("config.toml");
        let unit = dir.path().join("pierwave-agent.service");
        std::fs::write(&config, BASE_CONFIG).unwrap();
        std::fs::write(&unit, LEGACY_UNIT_TEMPLATES[0]).unwrap();

        let report = migrate_files(&config, &unit).unwrap();
        assert_eq!(report.unit, UnitMigration::Refreshed);
        assert_eq!(
            report.config,
            ConfigMigration::Updated(vec![
                "upgrade_restart_command".into(),
                "upgrade_state_dir".into(),
                "upgrade_systemd_run".into(),
                "upgrade_watchdog_secs".into(),
                "xray_unit".into(),
            ])
        );
        assert_eq!(
            std::fs::read_to_string(&unit).unwrap(),
            CURRENT_UNIT_TEMPLATE
        );
        let migrated = std::fs::read_to_string(&config).unwrap();
        assert!(migrated.contains("token = \"tok-custom\""));
        assert!(migrated.contains("upgrade_watchdog_secs = 120"));
        assert!(migrated.contains("xray_unit = \"xray\""));

        let second = migrate_files(&config, &unit).unwrap();
        assert_eq!(second.unit, UnitMigration::UpToDate);
        assert_eq!(second.config, ConfigMigration::Unchanged);

        // 手改 unit：保留原内容，只报告 Customized。
        let custom = "custom unit\n";
        std::fs::write(&unit, custom).unwrap();
        let report = migrate_files(&config, &unit).unwrap();
        assert_eq!(report.unit, UnitMigration::Customized);
        assert_eq!(std::fs::read_to_string(&unit).unwrap(), custom);
    }

    #[test]
    fn missing_files_are_skipped() {
        let dir = TempDir::new();
        let report = migrate_files(
            &dir.path().join("no-config.toml"),
            &dir.path().join("no-unit.service"),
        )
        .unwrap();
        assert_eq!(report.unit, UnitMigration::Missing);
        assert_eq!(report.config, ConfigMigration::Missing);
    }

    #[test]
    fn invalid_config_does_not_block_unit_refresh() {
        let dir = TempDir::new();
        let config = dir.path().join("config.toml");
        let unit = dir.path().join("pierwave-agent.service");
        std::fs::write(&config, "not = [valid toml").unwrap();
        std::fs::write(&unit, LEGACY_UNIT_TEMPLATES[0]).unwrap();

        let error = migrate_files(&config, &unit).unwrap_err();
        assert!(format!("{error:#}").contains("TOML"), "{error:#}");
        assert_eq!(
            std::fs::read_to_string(&unit).unwrap(),
            CURRENT_UNIT_TEMPLATE,
            "坏配置不能让旧默认 unit 失去刷新机会"
        );
        assert_eq!(
            std::fs::read_to_string(&config).unwrap(),
            "not = [valid toml",
            "坏配置本身不能被改写"
        );
    }
}
