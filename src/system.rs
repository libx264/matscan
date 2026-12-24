//! System-wide files and default configuration.
//!
//! The systemd service keeps its configuration and exclusion list under
//! `/etc/matscan`. If either file is missing when matscan starts (or when the
//! control command falls back to editing the file), sensible defaults are
//! created automatically.

use std::{
    fs,
    path::{Path, PathBuf},
    process,
};

use eyre::{Result, eyre};

use crate::config::Config;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/matscan/config.toml";
pub const CONTROL_SOCKET_PATH: &str = "/run/matscan/control.sock";

pub const DEFAULT_CONFIG_TOML: &str = include_str!("../default_config.toml");
pub const DEFAULT_EXCLUDE_CONF: &str = include_str!("../exclude.conf");

pub fn exclude_path_for(config_path: &Path) -> PathBuf {
    match config_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join("exclude.conf"),
        _ => PathBuf::from("exclude.conf"),
    }
}

/// Create the config and exclusion files with defaults when they are missing.
/// Returns the path to the exclusion file next to the config.
pub fn ensure_system_files(config_path: &Path) -> Result<PathBuf> {
    if let Some(parent) = config_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    if !config_path.exists() {
        fs::write(config_path, DEFAULT_CONFIG_TOML)?;
        eprintln!("created default config at {}", config_path.display());
    }

    let exclude_path = exclude_path_for(config_path);
    if !exclude_path.exists() {
        if let Some(parent) = exclude_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(&exclude_path, DEFAULT_EXCLUDE_CONF)?;
        eprintln!(
            "created default exclude list at {}",
            exclude_path.display()
        );
    }

    Ok(exclude_path)
}

/// Update `enabled` inside `[section]` in the config file, preserving all
/// other lines and comments. The result is validated before replacing the file
/// atomically.
pub fn set_config_enabled(config_path: &Path, section: &str, enabled: bool) -> Result<()> {
    let contents = fs::read_to_string(config_path)?;
    let updated = update_enabled(&contents, section, enabled)?;

    // Make sure the edited file is still a valid matscan config.
    let _: Config = toml::from_str(&updated)
        .map_err(|err| eyre!("refusing to write invalid config: {err}"))?;

    write_atomic(config_path, &updated)
}

fn update_enabled(contents: &str, section: &str, enabled: bool) -> Result<String> {
    let mut lines: Vec<String> = contents.lines().map(str::to_string).collect();
    let mut current_section = String::new();
    let mut section_header_index = None;
    let mut enabled_index = None;

    for (index, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            if let Some(end) = trimmed.find(']') {
                let name = trimmed[1..end].trim().to_string();
                if name == section {
                    section_header_index = Some(index);
                }
                current_section = name;
            }
            continue;
        }

        if current_section == section {
            let code = line.split('#').next().unwrap_or_default();
            if let Some((key, _value)) = code.split_once('=') {
                if key.trim() == "enabled" {
                    enabled_index = Some(index);
                    break;
                }
            }
        }
    }

    match enabled_index {
        Some(index) => {
            let line = &lines[index];
            let indent_len = line.len() - line.trim_start().len();
            let indent = &line[..indent_len];
            let comment = line
                .find('#')
                .map(|position| line[position..].trim())
                .unwrap_or_default();
            lines[index] = if comment.is_empty() {
                format!("{indent}enabled = {enabled}")
            } else {
                format!("{indent}enabled = {enabled} {comment}")
            };
        }
        None => match section_header_index {
            Some(index) => lines.insert(index + 1, format!("enabled = {enabled}")),
            None => {
                if lines
                    .last()
                    .map(|line| !line.trim().is_empty())
                    .unwrap_or(false)
                {
                    lines.push(String::new());
                }
                lines.push(format!("[{section}]"));
                lines.push(format!("enabled = {enabled}"));
            }
        },
    }

    let mut result = lines.join("\n");
    if contents.ends_with('\n') || !contents.is_empty() {
        result.push('\n');
    }
    Ok(result)
}

fn write_atomic(path: &Path, contents: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let permissions = fs::metadata(path).ok().map(|metadata| metadata.permissions());
    let mut temp = path.as_os_str().to_os_string();
    temp.push(format!(".tmp.{}", process::id()));
    let temp_path = PathBuf::from(temp);

    fs::write(&temp_path, contents)?;
    if let Some(permissions) = permissions {
        fs::set_permissions(&temp_path, permissions)?;
    }
    fs::rename(&temp_path, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn updates_enabled_in_section_and_preserves_comments() {
        let input = "rate = 1\n\n[scanner]\nenabled = true # keep\n\n[web]\nenabled = true\nbind_addr = \"0.0.0.0:8080\"\n";
        let updated = update_enabled(input, "scanner", false).unwrap();
        assert!(updated.contains("[scanner]\nenabled = false # keep\n"));
        assert!(updated.contains("[web]\nenabled = true\n"));
        assert!(updated.contains("rate = 1\n"));
    }

    #[test]
    fn inserts_missing_enabled_key_or_section() {
        let updated = update_enabled("[web]\nbind_addr = \"x\"\n", "web", false).unwrap();
        assert!(updated.contains("[web]\nenabled = false\nbind_addr = \"x\"\n"));

        let updated = update_enabled("rate = 1\n", "scanner", true).unwrap();
        assert!(updated.ends_with("[scanner]\nenabled = true\n"));
    }

    #[test]
    fn embedded_defaults_are_valid() {
        let config: Config = toml::from_str(DEFAULT_CONFIG_TOML).unwrap();
        assert_eq!(config.web.bind_addr, "127.0.0.1:8080");
        assert!(config.web.enabled);
        assert!(config.scanner.enabled);
        assert_eq!(
            config.scanner.port_range,
            crate::config::PortRangeConfig {
                min: 25565,
                max: 25565,
            }
        );
        assert_eq!(config.scanner.first_port, 25565);
        assert!(config.scanner.require_first_port);
        assert!(config.rescan.enabled);
        assert_eq!(config.rescan.confirmed_within_passes, 1);
        assert!(config.rescan.limit.is_none());
        assert!(config.rescan.filter_sql.is_empty());
        assert_eq!(config.sleep_secs, Some(0));
        assert_eq!(config.rate, 100_000);
        assert_eq!(config.p0f, crate::config::P0fProfile::Windows);
        assert!(matches!(
            config.source_port,
            crate::scanner::SourcePort::Range {
                min: 49152,
                max: 65535
            }
        ));
        assert!(!DEFAULT_EXCLUDE_CONF.trim().is_empty());
        assert!(DEFAULT_EXCLUDE_CONF.lines().any(|line| !line.trim().is_empty()));
    }
}
