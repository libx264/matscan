use std::{net::SocketAddrV4, path::PathBuf};

use serde::Deserialize;

use crate::scanner::SourcePort;

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub postgres_uri: String,
    /// Maximum number of packets per second for the scanner. Set to 0 to
    /// disable rate limiting entirely (unlimited speed).
    pub rate: u64,

    /// Number of seconds to wait between scan cycles. Disabled (0) by
    /// default. You can set this to a positive value to leave a delay between
    /// cycles.
    #[serde(default)]
    pub sleep_secs: Option<u64>,

    /// The port or range of ports that we send packets from.
    ///
    /// The range is firewalled automatically with iptables while the scanner
    /// is active so the OS doesn't reset incoming connections; replies for
    /// existing connections of other programs and loopback traffic are
    /// accepted first. The rules are removed when the scanner stops.
    ///
    /// This can be either a number like 61000 or a table like
    /// `{ min = 49152, max = 65535 }`.
    /// Defaults to the Windows dynamic port range 49152-65535.
    #[serde(default)]
    pub source_port: SourcePort,

    /// TCP/IP fingerprint to spoof on outgoing packets (as seen by passive
    /// fingerprinting tools like p0f).
    ///
    /// Supported profiles: `windows` (Windows 10/11, default) and `off`.
    #[serde(default)]
    pub p0f: P0fProfile,

    /// The maximum amount of time to wait for a ping response before giving up.
    /// Defaults to 60 seconds.
    #[serde(default)]
    pub ping_timeout_secs: Option<u64>,

    pub target: TargetConfig,

    pub scanner: ScannerConfig,

    /// Saved servers are randomly rescanned at the start of every scan cycle,
    /// before the IPv4 sweep. Only servers confirmed within the configured
    /// number of recent passes are eligible.
    #[serde(default)]
    pub rescan: RescanConfig,

    /// Log to a Discord webhook if a player with a given username joins a
    /// server. This works best if you're rescanning quickly and not
    /// distributed.
    #[serde(default)]
    pub snipe: SnipeConfig,

    #[serde(default)]
    pub fingerprinting: FingerprintingConfig,

    /// The directory where the rotating matscan.log files should be written to.
    /// None to disable logging to a file. Note that these logs aren't the same
    /// as the ones that are shown in stdout.
    #[serde(default)]
    pub logging_dir: Option<PathBuf>,

    #[serde(default)]
    pub debug: DebugConfig,

    /// Built-in web interface for browsing scan results.
    #[serde(default)]
    pub web: WebConfig,
}

#[derive(Deserialize, Default, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum P0fProfile {
    /// Windows 10/11: TTL 128, window 64240, window scale 8,
    /// options mss,nop,ws,nop,nop,sok, DF with incrementing non-zero IP IDs.
    #[default]
    #[serde(
        rename = "windows",
        alias = "win10",
        alias = "win11",
        alias = "windows10",
        alias = "windows11"
    )]
    Windows,
    #[serde(alias = "none", alias = "disabled")]
    Off,
}

fn default_web_bind_addr() -> String {
    "127.0.0.1:8080".to_string()
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct WebConfig {
    /// Start the web interface together with the scanner. It can also be run
    /// on its own with `matscan web [config.toml] [bind_addr]`.
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_web_bind_addr")]
    pub bind_addr: String,
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind_addr: default_web_bind_addr(),
        }
    }
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct TargetConfig {
    pub addr: String,
    pub port: u16,
    pub protocol_version: i32,
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct ScannerConfig {
    pub enabled: bool,
    /// Destination port range scanned during the IPv4 sweep.
    /// Defaults to port 25565 only.
    #[serde(default)]
    pub port_range: PortRangeConfig,
    /// First port checked for every IP. Defaults to 25565.
    #[serde(default = "default_first_port")]
    pub first_port: u16,
    /// If true (default), the rest of `port_range` is scanned for an IP only
    /// after `first_port` returns a valid server response. If false, the whole
    /// port range is scanned for every IP.
    #[serde(default = "default_require_first_port")]
    pub require_first_port: bool,
    /// The list of strategies that we'll use to scan. The current scanner has
    /// a single strategy, `AllIpv4`, which guarantees complete IPv4 coverage.
    /// Legacy strategy names are accepted as aliases.
    #[serde(default)]
    pub strategies: Option<Vec<String>>,
}

#[derive(Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PortRangeConfig {
    #[serde(default = "default_first_port")]
    pub min: u16,
    #[serde(default = "default_first_port")]
    pub max: u16,
}

impl Default for PortRangeConfig {
    fn default() -> Self {
        Self {
            min: default_first_port(),
            max: default_first_port(),
        }
    }
}

impl PortRangeConfig {
    pub fn contains(&self, port: u16) -> bool {
        self.min <= port && port <= self.max
    }

    pub fn count(&self) -> u32 {
        if self.min > self.max {
            0
        } else {
            u32::from(self.max) - u32::from(self.min) + 1
        }
    }
}

fn default_first_port() -> u16 {
    25565
}

fn default_require_first_port() -> bool {
    true
}

fn default_confirmed_within_passes() -> u64 {
    1
}

impl ScannerConfig {
    pub fn validate(&self) -> eyre::Result<()> {
        if self.port_range.min > self.port_range.max {
            eyre::bail!(
                "invalid scanner.port_range: min {} is greater than max {}",
                self.port_range.min,
                self.port_range.max
            );
        }
        Ok(())
    }

    /// Port ranges scanned after `first_port` succeeds, excluding `first_port`.
    pub fn extra_port_ranges(&self) -> Vec<(u16, u16)> {
        let range = self.port_range;
        if range.min > range.max {
            return Vec::new();
        }
        if !range.contains(self.first_port) {
            return vec![(range.min, range.max)];
        }
        let mut ranges = Vec::new();
        if self.first_port > range.min {
            ranges.push((range.min, self.first_port - 1));
        }
        if self.first_port < range.max {
            ranges.push((self.first_port + 1, range.max));
        }
        ranges
    }

    /// All port ranges scanned when `require_first_port` is disabled.
    pub fn all_port_ranges(&self) -> Vec<(u16, u16)> {
        let mut intervals = self.extra_port_ranges();
        intervals.push((self.first_port, self.first_port));
        intervals.sort_unstable();

        let mut merged: Vec<(u16, u16)> = Vec::new();
        for (start, end) in intervals {
            if let Some(last) = merged.last_mut()
                && start <= last.1.saturating_add(1)
            {
                last.1 = last.1.max(end);
            } else {
                merged.push((start, end));
            }
        }
        merged
    }

    /// Number of destination ports in `port_range` other than `first_port`.
    pub fn extra_port_count(&self) -> u32 {
        self.extra_port_ranges()
            .into_iter()
            .map(|(min, max)| u32::from(max) - u32::from(min) + 1)
            .sum()
    }
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct RescanConfig {
    pub enabled: bool,
    /// Only servers confirmed within this many most recent completed passes
    /// are rescanned or kept in the database. Defaults to 1 (only servers
    /// confirmed by the immediately preceding pass). Set to 0 to disable the
    /// pass filter and automatic deletion.
    #[serde(default = "default_confirmed_within_passes")]
    pub confirmed_within_passes: u64,

    #[serde(default)]
    pub players_online_ago_max_secs: Option<u64>,

    /// The maximum number of seconds since the last ping to consider a server
    /// for rescanning. If omitted, there is no age upper bound: any saved
    /// server selected by the other filters is eligible for the random rescan
    /// phase.
    #[serde(default)]
    pub last_ping_ago_max_secs: Option<u64>,

    /// Maximum number of servers to select for rescanning. Omit or set 0 to
    /// disable the limit.
    #[serde(default)]
    pub limit: Option<usize>,
    /// Raw SQL condition (trusted). Omit or set to an empty string to disable
    /// the database filter.
    #[serde(default)]
    pub filter_sql: String,
    #[serde(default)]
    pub sort: Option<crate::strategies::rescan::Sort>,

    /// Legacy option from the old adaptive strategies. If true, rescan
    /// entries on port 25565 expand to their whole /16. Disabled by default;
    /// the main IPv4 sweep already covers every address.
    #[serde(default)]
    pub padded: bool,
}

impl Default for RescanConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            confirmed_within_passes: default_confirmed_within_passes(),
            players_online_ago_max_secs: None,
            last_ping_ago_max_secs: None,
            limit: None,
            filter_sql: String::new(),
            sort: None,
            padded: false,
        }
    }
}

#[derive(Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub struct SnipeConfig {
    pub enabled: bool,
    pub webhook_url: String,
    pub usernames: Vec<String>,
    /// Whether we should log when a lot of anonymous players suddenly join a
    /// server.
    #[serde(default)]
    pub anon_players: bool,
}

#[derive(Deserialize, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct FingerprintingConfig {
    /// Test quirks with the server's protocol implementation. This may cause
    /// errors to show up in the consoles of servers.
    ///
    /// If this is false then passive fingerprinting is still done but it won't
    /// be able to gather as much information as active fingerprinting.
    pub enabled: bool,
}

#[derive(Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub struct DebugConfig {
    /// If true, the program will exit after the first scan.
    #[serde(default)]
    pub exit_on_done: bool,

    /// Scanning will only send a ping to the given address.
    ///
    /// This also disables all other strategies like rescanning and
    /// fingerprinting. The exclude list is also ignored.
    #[serde(default)]
    pub only_scan_addr: Option<SocketAddrV4>,

    #[serde(default)]
    pub simulate_rx_loss: f32,
    #[serde(default)]
    pub simulate_tx_loss: f32,
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE_CONFIG: &str = r#"
postgres_uri = "postgres://localhost/matscan"
rate = 1000

[target]
addr = "matscan"
port = 1337
protocol_version = 47

[scanner]
enabled = true
"#;

    #[test]
    fn legacy_config_defaults_to_single_port_and_last_pass_rescan() {
        let config: Config = toml::from_str(BASE_CONFIG).unwrap();
        assert_eq!(config.sleep_secs, None);
        assert_eq!(config.sleep_secs.unwrap_or(0), 0);
        assert_eq!(
            config.scanner.port_range,
            PortRangeConfig {
                min: 25565,
                max: 25565
            }
        );
        assert_eq!(config.scanner.first_port, 25565);
        assert!(config.scanner.require_first_port);
        assert_eq!(config.scanner.extra_port_count(), 0);
        assert_eq!(config.rescan.confirmed_within_passes, 1);
        assert!(config.rescan.limit.is_none());
        assert!(config.rescan.filter_sql.is_empty());
    }

    #[test]
    fn port_range_and_rescan_options_are_configurable() {
        let raw = r#"
postgres_uri = "postgres://localhost/matscan"
rate = 1000
sleep_secs = 10

[target]
addr = "matscan"
port = 1337
protocol_version = 47

[scanner]
enabled = true
port_range = { min = 25565, max = 25570 }
first_port = 25565
require_first_port = false

[rescan]
enabled = true
confirmed_within_passes = 3
limit = 0
filter_sql = ""
"#;
        let config: Config = toml::from_str(raw).unwrap();
        assert_eq!(config.scanner.port_range.min, 25565);
        assert_eq!(config.scanner.port_range.max, 25570);
        assert_eq!(config.scanner.first_port, 25565);
        assert!(!config.scanner.require_first_port);
        assert_eq!(config.scanner.extra_port_count(), 5);
        assert_eq!(config.scanner.extra_port_ranges(), vec![(25566, 25570)]);
        assert_eq!(config.scanner.all_port_ranges(), vec![(25565, 25570)]);
        assert_eq!(config.sleep_secs, Some(10));
        assert_eq!(config.rescan.confirmed_within_passes, 3);
        assert_eq!(config.rescan.limit, Some(0));
        assert!(config.rescan.filter_sql.is_empty());
    }

    #[test]
    fn first_port_outside_range_is_still_scanned() {
        let raw = r#"
postgres_uri = "postgres://localhost/matscan"
rate = 1000

[target]
addr = "matscan"
port = 1337
protocol_version = 47

[scanner]
enabled = true
port_range = { min = 25566, max = 25570 }
first_port = 25565
"#;
        let config: Config = toml::from_str(raw).unwrap();
        assert_eq!(config.scanner.extra_port_ranges(), vec![(25566, 25570)]);
        assert_eq!(config.scanner.all_port_ranges(), vec![(25565, 25570)]);
        assert_eq!(config.scanner.extra_port_count(), 5);
    }

    #[test]
    fn invalid_port_range_is_rejected() {
        let raw = r#"
postgres_uri = "postgres://localhost/matscan"
rate = 1000

[target]
addr = "matscan"
port = 1337
protocol_version = 47

[scanner]
enabled = true
port_range = { min = 25570, max = 25565 }
"#;
        let config: Config = toml::from_str(raw).unwrap();
        assert!(config.scanner.validate().is_err());
    }
}
