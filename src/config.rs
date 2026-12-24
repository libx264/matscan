use std::{net::SocketAddrV4, path::PathBuf};

use serde::Deserialize;

use crate::scanner::SourcePort;

fn default_packet_limit_pps() -> u64 {
    0
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub postgres_uri: String,
    /// Maximum number of packets per second for the scanner.
    pub rate: u64,

    /// Optional hard packet-rate cap in packets per second, applied on top of
    /// `rate` (the effective rate is `min(rate, packet_limit_pps)` when
    /// nonzero). Defaults to 0 (disabled). Set to 0 to disable the limit.
    #[serde(default = "default_packet_limit_pps")]
    pub packet_limit_pps: u64,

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

    /// The maximum amount of time each scan should take. The scanner sizes
    /// each IPv4 sweep chunk from `rate * scan_duration_secs`, so every scan
    /// finishes roughly within this duration. Defaults to 5 minutes.
    #[serde(default)]
    pub scan_duration_secs: Option<u64>,

    /// The maximum amount of time to wait for a ping response before giving up.
    /// Defaults to 60 seconds.
    #[serde(default)]
    pub ping_timeout_secs: Option<u64>,

    pub target: TargetConfig,

    pub scanner: ScannerConfig,

    /// Saved servers (from `[rescan]`, `[rescan2]`, ...) are randomly
    /// rescanned at the start of every scan cycle, before the next chunk of
    /// the guaranteed IPv4 sweep, unless `[scanner].rescan_first` is false.
    // useful if you want do be doing rescanning with different options
    #[serde(default)]
    pub rescan: RescanConfig,
    #[serde(default)]
    pub rescan2: RescanConfig,
    #[serde(default)]
    pub rescan3: RescanConfig,
    #[serde(default)]
    pub rescan4: RescanConfig,
    #[serde(default)]
    pub rescan5: RescanConfig,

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
    /// Rescan saved servers at the start of each scan cycle, before the next
    /// shuffled IPv4 sweep chunk. Defaults to true. Set to false to skip
    /// rescans and spend the whole cycle on the guaranteed IPv4 sweep.
    #[serde(default = "default_rescan_first")]
    pub rescan_first: bool,
    /// The list of strategies that we'll use to scan. The current scanner has
    /// a single strategy, `AllIpv4`, which guarantees complete IPv4 coverage.
    /// Legacy strategy names are accepted as aliases.
    #[serde(default)]
    pub strategies: Option<Vec<String>>,
}

fn default_rescan_first() -> bool {
    true
}

#[derive(Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub struct RescanConfig {
    pub enabled: bool,
    /// Kept for config compatibility. Saved servers are now randomly rescanned
    /// at the beginning of every scan cycle, before the IPv4 sweep, unless
    /// `[scanner].rescan_first` is false.
    pub rescan_every_secs: u64,

    #[serde(default)]
    pub players_online_ago_max_secs: Option<u64>,

    /// The maximum number of seconds since the last ping to consider a server
    /// for rescanning. If omitted, there is no age upper bound: any saved
    /// server selected by the other filters is eligible for the random rescan
    /// phase.
    #[serde(default)]
    pub last_ping_ago_max_secs: Option<u64>,

    pub limit: Option<usize>,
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
    fn legacy_config_defaults_to_rescan_first_and_no_sleep() {
        let config: Config = toml::from_str(BASE_CONFIG).unwrap();
        assert!(config.scanner.rescan_first);
        assert_eq!(config.sleep_secs, None);
        assert_eq!(config.sleep_secs.unwrap_or(0), 0);
    }

    #[test]
    fn rescan_first_and_sleep_are_configurable() {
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
rescan_first = false
"#;
        let config: Config = toml::from_str(raw).unwrap();
        assert!(!config.scanner.rescan_first);
        assert_eq!(config.sleep_secs, Some(10));

        let misplaced = format!("rescan_first = true\n{BASE_CONFIG}");
        assert!(toml::from_str::<Config>(&misplaced).is_err());
    }
}
