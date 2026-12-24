use std::{
    fs,
    net::Ipv4Addr,
    path::Path,
    process,
    str::FromStr,
};

use serde::{Deserialize, Serialize};

use crate::{config::Config, scanner::targets::ScanRange};

pub mod fingerprint;
pub mod rescan;

/// The scan strategies that can be selected in `[scanner].strategies`.
///
/// The scanner now always performs a guaranteed sweep of the whole IPv4 space.
/// Legacy strategy names from older configurations are accepted as aliases so
/// existing configs keep working.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum ScanStrategy {
    AllIpv4,
}

impl FromStr for ScanStrategy {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "allipv4" | "all" | "ipv4" | "slash0" | "slash16a" | "slash16b" | "slash24a"
            | "slash24b" | "slash24c" | "slash32a" | "slash32b" | "slash32c" | "rescan1day"
            | "rescan7days" | "rescan30days" | "rescan365days"
            | "rescanolderthan365days" => Ok(Self::AllIpv4),
            _ => Err(format!("unknown strategy {s:?}")),
        }
    }
}

/// File in the service working directory that stores the IPv4 sweep cursor.
pub const SWEEP_STATE_PATH: &str = "ipv4_sweep.json";

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct SweepState {
    /// Next IPv4 address (as a 32-bit integer) that has not been swept yet.
    pub next_ip: u32,
    /// Number of completed full IPv4 cycles.
    pub cycle: u64,
}

impl Default for SweepState {
    fn default() -> Self {
        Self {
            next_ip: 0,
            cycle: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SweepChunk {
    pub start: u32,
    pub end: u32,
    pub cycle: u64,
}

impl SweepChunk {
    pub fn len(&self) -> u64 {
        u64::from(self.end) - u64::from(self.start) + 1
    }

    pub fn is_empty(&self) -> bool {
        false
    }

    pub fn to_scan_range(&self, port: u16) -> ScanRange {
        ScanRange::single_port(
            Ipv4Addr::from(self.start),
            Ipv4Addr::from(self.end),
            port,
        )
    }
}

impl SweepState {
    /// Load the persisted sweep cursor. A missing or corrupt file restarts the
    /// cursor at the beginning, which only means some addresses are scanned
    /// again, never that any address is skipped.
    pub fn load() -> Self {
        Self::load_from(Path::new(SWEEP_STATE_PATH))
    }

    pub fn load_from(path: &Path) -> Self {
        let contents = match fs::read_to_string(path) {
            Ok(contents) => contents,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Self::default(),
            Err(err) => {
                eprintln!(
                    "failed to read IPv4 sweep state {}: {err}; starting from 0.0.0.0",
                    path.display()
                );
                return Self::default();
            }
        };

        match serde_json::from_str::<Self>(&contents) {
            Ok(state) => state,
            Err(err) => {
                eprintln!(
                    "failed to parse IPv4 sweep state {}: {err}; starting from 0.0.0.0",
                    path.display()
                );
                Self::default()
            }
        }
    }

    pub fn save(&self) -> eyre::Result<()> {
        self.save_to(Path::new(SWEEP_STATE_PATH))
    }

    pub fn save_to(&self, path: &Path) -> eyre::Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let mut temp = path.as_os_str().to_os_string();
        temp.push(format!(".tmp.{}", process::id()));
        let temp_path = std::path::PathBuf::from(temp);

        fs::write(&temp_path, serde_json::to_string_pretty(self)?)?;
        fs::rename(&temp_path, path)?;
        Ok(())
    }

    /// Return the next contiguous IPv4 chunk of at most `max_ips` addresses.
    ///
    /// Chunks never cross the end of a cycle; once `255.255.255.255` is swept,
    /// the cursor wraps to `0.0.0.0` and the cycle counter is incremented.
    pub fn next_chunk(&self, max_ips: u64) -> Option<SweepChunk> {
        if max_ips == 0 {
            return None;
        }

        let remaining = u64::from(u32::MAX) - u64::from(self.next_ip) + 1;
        let len = max_ips.min(remaining);
        if len == 0 {
            return None;
        }

        let start = self.next_ip;
        let end = (u64::from(start) + len - 1) as u32;
        Some(SweepChunk {
            start,
            end,
            cycle: self.cycle,
        })
    }

    /// Mark a completed chunk as swept.
    pub fn advance(&mut self, chunk: SweepChunk) {
        if chunk.end == u32::MAX {
            self.next_ip = 0;
            self.cycle = self.cycle.saturating_add(1);
        } else {
            self.next_ip = chunk.end + 1;
        }
    }
}

/// Compute the per-cycle target budget from the configured packet rate and
/// scan duration.
pub fn target_budget(config: &Config) -> u64 {
    let rate = if config.packet_limit_pps > 0 {
        config.rate.min(config.packet_limit_pps)
    } else {
        config.rate
    };
    rate.saturating_mul(config.scan_duration_secs.unwrap_or(60 * 5))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sweep_wraps_at_end_of_ipv4() {
        let mut state = SweepState {
            next_ip: u32::MAX - 4,
            cycle: 7,
        };

        let first = state.next_chunk(3).unwrap();
        assert_eq!(first.start, u32::MAX - 4);
        assert_eq!(first.end, u32::MAX - 2);
        assert_eq!(first.len(), 3);
        state.advance(first);
        assert_eq!(state.next_ip, u32::MAX - 1);
        assert_eq!(state.cycle, 7);

        let second = state.next_chunk(10).unwrap();
        assert_eq!(second.start, u32::MAX - 1);
        assert_eq!(second.end, u32::MAX);
        assert_eq!(second.len(), 2);
        state.advance(second);
        assert_eq!(state.next_ip, 0);
        assert_eq!(state.cycle, 8);
    }

    #[test]
    fn zero_budget_yields_no_chunk() {
        assert_eq!(SweepState::default().next_chunk(0), None);
    }

    #[test]
    fn save_and_load_roundtrip() {
        let path = std::env::temp_dir().join(format!(
            "matscan-sweep-test-{}.json",
            process::id()
        ));
        let state = SweepState {
            next_ip: 0x0102_0304,
            cycle: 42,
        };
        state.save_to(&path).unwrap();
        assert_eq!(SweepState::load_from(&path), state);
        let _ = fs::remove_file(path);
    }
}
