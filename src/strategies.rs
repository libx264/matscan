use std::{fs, path::Path, process, str::FromStr};

use serde::{Deserialize, Serialize};

pub mod fingerprint;
pub mod rescan;

/// The scan strategies that can be selected in `[scanner].strategies`.
///
/// The scanner always performs a guaranteed sweep of the whole IPv4 space.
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

/// File in the service working directory that stores the completed scan pass
/// counter used by rescan age filtering.
pub const SCAN_STATE_PATH: &str = "scan_state.json";

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct PassState {
    /// Number of the scan pass currently being run. Starts at 1.
    pub pass: u64,
}

impl Default for PassState {
    fn default() -> Self {
        Self { pass: 1 }
    }
}

impl PassState {
    /// Load the persisted pass counter. A missing or corrupt file restarts at
    /// pass 1, which only means no servers are considered confirmed yet.
    pub fn load() -> Self {
        Self::load_from(Path::new(SCAN_STATE_PATH))
    }

    pub fn load_from(path: &Path) -> Self {
        let contents = match fs::read_to_string(path) {
            Ok(contents) => contents,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Self::default(),
            Err(err) => {
                eprintln!(
                    "failed to read scan state {}: {err}; starting from pass 1",
                    path.display()
                );
                return Self::default();
            }
        };

        match serde_json::from_str::<Self>(&contents) {
            Ok(mut state) => {
                state.pass = state.pass.max(1);
                state
            }
            Err(err) => {
                eprintln!(
                    "failed to parse scan state {}: {err}; starting from pass 1",
                    path.display()
                );
                Self::default()
            }
        }
    }

    pub fn save(&self) -> eyre::Result<()> {
        self.save_to(Path::new(SCAN_STATE_PATH))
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

    pub fn advance(&mut self) {
        self.pass = self.pass.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pass_counter_starts_at_one_and_advances() {
        let mut state = PassState::default();
        assert_eq!(state.pass, 1);
        state.advance();
        assert_eq!(state.pass, 2);
    }

    #[test]
    fn save_and_load_roundtrip() {
        let path = std::env::temp_dir().join(format!(
            "matscan-pass-test-{}.json",
            process::id()
        ));
        let state = PassState { pass: 42 };
        state.save_to(&path).unwrap();
        assert_eq!(PassState::load_from(&path), state);
        let _ = fs::remove_file(path);
    }
}
