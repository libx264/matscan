//! Automatic iptables rule management for the scanner's source ports.
//!
//! The kernel would reply to incoming SYN-ACK packets with RST when there is
//! no socket listening on the spoofed source port, breaking the handshake.
//! While the scanner is active we drop incoming TCP traffic to the configured
//! source port range, and remove the rules again when the scanner stops
//! (including when it is toggled off at runtime with `matscanctl`).
//!
//! Connections belonging to other programs may legitimately use a local
//! ephemeral port inside the scanner's range (Windows 49152-65535 overlaps
//! Linux's 32768-60999 range). Their SYN-ACK/data packets are tracked by
//! conntrack as ESTABLISHED/RELATED, so those are explicitly accepted before
//! the DROP rule. Loopback traffic is accepted as well: local services (such
//! as OpenCode's background server) may bind a random ephemeral port in this
//! range and must stay reachable from localhost while the scanner is active.

use std::process::{Command, Stdio};

use crate::scanner::SourcePort;

pub struct IptablesGuard {
    rules: Vec<Vec<String>>,
    dport: String,
    installed: bool,
}

fn iptables(operation: &str, rule: &[String]) -> std::io::Result<std::process::ExitStatus> {
    Command::new("iptables")
        .arg("-w")
        .arg(operation)
        .args(rule)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
}

/// Delete every copy of the exact rule. Returns true if at least one was
/// removed.
pub fn remove_rule(rule: &[String]) -> bool {
    let mut removed = false;
    loop {
        match iptables("-D", rule) {
            Ok(status) if status.success() => removed = true,
            Ok(_) => break,
            Err(error) => {
                eprintln!("warning: failed to run iptables: {error}");
                break;
            }
        }
    }
    removed
}

/// Delete all installed rules (in reverse order). Returns true if at least one
/// rule copy was removed.
pub fn remove_rules(rules: &[Vec<String>]) -> bool {
    let mut removed = false;
    for rule in rules.iter().rev() {
        removed |= remove_rule(rule);
    }
    removed
}

fn build_rules(dport: &str) -> Vec<Vec<String>> {
    let accept_rule = vec![
        "INPUT".to_string(),
        "-p".to_string(),
        "tcp".to_string(),
        "--dport".to_string(),
        dport.to_string(),
        "-m".to_string(),
        "conntrack".to_string(),
        "--ctstate".to_string(),
        "ESTABLISHED,RELATED".to_string(),
        "-j".to_string(),
        "ACCEPT".to_string(),
    ];
    let loopback_rule = vec![
        "INPUT".to_string(),
        "-i".to_string(),
        "lo".to_string(),
        "-p".to_string(),
        "tcp".to_string(),
        "--dport".to_string(),
        dport.to_string(),
        "-j".to_string(),
        "ACCEPT".to_string(),
    ];
    let drop_rule = vec![
        "INPUT".to_string(),
        "-p".to_string(),
        "tcp".to_string(),
        "--dport".to_string(),
        dport.to_string(),
        "-j".to_string(),
        "DROP".to_string(),
    ];
    vec![accept_rule, loopback_rule, drop_rule]
}

impl IptablesGuard {
    pub fn install(source_port: &SourcePort) -> Self {
        let dport = source_port.iptables_port_spec();

        let mut guard = Self {
            rules: build_rules(&dport),
            dport,
            installed: false,
        };

        // Remove stale copies from a previous crash so the rules stay unique.
        remove_rules(&guard.rules);

        let descriptions = ["conntrack ACCEPT", "loopback ACCEPT", "DROP"];
        let mut installed_count = 0;
        for (rule, description) in guard.rules.iter().zip(descriptions) {
            match iptables("-A", rule) {
                Ok(status) if status.success() => installed_count += 1,
                Ok(status) => {
                    eprintln!(
                        "warning: failed to install iptables {description} rule for tcp destination port(s) {}: {status}",
                        guard.dport
                    );
                    break;
                }
                Err(error) => {
                    eprintln!(
                        "warning: failed to run iptables to install {description} rule for tcp destination port(s) {}: {error}",
                        guard.dport
                    );
                    break;
                }
            }
        }

        if installed_count == guard.rules.len() {
            guard.installed = true;
            eprintln!(
                "iptables: added INPUT rules for tcp destination port(s) {} (accept ESTABLISHED/RELATED and loopback, drop the rest)",
                guard.dport
            );
        } else {
            // Roll back any rules that did get installed.
            for rule in guard.rules.iter().take(installed_count).rev() {
                remove_rule(rule);
            }
        }

        guard
    }

    pub fn rules(&self) -> Vec<Vec<String>> {
        self.rules.clone()
    }

    pub fn cleanup(&mut self) {
        if !self.installed {
            return;
        }
        self.installed = false;
        if remove_rules(&self.rules) {
            eprintln!(
                "iptables: removed INPUT rules for tcp destination port(s) {}",
                self.dport
            );
        }
    }
}

impl Drop for IptablesGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

#[cfg(test)]
mod tests {
    use super::build_rules;

    #[test]
    fn accepts_established_and_loopback_before_dropping() {
        let rules = build_rules("49152:65535");
        assert_eq!(rules.len(), 3);

        assert!(rules[0].windows(2).any(|pair| pair == ["-m", "conntrack"]));
        assert!(rules[0].iter().any(|arg| arg == "ESTABLISHED,RELATED"));
        assert_eq!(rules[0].last().unwrap(), "ACCEPT");

        assert!(rules[1].windows(2).any(|pair| pair == ["-i", "lo"]));
        assert!(rules[1].windows(2).any(|pair| pair == ["--dport", "49152:65535"]));
        assert_eq!(rules[1].last().unwrap(), "ACCEPT");

        assert!(rules[2].windows(2).any(|pair| pair == ["--dport", "49152:65535"]));
        assert_eq!(rules[2].last().unwrap(), "DROP");
    }
}
