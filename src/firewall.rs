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
//! the DROP rule.

use std::process::{Command, Stdio};

use crate::scanner::SourcePort;

pub struct IptablesGuard {
    rules: Vec<Vec<String>>,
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

impl IptablesGuard {
    pub fn install(source_port: &SourcePort) -> Self {
        let dport = source_port.iptables_port_spec();
        let accept_rule = vec![
            "INPUT".to_string(),
            "-p".to_string(),
            "tcp".to_string(),
            "--dport".to_string(),
            dport.clone(),
            "-m".to_string(),
            "conntrack".to_string(),
            "--ctstate".to_string(),
            "ESTABLISHED,RELATED".to_string(),
            "-j".to_string(),
            "ACCEPT".to_string(),
        ];
        let drop_rule = vec![
            "INPUT".to_string(),
            "-p".to_string(),
            "tcp".to_string(),
            "--dport".to_string(),
            dport.clone(),
            "-j".to_string(),
            "DROP".to_string(),
        ];

        let mut guard = Self {
            rules: vec![accept_rule, drop_rule],
            installed: false,
        };

        // Remove stale copies from a previous crash so the rules stay unique.
        remove_rules(&guard.rules);

        let accept_installed = match iptables("-A", &guard.rules[0]) {
            Ok(status) if status.success() => true,
            Ok(status) => {
                eprintln!(
                    "warning: failed to install iptables conntrack ACCEPT rule for tcp destination port(s) {dport}: {status}"
                );
                false
            }
            Err(error) => {
                eprintln!(
                    "warning: failed to run iptables to install conntrack ACCEPT rule for tcp destination port(s) {dport}: {error}"
                );
                false
            }
        };

        if accept_installed {
            match iptables("-A", &guard.rules[1]) {
                Ok(status) if status.success() => {
                    guard.installed = true;
                    eprintln!(
                        "iptables: added INPUT rules for tcp destination port(s) {dport} (accept ESTABLISHED/RELATED, drop the rest)"
                    );
                }
                Ok(status) => {
                    eprintln!(
                        "warning: failed to install iptables DROP rule for tcp destination port(s) {dport}: {status}"
                    );
                    remove_rule(&guard.rules[0]);
                }
                Err(error) => {
                    eprintln!(
                        "warning: failed to run iptables to install DROP rule for tcp destination port(s) {dport}: {error}"
                    );
                    remove_rule(&guard.rules[0]);
                }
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
            let dport = &self.rules[1][4];
            eprintln!(
                "iptables: removed INPUT rules for tcp destination port(s) {dport}"
            );
        }
    }
}

impl Drop for IptablesGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}
