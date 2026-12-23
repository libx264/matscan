//! Automatic iptables rule management for the scanner's source ports.
//!
//! The kernel would reply to incoming SYN-ACK packets with RST when there is
//! no socket listening on the spoofed source port, breaking the handshake.
//! While matscan is running we drop incoming TCP traffic to the configured
//! source port range, and remove the rule again on shutdown.

use std::process::{Command, Stdio};

use crate::scanner::SourcePort;

pub struct IptablesGuard {
    rule: Vec<String>,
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

impl IptablesGuard {
    pub fn install(source_port: &SourcePort) -> Self {
        let dport = source_port.iptables_port_spec();
        let rule = vec![
            "INPUT".to_string(),
            "-p".to_string(),
            "tcp".to_string(),
            "--dport".to_string(),
            dport.clone(),
            "-j".to_string(),
            "DROP".to_string(),
        ];

        let mut guard = Self {
            rule,
            installed: false,
        };

        // Remove stale copies from a previous crash so the rule stays unique.
        remove_rule(&guard.rule);

        match iptables("-A", &guard.rule) {
            Ok(status) if status.success() => {
                guard.installed = true;
                eprintln!(
                    "iptables: added INPUT DROP rule for tcp destination port(s) {dport}"
                );
            }
            Ok(status) => {
                eprintln!(
                    "warning: failed to install iptables rule for tcp destination port(s) {dport}: {status}"
                );
            }
            Err(error) => {
                eprintln!(
                    "warning: failed to run iptables to install rule for tcp destination port(s) {dport}: {error}"
                );
            }
        }

        guard
    }

    pub fn rule(&self) -> &[String] {
        &self.rule
    }

    pub fn cleanup(&mut self) {
        if !self.installed {
            return;
        }
        self.installed = false;
        if remove_rule(&self.rule) {
            let dport = &self.rule[4];
            eprintln!("iptables: removed INPUT DROP rule for tcp destination port(s) {dport}");
        }
    }
}

impl Drop for IptablesGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}
