//! Shared runtime scanner state exposed by the web interface.

use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

/// Scanner activity and live rates, shared between the scanner task and the
/// web server.
pub struct ScannerStatus {
    active: AtomicBool,
    kpps_bits: AtomicU64,
    aps_bits: AtomicU64,
    /// Unique IP addresses covered during the current scan pass.
    scanned_addresses: AtomicU64,
    /// Unique IP addresses in the whole current pass (IPv4 sweep).
    pass_total_addresses: AtomicU64,
}

impl ScannerStatus {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            active: AtomicBool::new(false),
            kpps_bits: AtomicU64::new(0f64.to_bits()),
            aps_bits: AtomicU64::new(0f64.to_bits()),
            scanned_addresses: AtomicU64::new(0),
            pass_total_addresses: AtomicU64::new(0),
        })
    }

    pub fn set_active(&self, active: bool) {
        self.active.store(active, Ordering::Relaxed);
        if !active {
            self.set_kpps(0.0);
            self.set_aps(0.0);
        }
    }

    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Relaxed)
    }

    pub fn set_kpps(&self, kpps: f64) {
        self.kpps_bits
            .store(kpps.max(0.0).to_bits(), Ordering::Relaxed);
    }

    pub fn kpps(&self) -> f64 {
        f64::from_bits(self.kpps_bits.load(Ordering::Relaxed))
    }

    pub fn set_aps(&self, aps: f64) {
        self.aps_bits
            .store(aps.max(0.0).to_bits(), Ordering::Relaxed);
    }

    pub fn aps(&self) -> f64 {
        f64::from_bits(self.aps_bits.load(Ordering::Relaxed))
    }

    pub fn add_scanned_addresses(&self, count: u64) {
        self.scanned_addresses.fetch_add(count, Ordering::Relaxed);
    }

    pub fn scanned_addresses(&self) -> u64 {
        self.scanned_addresses.load(Ordering::Relaxed)
    }

    pub fn reset_scanned_addresses(&self) {
        self.scanned_addresses.store(0, Ordering::Relaxed);
    }

    pub fn set_pass_total_addresses(&self, total: u64) {
        self.pass_total_addresses.store(total, Ordering::Relaxed);
    }

    pub fn pass_total_addresses(&self) -> u64 {
        self.pass_total_addresses.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_enabled_state_and_rates() {
        let status = ScannerStatus::new();
        assert!(!status.is_active());
        assert_eq!(status.kpps(), 0.0);
        assert_eq!(status.aps(), 0.0);
        assert_eq!(status.scanned_addresses(), 0);
        assert_eq!(status.pass_total_addresses(), 0);

        status.set_active(true);
        status.set_kpps(42.5);
        status.set_aps(1234.5);
        status.add_scanned_addresses(10);
        status.add_scanned_addresses(5);
        status.set_pass_total_addresses(1_000);
        assert!(status.is_active());
        assert_eq!(status.kpps(), 42.5);
        assert_eq!(status.aps(), 1234.5);
        assert_eq!(status.scanned_addresses(), 15);
        assert_eq!(status.pass_total_addresses(), 1_000);

        status.reset_scanned_addresses();
        assert_eq!(status.scanned_addresses(), 0);

        status.set_active(false);
        assert!(!status.is_active());
        assert_eq!(status.kpps(), 0.0);
        assert_eq!(status.aps(), 0.0);
    }
}
