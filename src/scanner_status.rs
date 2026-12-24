//! Shared runtime scanner state exposed by the web interface.

use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

/// Scanner activity and current send rate, shared between the scanner task
/// and the web server.
pub struct ScannerStatus {
    active: AtomicBool,
    kpps_bits: AtomicU64,
}

impl ScannerStatus {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            active: AtomicBool::new(false),
            kpps_bits: AtomicU64::new(0f64.to_bits()),
        })
    }

    pub fn set_active(&self, active: bool) {
        self.active.store(active, Ordering::Relaxed);
        if !active {
            self.set_kpps(0.0);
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_enabled_state_and_rate() {
        let status = ScannerStatus::new();
        assert!(!status.is_active());
        assert_eq!(status.kpps(), 0.0);

        status.set_active(true);
        status.set_kpps(42.5);
        assert!(status.is_active());
        assert_eq!(status.kpps(), 42.5);

        status.set_active(false);
        assert!(!status.is_active());
        assert_eq!(status.kpps(), 0.0);
    }
}
