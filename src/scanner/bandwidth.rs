//! Adaptive network bandwidth throttling.
//!
//! matscan shares the server's network connection with other services (for
//! example sing-box). To avoid competing with them, the default interface is
//! monitored and the configured scan rate is scaled down as interface
//! utilization approaches the server's bandwidth limit:
//!
//! * below 75% utilization: full configured `rate`
//! * between 75% and 95%: linearly reduced scan rate
//! * at 95% and above: 0 pps (scanning is paused)
//!
//! Utilization is the higher of the RX and TX rates, since the interface is
//! full-duplex and a saturated direction should not be contested.

use std::{
    fs,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const SAMPLE_INTERVAL: Duration = Duration::from_millis(200);
const THROTTLE_START_RATIO: f64 = 0.75;
const THROTTLE_ZERO_RATIO: f64 = 0.95;

/// A handle to the background interface throughput monitor.
#[derive(Clone)]
pub struct NetworkMonitor {
    load_bps: Arc<AtomicU64>,
    limit_mbps: u64,
}

impl NetworkMonitor {
    /// Start monitoring `interface` for traffic against `limit_mbps`.
    ///
    /// If `limit_mbps` is 0, throttling is disabled and no thread is spawned.
    pub fn start(interface: String, limit_mbps: u64) -> Self {
        let load_bps = Arc::new(AtomicU64::new(0));
        if limit_mbps == 0 {
            return Self {
                load_bps,
                limit_mbps,
            };
        }

        let load_bps_clone = load_bps.clone();
        let spawn_result = thread::Builder::new()
            .name("network-monitor".to_string())
            .spawn(move || monitor_loop(interface, load_bps_clone));
        if let Err(error) = spawn_result {
            eprintln!("warning: failed to start network monitor thread: {error}");
        }

        Self {
            load_bps,
            limit_mbps,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.limit_mbps > 0
    }

    pub fn limit_mbps(&self) -> u64 {
        self.limit_mbps
    }

    pub fn current_load_bps(&self) -> u64 {
        self.load_bps.load(Ordering::Relaxed)
    }

    pub fn current_load_mbps(&self) -> f64 {
        self.current_load_bps() as f64 / 1_000_000.0
    }

    /// Scale `base_rate` based on the current interface load.
    pub fn effective_rate(&self, base_rate: u64) -> u64 {
        if !self.is_enabled() {
            return base_rate;
        }
        effective_rate_for_load(base_rate, self.current_load_bps(), self.limit_mbps)
    }
}

fn monitor_loop(interface: String, load_bps: Arc<AtomicU64>) {
    let mut previous = read_interface_bytes(&interface).map(|(rx, tx)| (rx, tx, Instant::now()));
    let mut warned = false;
    let mut smoothed_load_bps = 0.0_f64;

    loop {
        thread::sleep(SAMPLE_INTERVAL);
        let now = Instant::now();
        let Some((rx_bytes, tx_bytes)) = read_interface_bytes(&interface) else {
            if !warned {
                eprintln!(
                    "warning: failed to read network counters for interface {interface}; \
                     keeping the last measured load"
                );
                warned = true;
            }
            continue;
        };
        warned = false;

        let Some((prev_rx, prev_tx, prev_time)) = previous else {
            previous = Some((rx_bytes, tx_bytes, now));
            continue;
        };

        let elapsed = now.duration_since(prev_time).as_secs_f64();
        if elapsed > 0.0 {
            let rx_bps = (rx_bytes.saturating_sub(prev_rx) as f64 * 8.0 / elapsed) as u64;
            let tx_bps = (tx_bytes.saturating_sub(prev_tx) as f64 * 8.0 / elapsed) as u64;
            let instant_load_bps = rx_bps.max(tx_bps) as f64;
            // React immediately to a load increase so the scan pauses right
            // away, but decay gradually so short counter dips don't cause
            // rapid pause/resume flapping while other traffic is still busy.
            if instant_load_bps >= smoothed_load_bps {
                smoothed_load_bps = instant_load_bps;
            } else {
                smoothed_load_bps = smoothed_load_bps * 0.5 + instant_load_bps * 0.5;
            }
            if smoothed_load_bps < 1.0 {
                smoothed_load_bps = 0.0;
            }
            load_bps.store(smoothed_load_bps as u64, Ordering::Relaxed);
        }
        previous = Some((rx_bytes, tx_bytes, now));
    }
}

fn read_interface_bytes(interface: &str) -> Option<(u64, u64)> {
    let path = Path::new("/sys/class/net")
        .join(interface)
        .join("statistics");
    let read_counter = |name: &str| {
        fs::read_to_string(path.join(name))
            .ok()?
            .trim()
            .parse::<u64>()
            .ok()
    };
    if let (Some(rx), Some(tx)) = (read_counter("rx_bytes"), read_counter("tx_bytes")) {
        return Some((rx, tx));
    }
    read_proc_net_dev(interface)
}

fn read_proc_net_dev(interface: &str) -> Option<(u64, u64)> {
    let contents = fs::read_to_string("/proc/net/dev").ok()?;
    for line in contents.lines().skip(2) {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        if name.trim() != interface {
            continue;
        }
        let fields = rest.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 16 {
            return None;
        }
        let rx = fields[0].parse::<u64>().ok()?;
        let tx = fields[8].parse::<u64>().ok()?;
        return Some((rx, tx));
    }
    None
}

fn effective_rate_for_load(base_rate: u64, load_bps: u64, limit_mbps: u64) -> u64 {
    if limit_mbps == 0 || base_rate == 0 {
        return base_rate;
    }
    let limit_bps = limit_mbps as f64 * 1_000_000.0;
    let load_bps = load_bps as f64;
    let throttle_start = limit_bps * THROTTLE_START_RATIO;
    let throttle_zero = limit_bps * THROTTLE_ZERO_RATIO;

    if load_bps <= throttle_start {
        return base_rate;
    }
    if load_bps >= throttle_zero {
        return 0;
    }

    let scale = (throttle_zero - load_bps) / (throttle_zero - throttle_start);
    (base_rate as f64 * scale).round() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT_MBPS: u64 = 1000;
    const BASE_RATE: u64 = 100_000;

    #[test]
    fn keeps_full_rate_below_soft_limit() {
        assert_eq!(
            effective_rate_for_load(BASE_RATE, 0, LIMIT_MBPS),
            BASE_RATE
        );
        assert_eq!(
            effective_rate_for_load(BASE_RATE, 750_000_000, LIMIT_MBPS),
            BASE_RATE
        );
    }

    #[test]
    fn scales_linearly_between_limits() {
        // Midpoint between 750 Mbps and 950 Mbps is 850 Mbps.
        assert_eq!(
            effective_rate_for_load(BASE_RATE, 850_000_000, LIMIT_MBPS),
            BASE_RATE / 2
        );
        let rate = effective_rate_for_load(BASE_RATE, 800_000_000, LIMIT_MBPS);
        assert!(rate > 0 && rate < BASE_RATE);
    }

    #[test]
    fn throttles_to_zero_at_full_load() {
        assert_eq!(
            effective_rate_for_load(BASE_RATE, 950_000_000, LIMIT_MBPS),
            0
        );
        assert_eq!(
            effective_rate_for_load(BASE_RATE, 1_000_000_000, LIMIT_MBPS),
            0
        );
    }

    #[test]
    fn disabled_when_limit_is_zero() {
        assert_eq!(
            effective_rate_for_load(BASE_RATE, 2_000_000_000, 0),
            BASE_RATE
        );
    }
}
