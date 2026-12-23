//! Adaptive network throttling and packet priority.
//!
//! matscan shares the server with other services (for example sing-box), so it
//! has three independent ways to get out of their way:
//!
//! * Hard packet cap: sends at most `packet_limit_pps` packets per second (on
//!   top of `rate`), always one packet at a time (see `throttle.rs`).
//! * Bandwidth: monitors the default interface throughput and scales the scan
//!   rate down as utilization approaches `network_limit_mbps` (linear from
//!   75%, paused at 95%).
//! * Packet priority: monitors kernel IP output packet counters. matscan sends
//!   its SYNs through an `AF_PACKET` raw socket, which bypasses the kernel IP
//!   stack, so `/proc/net/snmp` and `/proc/net/snmp6` count packets sent by
//!   other programs. If even a single other IP packet is observed, scanning is
//!   throttled down to the small retry rate for a cooldown so other programs
//!   can establish connections and transfer data without competing with
//!   matscan.

use std::{
    fs,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const BANDWIDTH_SAMPLE_INTERVAL: Duration = Duration::from_millis(200);
const PACKET_SAMPLE_INTERVAL: Duration = Duration::from_millis(5);
const THROTTLE_START_RATIO: f64 = 0.75;
const THROTTLE_ZERO_RATIO: f64 = 0.95;

/// A handle to the background interface throughput and packet activity monitor.
#[derive(Clone)]
pub struct NetworkMonitor {
    load_bps: Arc<AtomicU64>,
    other_traffic: Arc<AtomicBool>,
    limit_mbps: u64,
    packet_limit_pps: u64,
    packet_priority: bool,
    packet_priority_rate_pps: u64,
}

impl NetworkMonitor {
    /// Start monitoring `interface` for traffic against `limit_mbps` and/or
    /// kernel-stack packets from other programs.
    ///
    /// If bandwidth throttling and packet priority are both disabled, no
    /// thread is spawned (the packet cap alone needs no monitor thread).
    pub fn start(
        interface: String,
        limit_mbps: u64,
        packet_limit_pps: u64,
        packet_priority: bool,
        packet_priority_cooldown: Duration,
        packet_priority_rate_pps: u64,
    ) -> Self {
        let load_bps = Arc::new(AtomicU64::new(0));
        let other_traffic = Arc::new(AtomicBool::new(false));
        let bandwidth_enabled = limit_mbps > 0;
        let priority_enabled = packet_priority && !packet_priority_cooldown.is_zero();

        if bandwidth_enabled || priority_enabled {
            let load_bps_clone = load_bps.clone();
            let other_traffic_clone = other_traffic.clone();
            let spawn_result = thread::Builder::new()
                .name("network-monitor".to_string())
                .spawn(move || {
                    monitor_loop(
                        interface,
                        load_bps_clone,
                        other_traffic_clone,
                        bandwidth_enabled,
                        priority_enabled,
                        packet_priority_cooldown,
                    )
                });
            if let Err(error) = spawn_result {
                eprintln!("warning: failed to start network monitor thread: {error}");
            }
        }

        Self {
            load_bps,
            other_traffic,
            limit_mbps,
            packet_limit_pps,
            packet_priority: priority_enabled,
            packet_priority_rate_pps,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.limit_mbps > 0 || self.packet_limit_pps > 0 || self.packet_priority
    }

    pub fn is_bandwidth_enabled(&self) -> bool {
        self.limit_mbps > 0
    }

    pub fn is_packet_limit_enabled(&self) -> bool {
        self.packet_limit_pps > 0
    }

    pub fn packet_limit_pps(&self) -> u64 {
        self.packet_limit_pps
    }

    pub fn is_packet_priority_enabled(&self) -> bool {
        self.packet_priority
    }

    pub fn packet_priority_rate_pps(&self) -> u64 {
        self.packet_priority_rate_pps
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

    /// Whether another program has recently sent an IP packet.
    pub fn should_yield_to_other_traffic(&self) -> bool {
        self.packet_priority && self.other_traffic.load(Ordering::Relaxed)
    }

    /// Scale `base_rate` based on the packet cap, packet priority, and current
    /// interface load.
    pub fn effective_rate(&self, base_rate: u64) -> u64 {
        effective_rate_with_limits(
            base_rate,
            self.packet_limit_pps,
            self.should_yield_to_other_traffic(),
            self.packet_priority_rate_pps,
            self.current_load_bps(),
            self.limit_mbps,
        )
    }
}

fn effective_rate_with_limits(
    base_rate: u64,
    packet_limit_pps: u64,
    yielding_to_other_traffic: bool,
    priority_rate_pps: u64,
    load_bps: u64,
    limit_mbps: u64,
) -> u64 {
    if base_rate == 0 {
        return 0;
    }

    let mut rate = base_rate;
    if packet_limit_pps > 0 {
        rate = rate.min(packet_limit_pps);
    }
    if yielding_to_other_traffic {
        rate = rate.min(priority_rate_pps);
    }
    if rate == 0 || limit_mbps == 0 {
        return rate;
    }
    effective_rate_for_load(rate, load_bps, limit_mbps)
}

fn monitor_loop(
    interface: String,
    load_bps: Arc<AtomicU64>,
    other_traffic: Arc<AtomicBool>,
    bandwidth_enabled: bool,
    priority_enabled: bool,
    priority_cooldown: Duration,
) {
    let mut previous_bytes = if bandwidth_enabled {
        read_interface_bytes(&interface).map(|(rx, tx)| (rx, tx, Instant::now()))
    } else {
        None
    };
    let mut smoothed_load_bps = 0.0_f64;
    let mut last_bytes_sample = Instant::now();
    let mut warned_bytes = false;

    let mut previous_out_packets = if priority_enabled {
        read_kernel_outgoing_packets()
    } else {
        None
    };
    let mut last_other_packet: Option<Instant> = None;
    let mut warned_packets = false;

    let loop_interval = if priority_enabled {
        PACKET_SAMPLE_INTERVAL
    } else {
        BANDWIDTH_SAMPLE_INTERVAL
    };

    // Don't let the monitor thread compete with the services matscan is
    // trying to stay out of the way of (especially important on 1 CPU).
    #[cfg(unix)]
    unsafe {
        libc::setpriority(libc::PRIO_PROCESS, 0, 10);
    }

    loop {
        thread::sleep(loop_interval);
        let now = Instant::now();

        if priority_enabled {
            match read_kernel_outgoing_packets() {
                Some((ipv4_out, ipv6_out)) => {
                    warned_packets = false;
                    if let Some((prev_ipv4, prev_ipv6)) = previous_out_packets
                        && (ipv4_out > prev_ipv4 || ipv6_out > prev_ipv6)
                    {
                        last_other_packet = Some(now);
                    }
                    previous_out_packets = Some((ipv4_out, ipv6_out));
                }
                None => {
                    if !warned_packets {
                        eprintln!(
                            "warning: failed to read kernel packet counters; \
                             packet priority may not work"
                        );
                        warned_packets = true;
                    }
                }
            }
            let active = last_other_packet
                .is_some_and(|time| now.saturating_duration_since(time) < priority_cooldown);
            other_traffic.store(active, Ordering::Relaxed);
        }

        if bandwidth_enabled && now.saturating_duration_since(last_bytes_sample) >= BANDWIDTH_SAMPLE_INTERVAL {
            last_bytes_sample = now;
            let Some((rx_bytes, tx_bytes)) = read_interface_bytes(&interface) else {
                if !warned_bytes {
                    eprintln!(
                        "warning: failed to read network counters for interface {interface}; \
                         keeping the last measured load"
                    );
                    warned_bytes = true;
                }
                continue;
            };
            warned_bytes = false;

            let Some((prev_rx, prev_tx, prev_time)) = previous_bytes else {
                previous_bytes = Some((rx_bytes, tx_bytes, now));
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
            previous_bytes = Some((rx_bytes, tx_bytes, now));
        }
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

/// Count IPv4 and IPv6 IP packets sent through the kernel network stack.
///
/// matscan's packets go through an `AF_PACKET` socket and are not counted
/// here, so any increase means another program (sing-box, ssh, etc.) sent an
/// IP packet.
fn read_kernel_outgoing_packets() -> Option<(u64, u64)> {
    let ipv4 = read_ipv4_out_requests()?;
    let ipv6 = read_ipv6_out_requests().unwrap_or(0);
    Some((ipv4, ipv6))
}

fn read_ipv4_out_requests() -> Option<u64> {
    let contents = fs::read_to_string("/proc/net/snmp").ok()?;
    let mut lines = contents.lines();
    while let Some(header) = lines.next() {
        let Some(values) = lines.next() else {
            break;
        };
        let Some(header_rest) = header.strip_prefix("Ip:") else {
            continue;
        };
        let keys = header_rest.split_whitespace().collect::<Vec<_>>();
        let out_requests_index = keys.iter().position(|key| *key == "OutRequests")?;
        let values_rest = values.strip_prefix("Ip:")?;
        let value = values_rest.split_whitespace().nth(out_requests_index)?;
        return value.parse().ok();
    }
    None
}

fn read_ipv6_out_requests() -> Option<u64> {
    let contents = fs::read_to_string("/proc/net/snmp6").ok()?;
    for line in contents.lines() {
        if let Some(rest) = line.strip_prefix("Ip6OutRequests") {
            return rest.trim().parse().ok();
        }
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

    #[test]
    fn applies_hard_packet_limit_even_when_idle() {
        assert_eq!(
            effective_rate_with_limits(BASE_RATE, 2_000, false, 100, 0, LIMIT_MBPS),
            2_000
        );
        assert_eq!(
            effective_rate_with_limits(500, 2_000, false, 100, 0, LIMIT_MBPS),
            500
        );
        assert_eq!(
            effective_rate_with_limits(BASE_RATE, 0, false, 100, 0, LIMIT_MBPS),
            BASE_RATE
        );
    }

    #[test]
    fn yields_to_single_other_packet() {
        // One packet from another program drops the scan to the small retry
        // rate without stopping it completely.
        assert_eq!(
            effective_rate_with_limits(BASE_RATE, 2_000, true, 100, 0, LIMIT_MBPS),
            100
        );
        // A retry rate of 0 pauses scanning entirely.
        assert_eq!(
            effective_rate_with_limits(BASE_RATE, 2_000, true, 0, 0, LIMIT_MBPS),
            0
        );
    }

    #[test]
    fn priority_rate_never_exceeds_configured_rate() {
        assert_eq!(
            effective_rate_with_limits(50, 2_000, true, 100, 0, LIMIT_MBPS),
            50
        );
    }

    #[test]
    fn packet_and_bandwidth_limits_combine() {
        // Packet cap 2000, yielding at 100 pps, then 850/1000 Mbps halves it.
        assert_eq!(
            effective_rate_with_limits(
                BASE_RATE,
                2_000,
                true,
                100,
                850_000_000,
                LIMIT_MBPS
            ),
            50
        );
    }
}
