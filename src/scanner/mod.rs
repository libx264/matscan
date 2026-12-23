pub mod bandwidth;
pub mod protocols;
pub mod targets;
pub mod throttle;

use std::{
    borrow::BorrowMut,
    collections::{HashMap, HashSet, hash_map::DefaultHasher},
    hash::{Hash, Hasher},
    net::{Ipv4Addr, SocketAddrV4},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use parking_lot::{Mutex, RwLock};
use perfect_rand::PerfectRng;
use pnet::packet::tcp::TcpFlags;
use serde::Deserialize;
use tracing::{trace, warn};

use self::{
    bandwidth::NetworkMonitor,
    protocols::Protocol,
    targets::{ScanRanges, StaticScanRanges},
    throttle::Throttler,
};
use crate::{
    config::Config,
    net::tcp::{StatelessTcp, StatelessTcpWriteHalf},
    processing::SharedData,
    scanner::protocols::{ParseResponseError, Response},
};

pub struct Scanner {
    pub seed: u64,
    pub client: StatelessTcp,
    pub conns: HashMap<SocketAddrV4, ConnState>,
    pub interface_name: String,
}

pub struct ActiveFingerprintingData {
    pub protocol_version: i32,
}

impl Scanner {
    pub fn new(config: &Config) -> Self {
        let seed = rand::random::<u64>();

        let client = StatelessTcp::new(config);
        let interface_name = client.interface_name.clone();

        Scanner {
            seed,
            client,
            conns: HashMap::<SocketAddrV4, ConnState>::new(),
            interface_name,
        }
    }

    pub fn purge_old_conns(&mut self, ping_timeout: Duration) {
        let now = Instant::now();
        let mut to_delete = Vec::new();
        for (addr, conn) in &mut self.conns {
            if now - conn.started > ping_timeout {
                trace!("dropping connection to {addr} because it took too long");
                // if it took longer than 60 seconds to reply, then drop the connection
                to_delete.push(*addr)
            }
        }
        for key in &to_delete {
            self.conns.remove(key);
        }
    }
}

pub struct ScannerReceiver {
    pub protocol: Arc<RwLock<Box<dyn Protocol>>>,
    pub shared_process_data: Arc<Mutex<SharedData>>,
    pub scanner: Scanner,
    pub has_ended: Arc<AtomicBool>,

    pub simulate_rx_loss: f32,
}

impl ScannerReceiver {
    pub fn recv_loop(&mut self, ping_timeout: Duration) {
        let mut received_from_ips = HashSet::<SocketAddrV4>::new();
        let mut syn_acks_received: usize = 0;
        let mut connections_started: usize = 0;

        let mut last_purge = Instant::now();

        loop {
            if self.has_ended.load(Ordering::Relaxed) {
                break;
            }

            // println!("switched to recv loop");
            let protocol = self.protocol.read();
            while let Some((ipv4, tcp)) = self.scanner.client.read.recv() {
                let address = SocketAddrV4::new(ipv4.source, tcp.source);

                if self.simulate_rx_loss > 0.0 && rand::random::<f32>() < self.simulate_rx_loss {
                    warn!("simulated rx loss for {address}");
                    continue;
                }

                // 5.62.107.102:10060
                let mut should_log = false;
                if address == SocketAddrV4::new(Ipv4Addr::new(5, 62, 107, 102), 10060) {
                    should_log = true;
                }

                if tcp.flags & TcpFlags::RST != 0 {
                    // RST
                    trace!("RST :( {address}");
                    if should_log {
                        println!("RST :( {address}");
                    }

                    if self.scanner.conns.contains_key(&address) {
                        // the rst might have significance for this protocol
                        if let Ok(data) = protocol.parse_response(Response::Rst) {
                            self.shared_process_data
                                .lock()
                                .queue
                                .push_back((address, data));
                        }
                    }

                    continue;
                } else if tcp.flags & TcpFlags::FIN != 0 {
                    // FIN

                    if let Some(conn) = self.scanner.conns.get_mut(&address) {
                        if !conn.fin_sent {
                            self.scanner.client.write.send_fin(
                                address,
                                tcp.destination,
                                conn.local_seq,
                                tcp.sequence + 1,
                            );
                            conn.fin_sent = true;
                        } else {
                            self.scanner.client.write.send_ack(
                                address,
                                tcp.destination,
                                conn.local_seq,
                                tcp.sequence + 1,
                            );
                        }

                        let actual_seq = tcp.sequence;
                        let expected_seq = conn.remote_seq;
                        if actual_seq != conn.remote_seq {
                            let difference = (actual_seq as i64).wrapping_sub(expected_seq as i64);
                            trace!(
                                "Got wrong seq number {actual_seq} for FIN! expected {expected_seq} (difference = {difference}). This is probably because of a re-transmission.",
                            );
                            if should_log {
                                println!(
                                    "Got wrong seq number {actual_seq} for FIN! expected {expected_seq} (difference = {difference}). This is probably because of a re-transmission.",
                                );
                            }
                            continue;
                        }
                        // this means it's adding more data to this connection
                        conn.data.extend(tcp.payload.clone());
                        conn.remote_seq = actual_seq + tcp.payload.len() as u32;
                        let conn = self.scanner.conns.borrow_mut().remove(&address).expect(
                            "the connection should still be here since we just checked that it is",
                        );

                        match protocol.parse_response(Response::Data(conn.data.clone())) {
                            Ok(data) => {
                                let data_string = String::from_utf8_lossy(&data);
                                trace!("\n\nfin {address} {data_string}");
                                if should_log {
                                    println!("\n\nfin {address} {data_string}");
                                }

                                self.shared_process_data
                                    .lock()
                                    .queue
                                    .push_back((address, data));
                            }
                            Err(e) => {
                                trace!("packet error on fin, ignoring: {e:?}");
                            }
                        }
                    } else {
                        trace!(
                            "FIN with no connection, probably already forgotten by us {}:{}",
                            ipv4.source, tcp.source
                        );
                        if should_log {
                            println!(
                                "FIN with no connection, probably already forgotten by us {}:{}",
                                ipv4.source, tcp.source
                            );
                        }
                        self.scanner.client.write.send_ack(
                            address,
                            tcp.destination,
                            tcp.acknowledgement,
                            tcp.sequence + 1,
                        );
                    }

                    continue;
                } else if tcp.flags & TcpFlags::SYN != 0 && tcp.flags & TcpFlags::ACK != 0 {
                    trace!("SYN+ACK {}:{}", ipv4.source, tcp.source);
                    if should_log {
                        println!("SYN+ACK {}:{}", ipv4.source, tcp.source);
                    }

                    received_from_ips.insert(address);

                    // SYN+ACK
                    // verify that the ack is the cookie+1
                    let ack_number = tcp.acknowledgement;

                    let original_cookie = cookie(&address, self.scanner.seed);
                    let expected_ack = original_cookie + 1;
                    if ack_number != expected_ack {
                        trace!(
                            "cookie mismatch for {address} (expected {expected_ack}, got {ack_number})"
                        );
                        if should_log {
                            println!(
                                "cookie mismatch for {address} (expected {expected_ack}, got {ack_number})"
                            );
                        }
                        continue;
                    }

                    // this is optional, real tcp clients usually do send it but it's technically
                    // not necessary. it also causes problems if this packet gets sent and the
                    // next one is dropped.
                    // self.scanner.client.write.send_ack(
                    //     address,
                    //     tcp.destination,
                    //     tcp.acknowledgement,
                    //     tcp.sequence.wrapping_add(1),
                    // );

                    let payload = protocol.payload(address);
                    if payload.is_empty() {
                        // this means we're skipping this server, give them an rst
                        self.scanner.client.write.send_rst(
                            address,
                            tcp.destination,
                            tcp.acknowledgement,
                            tcp.sequence.wrapping_add(1),
                        );
                        continue;
                    }
                    self.scanner.client.write.send_data(
                        address,
                        tcp.destination,
                        tcp.acknowledgement,
                        tcp.sequence.wrapping_add(1),
                        &payload,
                    );

                    syn_acks_received += 1;
                    trace!("syn acks: {syn_acks_received}");

                    // println!("ok sent first ACK+data");
                } else if tcp.flags & TcpFlags::ACK != 0 {
                    // ACK
                    trace!(
                        "ACK {address} with data: {}",
                        String::from_utf8_lossy(&tcp.payload)
                    );
                    if should_log {
                        println!(
                            "ACK {address} with data: {}",
                            String::from_utf8_lossy(&tcp.payload)
                        );
                    }
                    // println!("ACK {}:{}", ipv4.source, tcp.source);

                    // cookie +packet size + 1
                    let actual_ack = tcp.acknowledgement;

                    if tcp.payload.is_empty() {
                        // just an ack and not data
                        continue;
                    }

                    // check if it's already in the connections map
                    let (ping_response, is_tracked) = if let Some(conn) =
                        self.scanner.conns.get_mut(&address)
                    {
                        let actual_seq = tcp.sequence;
                        let expected_seq = conn.remote_seq;
                        if actual_seq != conn.remote_seq {
                            let difference = (actual_seq as i64).wrapping_sub(expected_seq as i64);
                            trace!(
                                "Got wrong seq number {actual_seq}! expected {expected_seq} (difference = {difference}). This is probably because of a re-transmission.",
                            );
                            if should_log {
                                println!(
                                    "Got wrong seq number {actual_seq}! expected {expected_seq} (difference = {difference}). This is probably because of a re-transmission.",
                                );
                            }

                            if conn.fin_sent {
                                // our FIN might've been dropped
                                self.scanner.client.write.send_fin(
                                    address,
                                    tcp.destination,
                                    actual_ack,
                                    expected_seq,
                                );
                            } else {
                                // self.scanner.client.write.send_ack(
                                //     address,
                                //     tcp.destination,
                                //     actual_ack,
                                //     expected_seq,
                                // );
                            }

                            continue;
                        }
                        // this means it's adding more data to this connection
                        conn.data.extend(tcp.payload.clone());
                        conn.remote_seq = actual_seq + tcp.payload.len() as u32;
                        (
                            protocol.parse_response(Response::Data(conn.data.clone())),
                            true,
                        )
                    } else {
                        // this means it's the first data packet we got, verify it
                        let original_cookie = cookie(&address, self.scanner.seed);
                        // we never send anything other than the SYN and initial ping so this is
                        // fine
                        let packet_size = protocol.payload(address).len();
                        let cookie_offset = (packet_size + 1) as u32;

                        let expected_ack = original_cookie.wrapping_add(cookie_offset);
                        if actual_ack != expected_ack {
                            trace!(
                                "cookie mismatch when reading data for {address} (expected {expected_ack}, got {actual_ack}, initial was {original_cookie})"
                            );
                            if should_log {
                                println!(
                                    "cookie mismatch when reading data for {address} (expected {expected_ack}, got {actual_ack}, initial was {original_cookie})"
                                );
                            }
                            continue;
                        }

                        let ping_response =
                            protocol.parse_response(Response::Data(tcp.payload.clone()));
                        (ping_response, false)
                    };

                    match ping_response {
                        Ok(data) => {
                            let data_string = String::from_utf8_lossy(&data);
                            trace!("\n\n{address} {data_string}");
                            if should_log {
                                println!("\n\n{address} {data_string}");
                            }

                            if !is_tracked {
                                self.scanner.conns.borrow_mut().insert(
                                    address,
                                    ConnState {
                                        data: tcp.payload.to_vec(),
                                        remote_seq: tcp
                                            .sequence
                                            .wrapping_add(tcp.payload.len() as u32),
                                        local_seq: tcp.acknowledgement,
                                        started: Instant::now(),
                                        // we're about to send a fin
                                        fin_sent: true,
                                    },
                                );
                                connections_started += 1;
                                trace!(
                                    "connection #{connections_started} started and ended immediately (with {}:{})",
                                    ipv4.source, tcp.source
                                );
                                if should_log {
                                    println!(
                                        "connection #{connections_started} started and ended immediately (with {}:{})",
                                        ipv4.source, tcp.source
                                    );
                                }
                            }

                            let conn = self.scanner.conns.get(&address).unwrap();

                            self.shared_process_data
                                .lock()
                                .queue
                                .push_back((address, data));

                            // next line is unnecessary and causes issues when packets are dropped
                            // self.scanner.client.write.send_ack(
                            //     address,
                            //     tcp.destination,
                            //     actual_ack,
                            //     conn.remote_seq,
                            // );
                            self.scanner.client.write.send_fin(
                                address,
                                tcp.destination,
                                actual_ack,
                                conn.remote_seq,
                            );
                        }
                        Err(e) => {
                            match e {
                                ParseResponseError::Invalid => {
                                    trace!("packet error, ignoring");
                                }
                                ParseResponseError::Incomplete { .. } => {
                                    if !is_tracked {
                                        self.scanner.conns.borrow_mut().insert(
                                            address,
                                            ConnState {
                                                data: tcp.payload.to_vec(),
                                                remote_seq: tcp
                                                    .sequence
                                                    .wrapping_add(tcp.payload.len() as u32),
                                                local_seq: tcp.acknowledgement,
                                                started: Instant::now(),
                                                fin_sent: false,
                                            },
                                        );
                                        connections_started += 1;
                                        trace!(
                                            "connection #{connections_started} started (with {}:{})",
                                            ipv4.source, tcp.source
                                        );
                                        if should_log {
                                            println!(
                                                "connection #{connections_started} started (with {}:{})",
                                                ipv4.source, tcp.source
                                            );
                                        }
                                    }

                                    let conn = self.scanner.conns.get(&address).unwrap();
                                    // always ack whatever they send
                                    // a better tcp implementation would only ack every 2 packets or
                                    // after .5 seconds but this technically still follows the spec
                                    self.scanner.client.write.send_ack(
                                        address,
                                        tcp.destination,
                                        actual_ack,
                                        conn.remote_seq,
                                    );
                                    if should_log {
                                        println!("sending ack to {}:{}", ipv4.source, tcp.source);
                                    }
                                }
                            };
                        }
                    }
                }
            }
            drop(protocol);

            // sleep for 50ms
            thread::sleep(Duration::from_millis(50));

            if last_purge.elapsed() > Duration::from_secs(60) {
                self.scanner.purge_old_conns(ping_timeout);
                last_purge = Instant::now();
            }
        }

        self.scanner.purge_old_conns(ping_timeout);
    }
}

pub struct ScanSession {
    pub rng: PerfectRng,
    pub ranges: StaticScanRanges,
}

/// The state stored for active connections. We try to keep this existing for
/// the shortest amount of time possible.
pub struct ConnState {
    /// The data we've received so far.
    data: Vec<u8>,

    /// The last received sequence number + payload length
    ///
    /// aka the `ack_number` we send
    ///
    /// aka the next expected starting sequence number.
    remote_seq: u32,

    /// The sequence number we send.
    local_seq: u32,

    /// The time that the connection was created. Connections are closed 30
    /// seconds after creation (if it wasn't closed earlier).
    started: Instant,

    /// Whether we've sent a fin packet.
    fin_sent: bool,
}

impl ScanSession {
    pub fn new(ranges: ScanRanges) -> Self {
        Self {
            rng: PerfectRng::new(ranges.count() as u64, rand::random(), 3),
            ranges: ranges.to_static(),
        }
    }

    /// Run the scanner for `scan_duration_secs` and then sleep for
    /// `sleep_secs`.
    ///
    /// Returns the number of packets sent.
    pub fn run(
        self,
        max_packets_per_second: u64,
        scanner_writer: &mut StatelessTcpWriteHalf,
        seed: u64,
        scan_duration_secs: u64,
        network_monitor: NetworkMonitor,
    ) -> u64 {
        // Linux nice values are per-thread: let other services win CPU
        // contention while still using all idle CPU.
        #[cfg(unix)]
        unsafe {
            libc::setpriority(libc::PRIO_PROCESS, 0, 10);
        }

        let base_rate = max_packets_per_second;
        let mut throttler = Throttler::new(base_rate);
        let mut scan_paused = false;
        let mut scan_yielding = false;

        let mut packets_sent: u64 = 0;

        let target_count = u64::min(
            self.ranges.count as u64,
            max_packets_per_second * scan_duration_secs,
        );

        let start = Instant::now();

        let mut packets_sent_last_print = 0;
        let mut last_print_time = Instant::now();
        let mut last_network_log: Option<Instant> = None;

        loop {
            let effective_rate = network_monitor.effective_rate(base_rate);
            if network_monitor.is_enabled() {
                let now_yielding = network_monitor.should_yield_to_other_traffic();
                let paused = effective_rate == 0 && !now_yielding;
                if now_yielding != scan_yielding || paused != scan_paused {
                    let now = Instant::now();
                    let should_log = last_network_log
                        .is_none_or(|time| now.saturating_duration_since(time) >= Duration::from_secs(5));
                    if should_log {
                        if now_yielding {
                            if effective_rate == 0 {
                                println!(
                                    "other network traffic detected, pausing scan (rate 0 pps)"
                                );
                            } else {
                                println!(
                                    "other network traffic detected, throttling scan to {effective_rate} pps"
                                );
                            }
                        } else if paused {
                            println!(
                                "network load {:.0}/{:.0} Mbps, pausing scan (rate 0 pps)",
                                network_monitor.current_load_mbps(),
                                network_monitor.limit_mbps()
                            );
                        } else {
                            println!(
                                "resuming scan (rate limit {effective_rate} pps)"
                            );
                        }
                        last_network_log = Some(now);
                    }
                    scan_yielding = now_yielding;
                    scan_paused = paused;
                }
            }
            if throttler.max_rate() != effective_rate {
                throttler.set_max_rate(effective_rate);
            }
            // print info about packets per second every 5 seconds
            let time_since_last_print = Instant::now() - last_print_time;
            if packets_sent != 0 && time_since_last_print > Duration::from_secs(5) {
                let packets_per_second = (packets_sent - packets_sent_last_print) as f64
                    / (Instant::now() - last_print_time).as_secs_f64();

                let packets_per_info = if packets_per_second > 10_000_000. {
                    format!("{} mpps", (packets_per_second / 1_000_000.).round() as u64)
                } else if packets_per_second > 10_000. {
                    format!("{} kpps", (packets_per_second / 1_000.).round() as u64)
                } else {
                    format!("{} pps", packets_per_second.round() as u64)
                };

                let packets_per_second = throttler.estimated_packets_per_second() as f64;
                let throttler_packets_per_info = if packets_per_second > 10_000_000. {
                    format!("{} mpps", (packets_per_second / 1_000_000.).round() as u64)
                } else if packets_per_second > 10_000. {
                    format!("{} kpps", (packets_per_second / 1_000.).round() as u64)
                } else {
                    format!("{} pps", packets_per_second.round() as u64)
                };
                println!(
                    "packets_sent = {packets_sent} ({packets_per_info}, throttler estimate: {throttler_packets_per_info})"
                );
                if network_monitor.is_packet_limit_enabled() {
                    println!(
                        "packet limit: {} pps (current rate limit: {} pps)",
                        network_monitor.packet_limit_pps(),
                        throttler.max_rate()
                    );
                }
                if network_monitor.is_bandwidth_enabled() {
                    println!(
                        "network load: {:.0}/{:.0} Mbps, scan rate limit: {} pps",
                        network_monitor.current_load_mbps(),
                        network_monitor.limit_mbps(),
                        throttler.max_rate()
                    );
                }
                if network_monitor.is_packet_priority_enabled() {
                    if network_monitor.should_yield_to_other_traffic() {
                        println!(
                            "packet priority: yielding to other traffic ({} pps while active, current rate limit: {} pps)",
                            network_monitor.packet_priority_rate_pps(),
                            throttler.max_rate()
                        );
                    } else {
                        println!("packet priority: no other traffic");
                    }
                }

                packets_sent_last_print = packets_sent;
                last_print_time = Instant::now();
            }

            // Send at most one packet per pacing interval, and re-check the
            // dynamic packet priority after waiting so another program's
            // traffic can preempt this packet.
            if throttler.next_packet() {
                let latest_rate = network_monitor.effective_rate(base_rate);
                if latest_rate != throttler.max_rate() {
                    throttler.set_max_rate(latest_rate);
                } else if packets_sent < target_count {
                    let shuffled_index = self.rng.shuffle(packets_sent);
                    let destination_addr = self.ranges.index(shuffled_index as usize);
                    trace!("sending syn to {destination_addr}");
                    scanner_writer.send_syn(destination_addr, cookie(&destination_addr, seed));
                    packets_sent += 1;
                }
            }

            if packets_sent >= target_count {
                println!("Finished sending {packets_sent} packets.");
                break;
            }
            // if it's been more than 5 minutes since we started, finish the scan
            else if (Instant::now() - start).as_secs() > scan_duration_secs {
                println!("{scan_duration_secs} seconds passed, finishing scan.");
                break;
            }
        }

        packets_sent
    }
}

fn cookie(address: &SocketAddrV4, seed: u64) -> u32 {
    let mut hasher = DefaultHasher::new();
    (*address.ip(), address.port(), seed).hash(&mut hasher);
    hasher.finish() as u32
}

#[derive(Deserialize, Clone, Copy)]
#[serde(untagged)]
pub enum SourcePort {
    Number(u16),
    Range { min: u16, max: u16 },
}

impl SourcePort {
    /// Pick a source port based on the given seed.
    ///
    /// If the source port is a range, then the port is chosen uniformly from
    /// the range. Otherwise, the port is the given number.
    pub fn pick(&self, seed: u32) -> u16 {
        match self {
            SourcePort::Number(port) => *port,
            SourcePort::Range { min, max } => {
                assert!(min <= max, "invalid source_port range: {min}-{max}");
                let range = (*max as u32 - *min as u32) + 1;
                (*min as u32 + seed % range) as u16
            }
        }
    }

    pub fn contains(&self, port: u16) -> bool {
        match self {
            SourcePort::Number(p) => *p == port,
            SourcePort::Range { min, max } => *min <= port && port <= *max,
        }
    }

    /// Return the port or inclusive `min:max` range description used in
    /// iptables rules.
    pub fn iptables_port_spec(&self) -> String {
        match self {
            SourcePort::Number(port) => port.to_string(),
            SourcePort::Range { min, max } if min == max => min.to_string(),
            SourcePort::Range { min, max } => format!("{min}:{max}"),
        }
    }
}

impl Default for SourcePort {
    fn default() -> Self {
        // Windows' default dynamic/ephemeral port range.
        SourcePort::Range {
            min: 49152,
            max: 65535,
        }
    }
}
