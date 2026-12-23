use std::{
    fs,
    io::Write,
    net::{IpAddr, Ipv4Addr, SocketAddrV4, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicU16, Ordering},
    },
    thread,
    time::Duration,
};

use pnet::{
    datalink::{self, Channel, DataLinkReceiver, NetworkInterface},
    packet::{
        FromPacket, Packet,
        ethernet::EthernetPacket,
        ip::IpNextHeaderProtocols::{self},
        ipv4::{Ipv4, Ipv4Packet},
        tcp::{Tcp, TcpFlags, TcpOption, TcpPacket},
    },
    util::MacAddr,
};
use tracing::{trace, warn};

use super::{
    raw_sockets::RawSocket,
    tcp_template::{self, TemplatePacket},
};
use crate::{
    config::{Config, P0fProfile},
    net::tcp_template::TemplatePacketRepr,
    scanner::SourcePort,
};

pub const ETH_HEADER_LEN: usize = 14;

fn get_interface() -> NetworkInterface {
    let interface_name = default_net::get_default_interface().unwrap().name;
    println!("interface name: {interface_name}");

    // Find the network interface with the provided name
    let interfaces = datalink::interfaces();
    interfaces
        .into_iter()
        .find(|i| i.name == interface_name)
        .unwrap()
}

fn parse_hex_ipv4(hex: &str) -> Option<Ipv4Addr> {
    if hex.len() != 8 {
        return None;
    }
    let byte = |range: std::ops::Range<usize>| u8::from_str_radix(&hex[range], 16).ok();
    Some(Ipv4Addr::new(
        byte(6..8)?,
        byte(4..6)?,
        byte(2..4)?,
        byte(0..2)?,
    ))
}

fn parse_mac(s: &str) -> Option<MacAddr> {
    let parts: Vec<u8> = s
        .split(':')
        .map(|part| u8::from_str_radix(part, 16).ok())
        .collect::<Option<Vec<_>>>()?;
    if parts.len() != 6 {
        return None;
    }
    Some(MacAddr::new(
        parts[0], parts[1], parts[2], parts[3], parts[4], parts[5],
    ))
}

/// Find the IPv4 default gateway for an interface by reading `/proc/net/route`.
///
/// `default_net::get_default_gateway()` picks the last route with a non-zero
/// gateway, which on hosts with extra routes (for example a cloud metadata
/// route like `169.254.169.254 via 185.x.x.x`) can select a different next hop
/// than the actual default gateway. Reading the default route explicitly
/// avoids that.
fn default_gateway_ipv4(interface_name: &str) -> Option<Ipv4Addr> {
    let routes = fs::read_to_string("/proc/net/route").ok()?;
    let mut best: Option<(u32, Ipv4Addr)> = None;
    for line in routes.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 {
            continue;
        }
        if fields[0] != interface_name
            || fields[1] != "00000000"
            || fields[2] == "00000000"
            || fields[7] != "00000000"
        {
            continue;
        }
        let Some(gateway) = parse_hex_ipv4(fields[2]) else {
            continue;
        };
        let metric = fields[6].parse::<u32>().unwrap_or(u32::MAX);
        if best.is_none_or(|(best_metric, _)| metric < best_metric) {
            best = Some((metric, gateway));
        }
    }
    best.map(|(_, gateway)| gateway)
}

fn arp_mac(interface_name: &str, ip: Ipv4Addr) -> Option<MacAddr> {
    let arp = fs::read_to_string("/proc/net/arp").ok()?;
    let ip_str = ip.to_string();
    for line in arp.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 || fields[0] != ip_str || fields[5] != interface_name {
            continue;
        }
        let mac = parse_mac(fields[3])?;
        if mac != MacAddr::new(0, 0, 0, 0, 0, 0) {
            return Some(mac);
        }
    }
    None
}

fn gateway_mac_from_proc(interface_name: &str) -> Option<MacAddr> {
    let gateway = default_gateway_ipv4(interface_name)?;
    if let Some(mac) = arp_mac(interface_name, gateway) {
        return Some(mac);
    }

    // The ARP entry might not exist yet; trigger resolution with a UDP packet
    // and wait briefly for the kernel to fill in `/proc/net/arp`.
    if let Ok(socket) = UdpSocket::bind("0.0.0.0:0") {
        let _ = socket.set_ttl(1);
        let _ = socket.send_to(&[0u8; 1], (gateway, 80));
    }
    for _ in 0..20 {
        thread::sleep(Duration::from_millis(100));
        if let Some(mac) = arp_mac(interface_name, gateway) {
            return Some(mac);
        }
    }
    None
}

fn get_gateway_mac(interface_name: &str) -> Option<MacAddr> {
    gateway_mac_from_proc(interface_name).or_else(|| {
        default_net::get_default_gateway()
            .ok()
            .map(|gateway| MacAddr::from(gateway.mac_addr.octets()))
            .filter(|mac| *mac != MacAddr::new(0, 0, 0, 0, 0, 0))
    })
}

#[derive(Debug, Clone)]
pub struct TcpFingerprint {
    /// Whether the IPv4 identification field should increment for each packet
    /// (with non-zero values while DF is set), like Windows does.
    pub increment_ip_id: bool,
}

#[derive(Debug, Clone)]
pub struct Fingerprint {
    pub mss: u16,
    pub ttl: u8,
    pub window: u16,
    pub syn_options: Vec<TcpOption>,
    pub tcp: TcpFingerprint,
}

impl Fingerprint {
    pub fn new(profile: P0fProfile, interface_mtu: usize) -> Self {
        match profile {
            P0fProfile::Windows => {
                // Windows 10/11 signature, recognized by p0f as Windows:
                // IPv4 TTL 128, DF + non-zero incrementing IP ID, TCP window
                // 64240, wscale 8, options mss,nop,ws,nop,nop,sok.
                let mss = interface_mtu.saturating_sub(40).clamp(536, 1460) as u16;
                Self {
                    mss,
                    ttl: 128,
                    window: 64240,
                    syn_options: vec![
                        TcpOption::mss(mss),
                        TcpOption::nop(),
                        TcpOption::wscale(8),
                        TcpOption::nop(),
                        TcpOption::nop(),
                        TcpOption::sack_perm(),
                    ],
                    tcp: TcpFingerprint {
                        increment_ip_id: true,
                    },
                }
            }
            P0fProfile::Off => Self {
                mss: 1360,
                ttl: 64,
                window: 32768,
                syn_options: vec![
                    TcpOption::mss(1360),
                    TcpOption::nop(),
                    TcpOption::nop(),
                    TcpOption::sack_perm(),
                ],
                tcp: TcpFingerprint {
                    increment_ip_id: false,
                },
            },
        }
    }
}

impl Default for Fingerprint {
    fn default() -> Self {
        Self::new(P0fProfile::Windows, 1500)
    }
}

pub struct StatelessTcp {
    pub interface_name: String,
    pub read: StatelessTcpReadHalf,
    pub write: StatelessTcpWriteHalf,
}

#[derive(Clone)]
pub struct StatelessTcpWriteHalf {
    source_ip: Ipv4Addr,
    source_port: SourcePort,

    gateway_mac: Option<MacAddr>,
    interface_mac: Option<MacAddr>,

    mtu: usize,

    #[cfg(not(feature = "benchmark"))]
    socket: RawSocket,

    pub fingerprint: Fingerprint,
    next_ip_id: Arc<AtomicU16>,

    template_syn_packet: TemplatePacket,

    pub simulate_tx_loss: f32,
}

pub struct StatelessTcpReadHalf {
    interface_mac: Option<MacAddr>,
    source_port: SourcePort,

    // tx: Box<dyn DataLinkSender>,
    #[cfg(not(feature = "benchmark"))]
    rx: Box<dyn DataLinkReceiver>,
}

impl StatelessTcp {
    /// Create a new stateless TCP instance.
    ///
    /// The source port range is firewalled by `firewall::IptablesGuard`.
    pub fn new(config: &Config) -> Self {
        let interface = get_interface();
        let interface_name = interface.name.clone();
        println!("interface: {:?}", interface);

        println!("{:?}", default_net::get_default_interface());
        let gateway_mac = get_gateway_mac(&interface.name);

        // Create a channel to receive on
        #[cfg(not(feature = "benchmark"))]
        let (_tx, rx) = match datalink::channel(
            &interface,
            datalink::Config {
                read_timeout: Some(Duration::ZERO),
                // read_timeout: Some(Duration::from_secs(1)),
                ..Default::default()
            },
            // Config::default(),
        ) {
            Ok(Channel::Ethernet(tx, rx)) => (tx, rx),
            Ok(_) => panic!("unhandled channel type"),
            Err(e) => panic!("unable to create channel: {}", e),
        };

        let interface_ipv4 = match interface.ips.iter().find(|ip| ip.is_ipv4()).unwrap().ip() {
            IpAddr::V4(ip) => ip,
            IpAddr::V6(_) => panic!("ipv6 not supported"),
        };

        #[cfg(not(feature = "benchmark"))]
        let mut socket = RawSocket::new(&interface.name).unwrap();

        let interface_mac = interface.mac;
        if interface_mac.is_some() && gateway_mac.is_none() {
            panic!(
                "failed to resolve MAC address of the default gateway for interface {} (check `ip route` and `ip neigh`)",
                interface.name
            );
        }

        #[cfg(not(feature = "benchmark"))]
        let interface_mtu = socket.interface_mtu().unwrap();
        #[cfg(feature = "benchmark")]
        let interface_mtu = 1500;

        let mut mtu = interface_mtu;
        if interface_mac.is_some() {
            mtu += ETH_HEADER_LEN;
        }

        let fingerprint = Fingerprint::new(config.p0f, interface_mtu);

        let next_ip_id = if fingerprint.tcp.increment_ip_id {
            rand::random::<u16>().max(1)
        } else {
            1
        };

        let write_half = StatelessTcpWriteHalf {
            source_ip: interface_ipv4,
            source_port: config.source_port,

            gateway_mac,
            interface_mac,
            mtu,

            #[cfg(not(feature = "benchmark"))]
            socket,

            template_syn_packet: TemplatePacket::new(TemplatePacketRepr {
                flags: TcpFlags::SYN,
                window: fingerprint.window,
                urgent_ptr: 0,
                options: fingerprint.syn_options.clone(),
                ttl: fingerprint.ttl,
                gateway_mac,
                interface_mac,
                source_addr: interface_ipv4,
            }),

            fingerprint,
            next_ip_id: Arc::new(AtomicU16::new(next_ip_id)),
            simulate_tx_loss: config.debug.simulate_tx_loss,
        };

        StatelessTcp {
            interface_name,
            read: StatelessTcpReadHalf {
                source_port: config.source_port,
                interface_mac,
                #[cfg(not(feature = "benchmark"))]
                rx,
            },
            write: write_half,
        }
    }
}

impl StatelessTcpWriteHalf {
    pub fn mtu(&self) -> u16 {
        self.mtu as u16
    }
    pub fn has_ethernet_header(&self) -> bool {
        self.gateway_mac.is_some() && self.interface_mac.is_some()
    }

    fn next_ip_id(&mut self) -> u16 {
        if !self.fingerprint.tcp.increment_ip_id {
            return 1;
        }
        loop {
            let id = self.next_ip_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }

    pub fn send_syn(&mut self, addr: SocketAddrV4, sequence: u32) {
        let identification = self.next_ip_id();
        let packet = self.template_syn_packet.build(tcp_template::PacketRepr {
            dest_addr: *addr.ip(),
            dest_port: addr.port(),
            sequence,
            acknowledgement: 0,
            identification,
            payload: &[],
            source_port: self.source_port.pick(sequence),
        });

        #[cfg(not(feature = "benchmark"))]
        self.socket.send_blocking(packet);
    }

    pub fn send_ack(
        &mut self,
        addr: SocketAddrV4,
        source_port: u16,
        sequence: u32,
        acknowledgement: u32,
    ) {
        self.send_tcp(PacketRepr {
            dest_addr: *addr.ip(),
            dest_port: addr.port(),
            sequence,
            acknowledgement,
            flags: TcpFlags::ACK,
            window: 32768,
            urgent_ptr: 0,
            options: &[TcpOption::nop(), TcpOption::nop(), TcpOption::sack_perm()],
            payload: &[],
            source_port,
        });
    }

    pub fn send_rst(
        &mut self,
        addr: SocketAddrV4,
        source_port: u16,
        sequence: u32,
        acknowledgement: u32,
    ) {
        self.send_tcp(PacketRepr {
            dest_addr: *addr.ip(),
            dest_port: addr.port(),
            source_port,
            sequence,
            acknowledgement,
            flags: TcpFlags::RST | TcpFlags::ACK,
            window: 32768,
            urgent_ptr: 0,
            options: &[TcpOption::nop(), TcpOption::nop(), TcpOption::sack_perm()],
            payload: &[],
        });
    }

    pub fn send_fin(
        &mut self,
        addr: SocketAddrV4,
        source_port: u16,
        sequence: u32,
        acknowledgement: u32,
    ) {
        self.send_tcp(PacketRepr {
            dest_addr: *addr.ip(),
            dest_port: addr.port(),
            source_port,
            sequence,
            acknowledgement,
            flags: TcpFlags::FIN | TcpFlags::ACK,
            window: 32768,
            urgent_ptr: 0,
            options: &[TcpOption::nop(), TcpOption::nop(), TcpOption::sack_perm()],
            payload: &[],
        });
    }

    pub fn send_data(
        &mut self,
        addr: SocketAddrV4,
        source_port: u16,
        sequence: u32,
        acknowledgement: u32,
        payload: &[u8],
    ) {
        self.send_tcp(PacketRepr {
            dest_addr: *addr.ip(),
            dest_port: addr.port(),
            source_port,
            sequence,
            acknowledgement,
            flags: TcpFlags::PSH | TcpFlags::ACK,
            window: 32768,
            urgent_ptr: 0,
            options: &[TcpOption::nop(), TcpOption::nop(), TcpOption::sack_perm()],
            payload,
        });
    }

    pub fn send_tcp(&mut self, repr: PacketRepr) {
        let source_addr = SocketAddrV4::new(self.source_ip, repr.source_port);

        if self.simulate_tx_loss > 0.0 && rand::random::<f32>() < self.simulate_tx_loss {
            warn!(
                "simulated tx loss, not sending packet to {}:{}",
                repr.dest_addr, repr.dest_port
            );
            return;
        }
        trace!(
            "sending packet to {}:{} with flags: {:?}",
            repr.dest_addr, repr.dest_port, repr.flags
        );

        let packet = build_tcp_packet(
            repr,
            self.gateway_mac,
            self.interface_mac,
            source_addr,
            self.fingerprint.ttl,
            self.next_ip_id(),
        );
        #[cfg(not(feature = "benchmark"))]
        self.socket.send_blocking(&packet);
    }
}

fn build_tcp_packet(
    repr: PacketRepr,
    gateway_mac: Option<MacAddr>,
    interface_mac: Option<MacAddr>,
    source_addr: SocketAddrV4,
    ttl: u8,
    identification: u16,
) -> Vec<u8> {
    let mut template = TemplatePacket::new(TemplatePacketRepr {
        flags: repr.flags,
        window: repr.window,
        urgent_ptr: repr.urgent_ptr,
        options: repr.options.to_vec(),
        ttl,
        gateway_mac,
        interface_mac,
        source_addr: *source_addr.ip(),
    });
    template
        .build(tcp_template::PacketRepr {
            dest_addr: repr.dest_addr,
            dest_port: repr.dest_port,
            source_port: repr.source_port,
            sequence: repr.sequence,
            acknowledgement: repr.acknowledgement,
            identification,
            payload: repr.payload,
        })
        .to_vec()
}

impl StatelessTcpReadHalf {
    pub fn recv(&mut self) -> Option<(Ipv4, Tcp)> {
        #[cfg(not(feature = "benchmark"))]
        loop {
            match self.rx.next() {
                Ok(packet) => {
                    let payload_for_ipv4 = if self.interface_mac.is_some() {
                        let ethernet = EthernetPacket::new(packet).unwrap();
                        ethernet.payload().to_vec()
                    } else {
                        // no interface mac = no ethernet header
                        packet.to_vec()
                    };

                    if let Some(ipv4) = Ipv4Packet::new(&payload_for_ipv4)
                        && let Some(tcp) = process_ipv4(&ipv4)
                        && self.source_port.contains(tcp.destination)
                    {
                        return Some((ipv4.from_packet(), tcp));
                    }
                }
                Err(_) => return None,
            }
        }
        #[cfg(feature = "benchmark")]
        None
    }
}

#[derive(Debug)]
pub struct PacketRepr<'a> {
    pub dest_addr: Ipv4Addr,
    pub dest_port: u16,

    pub source_port: u16,

    pub sequence: u32,
    pub acknowledgement: u32,
    pub flags: u8,
    pub window: u16,
    pub urgent_ptr: u16,
    pub options: &'a [TcpOption],
    pub payload: &'a [u8],
}

fn process_ipv4(ipv4: &Ipv4Packet) -> Option<Tcp> {
    match ipv4.get_next_level_protocol() {
        IpNextHeaderProtocols::Tcp => {
            if let Some(tcp) = TcpPacket::new(ipv4.payload()) {
                std::io::stdout().flush().unwrap();
                Some(tcp.from_packet())
            } else {
                None
            }
        }
        IpNextHeaderProtocols::Ipv4 => {
            if let Some(ipv4) = Ipv4Packet::new(ipv4.payload()) {
                process_ipv4(&ipv4)
            } else {
                None
            }
        }
        IpNextHeaderProtocols::IpComp => {
            warn!("Received an IpComp packet, but it's not supported.");
            None
        }
        _ => None,
    }
}
