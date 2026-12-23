# matscan

silly minecraft server scanner

matscan is heavily inspired by [masscan](https://github.com/robertdavidgraham/masscan), and like masscan contains its own tcp stack for maximum speed.

## Features

- Adaptive scanning (scans more than just the default port)
- Works well even on relatively low scan rates and with lots of packet drops (running in production at ~50kpps)
- Can be run in a distributed fashion
- Customizable rescanning (rescan servers with players online more often, etc)
- Customizable target host, target port, protocol version
- Send to a Discord webhook when a player joins/leaves a server
- Detection of duplicate servers that have the same server on every port
- Protocol implementation fingerprinting (can identify vanilla, paper, fabric, forge, bungeecord, velocity, node-minecraft-protocol)
- Historical player tracking
- Offline-mode detection
- Written in Rust 🚀🚀🚀

## Note

I highly encourage you to make your own server scanner instead of relying on someone else's code, I promise you'll have a lot more fun that way.
The code for matscan is provided as-is; I do not provide support for running matscan and breaking changes may be pushed to this repo without warning.

## Usage

It is assumed that you know the basics of server scanning. Otherwise, I recommend reading the [masscan readme](https://github.com/robertdavidgraham/masscan/blob/master/README.md) and [documentation](https://github.com/robertdavidgraham/masscan/blob/master/doc/masscan.8.markdown). Also be aware that matscan only supports Linux, but you probably shouldn't be running it at home anyways.

Rename `example-config.toml` to `config.toml` and fill in the fields.

Installing Postgres with the [pg-uint128](https://github.com/pg-uint/pg-uint128) extension is required.

Then, can make the database with the following queries:
```sql
CREATE DATABASE matscan;
CREATE USER matscan WITH PASSWORD 'replace me!!!';
GRANT ALL PRIVILEGES ON DATABASE matscan TO matscan;
GRANT CREATE ON SCHEMA public TO matscan;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO matscan;

-- the user will need superuser permissions on the first run to enable postgres extensions
ALTER ROLE matscan superuser;
-- after the first run, you should do ALTER ROLE matscan nosuperuser;

-- PostgreSQL URI is postgres://matscan:replace-me@localhost/matscan
```

To run matscan, use the following:
```sh
# Run in release mode (root is required for raw sockets, iptables rules, and DB setup)
cargo b -r && sudo target/release/matscan
```

matscan sends packets from the Windows ephemeral port range (`49152-65535`) by default and can spoof its TCP/IP stack fingerprint to look like Windows 10/11 to passive fingerprinting tools such as p0f:
```toml
p0f = "windows" # or "off"
source_port = { min = 49152, max = 65535 }
```

The matching iptables `DROP` rule for the source port range is installed automatically on startup and removed when matscan stops (including Ctrl+C/SIGTERM). This prevents the kernel from replying with RST to incoming SYN-ACK packets.

### Packet-level throttling and priority

matscan sends packets one at a time with pacing between every individual packet, never in bursts:

- `packet_limit_pps` (default `2000`) is a hard packet-rate cap on top of `rate`: the effective rate is `min(rate, packet_limit_pps)`. Set it to `0` to disable the cap (packets are still paced individually at `rate`).
- `network_limit_mbps` (default `1000` = 1 Gbps) monitors the default interface throughput: below 75% utilization the capped rate applies, from 75%–95% it is reduced linearly, and at 95% and above scanning pauses (`0 pps`). Set to `0` to disable bandwidth throttling.
- `packet_priority` (default `true`) gives other programs' packets priority. matscan's SYNs are sent through an `AF_PACKET` raw socket and bypass the kernel IP stack, so `/proc/net/snmp` and `/proc/net/snmp6` count packets sent by other programs (sing-box, ssh, etc.) but not matscan's own packets. matscan checks these counters every 5 ms; as soon as another program sends even a single IP packet, scanning is throttled down to `packet_priority_rate_pps` (default `100`, still one packet at a time) for `packet_priority_cooldown_ms` (default `500` ms). The small retry rate allows scanning to keep making slow progress on a busy server without competing with other services; set `packet_priority_rate_pps = 0` to pause completely while other traffic is active. Set `packet_priority = false` (or `packet_priority_cooldown_ms = 0`) to disable packet priority.

The scanner send thread also runs with lower CPU priority (`nice 10`) and backs off instead of busy-spinning when the kernel send queue is full.

You can also use the binary without the rest of the code as long as you put the `config.toml` and `exclude.conf` in the same directory as it.

## Web interface

matscan has a built-in read-only web interface for browsing scan results:

```sh
target/release/matscan web config.toml 127.0.0.1:8080
```

It can also be started together with the scanner by enabling it in `config.toml`:

```toml
[web]
enabled = true
bind_addr = "127.0.0.1:8080"
```

Features:

- Server list with pagination and filters by online player count (min/max and quick presets `1+`, `5+`, `20+`, `100+`, …)
- Text search by description or version
- Player search: find servers where a player has been seen, and filter servers by player name
- Server details with favicon, protocol/version info, metadata and a searchable player list
- Dedicated players tab: search a username and see every server it was seen on

The interface binds to `127.0.0.1` by default and has no authentication, so don't expose it to the internet without a reverse proxy.

## Forks / fixes

This fork includes zero-target scan fixes from [Un1q32/matscan](https://github.com/Un1q32/matscan) (fixes the `perfect_rand` panic when a strategy returns no targets), a fixed `example-config.toml` (rescan filter now uses `filter_sql` instead of the removed MongoDB `[rescan2.filter]` table), a fixed default gateway MAC lookup (works on hosts with extra gateway routes such as cloud metadata routes, where `default-net` resolved the wrong next hop and raw packets were sent without an Ethernet header), and the built-in web interface.

Other forks (`ServerOverflow/matscan`, `colorcard/matscan`, etc.) were inspected. Most of ServerOverflow's changes target the old MongoDB-based code and are already implemented or obsolete in the current Postgres rewrite; colorcard only changes CI runners/exclude lists.

## p0f spoofing and source ports

- `p0f = "windows"` (default) makes outgoing SYN packets match Windows 10/11: IPv4 TTL 128, DF with non-zero incrementing IP IDs, TCP window 64240, window scale 8, options `mss,nop,ws,nop,nop,sok`, MSS 1460. Use `p0f = "off"` to disable.
- `source_port` defaults to `{ min = 49152, max = 65535 }` (Windows dynamic port range).
- The matching iptables rules are added on startup and removed on normal exit, SIGINT, and SIGTERM. Incoming TCP packets to the port range are dropped (to prevent kernel RSTs), except packets belonging to `ESTABLISHED`/`RELATED` connections of other programs. This is important because Linux's ephemeral port range (`32768-60999`) overlaps the Windows range used by matscan: without the conntrack `ACCEPT` rule, replies (SYN-ACK/data) for connections opened by sing-box from ports such as `50552` would be silently dropped and its new connections would time out. There is no need to add a persistent rule manually.
