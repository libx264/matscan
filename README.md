# matscan

silly minecraft server scanner

matscan is heavily inspired by [masscan](https://github.com/robertdavidgraham/masscan), and like masscan contains its own tcp stack for maximum speed.

## Features

- Guaranteed scanning of the entire IPv4 range every scan cycle (targets are shuffled for every scan)
- Random rescans of servers confirmed during recent completed passes at the start of every scan cycle, before the full IPv4 sweep (can be disabled with `[rescan].enabled = false`)
- Configurable destination port range with a first-port gate: when the first port responds, the rest of the range is randomly scanned for that IP; the gate can be disabled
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
# Run in release mode (root is required for raw sockets, iptables rules, and DB setup).
# Omit config.toml to use the system path /etc/matscan/config.toml.
cargo b -r && sudo target/release/matscan config.toml
```

### Systemd service and system files

A systemd unit is installed as `/etc/systemd/system/matscan.service` (not enabled by default). It runs:

```sh
/usr/local/bin/matscan /etc/matscan/config.toml
```

- `/etc/matscan/config.toml` and `/etc/matscan/exclude.conf` are created automatically with default contents if either file is missing.
- `/var/lib/matscan` is the service working directory (where `scan_state.json` stores the completed pass counter).
- `/usr/local/bin/matscanctl` (also available as `matscan ctl`) controls a running service and saves the change to the config file while the service stays up:

```sh
matscanctl status
matscanctl scanner off   # stop scanning and remove its iptables rules
matscanctl scanner on    # start scanning and install its iptables rules
matscanctl web off       # stop the web interface
matscanctl web on        # start the web interface
```

The scanner and web interface can be toggled independently. iptables rules are tied to the scanner being active, not to the service process: a web-only service does not touch iptables, and disabling the scanner removes the rules while the service keeps running. If the service is not running, `matscanctl` updates the config file directly.

matscan sends packets from the Windows ephemeral port range (`49152-65535`) by default and can spoof its TCP/IP stack fingerprint to look like Windows 10/11 to passive fingerprinting tools such as p0f:
```toml
p0f = "windows" # or "off"
source_port = { min = 49152, max = 65535 }
```

The matching iptables `DROP` rule for the source port range is installed automatically while the scanner is active and removed when the scanner stops (including Ctrl+C/SIGTERM or `matscanctl scanner off`). This prevents the kernel from replying with RST to incoming SYN-ACK packets. Replies for `ESTABLISHED`/`RELATED` connections and loopback traffic are explicitly accepted first, so existing outbound connections (e.g. sing-box) and local servers listening on a port inside this range (e.g. OpenCode) keep working.

### Scanning strategy and rescans

`matscan` has a single normal strategy, `AllIpv4` (legacy strategy names in `[scanner].strategies` are accepted as aliases). It guarantees complete IPv4 coverage:

- Every scan cycle scans the whole IPv4 range (minus `exclude.conf`), shuffled in random order. There is no per-cycle target budget or partial sweep cursor.
- `debug.only_scan_addr` scans only the configured address and ignores `exclude.conf`.
- `sleep_secs` controls an optional pause between cycles: it is disabled by default (`0`), and a positive value enables the delay.

Destination ports are configured under `[scanner]`:

```toml
[scanner]
port_range = { min = 25565, max = 25565 } # default: 25565 only
first_port = 25565
require_first_port = true # false = scan the whole range for every IP
```

With `require_first_port = true` (default), every IP is first checked on `first_port`. If it returns a valid server response during the current pass, the rest of `port_range` is then scanned for that IP in shuffled order. Set `require_first_port = false` to scan the whole configured port range for every IP unconditionally. Rescanning works with the exact saved `IP:port` pairs.

Every scan cycle starts with a random rescan phase for saved servers (unless `[rescan].enabled = false`), followed by the full IPv4 sweep:

- Every scan cycle first deletes saved servers that were not confirmed within the last `confirmed_within_passes` completed passes, then runs a random rescan phase for the remaining servers (unless `[rescan].enabled = false`), followed by the full IPv4 sweep: `confirmed_within_passes` controls eligibility: `1` (default) keeps/rescans only servers confirmed by the immediately preceding completed pass; larger values include a wider window of recent passes; `0` disables the pass filter and automatic deletion.
- `filter_sql` is an optional raw SQL condition on the Postgres `servers` table; omit it or leave it empty to disable the database rule.
- `limit` is optional; omit it or set `0` to disable the limit. `players_online_ago_max_secs`, `last_ping_ago_max_secs`, and `sort` are also honored.
- The legacy `[rescan2]`..`[rescan5]`, `rescan_every_secs`, and `[scanner].rescan_first` options are removed (legacy strategy aliases remain accepted); `[rescan].padded` is kept for config compatibility, though the full IPv4 sweep already covers every address.

## Packet rate limit

Scanning is paced with a token bucket at the single configured `rate` (packets per second). There is no separate packet cap and no dynamic throttling (interface bandwidth or other-traffic priority). A `rate` of `0` disables rate limiting entirely (unlimited send speed).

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

- English and Russian interface with automatic browser-language detection and a manual language switch
- Live scanner indicator: shows when scanning is disabled, or the current scanner send rate in `kpps` while enabled
- Configurable auto-refresh interval (persisted in the browser), updating visible data and the scanner `kpps` indicator together
- Server list with pagination, quick online-player presets, and filters by current, average, and peak online players plus server ports
- Text search by IPv4 address, CIDR subnet, `IP:port`, description, or version, and filtering servers by player name
- Per-server details with favicon, protocol/version info, metadata, average/peak online stats, and a per-server online-player history graph
- Searchable player list in the server modal
- Dedicated players tab: lists all known players by default, searches usernames, and shows every server a player was seen on
- Local-timezone timestamps and relative "last scanned" time on server cards

The interface binds to `127.0.0.1` by default and has no authentication, so don't expose it to the internet without a reverse proxy.

## Forks / fixes

This fork includes zero-target scan fixes from [Un1q32/matscan](https://github.com/Un1q32/matscan) (fixes the `perfect_rand` panic when a strategy returns no targets), a fixed `example-config.toml` (rescan filter now uses `filter_sql` instead of the removed MongoDB `[rescan2.filter]` table), a fixed default gateway MAC lookup (works on hosts with extra gateway routes such as cloud metadata routes, where `default-net` resolved the wrong next hop and raw packets were sent without an Ethernet header), and the built-in web interface.

Other forks (`ServerOverflow/matscan`, `colorcard/matscan`, etc.) were inspected. Most of ServerOverflow's changes target the old MongoDB-based code and are already implemented or obsolete in the current Postgres rewrite; colorcard only changes CI runners/exclude lists.

## p0f spoofing and source ports

- `p0f = "windows"` (default) makes outgoing SYN packets match Windows 10/11: IPv4 TTL 128, DF with non-zero incrementing IP IDs, TCP window 64240, window scale 8, options `mss,nop,ws,nop,nop,sok`, MSS 1460. Use `p0f = "off"` to disable.
- `source_port` defaults to `{ min = 49152, max = 65535 }` (Windows dynamic port range).
- The matching iptables rules are added when the scanner starts and removed when the scanner stops (on `matscanctl scanner off`, normal exit, SIGINT, and SIGTERM). Incoming TCP packets to the port range are dropped (to prevent kernel RSTs), except packets belonging to `ESTABLISHED`/`RELATED` connections of other programs and loopback traffic. The conntrack `ACCEPT` rule is important because Linux's ephemeral port range (`32768-60999`) overlaps the Windows range used by matscan: without it, replies (SYN-ACK/data) for connections opened by sing-box from ports such as `50552` would be silently dropped and its new connections would time out. The loopback `ACCEPT` rule keeps local services reachable while the scanner runs; OpenCode's background server, for example, listens on `127.0.0.1` on a random ephemeral port that can fall inside `49152-65535`, and without this exception new connections to it are dropped. There is no need to add a persistent rule manually.
