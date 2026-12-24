use std::{
    collections::{HashMap, VecDeque},
    env, fs,
    path::{Path, PathBuf},
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use dotenv::dotenv;
use matscan::{
    config::Config,
    control::{ControlCommand, ControlServer, control_socket_path, spawn_server},
    database::{Database, migrate_mongo_to_postgres},
    exclude,
    firewall::IptablesGuard,
    net::tcp::StatelessTcpWriteHalf,
    processing::{SharedData, process_pings},
    scanner::{
        ScanSession, Scanner, ScannerReceiver,
        protocols::{self},
        targets::{Ipv4Range, Ipv4Ranges, ScanRange, ScanRanges},
    },
    scanner_status::ScannerStatus,
    strategies::{ScanStrategy, SweepChunk, SweepState, rescan, target_budget},
    system::{self, DEFAULT_CONFIG_PATH},
    terminal_colors::*,
    tracing::init_tracing,
    web::{self, WebServer},
};
use parking_lot::{Mutex, RwLock};
use rand::seq::SliceRandom;
use tracing::info;

#[tokio::main]
async fn main() -> eyre::Result<()> {
    let args = env::args().collect::<Box<[String]>>();

    // `matscanctl ...` (or the `matscan ctl ...` alias) talks to the running
    // service instead of starting a scanner.
    let invoked_as_ctl = Path::new(&args[0])
        .file_name()
        .and_then(|name| name.to_str())
        == Some("matscanctl");
    if invoked_as_ctl {
        return matscan::control::run_cli(&args[1..]).await;
    }
    if args.get(1).map(String::as_str) == Some("ctl") {
        return matscan::control::run_cli(&args[2..]).await;
    }

    println!("Starting...");

    dotenv().ok();
    println!("dotenv");

    if args.get(1).map(String::as_str) == Some("mongodb-migrate") {
        let mongodb_uri = args
            .get(2)
            .expect("mongodb uri must be the second argument");
        let postgres_uri = args
            .get(3)
            .expect("postgres uri must be the third argument");

        migrate_mongo_to_postgres::do_migration(mongodb_uri, postgres_uri).await;
        println!("Done.");
        return Ok(());
    }

    // `matscan web [config.toml] [bind_addr]` runs only the result browser.
    let web_only = args.get(1).map(String::as_str) == Some("web");

    // first command line argument is the location of the config file
    let config_file = if web_only {
        args.get(2)
            .cloned()
            .unwrap_or_else(|| DEFAULT_CONFIG_PATH.to_string())
    } else {
        args.get(1)
            .cloned()
            .unwrap_or_else(|| DEFAULT_CONFIG_PATH.to_string())
    };
    let config_path = PathBuf::from(config_file);
    let exclude_path = system::ensure_system_files(&config_path)?;
    let config_file_path = config_path.canonicalize()?;
    let config_path = config_file_path.clone();
    println!(
        "parsing config at {}",
        config_file_path.as_os_str().to_string_lossy()
    );
    let config: Config = toml::from_str(&fs::read_to_string(&config_file_path)?)?;

    init_tracing(&config);
    info!("Logging initialized");

    let scanner_status = ScannerStatus::new();

    if web_only {
        let database = Database::connect(&config.postgres_uri).await?;
        let bind_addr = args
            .get(3)
            .cloned()
            .unwrap_or_else(|| config.web.bind_addr.clone());
        web::serve(database, &bind_addr, scanner_status).await?;
        return Ok(());
    }

    println!("parsing exclude file");
    let mut exclude_ranges = exclude::parse_file(&exclude_path)?;
    println!(
        "excluding {} ips ({} ranges)",
        exclude_ranges.count(),
        exclude_ranges.ranges().len()
    );

    let minecraft_protocol = protocols::Minecraft::new(
        &config.target.addr,
        config.target.port,
        config.target.protocol_version,
    );

    let database = Database::connect(&config.postgres_uri).await?;

    eprintln!("p0f spoofing profile: {:?}", config.p0f);
    if config.packet_limit_pps > 0 {
        eprintln!(
            "packet limit: {} pps (configured rate: {} pps)",
            config.packet_limit_pps, config.rate
        );
    }

    if config.fingerprinting.enabled {
        eprintln!(
            "warning: active fingerprinting was removed from matscan (passive fingerprinting still runs during normal scans); ignoring [fingerprinting].enabled"
        );
    }
    if config.debug.only_scan_addr.is_some() {
        info!(
            "debug.only_scan_addr is set, scanning only the configured address and ignoring exclude ranges"
        );
        exclude_ranges = Ipv4Ranges::default();
    }

    // make sure the strategies in config.scanner.strategies are valid
    if let Some(strategies) = config.scanner.strategies.as_ref() {
        for strat in strategies {
            ScanStrategy::from_str(strat).unwrap_or_else(|_| {
                panic!("invalid strategy {strat:?} in config.scanner.strategies")
            });
        }
    }

    let scanner = Scanner::new(&config);
    let scanner_seed = scanner.seed;
    let scanner_writer = scanner.client.write.clone();
    let has_ended = Arc::new(AtomicBool::new(false));

    let protocol: Arc<RwLock<Box<dyn protocols::Protocol>>> =
        Arc::new(RwLock::new(Box::new(minecraft_protocol.clone())));

    let shared_process_data: Arc<Mutex<SharedData>> = Arc::new(Mutex::new(SharedData {
        database: database.clone(),
        queue: VecDeque::new(),
        // we use the cache to check if someone just joined a server, so this
        // will always stay empty if snipe mode is off
        cached_players_for_sniping: HashMap::new(),

        total_new: 0,
        total_new_on_default_port: 0,
        revived: 0,
        results: 0,

        is_processing: false,
    }));

    let mut receiver = ScannerReceiver {
        protocol: protocol.clone(),
        shared_process_data: shared_process_data.clone(),
        scanner,
        has_ended: has_ended.clone(),
        simulate_rx_loss: config.debug.simulate_rx_loss,
    };
    let ping_timeout = Duration::from_secs(config.ping_timeout_secs.unwrap_or(60));
    let recv_loop_thread = thread::spawn(move || receiver.recv_loop(ping_timeout));

    // This task stays alive for the lifetime of the process so toggling the
    // scanner does not drop or duplicate in-flight ping processing.
    let mut processing_task = ProcessingTask::new(shared_process_data.clone(), config.clone());
    processing_task.set_protocol::<protocols::Minecraft>();

    let (control_tx, mut control_rx) = tokio::sync::mpsc::unbounded_channel::<ControlCommand>();
    let control_server: ControlServer =
        spawn_server(control_socket_path(), control_tx)?;

    #[cfg(unix)]
    let mut shutdown = {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigint =
            signal(SignalKind::interrupt()).expect("failed to install SIGINT handler");
        let mut sigterm =
            signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");
        Box::pin(async move {
            tokio::select! {
                _ = sigint.recv() => 130,
                _ = sigterm.recv() => 143,
            }
        })
    };
    #[cfg(not(unix))]
    let mut shutdown = Box::pin(async {
        let _ = tokio::signal::ctrl_c().await;
        130
    });

    let mut runtime = Runtime {
        config,
        config_path,
        database,
        exclude_ranges,
        scanner_writer,
        scanner_seed,
        shared_process_data,
        has_ended: has_ended.clone(),
        protocol,
        minecraft_protocol,
        web: None,
        scanner: None,
        scanner_status,
    };

    if runtime.config.web.enabled {
        match web::start(
            runtime.database.clone(),
            &runtime.config.web.bind_addr,
            runtime.scanner_status.clone(),
        )
        .await
        {
            Ok(server) => runtime.web = Some(server),
            Err(err) => eprintln!("web interface failed: {err:#}"),
        }
    }
    if runtime.config.scanner.enabled {
        let service = runtime.create_scanner();
        runtime.scanner = Some(service);
    }

    let mut ticker = tokio::time::interval(Duration::from_millis(100));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut shutdown_code: Option<i32> = None;

    loop {
        tokio::select! {
            code = &mut shutdown => {
                shutdown_code = Some(code);
                break;
            }
            command = control_rx.recv() => {
                let Some(command) = command else {
                    break;
                };
                runtime.handle_command(command).await;
            }
            _ = ticker.tick() => {
                let scanner_finished = runtime
                    .scanner
                    .as_ref()
                    .is_some_and(|service| service.task.is_finished());
                if scanner_finished {
                    if runtime.config.debug.exit_on_done {
                        println!("exit_on_done is true, exiting");
                        break;
                    }
                    eprintln!("scanner task stopped unexpectedly, removing iptables rules");
                    runtime.stop_scanner().await;
                }
            }
        }
    }

    // Stopping the scanner also removes its iptables rules, regardless of
    // whether the service itself is stopping or just the scanner was disabled.
    runtime.stop_scanner().await;
    if let Some(service) = runtime.web.take() {
        service.stop().await;
    }

    has_ended.store(true, Ordering::Relaxed);
    println!("finished writing, telling recv loop to stop...");
    drop(runtime);
    drop(processing_task);
    drop(control_server);
    recv_loop_thread.join().unwrap();
    println!("done");

    if let Some(code) = shutdown_code {
        std::process::exit(code);
    }

    Ok(())
}

struct ScannerService {
    stop: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
    firewall: IptablesGuard,
}

struct Runtime {
    config: Config,
    config_path: PathBuf,
    database: Database,
    exclude_ranges: Ipv4Ranges,
    scanner_writer: StatelessTcpWriteHalf,
    scanner_seed: u64,
    shared_process_data: Arc<Mutex<SharedData>>,
    has_ended: Arc<AtomicBool>,
    protocol: Arc<RwLock<Box<dyn protocols::Protocol>>>,
    minecraft_protocol: protocols::Minecraft,
    web: Option<WebServer>,
    scanner: Option<ScannerService>,
    scanner_status: Arc<ScannerStatus>,
}

impl Runtime {
    fn create_scanner(&self) -> ScannerService {
        // The firewall is installed when the scanner starts, not when the
        // service process starts.
        let firewall = IptablesGuard::install(&self.config.source_port);
        let stop = Arc::new(AtomicBool::new(false));
        let ctx = ScanContext {
            exclude_ranges: self.exclude_ranges.clone(),
            database: self.database.clone(),
            scanner_writer: self.scanner_writer.clone(),
            config: self.config.clone(),
            scanner_seed: self.scanner_seed,
            shared_process_data: self.shared_process_data.clone(),
            scanner_status: self.scanner_status.clone(),
        };

        let task_stop = stop.clone();
        let has_ended = self.has_ended.clone();
        let protocol = self.protocol.clone();
        let minecraft_protocol = self.minecraft_protocol.clone();
        let task_status = self.scanner_status.clone();
        self.scanner_status.set_active(true);
        let task = tokio::spawn(async move {
            if let Err(err) = run_scanner_loop(
                ctx,
                task_stop,
                has_ended,
                protocol,
                minecraft_protocol,
            )
            .await
            {
                eprintln!("scanner error: {err:?}");
            }
            task_status.set_active(false);
        });

        ScannerService {
            stop,
            task,
            firewall,
        }
    }

    async fn stop_scanner(&mut self) {
        let Some(service) = self.scanner.take() else {
            return;
        };
        let ScannerService {
            stop,
            mut task,
            mut firewall,
        } = service;
        stop.store(true, Ordering::Relaxed);

        if tokio::time::timeout(Duration::from_secs(5), &mut task)
            .await
            .is_err()
        {
            eprintln!("warning: scanner task did not stop in time, aborting");
            task.abort();
            let _ = task.await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        firewall.cleanup();
        self.scanner_status.set_active(false);
    }

    async fn set_web(&mut self, enabled: bool) -> Result<String, String> {
        if enabled {
            let started = if self.web.is_none() {
                let server = web::start(
                    self.database.clone(),
                    &self.config.web.bind_addr,
                    self.scanner_status.clone(),
                )
                .await
                .map_err(|err| format!("failed to start web interface: {err:#}"))?;
                self.web = Some(server);
                true
            } else {
                false
            };

            if let Err(err) = system::set_config_enabled(&self.config_path, "web", true) {
                if started {
                    if let Some(server) = self.web.take() {
                        server.stop().await;
                    }
                }
                return Err(format!("failed to save config: {err:#}"));
            }
            self.config.web.enabled = true;
            Ok(if started {
                format!("web enabled (listening on {})", self.config.web.bind_addr)
            } else {
                "web is already enabled".to_string()
            })
        } else {
            if let Some(server) = self.web.take() {
                server.stop().await;
            }
            system::set_config_enabled(&self.config_path, "web", false)
                .map_err(|err| format!("failed to save config: {err:#}"))?;
            self.config.web.enabled = false;
            Ok("web disabled".to_string())
        }
    }

    async fn set_scanner(&mut self, enabled: bool) -> Result<String, String> {
        if enabled {
            let started = if self
                .scanner
                .as_ref()
                .is_some_and(|service| !service.task.is_finished())
            {
                false
            } else {
                // Remove any finished scanner task (and its stale firewall
                // rules) before starting a fresh one.
                self.stop_scanner().await;
                let service = self.create_scanner();
                self.scanner = Some(service);
                true
            };

            if let Err(err) = system::set_config_enabled(&self.config_path, "scanner", true) {
                if started {
                    self.stop_scanner().await;
                }
                return Err(format!("failed to save config: {err:#}"));
            }
            self.config.scanner.enabled = true;
            Ok(if started {
                "scanner enabled (iptables rules installed)".to_string()
            } else {
                "scanner is already enabled".to_string()
            })
        } else {
            self.stop_scanner().await;
            system::set_config_enabled(&self.config_path, "scanner", false)
                .map_err(|err| format!("failed to save config: {err:#}"))?;
            self.config.scanner.enabled = false;
            Ok("scanner disabled (iptables rules removed)".to_string())
        }
    }

    fn status(&self) -> String {
        let scanner_state = match &self.scanner {
            Some(service) if service.task.is_finished() => "finished",
            Some(_) => "running",
            None => "stopped",
        };
        let web_state = if self.web.is_some() {
            "running"
        } else {
            "stopped"
        };
        format!(
            "config: {}\nscanner: {scanner_state} (enabled in config: {})\nweb: {web_state} (enabled in config: {}, bind: {})",
            self.config_path.display(),
            self.config.scanner.enabled,
            self.config.web.enabled,
            self.config.web.bind_addr,
        )
    }

    async fn handle_command(&mut self, command: ControlCommand) {
        match command {
            ControlCommand::SetWeb { enabled, reply } => {
                let result = self.set_web(enabled).await;
                let _ = reply.send(result);
            }
            ControlCommand::SetScanner { enabled, reply } => {
                let result = self.set_scanner(enabled).await;
                let _ = reply.send(result);
            }
            ControlCommand::Status { reply } => {
                let _ = reply.send(self.status());
            }
        }
    }
}

async fn run_scanner_loop(
    ctx: ScanContext,
    stop: Arc<AtomicBool>,
    has_ended: Arc<AtomicBool>,
    protocol: Arc<RwLock<Box<dyn protocols::Protocol>>>,
    minecraft_protocol: protocols::Minecraft,
) -> eyre::Result<()> {
    let mut sweep_state = SweepState::load();
    let only_scan_addr = ctx.config.debug.only_scan_addr;
    let rescan_first = ctx.config.scanner.rescan_first;

    while !stop.load(Ordering::Relaxed) && !has_ended.load(Ordering::Relaxed) {
        let start_time = Instant::now();

        let mut rescan_ranges: Vec<ScanRange> = Vec::new();
        let mut main_ranges: Vec<ScanRange> = Vec::new();
        let mut sweep_chunk: Option<SweepChunk> = None;

        println!("chosen strategy: {:?}", ScanStrategy::AllIpv4);
        *protocol.write() = Box::new(minecraft_protocol.clone());

        if let Some(addr) = only_scan_addr {
            main_ranges.push(ScanRange::single(*addr.ip(), addr.port()));
        } else {
            let budget = target_budget(&ctx.config);
            let mut rescan_count: u64 = 0;

            if rescan_first {
                let rescan_start = Instant::now();
                let mut all_rescan_ranges = Vec::new();
                for rescan_config in [
                    &ctx.config.rescan,
                    &ctx.config.rescan2,
                    &ctx.config.rescan3,
                    &ctx.config.rescan4,
                    &ctx.config.rescan5,
                ] {
                    if rescan_config.enabled {
                        all_rescan_ranges.extend(
                            rescan::get_ranges(&ctx.database, rescan_config).await?,
                        );
                    }
                }

                // Saved servers are rescanned first in every cycle. Reserve at
                // least half of the cycle budget for the guaranteed IPv4 sweep
                // so a huge server table can never starve full IPv4 coverage.
                let rescan_budget = budget / 2;
                let selected_rescan =
                    take_ranges_within_budget(all_rescan_ranges, rescan_budget);
                rescan_count = selected_rescan
                    .iter()
                    .map(|range| range.count() as u64)
                    .sum();
                println!(
                    "rescan phase: {rescan_count} targets from saved servers (query took {:?})",
                    rescan_start.elapsed()
                );
                rescan_ranges = selected_rescan;
            } else {
                println!("rescan phase: skipped (scanner.rescan_first = false)");
            }

            let main_budget = budget.saturating_sub(rescan_count);
            if let Some(chunk) = sweep_state.next_chunk(main_budget) {
                let percent = (u64::from(chunk.end) + 1) as f64
                    / (1u64 << 32) as f64
                    * 100.0;
                println!(
                    "ipv4 sweep: cycle {} {} - {} ({} IPs, {:.2}% of cycle)",
                    chunk.cycle,
                    std::net::Ipv4Addr::from(chunk.start),
                    std::net::Ipv4Addr::from(chunk.end),
                    chunk.len(),
                    percent,
                );
                main_ranges.push(chunk.to_scan_range(25565));
                sweep_chunk = Some(chunk);
            } else if budget == 0 {
                println!(
                    "ipv4 sweep: scan budget is 0 (rate or scan_duration_secs is 0), not making progress"
                );
            }
        }

        if stop.load(Ordering::Relaxed) || has_ended.load(Ordering::Relaxed) {
            break;
        }

        let completed = perform_scan(
            &ctx,
            vec![
                ScanRanges::new(rescan_ranges),
                ScanRanges::new(main_ranges),
            ],
            Some(ScanStrategy::AllIpv4),
            start_time,
            &stop,
        )
        .await;

        if let Some(chunk) = sweep_chunk {
            if completed {
                sweep_state.advance(chunk);
                if let Err(err) = sweep_state.save() {
                    eprintln!("failed to save IPv4 sweep state: {err:#}");
                }
            } else {
                println!(
                    "ipv4 sweep chunk was interrupted; it will be retried on the next run"
                );
            }
        }

        if ctx.config.debug.exit_on_done {
            println!("exit_on_done is true, exiting");
            break;
        }
    }

    println!("scanner stopped");
    Ok(())
}

/// Shuffle ranges and keep as many as fit within `budget` targets.
fn take_ranges_within_budget(mut ranges: Vec<ScanRange>, budget: u64) -> Vec<ScanRange> {
    if budget == 0 {
        return Vec::new();
    }

    ranges.shuffle(&mut rand::rng());
    let mut selected = Vec::new();
    let mut used: u64 = 0;
    for range in ranges {
        let count = range.count() as u64;
        if count == 0 {
            continue;
        }
        if used.saturating_add(count) <= budget {
            used += count;
            selected.push(range);
        }
    }
    selected
}

struct ScanContext {
    exclude_ranges: Ipv4Ranges,
    database: Database,
    scanner_writer: StatelessTcpWriteHalf,
    config: Config,
    scanner_seed: u64,
    shared_process_data: Arc<Mutex<SharedData>>,
    scanner_status: Arc<ScannerStatus>,
}

async fn sleep_or_stop(duration: Duration, stop: &Arc<AtomicBool>) -> bool {
    let deadline = Instant::now() + duration;
    loop {
        if stop.load(Ordering::Relaxed) {
            return false;
        }
        let now = Instant::now();
        if now >= deadline {
            return true;
        }
        tokio::time::sleep((deadline - now).min(Duration::from_millis(100))).await;
    }
}

async fn perform_scan(
    ctx: &ScanContext,
    phases: Vec<ScanRanges>,
    strategy: Option<ScanStrategy>,
    start_time: Instant,
    stop: &Arc<AtomicBool>,
) -> bool {
    let bad_ips = Ipv4Ranges::new(
        ctx.database
            .shared
            .lock()
            .aliased_ips_to_allowed_port
            .clone()
            .into_keys()
            .map(Ipv4Range::single)
            .collect::<Vec<_>>(),
    );

    let mut count_before_exclude = 0usize;
    let mut prepared_phases = Vec::new();
    for mut ranges in phases {
        count_before_exclude += ranges.count();
        ranges.apply_exclude(&ctx.exclude_ranges);

        let mut default_port_ranges = Vec::new();
        for excluded_range in ranges.apply_exclude(&bad_ips) {
            // we still scan port 25565 on bad ips (ips that have the same
            // server on every port)
            default_port_ranges.push(ScanRange::single_port(
                excluded_range.start,
                excluded_range.end,
                25565,
            ));
        }
        ranges.extend(default_port_ranges);

        if ranges.count() > 0 {
            prepared_phases.push(ranges);
        }
    }

    let target_count: usize = prepared_phases.iter().map(|ranges| ranges.count()).sum();
    let range_count: usize = prepared_phases
        .iter()
        .map(|ranges| ranges.ranges().len())
        .sum();
    println!("scanning {target_count} targets ({range_count} ranges)");
    println!(
        "excluded {} targets from this scan",
        count_before_exclude.saturating_sub(target_count)
    );

    // A cycle can yield zero targets (e.g. a fully excluded sweep chunk and no
    // eligible saved servers). ScanSession can't shuffle an empty set
    // (PerfectRng::new asserts range != 0), so skip the send entirely.
    if target_count == 0 {
        println!("no targets to scan, skipping");
        {
            let mut shared_process_data = ctx.shared_process_data.lock();
            process_results(&mut shared_process_data, start_time, strategy, 0);
        }
        // Keep loop cadence when sleeps are configured so all-empty cycles
        // don't hot-loop the DB. Never hold shared_process_data across the
        // await: process_pings takes the same blocking lock on the single tokio
        // worker and would deadlock the sleep timer.
        let sleep_secs = ctx.config.sleep_secs.unwrap_or(0);
        if sleep_secs > 0 {
            println!("sleeping for {sleep_secs} seconds");
            sleep_or_stop(Duration::from_secs(sleep_secs), stop).await;
        }
        return true;
    }

    // this just spews out syn packets so it doesn't need to know what protocol
    // we're using
    let session = ScanSession::new(prepared_phases);
    let mut scanner_writer = ctx.scanner_writer.clone();

    let configuration_rate = ctx.config.rate;
    let max_packets_per_second = if ctx.config.packet_limit_pps > 0 {
        configuration_rate.min(ctx.config.packet_limit_pps)
    } else {
        configuration_rate
    };
    let scanner_seed = ctx.scanner_seed;
    let scanner_stop = stop.clone();
    let scanner_status = ctx.scanner_status.clone();
    let scanner_thread = thread::spawn(move || {
        session.run(
            max_packets_per_second,
            &mut scanner_writer,
            scanner_seed,
            scanner_stop,
            scanner_status,
        )
    });

    // wait until the scanner thread is done
    while !scanner_thread.is_finished() {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    println!("waiting for processing to finish...");

    let processing_start = Instant::now();
    // wait until shared_process_data.processing_count is 0
    while ctx.shared_process_data.lock().is_processing {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let processing_time = processing_start.elapsed();
    let original_sleep_secs = ctx.config.sleep_secs.unwrap_or(0);
    // subtract the processing time from the sleep time, but skip the sleep
    // promptly if the scanner was stopped
    if !stop.load(Ordering::Relaxed) && original_sleep_secs > processing_time.as_secs() {
        let sleep_secs = original_sleep_secs - processing_time.as_secs();
        if sleep_secs > 0 {
            println!("sleeping for {sleep_secs} seconds");
            sleep_or_stop(Duration::from_secs(sleep_secs), stop).await;
        }
    }

    // the thread should've finished by now so it'll join instantly
    println!("joining scanner thread");
    let packets_sent = scanner_thread.join().unwrap();

    let mut shared_process_data = ctx.shared_process_data.lock();
    process_results(
        &mut shared_process_data,
        start_time,
        strategy,
        packets_sent,
    );
    drop(shared_process_data);

    packets_sent == target_count as u64
}

/// Print the results of the scan and reset the counters.
fn process_results(
    shared_process_data: &mut SharedData,
    start_time: Instant,
    strategy: Option<ScanStrategy>,
    packets_sent: u64,
) {
    let total_new = shared_process_data.total_new;
    let revived = shared_process_data.revived;
    let results = shared_process_data.results;
    shared_process_data.total_new = 0;
    shared_process_data.total_new_on_default_port = 0;
    shared_process_data.revived = 0;
    shared_process_data.results = 0;

    let end_time = Instant::now();
    let elapsed = end_time - start_time;

    let elapsed_secs = elapsed.as_secs();

    if let Some(strategy) = strategy {
        let added_per_minute = ((total_new + revived) as f64 / elapsed.as_secs_f64()) * 60.0;
        println!(
            "ok finished adding to db after {BOLD}{elapsed_secs}{RESET} seconds (strat: {BOLD}{strategy:?}{RESET}, {YELLOW}updated {BOLD}{results}{RESET}{YELLOW}/{packets_sent}{RESET}, {GREEN}revived {BOLD}{revived}{RESET}, {BLUE}added {total_new}{RESET}, {BOLD}{added_per_minute:.2}{RESET} new per minute)",
        );
        info!(
            "Finished adding to database after {elapsed_secs} seconds. Strat: {strategy:?}, updated {results}/{packets_sent}, revived {revived}, added {total_new}, {added_per_minute:.2} new per minute",
        );
    } else {
        let percent_replied = if packets_sent == 0 {
            0.0
        } else {
            (results as f64 / packets_sent as f64) * 100.0
        };
        println!(
            "ok finished rescanning after {BOLD}{elapsed_secs}{RESET} seconds ({YELLOW}updated {BOLD}{results}{RESET}{YELLOW}/{packets_sent}{RESET}, {GREEN}revived {BOLD}{revived}{RESET}, {BOLD}{percent_replied:.2}%{RESET} replied)",
        );
        info!(
            "Finished rescanning after {elapsed_secs} seconds. Sent {packets_sent} SYNs, updated {results}, revived {revived}, {percent_replied:.2}% replied",
        )
    }
}

pub struct ProcessingTask {
    pub shared_process_data: Arc<Mutex<SharedData>>,
    pub config: Config,
    join_handle: Option<tokio::task::JoinHandle<()>>,
}

impl ProcessingTask {
    pub fn new(shared_process_data: Arc<Mutex<SharedData>>, config: Config) -> Self {
        Self {
            shared_process_data,
            config,
            join_handle: None,
        }
    }
    pub fn set_protocol<P: matscan::processing::ProcessableProtocol>(&mut self) {
        if let Some(join_handle) = &mut self.join_handle {
            join_handle.abort();
        }
        let shared_process_data = self.shared_process_data.clone();
        let join_handle =
            tokio::task::spawn(process_pings::<P>(shared_process_data, self.config.clone()));
        self.join_handle = Some(join_handle);
    }
}

impl Drop for ProcessingTask {
    fn drop(&mut self) {
        if let Some(join_handle) = self.join_handle.take() {
            join_handle.abort();
        }
    }
}
