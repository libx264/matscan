//! Built-in read-only web interface for browsing scan results.
//!
//! The server is intentionally self-contained: one HTML page is embedded into
//! the binary, and a few JSON endpoints query the same Postgres database that
//! the scanner writes to.

use std::{collections::BTreeSet, net::Ipv4Addr, sync::Arc, time::Duration};

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{Html, IntoResponse, Response},
    routing::get,
};
use chrono::{NaiveDateTime, SecondsFormat};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, QueryBuilder, Row};
use tokio::{
    sync::oneshot,
    task::JoinHandle,
};
use tracing::error;

use crate::{
    database::{Database, PgU16, PgU32},
    scanner_status::ScannerStatus,
};

const INDEX_HTML: &str = include_str!("web_ui.html");
const MAX_DESCRIPTION_CHARS: usize = 2000;
const MAX_FILTER_PORTS: usize = 4096;

#[derive(Clone)]
struct AppState {
    db: Database,
    scanner_status: Arc<ScannerStatus>,
}

fn build_router(db: Database, scanner_status: Arc<ScannerStatus>) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/api/stats", get(get_stats))
        .route("/api/scanner/status", get(get_scanner_status))
        .route("/api/servers", get(list_servers))
        .route("/api/servers/{ip}/{port}", get(get_server))
        .route("/api/servers/{ip}/{port}/history", get(get_server_history))
        .route("/api/players", get(search_players))
        .route("/api/players/{username}", get(get_player))
        .with_state(AppState { db, scanner_status })
}

/// Serve the web interface until the process exits.
pub async fn serve(
    db: Database,
    bind_addr: &str,
    scanner_status: Arc<ScannerStatus>,
) -> eyre::Result<()> {
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    println!("web interface listening on http://{local_addr}");

    axum::serve(listener, build_router(db, scanner_status)).await?;
    Ok(())
}

/// A running web interface that can be stopped at runtime.
pub struct WebServer {
    shutdown: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl WebServer {
    pub async fn stop(mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if tokio::time::timeout(Duration::from_secs(2), &mut self.task)
            .await
            .is_err()
        {
            self.task.abort();
            let _ = self.task.await;
        }
    }
}

/// Bind and start the web interface in the background.
pub async fn start(
    db: Database,
    bind_addr: &str,
    scanner_status: Arc<ScannerStatus>,
) -> eyre::Result<WebServer> {
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    println!("web interface listening on http://{local_addr}");

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        let app = build_router(db, scanner_status);
        if let Err(err) = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await
        {
            error!("web interface failed: {err}");
            eprintln!("web interface failed: {err}");
        }
    });

    Ok(WebServer {
        shutdown: Some(shutdown_tx),
        task,
    })
}

async fn index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: message.into(),
        }
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(err: sqlx::Error) -> Self {
        error!("web interface database error: {err}");
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: "database error".to_string(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(serde_json::json!({ "error": self.message })),
        )
            .into_response()
    }
}

fn fmt_ts(ts: NaiveDateTime) -> String {
    ts.and_utc().to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn fmt_opt_ts(ts: Option<NaiveDateTime>) -> Option<String> {
    ts.map(fmt_ts)
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let s = s.replace('\0', "");
    if s.chars().count() <= max_chars {
        s
    } else {
        let mut out: String = s.chars().take(max_chars).collect();
        out.push('…');
        out
    }
}

fn escape_like(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    for ch in input.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn contains_pattern(input: &str) -> String {
    format!("%{}%", escape_like(input.trim()))
}

fn clean_optional(value: Option<String>) -> Option<String> {
    value
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn paginate(page: Option<usize>, per_page: Option<usize>) -> (usize, usize, i64) {
    let page = page.unwrap_or(1).max(1);
    let per_page = per_page.unwrap_or(24).clamp(1, 100);
    let offset = (page - 1).saturating_mul(per_page) as i64;
    (page, per_page, offset)
}

fn total_pages(total: i64, per_page: usize) -> usize {
    if total <= 0 {
        0
    } else {
        ((total as u64).div_ceil(per_page as u64)) as usize
    }
}

#[derive(Serialize)]
struct StatsResponse {
    total_servers: i64,
    servers_with_players: i64,
    players_online: i64,
    last_scan: Option<String>,
    scanner_enabled: bool,
    scanner_kpps: f64,
}

async fn get_stats(State(state): State<AppState>) -> Result<Json<StatsResponse>, ApiError> {
    let row = sqlx::query(
        r#"
        SELECT
            COUNT(*)::bigint AS total_servers,
            COUNT(*) FILTER (WHERE online_players > 0)::bigint AS servers_with_players,
            COALESCE(SUM(GREATEST(COALESCE(online_players, 0), 0)), 0)::bigint AS players_online,
            MAX(last_pinged) AS last_scan
        FROM servers
        "#,
    )
    .fetch_one(&state.db.pool)
    .await?;

    Ok(Json(StatsResponse {
        total_servers: row.get(0),
        servers_with_players: row.get(1),
        players_online: row.get(2),
        last_scan: fmt_opt_ts(row.get(3)),
        scanner_enabled: state.scanner_status.is_active(),
        scanner_kpps: state.scanner_status.kpps(),
    }))
}

fn density_percent(server_ips: i64, scanned_addresses: u64) -> f64 {
    if scanned_addresses == 0 {
        return 0.0;
    }
    let fraction = server_ips.max(0) as f64 / scanned_addresses as f64;
    (fraction * 100.0).min(100.0)
}

#[derive(Serialize)]
struct ScannerStatusResponse {
    enabled: bool,
    kpps: f64,
    aps: f64,
    scanned_addresses: u64,
    pass_total_addresses: u64,
    server_ips: i64,
    density_percent: f64,
}

async fn get_scanner_status(
    State(state): State<AppState>,
) -> Result<Json<ScannerStatusResponse>, ApiError> {
    let server_ips: i64 =
        sqlx::query_scalar("SELECT COUNT(DISTINCT ip)::bigint FROM servers")
            .fetch_one(&state.db.pool)
            .await?;
    let scanned_addresses = state.scanner_status.scanned_addresses();
    Ok(Json(ScannerStatusResponse {
        enabled: state.scanner_status.is_active(),
        kpps: state.scanner_status.kpps(),
        aps: state.scanner_status.aps(),
        scanned_addresses,
        pass_total_addresses: state.scanner_status.pass_total_addresses(),
        server_ips,
        density_percent: density_percent(server_ips, scanned_addresses),
    }))
}

#[derive(Deserialize)]
struct ListServersQuery {
    min_players: Option<i32>,
    max_players: Option<i32>,
    min_avg_online: Option<f64>,
    max_avg_online: Option<f64>,
    min_max_online: Option<i32>,
    max_max_online: Option<i32>,
    ports: Option<String>,
    port: Option<String>,
    player: Option<String>,
    q: Option<String>,
    sort: Option<String>,
    page: Option<usize>,
    per_page: Option<usize>,
}

struct ServerFilters {
    min_players: Option<i32>,
    max_players: Option<i32>,
    min_avg_online: Option<f64>,
    max_avg_online: Option<f64>,
    min_max_online: Option<i32>,
    max_max_online: Option<i32>,
    ports: Option<Vec<u16>>,
    player: Option<String>,
    q: Option<String>,
}

fn parse_ports_filter(input: Option<&str>) -> Result<Option<Vec<u16>>, ApiError> {
    let Some(input) = input.map(str::trim).filter(|input| !input.is_empty()) else {
        return Ok(None);
    };

    let mut ports = BTreeSet::new();
    for token in input.split(|ch: char| ch.is_whitespace() || matches!(ch, ',' | ';')) {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        let (start, end) = if let Some((start, end)) = token.split_once('-') {
            let start = start
                .parse::<u16>()
                .map_err(|_| ApiError::bad_request("invalid port filter"))?;
            let end = end
                .parse::<u16>()
                .map_err(|_| ApiError::bad_request("invalid port filter"))?;
            if start > end {
                return Err(ApiError::bad_request(
                    "invalid port range: start is greater than end",
                ));
            }
            (start, end)
        } else {
            let port = token
                .parse::<u16>()
                .map_err(|_| ApiError::bad_request("invalid port filter"))?;
            (port, port)
        };

        if (end - start) as usize + 1 > MAX_FILTER_PORTS.saturating_sub(ports.len()) {
            return Err(ApiError::bad_request("too many ports in filter"));
        }
        ports.extend(start..=end);
    }

    if ports.is_empty() {
        return Ok(None);
    }
    Ok(Some(ports.into_iter().collect()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct IpFilter {
    start: u32,
    end: u32,
    port: Option<u16>,
}

/// Parse a full IPv4 address, an IPv4 CIDR range, or `IPv4:port`.
///
/// Partial values such as `1.20` are deliberately left to the normal
/// description/version text search so version searches keep working.
fn parse_ip_filter(input: &str) -> Option<IpFilter> {
    let input = input.trim();
    if input.is_empty() {
        return None;
    }

    if let Some((addr, prefix)) = input.split_once('/') {
        let ip = addr.parse::<Ipv4Addr>().ok()?;
        let prefix = prefix.parse::<u8>().ok()?;
        if prefix > 32 {
            return None;
        }
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        let start = ip.to_bits() & mask;
        let end = start | !mask;
        return Some(IpFilter {
            start,
            end,
            port: None,
        });
    }

    if let Ok(ip) = input.parse::<Ipv4Addr>() {
        let bits = ip.to_bits();
        return Some(IpFilter {
            start: bits,
            end: bits,
            port: None,
        });
    }

    if let Some((addr, port)) = input.rsplit_once(':') {
        let ip = addr.parse::<Ipv4Addr>().ok()?;
        let port = port.parse::<u16>().ok()?;
        let bits = ip.to_bits();
        return Some(IpFilter {
            start: bits,
            end: bits,
            port: Some(port),
        });
    }

    None
}

fn validate_avg_bound(value: Option<f64>, name: &str) -> Result<Option<f64>, ApiError> {
    match value {
        Some(value) if !value.is_finite() || value < 0.0 => {
            Err(ApiError::bad_request(format!("invalid {name} filter")))
        }
        value => Ok(value),
    }
}

fn push_server_filters<'a>(qb: &mut QueryBuilder<'a, Postgres>, filters: &ServerFilters) {
    qb.push(" WHERE TRUE");

    if let Some(min_players) = filters.min_players {
        qb.push(" AND s.online_players >= ").push_bind(min_players);
    }
    if let Some(max_players) = filters.max_players {
        qb.push(" AND s.online_players <= ").push_bind(max_players);
    }
    if let Some(min_avg) = filters.min_avg_online {
        qb.push(" AND s.online_players_avg >= ").push_bind(min_avg);
    }
    if let Some(max_avg) = filters.max_avg_online {
        qb.push(" AND s.online_players_avg <= ").push_bind(max_avg);
    }
    if let Some(min_max) = filters.min_max_online {
        qb.push(" AND s.online_players_max >= ").push_bind(min_max);
    }
    if let Some(max_max) = filters.max_max_online {
        qb.push(" AND s.online_players_max <= ").push_bind(max_max);
    }
    if let Some(ports) = &filters.ports {
        qb.push(" AND s.port IN (");
        for (index, port) in ports.iter().enumerate() {
            if index > 0 {
                qb.push(", ");
            }
            qb.push_bind(PgU16(*port));
        }
        qb.push(")");
    }
    if let Some(player) = &filters.player {
        let pattern = contains_pattern(player);
        qb.push(
            " AND EXISTS (SELECT 1 FROM server_players p \
             WHERE p.server_ip = s.ip AND p.server_port = s.port \
             AND p.username ILIKE ",
        )
        .push_bind(pattern)
        .push(" ESCAPE '\\')");
    }
    if let Some(q) = &filters.q {
        if let Some(ip_filter) = parse_ip_filter(q) {
            qb.push(" AND s.ip >= ")
                .push_bind(PgU32(ip_filter.start))
                .push(" AND s.ip <= ")
                .push_bind(PgU32(ip_filter.end));
            if let Some(port) = ip_filter.port {
                qb.push(" AND s.port = ").push_bind(PgU16(port));
            }
        } else {
            let pattern = contains_pattern(q);
            qb.push(" AND (s.description_plaintext ILIKE ")
                .push_bind(pattern.clone())
                .push(" ESCAPE '\\' OR COALESCE(s.version_name, '') ILIKE ")
                .push_bind(pattern)
                .push(" ESCAPE '\\')");
        }
    }
}

#[derive(Serialize)]
struct ServerRow {
    ip: String,
    port: u16,
    online_players: Option<i32>,
    max_players: Option<i32>,
    version_name: Option<String>,
    version_protocol: Option<i32>,
    description: String,
    last_pinged: String,
    last_time_player_online: Option<String>,
    is_online_mode: Option<bool>,
    is_modded: Option<bool>,
    favicon: Option<String>,
    known_players: i64,
    avg_online: Option<f64>,
    max_online: Option<i32>,
    online_samples: i64,
    matching_players: Vec<String>,
}

#[derive(Serialize)]
struct ServersResponse {
    servers: Vec<ServerRow>,
    total: i64,
    page: usize,
    per_page: usize,
    total_pages: usize,
}

async fn list_servers(
    State(state): State<AppState>,
    Query(query): Query<ListServersQuery>,
) -> Result<Json<ServersResponse>, ApiError> {
    let ports = parse_ports_filter(query.ports.as_deref().or(query.port.as_deref()))?;
    let filters = ServerFilters {
        min_players: query.min_players.map(|v| v.max(0)),
        max_players: query.max_players,
        min_avg_online: validate_avg_bound(query.min_avg_online, "min average online")?,
        max_avg_online: validate_avg_bound(query.max_avg_online, "max average online")?,
        min_max_online: query.min_max_online.map(|v| v.max(0)),
        max_max_online: query.max_max_online,
        ports,
        player: clean_optional(query.player),
        q: clean_optional(query.q),
    };
    let (page, per_page, offset) = paginate(query.page, query.per_page);

    let mut count_qb = QueryBuilder::<Postgres>::new("SELECT COUNT(*) FROM servers s");
    push_server_filters(&mut count_qb, &filters);
    let total: i64 = count_qb
        .build_query_scalar()
        .fetch_one(&state.db.pool)
        .await?;

    let mut qb = QueryBuilder::<Postgres>::new(
        "SELECT s.ip, s.port, s.online_players, s.max_players, s.version_name, \
         s.version_protocol, s.description_plaintext, s.last_pinged, \
         s.last_time_player_online, s.is_online_mode, s.is_modded, \
         f.data, \
         (SELECT COUNT(*) FROM server_players p \
          WHERE p.server_ip = s.ip AND p.server_port = s.port) AS known_players, \
         s.online_players_avg, s.online_players_max, s.online_samples",
    );

    if let Some(player) = &filters.player {
        qb.push(
            ", ARRAY(SELECT p.username FROM server_players p \
             WHERE p.server_ip = s.ip AND p.server_port = s.port \
             AND p.username ILIKE ",
        )
        .push_bind(contains_pattern(player))
        .push(" ESCAPE '\\' ORDER BY p.last_seen DESC LIMIT 8) AS matching_players");
    }

    qb.push(" FROM servers s LEFT JOIN favicons f ON f.hash = s.favicon_hash");
    push_server_filters(&mut qb, &filters);

    if query.sort.as_deref() == Some("players") {
        qb.push(" ORDER BY s.online_players DESC NULLS LAST, s.last_pinged DESC");
    } else {
        qb.push(" ORDER BY s.last_pinged DESC, s.online_players DESC NULLS LAST");
    }

    qb.push(" LIMIT ")
        .push_bind(per_page as i64)
        .push(" OFFSET ")
        .push_bind(offset);

    let rows = qb.build().fetch_all(&state.db.pool).await?;

    let servers = rows
        .into_iter()
        .map(|row| {
            let ip = Ipv4Addr::from(row.get::<PgU32, _>(0).0);
            let port = row.get::<PgU16, _>(1).0;
            ServerRow {
                ip: ip.to_string(),
                port,
                online_players: row.get(2),
                max_players: row.get(3),
                version_name: row.get(4),
                version_protocol: row.get(5),
                description: truncate_chars(&row.get::<String, _>(6), MAX_DESCRIPTION_CHARS),
                last_pinged: fmt_ts(row.get(7)),
                last_time_player_online: fmt_opt_ts(row.get(8)),
                is_online_mode: row.get(9),
                is_modded: row.get(10),
                favicon: row
                    .get::<Option<String>, _>(11)
                    .filter(|data| data.starts_with("data:image/png;base64,")),
                known_players: row.get(12),
                avg_online: row.get(13),
                max_online: row.get(14),
                online_samples: row.get(15),
                matching_players: row.try_get::<Vec<String>, _>(16).unwrap_or_default(),
            }
        })
        .collect();

    Ok(Json(ServersResponse {
        servers,
        total,
        page,
        per_page,
        total_pages: total_pages(total, per_page),
    }))
}

#[derive(Serialize)]
struct ServerDetail {
    ip: String,
    port: u16,
    online_players: Option<i32>,
    max_players: Option<i32>,
    version_name: Option<String>,
    version_protocol: Option<i32>,
    description: String,
    last_pinged: String,
    first_pinged: String,
    last_time_player_online: Option<String>,
    last_time_no_players_online: Option<String>,
    is_online_mode: Option<bool>,
    enforces_secure_chat: Option<bool>,
    previews_chat: Option<bool>,
    is_modded: Option<bool>,
    modinfo_type: Option<String>,
    fingerprint_field_order: Option<String>,
    modpackdata_name: Option<String>,
    modpackdata_version: Option<String>,
    favicon: Option<String>,
    avg_online: Option<f64>,
    max_online: Option<i32>,
    online_samples: i64,
}

#[derive(Serialize)]
struct PlayerEntry {
    uuid: String,
    username: String,
    online_mode: Option<bool>,
    first_seen: String,
    last_seen: String,
}

#[derive(Serialize)]
struct ServerDetailResponse {
    server: ServerDetail,
    players: Vec<PlayerEntry>,
    players_total: i64,
}

async fn get_server(
    State(state): State<AppState>,
    Path((ip_str, port)): Path<(String, u16)>,
) -> Result<Json<ServerDetailResponse>, ApiError> {
    let ip = ip_str
        .parse::<Ipv4Addr>()
        .map_err(|_| ApiError::bad_request("invalid IPv4 address"))?;

    let row = sqlx::query(
        r#"
        SELECT
            s.ip, s.port, s.online_players, s.max_players, s.version_name,
            s.version_protocol, s.description_plaintext, s.last_pinged,
            s.first_pinged, s.last_time_player_online, s.last_time_no_players_online,
            s.is_online_mode, s.enforces_secure_chat, s.previews_chat, s.is_modded,
            s.modinfo_type, s.fingerprint_field_order, s.modpackdata_name,
            s.modpackdata_version, s.favicon_hash IS NOT NULL, f.data,
            s.online_players_avg, s.online_players_max, s.online_samples
        FROM servers s
        LEFT JOIN favicons f ON f.hash = s.favicon_hash
        WHERE s.ip = $1 AND s.port = $2
        "#,
    )
    .bind(PgU32(ip.to_bits()))
    .bind(PgU16(port))
    .fetch_optional(&state.db.pool)
    .await?;

    let Some(row) = row else {
        return Err(ApiError::not_found("server not found"));
    };

    let favicon = row
        .get::<Option<String>, _>(20)
        .filter(|data| data.starts_with("data:image/png;base64,"));

    let server = ServerDetail {
        ip: ip.to_string(),
        port,
        online_players: row.get(2),
        max_players: row.get(3),
        version_name: row.get(4),
        version_protocol: row.get(5),
        description: truncate_chars(&row.get::<String, _>(6), MAX_DESCRIPTION_CHARS * 2),
        last_pinged: fmt_ts(row.get(7)),
        first_pinged: fmt_ts(row.get(8)),
        last_time_player_online: fmt_opt_ts(row.get(9)),
        last_time_no_players_online: fmt_opt_ts(row.get(10)),
        is_online_mode: row.get(11),
        enforces_secure_chat: row.get(12),
        previews_chat: row.get(13),
        is_modded: row.get(14),
        modinfo_type: row.get(15),
        fingerprint_field_order: row.get(16),
        modpackdata_name: row.get(17),
        modpackdata_version: row.get(18),
        favicon,
        avg_online: row.get(21),
        max_online: row.get(22),
        online_samples: row.get(23),
    };

    let player_rows = sqlx::query(
        r#"
        SELECT uuid::text, username, online_mode, first_seen, last_seen
        FROM server_players
        WHERE server_ip = $1 AND server_port = $2
        ORDER BY last_seen DESC
        LIMIT 500
        "#,
    )
    .bind(PgU32(ip.to_bits()))
    .bind(PgU16(port))
    .fetch_all(&state.db.pool)
    .await?;

    let players: Vec<PlayerEntry> = player_rows
        .into_iter()
        .map(|row| PlayerEntry {
            uuid: row.get(0),
            username: row.get(1),
            online_mode: row.get(2),
            first_seen: fmt_ts(row.get(3)),
            last_seen: fmt_ts(row.get(4)),
        })
        .collect();

    let count_row = sqlx::query(
        "SELECT COUNT(*) FROM server_players WHERE server_ip = $1 AND server_port = $2",
    )
    .bind(PgU32(ip.to_bits()))
    .bind(PgU16(port))
    .fetch_one(&state.db.pool)
    .await?;
    let players_total: i64 = count_row.get(0);

    Ok(Json(ServerDetailResponse {
        server,
        players,
        players_total,
    }))
}

#[derive(Deserialize)]
struct HistoryQuery {
    limit: Option<usize>,
}

#[derive(Serialize)]
struct HistoryPoint {
    time: String,
    online_players: i32,
    max_players: Option<i32>,
}

#[derive(Serialize)]
struct HistoryResponse {
    points: Vec<HistoryPoint>,
    avg_online: Option<f64>,
    max_online: Option<i32>,
    online_samples: i64,
}

async fn get_server_history(
    State(state): State<AppState>,
    Path((ip_str, port)): Path<(String, u16)>,
    Query(query): Query<HistoryQuery>,
) -> Result<Json<HistoryResponse>, ApiError> {
    let ip = ip_str
        .parse::<Ipv4Addr>()
        .map_err(|_| ApiError::bad_request("invalid IPv4 address"))?;

    let row = sqlx::query(
        "SELECT online_players_avg, online_players_max, online_samples \
         FROM servers WHERE ip = $1 AND port = $2",
    )
    .bind(PgU32(ip.to_bits()))
    .bind(PgU16(port))
    .fetch_optional(&state.db.pool)
    .await?;
    let Some(row) = row else {
        return Err(ApiError::not_found("server not found"));
    };

    let limit = query.limit.unwrap_or(300).clamp(1, 2000) as i64;
    let rows = sqlx::query(
        r#"
        SELECT recorded_at, online_players, max_players
        FROM server_online_history
        WHERE server_ip = $1 AND server_port = $2
        ORDER BY recorded_at DESC
        LIMIT $3
        "#,
    )
    .bind(PgU32(ip.to_bits()))
    .bind(PgU16(port))
    .bind(limit)
    .fetch_all(&state.db.pool)
    .await?;

    let mut points: Vec<HistoryPoint> = rows
        .into_iter()
        .map(|row| HistoryPoint {
            time: fmt_ts(row.get(0)),
            online_players: row.get(1),
            max_players: row.get(2),
        })
        .collect();
    points.reverse();

    Ok(Json(HistoryResponse {
        points,
        avg_online: row.get(0),
        max_online: row.get(1),
        online_samples: row.get(2),
    }))
}

#[derive(Deserialize)]
struct SearchPlayersQuery {
    q: Option<String>,
    page: Option<usize>,
    per_page: Option<usize>,
}

#[derive(Serialize)]
struct PlayerSummary {
    username: String,
    servers: i64,
    last_seen: String,
}

#[derive(Serialize)]
struct PlayersResponse {
    players: Vec<PlayerSummary>,
    total: i64,
    page: usize,
    per_page: usize,
    total_pages: usize,
}

async fn search_players(
    State(state): State<AppState>,
    Query(query): Query<SearchPlayersQuery>,
) -> Result<Json<PlayersResponse>, ApiError> {
    let (page, per_page, offset) = paginate(query.page, query.per_page);
    let search = clean_optional(query.q);

    let mut count_qb =
        QueryBuilder::<Postgres>::new("SELECT COUNT(*) FROM (SELECT 1 FROM server_players");
    let mut qb = QueryBuilder::<Postgres>::new(
        "SELECT username, COUNT(*)::bigint AS servers, MAX(last_seen) AS last_seen \
         FROM server_players",
    );

    if let Some(search) = &search {
        let pattern = contains_pattern(search);
        count_qb
            .push(" WHERE username ILIKE ")
            .push_bind(pattern.clone())
            .push(" ESCAPE '\\'");
        qb.push(" WHERE username ILIKE ")
            .push_bind(pattern)
            .push(" ESCAPE '\\'");
    }

    count_qb.push(" GROUP BY username) grouped");
    let total: i64 = count_qb
        .build_query_scalar()
        .fetch_one(&state.db.pool)
        .await?;

    qb.push(" GROUP BY username ORDER BY MAX(last_seen) DESC, username ASC LIMIT ")
        .push_bind(per_page as i64)
        .push(" OFFSET ")
        .push_bind(offset);
    let rows = qb.build().fetch_all(&state.db.pool).await?;

    let players = rows
        .into_iter()
        .map(|row| PlayerSummary {
            username: row.get(0),
            servers: row.get(1),
            last_seen: fmt_ts(row.get(2)),
        })
        .collect();

    Ok(Json(PlayersResponse {
        players,
        total,
        page,
        per_page,
        total_pages: total_pages(total, per_page),
    }))
}

#[derive(Serialize)]
struct PlayerServerRow {
    ip: String,
    port: u16,
    online_players: Option<i32>,
    max_players: Option<i32>,
    version_name: Option<String>,
    description: String,
    last_pinged: String,
    uuid: String,
    username: String,
    online_mode: Option<bool>,
    first_seen: String,
    last_seen: String,
}

#[derive(Serialize)]
struct PlayerDetailResponse {
    username: String,
    total: i64,
    servers: Vec<PlayerServerRow>,
}

async fn get_player(
    State(state): State<AppState>,
    Path(username): Path<String>,
) -> Result<Json<PlayerDetailResponse>, ApiError> {
    let username = username.trim().to_string();
    if username.is_empty() {
        return Err(ApiError::bad_request("username is required"));
    }
    // Case-insensitive exact match (usernames in Minecraft are case-insensitive).
    let pattern = escape_like(&username);

    let count_row = sqlx::query(
        "SELECT COUNT(*) FROM server_players WHERE username ILIKE $1 ESCAPE '\\'",
    )
    .bind(&pattern)
    .fetch_one(&state.db.pool)
    .await?;
    let total: i64 = count_row.get(0);

    let rows = sqlx::query(
        r#"
        SELECT
            s.ip, s.port, s.online_players, s.max_players, s.version_name,
            s.description_plaintext, s.last_pinged, p.uuid::text, p.username,
            p.online_mode, p.first_seen, p.last_seen
        FROM server_players p
        JOIN servers s ON s.ip = p.server_ip AND s.port = p.server_port
        WHERE p.username ILIKE $1 ESCAPE '\'
        ORDER BY p.last_seen DESC
        LIMIT 500
        "#,
    )
    .bind(&pattern)
    .fetch_all(&state.db.pool)
    .await?;

    let mut canonical_username = username.clone();
    let servers = rows
        .into_iter()
        .enumerate()
        .map(|(index, row)| {
            let ip = Ipv4Addr::from(row.get::<PgU32, _>(0).0);
            let port = row.get::<PgU16, _>(1).0;
            let row_username: String = row.get(8);
            if index == 0 {
                canonical_username = row_username.clone();
            }
            PlayerServerRow {
                ip: ip.to_string(),
                port,
                online_players: row.get(2),
                max_players: row.get(3),
                version_name: row.get(4),
                description: truncate_chars(&row.get::<String, _>(5), MAX_DESCRIPTION_CHARS),
                last_pinged: fmt_ts(row.get(6)),
                uuid: row.get(7),
                username: row_username,
                online_mode: row.get(9),
                first_seen: fmt_ts(row.get(10)),
                last_seen: fmt_ts(row.get(11)),
            }
        })
        .collect();

    Ok(Json(PlayerDetailResponse {
        username: canonical_username,
        total,
        servers,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_port_filters_and_ranges() {
        assert_eq!(parse_ports_filter(None).unwrap(), None);
        assert_eq!(parse_ports_filter(Some("  ")).unwrap(), None);
        assert_eq!(
            parse_ports_filter(Some("25565, 25566 25565")).unwrap(),
            Some(vec![25565, 25566])
        );
        assert_eq!(
            parse_ports_filter(Some("25564-25566;25570")).unwrap(),
            Some(vec![25564, 25565, 25566, 25570])
        );
    }

    #[test]
    fn rejects_invalid_port_filters() {
        assert!(parse_ports_filter(Some("abc")).is_err());
        assert!(parse_ports_filter(Some("25566-25565")).is_err());
        assert!(parse_ports_filter(Some("0-65535")).is_err());
    }

    #[test]
    fn parses_ip_filters() {
        assert_eq!(
            parse_ip_filter("255.254.253.252"),
            Some(IpFilter {
                start: 0xfffe_fdfc,
                end: 0xfffe_fdfc,
                port: None,
            })
        );
        assert_eq!(
            parse_ip_filter("192.168.1.10:25566"),
            Some(IpFilter {
                start: 0xc0a8_010a,
                end: 0xc0a8_010a,
                port: Some(25566),
            })
        );
        assert_eq!(
            parse_ip_filter("10.20.0.0/16"),
            Some(IpFilter {
                start: 0x0a14_0000,
                end: 0x0a14_ffff,
                port: None,
            })
        );
        assert_eq!(parse_ip_filter("1.20"), None);
        assert_eq!(parse_ip_filter("1.2.3.4/33"), None);
        assert_eq!(parse_ip_filter("1.2.3.4:99999"), None);
    }

    #[test]
    fn formats_timestamps_as_utc_rfc3339() {
        let ts = chrono::NaiveDate::from_ymd_opt(2026, 12, 24)
            .unwrap()
            .and_hms_opt(9, 15, 30)
            .unwrap();
        assert_eq!(fmt_ts(ts), "2026-12-24T09:15:30Z");
    }

    #[test]
    fn computes_server_density_percent() {
        assert_eq!(density_percent(0, 0), 0.0);
        assert_eq!(density_percent(5, 0), 0.0);
        assert!((density_percent(1, 1_000) - 0.1).abs() < 1e-12);
        assert_eq!(density_percent(200, 100), 100.0);
        assert_eq!(density_percent(-1, 100), 0.0);
    }
}
