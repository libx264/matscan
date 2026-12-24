//! Built-in read-only web interface for browsing scan results.
//!
//! The server is intentionally self-contained: one HTML page is embedded into
//! the binary, and a few JSON endpoints query the same Postgres database that
//! the scanner writes to.

use std::{net::Ipv4Addr, time::Duration};

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{Html, IntoResponse, Response},
    routing::get,
};
use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, QueryBuilder, Row};
use tokio::{
    sync::oneshot,
    task::JoinHandle,
};
use tracing::error;

use crate::database::{Database, PgU16, PgU32};

const INDEX_HTML: &str = include_str!("web_ui.html");
const MAX_DESCRIPTION_CHARS: usize = 2000;

#[derive(Clone)]
struct AppState {
    db: Database,
}

fn build_router(db: Database) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/api/stats", get(get_stats))
        .route("/api/servers", get(list_servers))
        .route("/api/servers/{ip}/{port}", get(get_server))
        .route("/api/players", get(search_players))
        .route("/api/players/{username}", get(get_player))
        .with_state(AppState { db })
}

/// Serve the web interface until the process exits.
pub async fn serve(db: Database, bind_addr: &str) -> eyre::Result<()> {
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    println!("web interface listening on http://{local_addr}");

    axum::serve(listener, build_router(db)).await?;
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
pub async fn start(db: Database, bind_addr: &str) -> eyre::Result<WebServer> {
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    println!("web interface listening on http://{local_addr}");

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        let app = build_router(db);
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
    ts.format("%Y-%m-%d %H:%M:%S").to_string()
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
    }))
}

#[derive(Deserialize)]
struct ListServersQuery {
    min_players: Option<i32>,
    max_players: Option<i32>,
    player: Option<String>,
    q: Option<String>,
    sort: Option<String>,
    page: Option<usize>,
    per_page: Option<usize>,
}

struct ServerFilters {
    min_players: Option<i32>,
    max_players: Option<i32>,
    player: Option<String>,
    q: Option<String>,
}

fn push_server_filters<'a>(qb: &mut QueryBuilder<'a, Postgres>, filters: &ServerFilters) {
    qb.push(" WHERE TRUE");

    if let Some(min_players) = filters.min_players {
        qb.push(" AND s.online_players >= ").push_bind(min_players);
    }
    if let Some(max_players) = filters.max_players {
        qb.push(" AND s.online_players <= ").push_bind(max_players);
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
        let pattern = contains_pattern(q);
        qb.push(" AND (s.description_plaintext ILIKE ")
            .push_bind(pattern.clone())
            .push(" ESCAPE '\\' OR COALESCE(s.version_name, '') ILIKE ")
            .push_bind(pattern)
            .push(" ESCAPE '\\')");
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
    has_favicon: bool,
    known_players: i64,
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
    let filters = ServerFilters {
        min_players: query.min_players.map(|v| v.max(0)),
        max_players: query.max_players,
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
         (s.favicon_hash IS NOT NULL) AS has_favicon, \
         (SELECT COUNT(*) FROM server_players p \
          WHERE p.server_ip = s.ip AND p.server_port = s.port) AS known_players",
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

    qb.push(" FROM servers s");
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
                has_favicon: row.get(11),
                known_players: row.get(12),
                matching_players: row.try_get::<Vec<String>, _>(13).unwrap_or_default(),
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
            s.modpackdata_version, s.favicon_hash IS NOT NULL, f.data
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
    let Some(search) = clean_optional(query.q) else {
        return Ok(Json(PlayersResponse {
            players: Vec::new(),
            total: 0,
            page,
            per_page,
            total_pages: 0,
        }));
    };

    let pattern = contains_pattern(&search);

    let count_row = sqlx::query(
        r#"
        SELECT COUNT(*) FROM (
            SELECT 1
            FROM server_players
            WHERE username ILIKE $1 ESCAPE '\'
            GROUP BY username
        ) grouped
        "#,
    )
    .bind(pattern.clone())
    .fetch_one(&state.db.pool)
    .await?;
    let total: i64 = count_row.get(0);

    let rows = sqlx::query(
        r#"
        SELECT username, COUNT(*)::bigint AS servers, MAX(last_seen) AS last_seen
        FROM server_players
        WHERE username ILIKE $1 ESCAPE '\'
        GROUP BY username
        ORDER BY MAX(last_seen) DESC, username ASC
        LIMIT $2 OFFSET $3
        "#,
    )
    .bind(pattern)
    .bind(per_page as i64)
    .bind(offset)
    .fetch_all(&state.db.pool)
    .await?;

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
