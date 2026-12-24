use std::net::Ipv4Addr;

use futures_util::StreamExt;
use rustc_hash::FxHashSet;
use serde::Deserialize;
use sqlx::{Postgres, QueryBuilder, Row};
use tracing::debug;

use crate::{
    config::RescanConfig,
    database::{Database, PgU16, PgU32},
    scanner::targets::ScanRange,
};

#[derive(Deserialize, Clone, Copy, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Sort {
    Random,
    Oldest,
}

fn min_confirmed_pass(opts: &RescanConfig, current_pass: u64) -> Option<u64> {
    if opts.confirmed_within_passes == 0 {
        None
    } else {
        Some(
            current_pass
                .saturating_sub(opts.confirmed_within_passes)
                .max(1),
        )
    }
}

fn build_query_sql(opts: &RescanConfig, current_pass: u64) -> String {
    let mut qb: QueryBuilder<'_, Postgres> =
        QueryBuilder::new("SELECT ip, port FROM servers WHERE TRUE");
    if let Some(min_pass) = min_confirmed_pass(opts, current_pass) {
        // Only servers confirmed during the previous completed passes. The
        // current pass is excluded so an interrupted pass does not feed itself.
        qb.push(format!(
            " AND last_confirmed_pass >= {min_pass} AND last_confirmed_pass < {current_pass}"
        ));
    }
    if let Some(last_ping_ago_max_secs) = opts.last_ping_ago_max_secs {
        qb.push(format!(
            " AND last_pinged > NOW() - INTERVAL '{} seconds'",
            last_ping_ago_max_secs as i64
        ));
    }

    if !opts.filter_sql.is_empty() {
        // this could result in sql injection, but the config is considered to be
        // trusted
        qb.push(format!(" AND {}", opts.filter_sql));
    }
    if let Some(players_online_ago_max_secs) = opts.players_online_ago_max_secs {
        qb.push(format!(" AND last_time_player_online > NOW() - INTERVAL '{players_online_ago_max_secs} seconds'"));
    }

    let sort = opts.sort.unwrap_or(Sort::Random);

    match sort {
        Sort::Random => {
            qb.push(" ORDER BY random()");
        }
        Sort::Oldest => {
            qb.push(" ORDER BY last_pinged");
        }
    }
    if let Some(limit) = opts.limit.filter(|limit| *limit > 0) {
        qb.push(format!(" LIMIT {limit}"));
    }

    qb.into_sql()
}

/// Delete saved servers that were not confirmed within the configured number
/// of recent passes. Related player/history rows are removed by foreign key
/// cascades. `confirmed_within_passes = 0` disables expiry.
pub async fn delete_expired_servers(
    database: &Database,
    opts: &RescanConfig,
    current_pass: u64,
) -> eyre::Result<u64> {
    let Some(min_pass) = min_confirmed_pass(opts, current_pass) else {
        return Ok(0);
    };
    let res = sqlx::query("DELETE FROM servers WHERE last_confirmed_pass < $1")
        .bind(min_pass as i64)
        .execute(&database.pool)
        .await?;
    Ok(res.rows_affected())
}

pub async fn get_ranges(
    database: &Database,
    opts: &RescanConfig,
    current_pass: u64,
) -> eyre::Result<Vec<ScanRange>> {
    let mut ranges = FxHashSet::default();

    let mut aliased_ips_to_allowed_port = database
        .shared
        .lock()
        .aliased_ips_to_allowed_port
        .to_owned();

    let sql = build_query_sql(opts, current_pass);
    debug!("Doing rescan query with SQL: {sql}");
    let mut rows = sqlx::query(&sql).fetch(&database.pool);

    let mut servers: usize = 0;

    while let Some(Ok(row)) = rows.next().await {
        let ip = Ipv4Addr::from_bits(row.get::<PgU32, _>(0).0);
        let port = row.get::<PgU16, _>(1).0;

        // there shouldn't be any aliased servers since we should've deleted them, but
        // this desync can happen if we're running multiple instances of matscan
        if let Some(&allowed_port) = aliased_ips_to_allowed_port.get(&ip)
            && port != allowed_port
        {
            println!(
                "We encountered an aliased server while getting servers to rescan. Deleting {ip} from database."
            );
            sqlx::query("DELETE FROM servers WHERE ip = $1 AND port != $2")
                .bind(PgU32(ip.to_bits()))
                .bind(PgU16(allowed_port))
                .execute(&database.pool)
                .await?;
            // this doesn't actually remove it from the database, it just makes it so we
            // don't delete twice
            aliased_ips_to_allowed_port.remove(&ip);
            continue;
        }

        if opts.padded && port == 25565 {
            // if padding is enabled, scan some extra addresses that aren't specifically
            // known to have minecraft servers so we're not flooded with responses
            let [a, b, c, _] = ip.octets();
            let c = c & 0b1111_0000;
            ranges.insert(ScanRange {
                ip_start: Ipv4Addr::from([a, b, c, 0]),
                ip_end: Ipv4Addr::from([a, b, c | 0b1111, 255]),
                port_start: port,
                port_end: port,
            });
        } else {
            ranges.insert(ScanRange::single(ip, port));
        }

        if servers.is_multiple_of(1000) {
            println!("{servers} servers");
        }

        servers += 1;
    }

    Ok(ranges.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pass_filter_uses_completed_passes_only() {
        let opts = RescanConfig {
            confirmed_within_passes: 1,
            ..Default::default()
        };
        let sql = build_query_sql(&opts, 5);
        assert!(sql.contains("last_confirmed_pass >= 4 AND last_confirmed_pass < 5"));

        let opts = RescanConfig {
            confirmed_within_passes: 3,
            ..Default::default()
        };
        assert!(build_query_sql(&opts, 5).contains("last_confirmed_pass >= 2 AND last_confirmed_pass < 5"));

        let opts = RescanConfig {
            confirmed_within_passes: 0,
            ..Default::default()
        };
        assert!(!build_query_sql(&opts, 5).contains("last_confirmed_pass"));
    }

    #[test]
    fn expired_threshold_matches_confirmation_window() {
        let opts = RescanConfig {
            confirmed_within_passes: 1,
            ..Default::default()
        };
        assert_eq!(min_confirmed_pass(&opts, 2), Some(1));
        assert_eq!(min_confirmed_pass(&opts, 5), Some(4));

        let opts = RescanConfig {
            confirmed_within_passes: 3,
            ..Default::default()
        };
        assert_eq!(min_confirmed_pass(&opts, 5), Some(2));
        assert_eq!(min_confirmed_pass(&opts, 2), Some(1));

        let opts = RescanConfig {
            confirmed_within_passes: 0,
            ..Default::default()
        };
        assert_eq!(min_confirmed_pass(&opts, 5), None);
    }

    #[test]
    fn limit_and_filter_are_optional() {
        let opts = RescanConfig {
            limit: Some(0),
            filter_sql: String::new(),
            ..Default::default()
        };
        let sql = build_query_sql(&opts, 5);
        assert!(!sql.contains("LIMIT"));
        assert!(!sql.contains("online_players"));

        let opts = RescanConfig {
            limit: Some(10),
            filter_sql: "online_players >= 1".to_string(),
            ..Default::default()
        };
        let sql = build_query_sql(&opts, 5);
        assert!(sql.contains("LIMIT 10"));
        assert!(sql.contains("AND online_players >= 1"));
    }
}
