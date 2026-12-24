use std::{
    net::{Ipv4Addr, SocketAddrV4},
    time::Instant,
};

use chrono::TimeDelta;
use futures_util::TryStreamExt;
use rustc_hash::FxHashMap;
use sqlx::Row;
use tracing::info;

use crate::database::{Database, PgU16, PgU32};

#[derive(Default)]
pub struct CollectServersCache {
    servers_30_days: CacheItem,
    servers_365_days: CacheItem,
    servers_new: CacheItem,
}
#[derive(Default)]
pub struct CacheItem {
    servers: Box<[SocketAddrV4]>,
    last_updated: Option<Instant>,
}

impl CacheItem {
    pub fn get_servers(&self) -> Option<&[SocketAddrV4]> {
        let cache_duration = TimeDelta::hours(24);

        // first time
        let last_updated = self.last_updated?;
        // cache expired
        if last_updated.elapsed().as_secs_f64() > cache_duration.as_seconds_f64() {
            return None;
        }

        Some(&self.servers)
    }
    pub fn set_servers(&mut self, new_servers: Box<[SocketAddrV4]>) {
        self.servers = new_servers;
        self.last_updated = Some(Instant::now());
    }
}

impl CollectServersCache {
    fn item(&self, filter: CollectServersFilter) -> &CacheItem {
        match filter {
            CollectServersFilter::Active30d => &self.servers_30_days,
            CollectServersFilter::Active365d => &self.servers_365_days,
            CollectServersFilter::New => &self.servers_new,
        }
    }

    fn item_mut(&mut self, filter: CollectServersFilter) -> &mut CacheItem {
        match filter {
            CollectServersFilter::Active30d => &mut self.servers_30_days,
            CollectServersFilter::Active365d => &mut self.servers_365_days,
            CollectServersFilter::New => &mut self.servers_new,
        }
    }
}

pub enum UpdateResult {
    Inserted,
    UpdatedAndRevived,
    Updated,
}

#[derive(Debug, Clone, Copy)]
pub enum CollectServersFilter {
    /// Was alive in the past 30 days
    Active30d,
    /// Was alive in the past 365 days
    Active365d,
    // Found in the past 7 days
    New,
}

impl Database {
    pub async fn collect_all_servers(
        &self,
        filter: CollectServersFilter,
    ) -> eyre::Result<Box<[SocketAddrV4]>> {
        info!("Collecting servers with filter {filter:?}");

        let cached: Option<Box<[SocketAddrV4]>> = {
            let shared = self.shared.lock();
            shared
                .collect_servers_cache
                .item(filter)
                .get_servers()
                .map(Into::into)
        };
        if let Some(cached) = cached {
            return Ok(cached);
        }

        let query = match filter {
            CollectServersFilter::Active30d => sqlx::query(
                "SELECT ip, port FROM servers WHERE last_pinged > NOW() - INTERVAL '30 days'",
            ),
            CollectServersFilter::New => {
                // inserted in the past 7 days
                sqlx::query(
                    "SELECT ip, port FROM servers WHERE first_pinged > NOW() - INTERVAL '7 days'",
                )
            }
            CollectServersFilter::Active365d => sqlx::query(
                "SELECT ip, port FROM servers WHERE last_pinged > NOW() - INTERVAL '365 days'",
            ),
        };

        let mut rows = query.fetch(&self.pool);

        let mut servers = Vec::new();
        while let Some(row) = rows.try_next().await? {
            let ip = Ipv4Addr::from_bits(row.get::<PgU32, _>(0).0);
            let port = row.get::<PgU16, _>(1).0;

            servers.push(SocketAddrV4::new(ip, port));

            if servers.len() % 10000 == 0 {
                info!("Collected {} servers", servers.len());
            }
        }
        let servers = servers.into_boxed_slice();
        info!("Finished collecting {} servers", servers.len());

        let servers_cloned = servers.clone();
        self.shared
            .lock()
            .collect_servers_cache
            .item_mut(filter)
            .set_servers(servers_cloned);

        Ok(servers)
    }
}

#[derive(Default, Debug, Hash, PartialEq)]
pub struct ServerGroup {
    pub ips: Vec<Ipv4Addr>,
    pub ports: Vec<u16>,
}

pub fn to_subnet_16_ranges(known_servers: &[SocketAddrV4]) -> FxHashMap<(u8, u8), ServerGroup> {
    let mut ranges: FxHashMap<(u8, u8), ServerGroup> = FxHashMap::default();
    for target in known_servers {
        let [a, b, _, _] = target.ip().octets();
        let entry = ranges.entry((a, b)).or_default();
        entry.ips.push(*target.ip());
        entry.ports.push(target.port());
    }

    // sort by port
    for range in ranges.values_mut() {
        // combine the ips and ports, sort by port, then split them again
        let mut combined = range
            .ips
            .clone()
            .into_iter()
            .zip(range.ports.clone())
            .collect::<Vec<_>>();
        combined.sort_by_key(|(_, port)| *port);
        range.ips = combined.iter().map(|(ip, _)| *ip).collect();
        range.ports = combined.iter().map(|(_, port)| *port).collect();
    }
    ranges
}
pub fn to_subnet_24_ranges(known_servers: &[SocketAddrV4]) -> FxHashMap<(u8, u8, u8), ServerGroup> {
    let mut ranges: FxHashMap<(u8, u8, u8), ServerGroup> = FxHashMap::default();
    for target in known_servers {
        let [a, b, c, _] = target.ip().octets();
        let entry = ranges.entry((a, b, c)).or_default();
        entry.ips.push(*target.ip());
        entry.ports.push(target.port());
    }

    // sort by port
    for range in ranges.values_mut() {
        // combine the ips and ports, sort by port, then split them again
        let mut combined = range
            .ips
            .clone()
            .into_iter()
            .zip(range.ports.clone())
            .collect::<Vec<_>>();
        combined.sort_by_key(|(_, port)| *port);
        range.ips = combined.iter().map(|(ip, _)| *ip).collect();
        range.ports = combined.iter().map(|(_, port)| *port).collect();
    }
    ranges
}

#[cfg(test)]
mod tests {
    use super::{CollectServersCache, CollectServersFilter};
    use std::net::{Ipv4Addr, SocketAddrV4};

    fn server(last_octet: u8) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, last_octet), 25565)
    }

    #[test]
    fn caches_filters_independently() {
        let mut cache = CollectServersCache::default();
        let thirty_days = vec![server(1)].into_boxed_slice();
        let one_year = vec![server(2), server(3)].into_boxed_slice();
        let new_servers = vec![server(4), server(5), server(6)].into_boxed_slice();

        cache
            .item_mut(CollectServersFilter::Active30d)
            .set_servers(thirty_days.clone());
        cache
            .item_mut(CollectServersFilter::Active365d)
            .set_servers(one_year.clone());
        cache
            .item_mut(CollectServersFilter::New)
            .set_servers(new_servers.clone());

        assert_eq!(
            cache.item(CollectServersFilter::Active30d).get_servers(),
            Some(thirty_days.as_ref())
        );
        assert_eq!(
            cache.item(CollectServersFilter::Active365d).get_servers(),
            Some(one_year.as_ref())
        );
        assert_eq!(
            cache.item(CollectServersFilter::New).get_servers(),
            Some(new_servers.as_ref())
        );
    }
}
