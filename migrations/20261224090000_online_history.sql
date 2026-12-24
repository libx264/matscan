-- Per-server online player history for graphs and online statistics filters.
-- Timestamps use the same naive UTC convention as the rest of the schema.

alter table servers
    add column online_players_avg double precision,
    add column online_players_max integer,
    add column online_samples bigint not null default 0;

create table server_online_history (
    server_ip uint4 not null,
    server_port uint2 not null,
    recorded_at timestamp without time zone not null,
    online_players integer not null,
    max_players integer,
    primary key (server_ip, server_port, recorded_at),
    foreign key (server_ip, server_port)
        references servers (ip, port)
        on delete cascade
);

create index server_online_history_ip_port_time_idx
    on server_online_history (server_ip, server_port, recorded_at desc);

create index online_players_avg_idx on servers (online_players_avg);
create index online_players_max_idx on servers (online_players_max);

-- Seed historical statistics from the latest known state of existing servers.
insert into server_online_history
    (server_ip, server_port, recorded_at, online_players, max_players)
select ip, port, last_pinged, online_players, max_players
from servers
where online_players is not null
on conflict (server_ip, server_port, recorded_at) do nothing;

update servers
set
    online_players_avg = online_players::double precision,
    online_players_max = online_players,
    online_samples = 1
where online_players is not null;
