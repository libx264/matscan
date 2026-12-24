-- Pass number in which a server last returned a valid response.
alter table servers
    add column last_confirmed_pass bigint not null default 0;

create index last_confirmed_pass_idx on servers (last_confirmed_pass);
