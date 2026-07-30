create table auth_audit (id uuid primary key, user_id uuid, event_type varchar(64) not null, occurred_at timestamptz not null default now());
