-- Run this once in Supabase: Dashboard -> SQL Editor -> New query -> paste -> Run

create table if not exists sessions (
  id         bigint generated always as identity primary key,
  start_ts   bigint not null,            -- unix seconds
  end_ts     bigint not null,
  lat        double precision not null,  -- classroom location
  lng        double precision not null,
  radius     integer not null,           -- allowed distance in meters
  secret     text not null               -- used to sign the rotating QR token
);

create table if not exists attendance (
  id          bigint generated always as identity primary key,
  session_id  bigint references sessions(id),
  name        text not null,
  device_id   text not null,
  lat         double precision,
  lng         double precision,
  distance    double precision,          -- meters from classroom
  marked_at   timestamptz not null default now(),
  day         date not null,             -- IST date, set by the function
  unique (device_id, day)                -- one scan per device per day
);

-- Lock the tables: with RLS on and no policies, the public (anon) key cannot
-- read or write anything. Only the Edge Function (secret key) can.
alter table sessions   enable row level security;
alter table attendance enable row level security;
