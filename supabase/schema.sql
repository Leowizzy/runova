-- Run in the Supabase SQL Editor. Only provisioned Auth users added to
-- runova_members can access the shared application data.
-- Disable public signups, invite trusted users in Supabase Auth, then insert
-- each invited user's Auth UUID into runova_members before they sign in.
create table if not exists public.runova_members (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);

alter table public.runova_members enable row level security;

drop policy if exists "Members can read their own membership" on public.runova_members;
create policy "Members can read their own membership"
  on public.runova_members
  for select
  to authenticated
  using (user_id = auth.uid());

grant select on public.runova_members to authenticated;

create table if not exists public.clientes (
  id text primary key,
  name text not null,
  "docType" text not null default '',
  doc text not null default '',
  nuit text not null default '',
  phone text not null default '',
  address text not null default '',
  job text not null default '',
  ppe text not null default '',
  created_at timestamptz not null default now()
);

alter table public.clientes enable row level security;

drop policy if exists "Runova members can manage clients" on public.clientes;
create policy "Runova members can manage clients"
  on public.clientes
  for all
  to authenticated
  using (exists (
    select 1 from public.runova_members m where m.user_id = auth.uid()
  ))
  with check (exists (
    select 1 from public.runova_members m where m.user_id = auth.uid()
  ));

grant select, insert, update, delete on public.clientes to authenticated;

create table if not exists public.runova_state (
  id text primary key check (id = 'main'),
  data jsonb not null,
  version bigint not null default 0,
  updated_at timestamptz not null default now()
);

alter table public.runova_state enable row level security;

drop policy if exists "Runova members can read state" on public.runova_state;
create policy "Runova members can read state"
  on public.runova_state
  for select
  to authenticated
  using (exists (
    select 1 from public.runova_members m where m.user_id = auth.uid()
  ));

drop policy if exists "Runova members can create state" on public.runova_state;
create policy "Runova members can create state"
  on public.runova_state
  for insert
  to authenticated
  with check (exists (
    select 1 from public.runova_members m where m.user_id = auth.uid()
  ));

drop policy if exists "Runova members can update state" on public.runova_state;
create policy "Runova members can update state"
  on public.runova_state
  for update
  to authenticated
  using (exists (
    select 1 from public.runova_members m where m.user_id = auth.uid()
  ))
  with check (exists (
    select 1 from public.runova_members m where m.user_id = auth.uid()
  ));

grant select, insert, update on public.runova_state to authenticated;
