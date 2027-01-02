-- Run in the Supabase SQL Editor. Only provisioned Auth users added to
-- runova_members can access the shared application data.
-- Existing runova_state user profiles are migrated below. For a fresh project,
-- create the first Auth user and insert its UUID here with role Administrador.
create table if not exists public.runova_members (
  user_id uuid primary key references auth.users(id) on delete cascade,
  email text,
  name text not null default '',
  role text not null default 'Operador'
    constraint runova_members_role_check check (role in ('Administrador', 'Operador')),
  permissions jsonb not null default '[]'::jsonb
    constraint runova_members_permissions_array_check check (jsonb_typeof(permissions) = 'array'),
  created_at timestamptz not null default now()
);

alter table public.runova_members
  add column if not exists email text,
  add column if not exists name text not null default '',
  add column if not exists role text not null default 'Operador',
  add column if not exists permissions jsonb not null default '[]'::jsonb;

update public.runova_members
set role = 'Operador'
where role not in ('Administrador', 'Operador');

do $$
begin
  if not exists (
    select 1 from pg_constraint
    where conname = 'runova_members_role_check'
      and conrelid = 'public.runova_members'::regclass
  ) then
    alter table public.runova_members
      add constraint runova_members_role_check
      check (role in ('Administrador', 'Operador'));
  end if;
  if not exists (
    select 1 from pg_constraint
    where conname = 'runova_members_permissions_array_check'
      and conrelid = 'public.runova_members'::regclass
  ) then
    alter table public.runova_members
      add constraint runova_members_permissions_array_check
      check (jsonb_typeof(permissions) = 'array');
  end if;
end
$$;

alter table public.runova_members enable row level security;

create or replace function public.is_runova_member()
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select exists (
    select 1 from public.runova_members m where m.user_id = auth.uid()
  );
$$;

revoke all on function public.is_runova_member() from public;
grant execute on function public.is_runova_member() to authenticated;

drop policy if exists "Members can read their own membership" on public.runova_members;
drop policy if exists "Runova members can read member profiles" on public.runova_members;
create policy "Runova members can read member profiles"
  on public.runova_members
  for select
  to authenticated
  using (public.is_runova_member());

revoke all on public.runova_members from anon, authenticated;
grant select on public.runova_members to authenticated;
grant all on public.runova_members to service_role;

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
  using (public.is_runova_member())
  with check (public.is_runova_member());

revoke all on public.clientes from anon, authenticated;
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
  using (public.is_runova_member());

drop policy if exists "Runova members can create state" on public.runova_state;
create policy "Runova members can create state"
  on public.runova_state
  for insert
  to authenticated
  with check (public.is_runova_member());

drop policy if exists "Runova members can update state" on public.runova_state;
create policy "Runova members can update state"
  on public.runova_state
  for update
  to authenticated
  using (public.is_runova_member())
  with check (public.is_runova_member());

revoke all on public.runova_state from anon, authenticated;
grant select, insert, update on public.runova_state to authenticated;

create unique index if not exists runova_members_email_lower_idx
  on public.runova_members (lower(email))
  where email is not null;

update public.runova_members m
set email = coalesce(m.email, u.email),
    name = coalesce(nullif(m.name, ''), profiles.profile->>'name', u.email),
    role = case when m.name = '' and profiles.profile->>'role' = 'Administrador' then 'Administrador' else m.role end,
    permissions = case when m.name = '' then coalesce(profiles.profile->'permissions', m.permissions) else m.permissions end
from auth.users u
left join public.runova_state s on s.id = 'main'
left join lateral jsonb_array_elements(coalesce(s.data->'users', '[]'::jsonb)) as profiles(profile)
  on lower(profiles.profile->>'login') = lower(u.email)
where m.user_id = u.id;

insert into public.runova_members (user_id, email, name, role, permissions)
select u.id,
       u.email,
       coalesce(profiles.profile->>'name', u.email),
       case when profiles.profile->>'role' = 'Administrador' then 'Administrador' else 'Operador' end,
       coalesce(profiles.profile->'permissions', '[]'::jsonb)
from auth.users u
join public.runova_state s on s.id = 'main'
cross join lateral jsonb_array_elements(coalesce(s.data->'users', '[]'::jsonb)) as profiles(profile)
where lower(profiles.profile->>'login') = lower(u.email)
on conflict (user_id) do nothing;

-- Example first-admin bootstrap (replace the e-mail and display name):
-- insert into public.runova_members (user_id, email, name, role, permissions)
-- select id, email, 'Administrador Principal', 'Administrador',
--        '["dashboard","clientes","creditos","pagamentos","caixa","simulador","relatorios","utilizadores","configuracoes","backup"]'::jsonb
-- from auth.users where lower(email) = lower('admin@example.com')
-- on conflict (user_id) do update set role = 'Administrador';
