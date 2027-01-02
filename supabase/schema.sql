-- Run in the Supabase SQL Editor. Only provisioned Auth users added to
-- runova_members can access the shared application data.
-- Existing runova_state user profiles are migrated below. For a fresh project,
-- the initial administrator account must already exist in Supabase Auth.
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

create or replace function public.manage_runova_member(
  p_action text,
  p_user_id uuid default null,
  p_email text default null,
  p_name text default null,
  p_role text default null,
  p_permissions jsonb default '[]'::jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = public, auth, pg_temp
as $$
declare
  actor_role text;
  target public.runova_members%rowtype;
  linked_user_id uuid;
  normalized_email text := lower(trim(coalesce(p_email, '')));
  normalized_permissions jsonb;
begin
  select m.role into actor_role
  from public.runova_members m
  where m.user_id = auth.uid();

  if actor_role is distinct from 'Administrador' then
    raise exception 'Apenas administradores podem gerir acessos.';
  end if;

  if p_action is null or p_action not in ('link', 'update', 'revoke') then
    raise exception 'Acção de acesso inválida.';
  end if;

  if p_action in ('link', 'update') then
    if length(trim(coalesce(p_name, ''))) not between 1 and 150 then
      raise exception 'Informe um nome válido.';
    end if;
    if normalized_email !~ '^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$' then
      raise exception 'Informe um e-mail válido.';
    end if;
    if p_role is null or p_role not in ('Administrador', 'Operador') then
      raise exception 'Perfil de acesso inválido.';
    end if;
    if jsonb_typeof(coalesce(p_permissions, '[]'::jsonb)) <> 'array' then
      raise exception 'Lista de permissões inválida.';
    end if;
    if exists (
      select 1
      from jsonb_array_elements_text(coalesce(p_permissions, '[]'::jsonb)) permission
      where permission not in ('dashboard', 'clientes', 'creditos', 'pagamentos', 'caixa',
        'simulador', 'relatorios', 'utilizadores', 'configuracoes', 'backup')
    ) then
      raise exception 'Lista de permissões inválida.';
    end if;
    normalized_permissions := case when p_role = 'Administrador' then
      '["dashboard","clientes","creditos","pagamentos","caixa","simulador","relatorios","utilizadores","configuracoes","backup"]'::jsonb
      else coalesce(p_permissions, '[]'::jsonb) end;
  end if;

  if p_action = 'link' then
    select u.id into linked_user_id
    from auth.users u
    where lower(u.email) = normalized_email
    limit 1;
    if linked_user_id is null then
      raise exception 'Crie primeiro esta conta em Supabase Auth e volte a associar o e-mail.';
    end if;

    insert into public.runova_members (user_id, email, name, role, permissions)
    values (linked_user_id, normalized_email, trim(p_name), p_role, normalized_permissions)
    returning * into target;
    return to_jsonb(target);
  end if;

  if p_user_id is null then
    raise exception 'Utilizador inválido.';
  end if;
  select m.* into target
  from public.runova_members m
  where m.user_id = p_user_id
  for update;
  if not found then
    raise exception 'Utilizador não encontrado.';
  end if;

  if p_action = 'update' then
    if lower(target.email) is distinct from normalized_email and not exists (
      select 1 from auth.users u
      where u.id = p_user_id and lower(u.email) = normalized_email
    ) then
      raise exception 'O e-mail deve ser alterado primeiro em Supabase Auth.';
    end if;
    if target.role = 'Administrador' and p_role <> 'Administrador' and (
      select count(*) from public.runova_members where role = 'Administrador'
    ) <= 1 then
      raise exception 'Não é permitido remover o último administrador.';
    end if;
    update public.runova_members
    set email = normalized_email, name = trim(p_name), role = p_role, permissions = normalized_permissions
    where user_id = p_user_id
    returning * into target;
    return to_jsonb(target);
  end if;

  if target.user_id = auth.uid() then
    raise exception 'Não pode revogar o acesso da sua própria conta.';
  end if;
  if target.role = 'Administrador' and (
    select count(*) from public.runova_members where role = 'Administrador'
  ) <= 1 then
    raise exception 'Não é permitido remover o último administrador.';
  end if;

  delete from public.runova_members where user_id = p_user_id;
  return to_jsonb(target);
end;
$$;

revoke all on function public.manage_runova_member(text, uuid, text, text, text, jsonb) from public, anon;
grant execute on function public.manage_runova_member(text, uuid, text, text, text, jsonb) to authenticated;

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

do $$
begin
  if not exists (
    select 1 from auth.users where lower(email) = lower('admin@runova.co.mz')
  ) then
    raise exception 'Crie admin@runova.co.mz em Supabase Auth antes de executar esta migração.';
  end if;
end
$$;

insert into public.runova_members (user_id, email, name, role, permissions)
select id, email, 'Administrador Runova', 'Administrador',
       '["dashboard","clientes","creditos","pagamentos","caixa","simulador","relatorios","utilizadores","configuracoes","backup"]'::jsonb
from auth.users
where lower(email) = lower('admin@runova.co.mz')
on conflict (user_id) do update
set email = excluded.email,
    name = excluded.name,
    role = excluded.role,
    permissions = excluded.permissions;

create table if not exists public.runova_activity_logs (
  id bigint generated always as identity primary key,
  actor_user_id uuid references auth.users(id) on delete set null,
  actor_email text not null,
  actor_name text not null,
  actor_role text not null,
  action text not null,
  entity text not null default '',
  entity_id text not null default '',
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

create index if not exists runova_activity_logs_created_at_idx
  on public.runova_activity_logs (created_at desc, id desc);
create index if not exists runova_activity_logs_actor_user_id_idx
  on public.runova_activity_logs (actor_user_id, created_at desc);

alter table public.runova_activity_logs enable row level security;
revoke all on public.runova_activity_logs from anon, authenticated;
grant select on public.runova_activity_logs to authenticated;
grant all on public.runova_activity_logs to service_role;

create or replace function public.is_runova_admin()
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select exists (
    select 1 from public.runova_members m
    where m.user_id = auth.uid() and m.role = 'Administrador'
  );
$$;

revoke all on function public.is_runova_admin() from public, anon;
grant execute on function public.is_runova_admin() to authenticated;

drop policy if exists "Only administrators can read activity logs" on public.runova_activity_logs;
create policy "Only administrators can read activity logs"
  on public.runova_activity_logs
  for select
  to authenticated
  using (public.is_runova_admin());

create or replace function public.log_runova_activity(
  p_action text,
  p_entity text default '',
  p_entity_id text default '',
  p_details jsonb default '{}'::jsonb
)
returns bigint
language plpgsql
security definer
set search_path = public, auth, pg_temp
as $$
declare
  actor public.runova_members%rowtype;
  activity_id bigint;
begin
  select * into actor
  from public.runova_members
  where user_id = auth.uid();

  if not found then
    raise exception 'Apenas utilizadores autorizados podem registar actividades.';
  end if;
  if length(trim(coalesce(p_action, ''))) not between 1 and 100 then
    raise exception 'Tipo de actividade inválido.';
  end if;
  if length(coalesce(p_entity, '')) > 80 or length(coalesce(p_entity_id, '')) > 150 then
    raise exception 'Referência da actividade demasiado longa.';
  end if;
  if jsonb_typeof(coalesce(p_details, '{}'::jsonb)) <> 'object'
     or octet_length(coalesce(p_details, '{}'::jsonb)::text) > 4000 then
    raise exception 'Detalhes da actividade inválidos.';
  end if;

  insert into public.runova_activity_logs (
    actor_user_id, actor_email, actor_name, actor_role, action, entity, entity_id, details
  )
  values (
    actor.user_id, coalesce(actor.email, ''), actor.name, actor.role,
    trim(p_action), coalesce(p_entity, ''), coalesce(p_entity_id, ''), coalesce(p_details, '{}'::jsonb)
  )
  returning id into activity_id;

  return activity_id;
end;
$$;

revoke all on function public.log_runova_activity(text, text, text, jsonb) from public, anon;
grant execute on function public.log_runova_activity(text, text, text, jsonb) to authenticated;
