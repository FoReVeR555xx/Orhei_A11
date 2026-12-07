begin;
create schema if not exists orhei_rollback_20261207_stage2;
create table if not exists orhei_rollback_20261207_stage2.app_state_before_sections
(like public.app_state including all);
truncate table orhei_rollback_20261207_stage2.app_state_before_sections;
insert into orhei_rollback_20261207_stage2.app_state_before_sections select * from public.app_state;
create table if not exists orhei_rollback_20261207_stage2.backup_manifest
(backup_name text primary key, created_at timestamptz not null default now(), source_table text not null, backup_rows bigint not null, payload_bytes bigint, notes text);
insert into orhei_rollback_20261207_stage2.backup_manifest
(backup_name,source_table,backup_rows,payload_bytes,notes)
select 'before_app_state_sections','public.app_state',count(*),coalesce(sum(pg_column_size(payload)),0),
'Exact row snapshot before section-storage rollout; original public.app_state remains authoritative'
from orhei_rollback_20261207_stage2.app_state_before_sections
on conflict(backup_name) do update set created_at=now(),backup_rows=excluded.backup_rows,payload_bytes=excluded.payload_bytes,notes=excluded.notes;
create table if not exists public.app_state_sections(
 section_key text primary key,
 payload jsonb not null default '{}'::jsonb,
 updated_at timestamptz not null default now(),
 updated_by uuid references auth.users(id)
);
alter table public.app_state_sections enable row level security;
drop policy if exists "authenticated can read app state sections" on public.app_state_sections;
drop policy if exists "authenticated can insert app state sections" on public.app_state_sections;
drop policy if exists "authenticated can update app state sections" on public.app_state_sections;
create policy "authenticated can read app state sections" on public.app_state_sections for select to authenticated using (true);
create policy "authenticated can insert app state sections" on public.app_state_sections for insert to authenticated with check (updated_by = (select auth.uid()));
create policy "authenticated can update app state sections" on public.app_state_sections for update to authenticated using (true) with check (updated_by = (select auth.uid()));
grant select,insert,update on public.app_state_sections to authenticated;
insert into public.app_state_sections(section_key,payload,updated_at,updated_by)
select e.key,e.value,coalesce(a.updated_at,now()),a.updated_by
from public.app_state a cross join lateral jsonb_each(a.payload) e
where a.id='main'
on conflict(section_key) do update set payload=excluded.payload,updated_at=excluded.updated_at,updated_by=excluded.updated_by;
do $$ begin
 if not exists(select 1 from pg_publication_tables where pubname='supabase_realtime' and schemaname='public' and tablename='app_state_sections') then
   alter publication supabase_realtime add table public.app_state_sections;
 end if;
end $$;
commit;
