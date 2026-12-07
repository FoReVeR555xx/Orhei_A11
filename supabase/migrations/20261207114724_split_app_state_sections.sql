-- Split the large singleton app_state JSON document into independently locked
-- section rows. The legacy merge_app_state RPC remains as a compatibility bridge.

create table if not exists public.app_state_sections (
  section_key text primary key,
  payload jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id)
);

-- Initial/backfill copy. Existing section rows are preserved on reapplication.
insert into public.app_state_sections(section_key, payload, updated_at, updated_by)
select e.key, e.value, a.updated_at, a.updated_by
  from public.app_state a
 cross join lateral jsonb_each(a.payload) e
 where a.id = 'main'
on conflict (section_key) do nothing;

alter table public.app_state_sections enable row level security;
revoke all on table public.app_state_sections from anon, authenticated;
grant select, insert, update on table public.app_state_sections to authenticated;

drop policy if exists "authenticated can read app state sections" on public.app_state_sections;
drop policy if exists "authenticated can insert app state sections" on public.app_state_sections;
drop policy if exists "authenticated can update app state sections" on public.app_state_sections;
create policy "authenticated can read app state sections"
  on public.app_state_sections for select to authenticated using (true);
create policy "authenticated can insert app state sections"
  on public.app_state_sections for insert to authenticated
  with check (updated_by = (select auth.uid()));
create policy "authenticated can update app state sections"
  on public.app_state_sections for update to authenticated
  using (true) with check (updated_by = (select auth.uid()));

create or replace function public.merge_app_state_sections(p_base jsonb, p_incoming jsonb)
returns jsonb
language plpgsql
security invoker
set search_path = ''
as $function$
declare
  item record;
  base_value jsonb;
  current_value jsonb;
  merged_value jsonb;
  result_value jsonb;
begin
  if auth.uid() is null then
    raise exception 'Authentication required';
  end if;

  -- Only lock rows for sections actually changed by this browser.
  for item in
    select key, value
      from jsonb_each(coalesce(p_incoming, '{}'::jsonb))
     where (coalesce(p_base, '{}'::jsonb) -> key) is distinct from value
     order by key
  loop
    base_value := coalesce(p_base, '{}'::jsonb) -> item.key;
    if base_value is null then base_value := '{}'::jsonb; end if;

    select payload into current_value
      from public.app_state_sections
     where section_key = item.key
     for update;

    if not found then current_value := '{}'::jsonb; end if;

    merged_value := public._bomba_merge_jsonb(base_value, current_value, item.value);
    if merged_value is distinct from current_value then
      insert into public.app_state_sections(section_key, payload, updated_at, updated_by)
      values (item.key, merged_value, now(), auth.uid())
      on conflict (section_key) do update
        set payload = excluded.payload,
            updated_at = excluded.updated_at,
            updated_by = excluded.updated_by
        where public.app_state_sections.payload is distinct from excluded.payload;
    end if;
  end loop;

  select coalesce(jsonb_object_agg(section_key, payload), '{}'::jsonb)
    into result_value
    from public.app_state_sections;
  return result_value;
end;
$function$;

create or replace function public.merge_app_state(p_base jsonb, p_incoming jsonb)
returns jsonb
language plpgsql
security invoker
set search_path = ''
as $function$
declare
  merged_payload jsonb;
  current_legacy jsonb;
begin
  if auth.uid() is null then
    raise exception 'Authentication required';
  end if;

  -- Backward-compatibility bridge for clients that have not refreshed yet.
  -- The section rows remain authoritative; only changed sections are locked.
  merged_payload := public.merge_app_state_sections(p_base, p_incoming);

  select payload into current_legacy
    from public.app_state
   where id = 'main';

  if current_legacy is distinct from merged_payload then
    update public.app_state
       set payload = merged_payload,
           updated_at = now(),
           updated_by = auth.uid()
     where id = 'main';

    if not found then
      insert into public.app_state(id, payload, updated_at, updated_by)
      values ('main', merged_payload, now(), auth.uid())
      on conflict (id) do update
        set payload = excluded.payload,
            updated_at = excluded.updated_at,
            updated_by = excluded.updated_by;
    end if;
  end if;

  return merged_payload;
end;
$function$;

revoke all on function public.merge_app_state_sections(jsonb, jsonb) from public, anon;
revoke all on function public.merge_app_state(jsonb, jsonb) from public, anon;
grant execute on function public.merge_app_state_sections(jsonb, jsonb) to authenticated;
grant execute on function public.merge_app_state(jsonb, jsonb) to authenticated;

do $$
begin
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime')
     and not exists (
       select 1 from pg_publication_tables
        where pubname = 'supabase_realtime'
          and schemaname = 'public'
          and tablename = 'app_state_sections'
     ) then
    alter publication supabase_realtime add table public.app_state_sections;
  end if;
end
$$;
