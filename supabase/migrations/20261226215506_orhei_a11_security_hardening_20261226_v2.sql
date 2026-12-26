-- Orhei A11 security hardening. No business rows are deleted or rewritten.

create or replace function orhei_private.is_active_user()
returns boolean language sql stable security definer set search_path=''
as $$
 select exists(select 1 from public.profiles p where p.id=auth.uid()
 and lower(btrim(coalesce(p.status,''))) in ('активен','active','активна'));
$$;

create or replace function orhei_private.current_login()
returns text language sql stable security definer set search_path=''
as $$
 select lower(btrim(p.login)) from public.profiles p where p.id=auth.uid()
 and lower(btrim(coalesce(p.status,''))) in ('активен','active','активна') limit 1;
$$;

create or replace function orhei_private.has_direct_permission(p_permission text)
returns boolean language sql stable security definer set search_path=''
as $$
 select exists(select 1 from public.profiles p where p.id=auth.uid()
 and lower(btrim(coalesce(p.status,''))) in ('активен','active','активна')
 and (lower(btrim(p.login))='admin' or coalesce(p.permissions,'[]'::jsonb) @> jsonb_build_array(p_permission)));
$$;

create or replace function orhei_private.has_permission(p_permission text)
returns boolean language sql stable security definer set search_path=''
as $$
 select exists(
  select 1 from public.profiles p
  where p.id=auth.uid() and lower(btrim(coalesce(p.status,''))) in ('активен','active','активна')
  and (
   lower(btrim(p.login))='admin'
   or coalesce(p.permissions,'[]'::jsonb) @> jsonb_build_array(p_permission)
   or exists(
    select 1 from public.app_state_sections s
    cross join lateral jsonb_array_elements(case when jsonb_typeof(s.payload)='array' then s.payload else '[]'::jsonb end) g
    where s.section_key='groups'
    and lower(btrim(coalesce(g->>'name',''))) = lower(btrim(coalesce(p.group_name,'')))
    and coalesce(g->'permissions','[]'::jsonb) @> jsonb_build_array(p_permission)
   )
  )
 );
$$;

create or replace function orhei_private.is_site_owner()
returns boolean language sql stable security definer set search_path=''
as $$
 select exists(select 1 from public.profiles p where p.id=auth.uid()
 and lower(btrim(coalesce(p.status,''))) in ('активен','active','активна')
 and (lower(btrim(p.login))='admin' or lower(btrim(coalesce(p.group_name,''))) in
 ('владельцы','владелец','owners','owner','администраторы','администратор')));
$$;

grant usage on schema orhei_private to authenticated;
revoke all on function orhei_private.is_active_user() from public,anon;
revoke all on function orhei_private.current_login() from public,anon;
revoke all on function orhei_private.has_direct_permission(text) from public,anon;
revoke all on function orhei_private.has_permission(text) from public,anon;
revoke all on function orhei_private.is_site_owner() from public,anon;
grant execute on function orhei_private.is_active_user() to authenticated;
grant execute on function orhei_private.current_login() to authenticated;
grant execute on function orhei_private.has_direct_permission(text) to authenticated;
grant execute on function orhei_private.has_permission(text) to authenticated;
grant execute on function orhei_private.is_site_owner() to authenticated;

-- Anonymous users do not need any public-schema table, sequence or RPC access.
revoke all privileges on all tables in schema public from anon;
revoke all privileges on all sequences in schema public from anon;
revoke execute on all functions in schema public from anon;
alter default privileges in schema public revoke all on tables from anon;
alter default privileges in schema public revoke all on sequences from anon;
alter default privileges in schema public revoke execute on functions from anon;

-- Old backup copies are not application data/API.
revoke all privileges on table public.backup_20261009_app_state, public.backup_20261009_profiles,
 public.backup_20261009_auth_users, public.backup_20261009_manifest from anon,authenticated;

-- The legacy singleton duplicates all sections in one JSON blob; current clients use app_state_sections.
revoke all privileges on table public.app_state from anon,authenticated;
revoke execute on function public.merge_app_state(jsonb,jsonb) from public,anon,authenticated;

-- Only explicitly authorized staff may edit group/permission catalogues or financial sections.
drop policy if exists "authenticated can insert app state sections" on public.app_state_sections;
drop policy if exists "authenticated can update app state sections" on public.app_state_sections;
create policy "permission checked app state section inserts" on public.app_state_sections
for insert to authenticated with check (
 orhei_private.is_active_user() and updated_by=(select auth.uid())
 and case section_key
  when 'groups' then orhei_private.has_direct_permission('groups.manage')
  when 'permissions' then orhei_private.has_direct_permission('permissions.manage')
  when 'walletRows' then orhei_private.has_permission('wallet.manage')
  when 'walletArchive' then orhei_private.has_permission('wallet.manage') or orhei_private.has_permission('archive.manage')
  when 'walletLastUpdated' then orhei_private.has_permission('wallet.manage')
  when 'sales' then orhei_private.has_permission('sales.create') or orhei_private.has_permission('sales.edit')
    or orhei_private.has_permission('sales.delete') or orhei_private.has_permission('sales.delete.all')
  when 'salesArchive' then orhei_private.has_permission('archive.manage') or orhei_private.has_permission('sales.delete.all')
  when 'eventSettings' then orhei_private.is_site_owner()
  else true
 end
);
create policy "permission checked app state section updates" on public.app_state_sections
for update to authenticated
using (
 orhei_private.is_active_user()
 and case section_key
  when 'groups' then orhei_private.has_direct_permission('groups.manage')
  when 'permissions' then orhei_private.has_direct_permission('permissions.manage')
  when 'walletRows' then orhei_private.has_permission('wallet.manage')
  when 'walletArchive' then orhei_private.has_permission('wallet.manage') or orhei_private.has_permission('archive.manage')
  when 'walletLastUpdated' then orhei_private.has_permission('wallet.manage')
  when 'sales' then orhei_private.has_permission('sales.create') or orhei_private.has_permission('sales.edit')
    or orhei_private.has_permission('sales.delete') or orhei_private.has_permission('sales.delete.all')
  when 'salesArchive' then orhei_private.has_permission('archive.manage') or orhei_private.has_permission('sales.delete.all')
  when 'eventSettings' then orhei_private.is_site_owner()
  else true
 end
)
with check (
 orhei_private.is_active_user() and updated_by=(select auth.uid())
 and case section_key
  when 'groups' then orhei_private.has_direct_permission('groups.manage')
  when 'permissions' then orhei_private.has_direct_permission('permissions.manage')
  when 'walletRows' then orhei_private.has_permission('wallet.manage')
  when 'walletArchive' then orhei_private.has_permission('wallet.manage') or orhei_private.has_permission('archive.manage')
  when 'walletLastUpdated' then orhei_private.has_permission('wallet.manage')
  when 'sales' then orhei_private.has_permission('sales.create') or orhei_private.has_permission('sales.edit')
    or orhei_private.has_permission('sales.delete') or orhei_private.has_permission('sales.delete.all')
  when 'salesArchive' then orhei_private.has_permission('archive.manage') or orhei_private.has_permission('sales.delete.all')
  when 'eventSettings' then orhei_private.is_site_owner()
  else true
 end
);

-- Normalized delivery rows: owner-only unless explicit view-all permission.
drop policy if exists "authenticated users can read orders" on public.orders;
drop policy if exists "authenticated users can insert orders" on public.orders;
drop policy if exists "authenticated users can update orders" on public.orders;
drop policy if exists "authenticated users can delete orders" on public.orders;
create policy "delivery users read own orders" on public.orders for select to authenticated
using (orhei_private.has_permission('delivery.view.all') or
 ((orhei_private.has_permission('delivery.view') or orhei_private.has_permission('delivery.create'))
 and lower(btrim(coalesce(created_by,'')))=orhei_private.current_login()));
create policy "delivery users create own orders" on public.orders for insert to authenticated
with check (orhei_private.has_permission('delivery.create') and
 (created_by is null or lower(btrim(created_by))=orhei_private.current_login()));
create policy "delivery users update permitted orders" on public.orders for update to authenticated
using ((orhei_private.has_permission('delivery.create') or orhei_private.has_permission('delivery.send'))
 and (lower(btrim(coalesce(created_by,'')))=orhei_private.current_login() or orhei_private.has_permission('delivery.view.all')))
with check ((orhei_private.has_permission('delivery.create') or orhei_private.has_permission('delivery.send'))
 and (lower(btrim(coalesce(created_by,'')))=orhei_private.current_login() or orhei_private.has_permission('delivery.view.all')));
create policy "delivery users delete permitted orders" on public.orders for delete to authenticated
using ((orhei_private.has_permission('delivery.delete') or orhei_private.has_permission('delivery.delete.all'))
 and (lower(btrim(coalesce(created_by,'')))=orhei_private.current_login() or orhei_private.has_permission('delivery.delete.all'))
 and (status<>'Доставлен' or orhei_private.has_permission('delivery.delete.delivered')));

-- Normalized service documents: own records by default, all records only with service.view.all.
drop policy if exists "authenticated users can read services" on public.services;
drop policy if exists "authenticated users can insert services" on public.services;
drop policy if exists "authenticated users can update services" on public.services;
drop policy if exists "authenticated users can delete services" on public.services;
create policy "service users read own services" on public.services for select to authenticated
using (orhei_private.has_permission('service.view.all') or
 ((orhei_private.has_permission('service.view') or orhei_private.has_permission('service.create'))
 and lower(btrim(coalesce(created_by,'')))=orhei_private.current_login()));
create policy "service users create own services" on public.services for insert to authenticated
with check (orhei_private.has_permission('service.create') and
 (created_by is null or lower(btrim(created_by))=orhei_private.current_login()));
create policy "service users update permitted services" on public.services for update to authenticated
using ((orhei_private.has_permission('service.create') or orhei_private.has_permission('service.send'))
 and (lower(btrim(coalesce(created_by,'')))=orhei_private.current_login()
  or (orhei_private.has_permission('service.view.all') and orhei_private.has_permission('service.send'))))
with check ((orhei_private.has_permission('service.create') or orhei_private.has_permission('service.send'))
 and (lower(btrim(coalesce(created_by,'')))=orhei_private.current_login()
  or (orhei_private.has_permission('service.view.all') and orhei_private.has_permission('service.send'))));
create policy "service users delete permitted services" on public.services for delete to authenticated
using (orhei_private.has_permission('service.delete') and
 (lower(btrim(coalesce(created_by,'')))=orhei_private.current_login() or orhei_private.has_permission('service.view.all')));

-- Private Service Act photos: read/create requires matching module permission; update/delete is owner-only.
drop policy if exists "Service act photos deletable by authenticated users" on storage.objects;
drop policy if exists "Service act photos readable by authenticated users" on storage.objects;
drop policy if exists "Service act photos updatable by authenticated users" on storage.objects;
drop policy if exists "Service act photos uploadable by authenticated users" on storage.objects;
create policy "Service Act photos readable by permitted users" on storage.objects for select to authenticated
using (bucket_id='service-acts-photos' and (orhei_private.is_site_owner()
 or orhei_private.has_permission('serviceAct.view') or orhei_private.has_permission('serviceAct.create')
 or orhei_private.has_permission('serviceAct.process')));
create policy "Service Act photos uploadable by creators" on storage.objects for insert to authenticated
with check (bucket_id='service-acts-photos' and
 (orhei_private.is_site_owner() or orhei_private.has_permission('serviceAct.create')));
create policy "Service Act photos updatable by owners only" on storage.objects for update to authenticated
using (bucket_id='service-acts-photos' and orhei_private.is_site_owner())
with check (bucket_id='service-acts-photos' and orhei_private.is_site_owner());
create policy "Service Act photos deletable by owners only" on storage.objects for delete to authenticated
using (bucket_id='service-acts-photos' and orhei_private.is_site_owner());

-- Trigger-only SECURITY DEFINER functions are not callable through PostgREST RPC.
revoke all on function public.cancel_scheduled_emails_for_missing_notifications() from public,anon,authenticated;
revoke all on function public.cleanup_email_send_logs() from public,anon,authenticated;
revoke all on function public.rls_auto_enable() from public,anon,authenticated;

-- Reject inactive/missing callers for account-wide session revocation.
create or replace function public.admin_revoke_account_sessions(p_user_ids uuid[] default '{}'::uuid[], p_all boolean default false)
returns integer language plpgsql security definer set search_path=''
as $function$
declare
 v_uid uuid:=auth.uid(); v_login text; v_permissions jsonb; v_status text; v_targets uuid[]; v_count integer:=0;
begin
 if v_uid is null then raise exception 'Authentication required'; end if;
 select lower(btrim(coalesce(p.login,''))),coalesce(p.permissions,'[]'::jsonb),lower(btrim(coalesce(p.status,'')))
 into v_login,v_permissions,v_status from public.profiles p where p.id=v_uid;
 if v_login is null or v_status not in ('активен','active','активна') then raise exception 'Account deactivated or profile missing'; end if;
 if v_login<>'admin' and not coalesce(v_permissions,'[]'::jsonb) @> '["users.manage"]'::jsonb then raise exception 'Недостаточно прав для завершения сессий'; end if;
 if p_all then
  select coalesce(array_agg(u.id),'{}'::uuid[]) into v_targets from auth.users u where u.id<>v_uid;
 else
  if coalesce(array_length(p_user_ids,1),0)=0 then raise exception 'Не выбраны аккаунты'; end if;
  select coalesce(array_agg(u.id),'{}'::uuid[]) into v_targets from auth.users u where u.id=any(p_user_ids) and u.id<>v_uid;
 end if;
 if coalesce(array_length(v_targets,1),0)=0 then return 0; end if;
 insert into public.revoked_auth_users(user_id,revoked_before,updated_at)
 select target_id,clock_timestamp(),clock_timestamp() from unnest(v_targets) as target_id
 on conflict(user_id) do update set revoked_before=excluded.revoked_before,updated_at=excluded.updated_at;
 insert into public.revoked_auth_sessions(session_id,user_id,revoked_at)
 select s.id,s.user_id,clock_timestamp() from auth.sessions s where s.user_id=any(v_targets)
 on conflict(session_id) do update set revoked_at=excluded.revoked_at,user_id=excluded.user_id;
 delete from auth.sessions s where s.user_id=any(v_targets);
 select count(*)::integer into v_count from unnest(v_targets);
 return v_count;
end;
$function$;
revoke all on function public.admin_revoke_account_sessions(uuid[],boolean) from public,anon;
grant execute on function public.admin_revoke_account_sessions(uuid[],boolean) to authenticated,service_role;

-- Auth user metadata from an untrusted client cannot assign a privileged group or permissions.
create or replace function public.handle_new_bomba_user()
returns trigger language plpgsql security definer set search_path=''
as $$
declare v_login text;
begin
 v_login:=lower(split_part(coalesce(new.email,''),'@',1));
 insert into public.profiles(id,login,display_name,group_name,status,permissions,role)
 values(new.id,v_login,coalesce(new.raw_user_meta_data->>'display_name',v_login),'Сотрудники','Активен','[]'::jsonb,'user')
 on conflict(id) do update set login=excluded.login,display_name=excluded.display_name,updated_at=now();
 return new;
end;
$$;
revoke all on function public.handle_new_bomba_user() from public,anon,authenticated;

drop policy if exists "site owners can insert service template asset" on public.service_template_assets;
drop policy if exists "site owners can update service template asset" on public.service_template_assets;
create policy "active site owners can insert service template asset" on public.service_template_assets
for insert to authenticated with check (updated_by=(select auth.uid()) and orhei_private.is_site_owner());
create policy "active site owners can update service template asset" on public.service_template_assets
for update to authenticated using (orhei_private.is_site_owner())
with check (updated_by=(select auth.uid()) and orhei_private.is_site_owner());
