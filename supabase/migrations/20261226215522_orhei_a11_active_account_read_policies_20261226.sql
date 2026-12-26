-- Restrict all application reads to active accounts and permission-gate sensitive sections.
drop policy if exists "authenticated can read app state sections" on public.app_state_sections;
drop policy if exists "active users can read permitted app state sections" on public.app_state_sections;
create policy "active users can read permitted app state sections" on public.app_state_sections
for select to authenticated using (
 orhei_private.is_active_user()
 and case section_key
  when 'walletRows' then orhei_private.has_permission('wallet.view') or orhei_private.has_permission('wallet.manage')
  when 'walletArchive' then orhei_private.has_permission('wallet.view') or orhei_private.has_permission('wallet.manage') or orhei_private.has_permission('archive.manage')
  when 'walletLastUpdated' then orhei_private.has_permission('wallet.view') or orhei_private.has_permission('wallet.manage')
  when 'sales' then orhei_private.has_permission('sales.view') or orhei_private.has_permission('sales.view.all')
    or orhei_private.has_permission('sales.create') or orhei_private.has_permission('sales.edit')
    or orhei_private.has_permission('sales.delete') or orhei_private.has_permission('sales.delete.all')
  when 'salesArchive' then orhei_private.has_permission('salesArchive.view') or orhei_private.has_permission('sales.view.all')
    or orhei_private.has_permission('sales.delete.all') or orhei_private.has_permission('archive.view')
    or orhei_private.has_permission('archive.manage')
  when 'eventSettings' then orhei_private.has_permission('event.view') or orhei_private.is_site_owner()
  when 'deliveryArchive' then orhei_private.has_permission('delivery.archive.view')
    or orhei_private.has_permission('delivery.archive.restore') or orhei_private.has_permission('archive.view')
    or orhei_private.has_permission('archive.manage')
  when 'reportBindings' then orhei_private.has_permission('reportBinding.view') or orhei_private.has_permission('reportBinding.manage')
  else true
 end
);

-- Profiles are needed for staff directory sync, but inactive accounts must not enumerate staff.
drop policy if exists "authenticated can read profiles" on public.profiles;
create policy "active users can read profiles" on public.profiles
for select to authenticated using (orhei_private.is_active_user());

-- Keep the owner-only template asset row unavailable to disabled accounts.
drop policy if exists "authenticated can read service template asset" on public.service_template_assets;
create policy "active users can read service template asset" on public.service_template_assets
for select to authenticated using (orhei_private.is_active_user());

-- Email delivery logs are restricted to active site owners.
drop policy if exists "site owners can read email send logs" on public.email_send_logs;
create policy "active site owners can read email send logs" on public.email_send_logs
for select to authenticated using (orhei_private.is_site_owner());

-- The SECURITY DEFINER presence RPC also checks that its caller is still active.
create or replace function public.get_account_presence()
returns jsonb language sql security definer set search_path='public','auth','pg_catalog'
as $function$
 select coalesce(jsonb_agg(jsonb_build_object(
   'id',p.id,'login',p.login,'display_name',coalesce(nullif(p.display_name,''),p.login),
   'group_name',p.group_name,'status',p.status,'last_seen_at',ap.last_seen_at,
   'online',coalesce(ap.is_online and ap.last_seen_at>now()-interval '2 minutes',false)
 ) order by lower(coalesce(nullif(p.display_name,''),p.login))), '[]'::jsonb)
 from public.profiles p
 left join public.account_presence ap on ap.user_id=p.id
 where exists(select 1 from public.profiles me where me.id=auth.uid()
   and lower(btrim(coalesce(me.status,''))) in ('активен','active','активна'));
$function$;
revoke all on function public.get_account_presence() from public,anon;
grant execute on function public.get_account_presence() to authenticated,service_role;
