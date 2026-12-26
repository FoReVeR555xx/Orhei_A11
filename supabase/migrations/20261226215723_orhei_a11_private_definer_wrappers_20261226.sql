create or replace function orhei_private.admin_revoke_account_sessions_impl(
 p_user_ids uuid[] default '{}'::uuid[], p_all boolean default false
)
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
revoke all on function orhei_private.admin_revoke_account_sessions_impl(uuid[],boolean) from public,anon;
grant execute on function orhei_private.admin_revoke_account_sessions_impl(uuid[],boolean) to authenticated,service_role;

create or replace function public.admin_revoke_account_sessions(p_user_ids uuid[] default '{}'::uuid[], p_all boolean default false)
returns integer language sql security invoker set search_path=''
as $function$ select orhei_private.admin_revoke_account_sessions_impl(p_user_ids,p_all); $function$;
revoke all on function public.admin_revoke_account_sessions(uuid[],boolean) from public,anon;
grant execute on function public.admin_revoke_account_sessions(uuid[],boolean) to authenticated,service_role;

create or replace function orhei_private.get_account_presence_impl()
returns jsonb language sql security definer set search_path='public','auth','pg_catalog'
as $function$
 select coalesce(jsonb_agg(jsonb_build_object(
   'id',p.id,'login',p.login,'display_name',coalesce(nullif(p.display_name,''),p.login),
   'group_name',p.group_name,'status',p.status,'last_seen_at',ap.last_seen_at,
   'online',coalesce(ap.is_online and ap.last_seen_at>now()-interval '2 minutes',false)
 ) order by lower(coalesce(nullif(p.display_name,''),p.login))), '[]'::jsonb)
 from public.profiles p left join public.account_presence ap on ap.user_id=p.id
 where exists(select 1 from public.profiles me where me.id=auth.uid()
   and lower(btrim(coalesce(me.status,''))) in ('активен','active','активна'));
$function$;
revoke all on function orhei_private.get_account_presence_impl() from public,anon;
grant execute on function orhei_private.get_account_presence_impl() to authenticated,service_role;

create or replace function public.get_account_presence()
returns jsonb language sql security invoker set search_path=''
as $function$ select orhei_private.get_account_presence_impl(); $function$;
revoke all on function public.get_account_presence() from public,anon;
grant execute on function public.get_account_presence() to authenticated,service_role;
