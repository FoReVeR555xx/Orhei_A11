create schema if not exists security_snapshot_20261226;
revoke all on schema security_snapshot_20261226 from public, anon, authenticated;
do $$
declare r record;
begin
  for r in
    select c.relname
    from pg_class c join pg_namespace n on n.oid=c.relnamespace
    where n.nspname='public' and c.relkind='r' and c.relname not like 'backup_%'
  loop
    execute format('create table security_snapshot_20261226.%I as table public.%I', r.relname, r.relname);
  end loop;
end $$;
create table security_snapshot_20261226.auth_users as
select id,email,phone,raw_user_meta_data,raw_app_meta_data,created_at,updated_at,last_sign_in_at,banned_until,deleted_at
from auth.users;
create table security_snapshot_20261226.storage_objects as select * from storage.objects;
create table security_snapshot_20261226.storage_buckets as select * from storage.buckets;
create table security_snapshot_20261226.rls_policies as
select schemaname,tablename,policyname,permissive,roles,cmd,qual,with_check
from pg_policies where schemaname in ('public','storage');
create table security_snapshot_20261226.public_functions as
select n.nspname as schema_name,p.proname,pg_get_function_identity_arguments(p.oid) as identity_arguments,
       p.prosecdef as security_definer,pg_get_functiondef(p.oid) as definition,coalesce(p.proacl::text,'') as acl
from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname='public';
create table security_snapshot_20261226.public_triggers as
select event_object_schema,event_object_table,trigger_name,action_statement
from information_schema.triggers where event_object_schema in ('public','auth');
create table security_snapshot_20261226.manifest as
select now() as created_at, 'Pre-security-remediation snapshot 2026-12-26'::text as note,
       (select count(*) from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname='public' and c.relkind='r' and c.relname not like 'backup_%') as public_table_count,
       (select count(*) from auth.users) as auth_user_count;
revoke all on all tables in schema security_snapshot_20261226 from public, anon, authenticated;
