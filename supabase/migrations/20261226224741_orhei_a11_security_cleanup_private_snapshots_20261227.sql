DO $cleanup$
DECLARE p record;
BEGIN
  FOR p IN SELECT tablename,policyname
           FROM pg_policies
           WHERE schemaname='security_snapshot_20261226'
  LOOP
    EXECUTE format('DROP POLICY %I ON security_snapshot_20261226.%I',p.policyname,p.tablename);
  END LOOP;

  REVOKE ALL ON SCHEMA security_snapshot_20261226 FROM PUBLIC, anon, authenticated;
  REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA security_snapshot_20261226 FROM PUBLIC, anon, authenticated;
  REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA security_snapshot_20261226 FROM PUBLIC, anon, authenticated;
  REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA security_snapshot_20261226 FROM PUBLIC, anon, authenticated;

  DROP POLICY IF EXISTS "authenticated can insert app state" ON public.app_state;
  DROP POLICY IF EXISTS "authenticated can read app state" ON public.app_state;
  DROP POLICY IF EXISTS "authenticated can update app state" ON public.app_state;
END
$cleanup$;
