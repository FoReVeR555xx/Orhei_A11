DO $cleanup$
DECLARE s record; p record;
BEGIN
  FOR s IN
    SELECT nspname
    FROM pg_namespace
    WHERE nspname ILIKE '%backup%'
       OR nspname='security_snapshot_20261226'
  LOOP
    FOR p IN SELECT tablename,policyname FROM pg_policies WHERE schemaname=s.nspname
    LOOP
      EXECUTE format('DROP POLICY %I ON %I.%I',p.policyname,s.nspname,p.tablename);
    END LOOP;
    EXECUTE format('REVOKE ALL ON SCHEMA %I FROM PUBLIC, anon, authenticated',s.nspname);
    EXECUTE format('REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA %I FROM PUBLIC, anon, authenticated',s.nspname);
    EXECUTE format('REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA %I FROM PUBLIC, anon, authenticated',s.nspname);
    EXECUTE format('REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA %I FROM PUBLIC, anon, authenticated',s.nspname);
  END LOOP;
END
$cleanup$;
