-- Reconciliation copy for an already-applied remote migration.
-- The original SQL body was not present in the supplied project archives.
-- Intentionally contains no schema changes: do not use this file to bootstrap
-- a fresh database. It exists only to restore the missing local version path
-- after confirming that version 20261207111807 is already applied remotely.

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM supabase_migrations.schema_migrations
    WHERE version = '20261207111807'
  ) THEN
    RAISE EXCEPTION 'This is a reconciliation placeholder, not the original migration. Do not apply it to an unapplied database.';
  END IF;
END
$$;
