-- Applied by deploy/api/migrate.sh AS aspm_owner after every migration run. Idempotent.
-- It is the single place that decides what aspm_app may do. New tables get NO privilege until this runs,
-- so a forgotten grant fails closed (the API cannot read the table) and an audit table can never be opened by accident.
--
--   audit_events   SELECT, INSERT only                       (tamper resistance: no UPDATE, DELETE, TRUNCATE)
--   alembic_version SELECT only
--   every other table in schema public: SELECT, INSERT, UPDATE, DELETE
--   sequences      USAGE, SELECT
--
-- No colons and no percent signs below: this file is also executed through database drivers that treat them specially.

DO $$
DECLARE
  r record;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_tables WHERE schemaname = 'public' AND tablename = 'audit_events') THEN
    RAISE EXCEPTION 'table public.audit_events does not exist: the audit guarantee cannot be established';
  END IF;

  FOR r IN SELECT tablename FROM pg_tables WHERE schemaname = 'public' LOOP
    EXECUTE 'REVOKE ALL ON TABLE public.' || quote_ident(r.tablename) || ' FROM PUBLIC';
    EXECUTE 'REVOKE ALL ON TABLE public.' || quote_ident(r.tablename) || ' FROM aspm_app';
    IF r.tablename = 'audit_events' THEN
      EXECUTE 'GRANT SELECT, INSERT ON TABLE public.' || quote_ident(r.tablename) || ' TO aspm_app';
    ELSIF r.tablename = 'alembic_version' THEN
      EXECUTE 'GRANT SELECT ON TABLE public.' || quote_ident(r.tablename) || ' TO aspm_app';
    ELSE
      EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.' || quote_ident(r.tablename) || ' TO aspm_app';
    END IF;
  END LOOP;

  FOR r IN SELECT sequencename FROM pg_sequences WHERE schemaname = 'public' LOOP
    EXECUTE 'REVOKE ALL ON SEQUENCE public.' || quote_ident(r.sequencename) || ' FROM PUBLIC';
    EXECUTE 'GRANT USAGE, SELECT ON SEQUENCE public.' || quote_ident(r.sequencename) || ' TO aspm_app';
  END LOOP;
END
$$;
