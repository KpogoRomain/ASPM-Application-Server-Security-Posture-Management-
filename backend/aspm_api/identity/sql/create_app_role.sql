-- Create the application database role. Run once, as a PostgreSQL superuser, in psql:
--
--   psql -d <identity database> -f backend/aspm_api/identity/sql/create_app_role.sql
--   \password aspm_app          <- psql asks for the password twice; it never appears in a file,
--                                  in shell history or in chat
--
-- The role must NOT own the identity tables (the migration user does), otherwise the
-- "INSERT and SELECT only on audit_events" rule would mean nothing. Then apply the grants:
--
--   ASPM_IDENTITY_DB_URL=<url of the migration user> python -m aspm_api.identity.migrate grants
--
-- and point the API at the identity database as aspm_app (ASPM_IDENTITY_DB_URL of the API process).
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aspm_app') THEN
    CREATE ROLE aspm_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
  END IF;
END $$;
GRANT USAGE ON SCHEMA public TO aspm_app;
