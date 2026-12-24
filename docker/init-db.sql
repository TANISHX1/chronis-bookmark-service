-- Creates a non-superuser runtime role so PostgreSQL Row-Level Security (RLS)
-- policies are strictly enforced for every application query.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'chronis_app') THEN
        CREATE ROLE chronis_app LOGIN PASSWORD 'chronis_app_dev' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END
$$;

GRANT CONNECT ON DATABASE chronis TO chronis_app;
GRANT USAGE ON SCHEMA public TO chronis_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO chronis_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO chronis_app;
