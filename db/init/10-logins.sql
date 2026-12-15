SET log_min_error_statement = 'panic';
SET log_statement = 'none';
\set ON_ERROR_STOP on
\set loader_password `cat /run/secrets/pg_loader_password`
\set grafana_password `cat /run/secrets/pg_grafana_password`

SELECT length(:'loader_password') >= 16 AND length(:'grafana_password') >= 16 AS strong_enough \gset
\if :strong_enough
\else
DO $$ BEGIN RAISE EXCEPTION 'login passwords must be at least 16 characters'; END $$;
\endif

BEGIN;

REVOKE CONNECT, TEMPORARY ON DATABASE postgres FROM PUBLIC;
REVOKE CONNECT, TEMPORARY ON DATABASE template1 FROM PUBLIC;

CREATE ROLE loader LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT CONNECTION LIMIT 2
    PASSWORD :'loader_password';
GRANT aisoc_loader TO loader WITH INHERIT TRUE;
ALTER ROLE loader SET search_path = aisoc;
ALTER ROLE loader SET statement_timeout = '30s';

CREATE ROLE grafana LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT CONNECTION LIMIT 10
    PASSWORD :'grafana_password';
GRANT aisoc_reader TO grafana WITH INHERIT TRUE;
ALTER ROLE grafana SET search_path = aisoc;
ALTER ROLE grafana SET statement_timeout = '5s';
ALTER ROLE grafana SET default_transaction_read_only = on;

COMMIT;

\unset loader_password
\unset grafana_password
