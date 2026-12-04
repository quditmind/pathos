#!/bin/sh
# Runs once, on first initialization of the postgres data volume.
# Creates:
#   governedcode_owner  - owns the governedcode database, runs migrations (governedcodectl)
#   governedcode_app    - least-privilege runtime role used by the API and jobs
#   keycloak      - owns the keycloak database
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
  -v owner_pw="$GOVERNED_CODE_DB_OWNER_PASSWORD" -v app_pw="$GOVERNED_CODE_DB_APP_PASSWORD" -v kc_pw="$KEYCLOAK_DB_PASSWORD" <<'SQL'
CREATE ROLE governedcode_owner LOGIN PASSWORD :'owner_pw';
CREATE ROLE governedcode_app LOGIN PASSWORD :'app_pw';
CREATE ROLE keycloak LOGIN PASSWORD :'kc_pw';
CREATE DATABASE governedcode OWNER governedcode_owner;
CREATE DATABASE keycloak OWNER keycloak;
REVOKE ALL ON DATABASE governedcode FROM PUBLIC;
REVOKE ALL ON DATABASE keycloak FROM PUBLIC;
GRANT CONNECT, TEMPORARY ON DATABASE governedcode TO governedcode_app;
\connect governedcode
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO governedcode_owner;
SQL
