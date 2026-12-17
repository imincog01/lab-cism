#!/bin/sh
set -e
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" -v lab_password="$LAB_DB_PASSWORD" <<'EOSQL'
CREATE ROLE cism_lab LOGIN PASSWORD :'lab_password' NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE DATABASE cism_training OWNER cism_lab;
EOSQL
