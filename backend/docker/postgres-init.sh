#!/bin/sh
# F-13: dulu password role DB lab ditulis hardcoded di file SQL (postgres-init.sql).
# Sekarang password diambil dari environment variable LAB_DB_PASSWORD (di-set lewat
# .env / secret manager), jadi tidak ada kredensial yang ter-commit di repo.
# F-18: role cism_lab dibuat NOSUPERUSER/NOCREATEDB/NOCREATEROLE (least privilege),
# sehingga bila endpoint lab dieksploitasi dampaknya terbatas di database training.
set -e
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" -v lab_password="$LAB_DB_PASSWORD" <<'EOSQL'
CREATE ROLE cism_lab LOGIN PASSWORD :'lab_password' NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE DATABASE cism_training OWNER cism_lab;
EOSQL
