-- The first migration, on purpose empty: it proves the runner, the lock and
-- schema_migrations on a fresh database before any table rides on them.
-- Tables arrive with the code that uses them (docs/02, "Storage in
-- Postgres"). Migrations only add; a destructive change takes two releases,
-- and its second migration starts with the line "-- migrate: breaking".
SELECT 1;
