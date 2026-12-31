-- What each sentinel's last batch said is failing now (docs/05, "What is
-- sent"): a JSON list, NULL while it can't say or is too old to.
--
-- failing_at is when that batch arrived. The list counts only while it
-- equals last_seen_at: a previous binary, after a rollback, moves
-- last_seen_at on and leaves the list behind, and a stale list would clear
-- alerts that are still true.

ALTER TABLE sentinel ADD COLUMN failing jsonb, ADD COLUMN failing_at timestamptz;
