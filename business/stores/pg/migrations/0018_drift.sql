-- Drift (docs/06, "Drift"): each difference between a site's declared
-- state and what its sentinels report, open until it matches again or the
-- declared state changes to match. At most one is open per site, part,
-- item and field, so opening one is a single INSERT ... ON CONFLICT DO
-- NOTHING. item_key carries the sentinel and interface where the item
-- belongs to one; sentinel_id is the sentinel whose report showed it.
-- Each opening and clearing is also a drift.* event, which alerts read.

CREATE TABLE drift (
	id           uuid        PRIMARY KEY,
	site_id      uuid        NOT NULL REFERENCES site (id) ON DELETE CASCADE,
	sentinel_id  uuid        NOT NULL REFERENCES sentinel (id) ON DELETE CASCADE,
	part         text        NOT NULL,
	item_key     text        NOT NULL,
	iface        text        NOT NULL DEFAULT '',
	item         text        NOT NULL,
	field        text        NOT NULL,
	declared     text        NOT NULL,
	observed     text        NOT NULL,
	version      integer     NOT NULL,
	opened_at    timestamptz NOT NULL,
	last_seen_at timestamptz NOT NULL,
	cleared_at   timestamptz,
	clear_reason text        NOT NULL DEFAULT ''
);

CREATE UNIQUE INDEX drift_open ON drift (site_id, part, item_key, field) WHERE cleared_at IS NULL;

CREATE INDEX drift_site_opened ON drift (site_id, opened_at DESC);
