-- Alerts (docs/07): one per episode a rule fires on, updated while it
-- lasts, acknowledged by a person, cleared when the episode ends. At most
-- one open alert per rule, sentinel and episode, so opening one is a single
-- INSERT ... ON CONFLICT DO NOTHING. And each site's rules, NULL while it
-- uses belfry's defaults, like its probe targets.

CREATE TABLE alert (
	id                  uuid        PRIMARY KEY,
	site_id             uuid        NOT NULL REFERENCES site (id) ON DELETE CASCADE,
	sentinel_id         uuid        NOT NULL REFERENCES sentinel (id) ON DELETE CASCADE,
	rule                text        NOT NULL,
	episode             text        NOT NULL DEFAULT '',
	urgent              boolean     NOT NULL DEFAULT false,
	summary             text        NOT NULL,
	opened_at           timestamptz NOT NULL,
	last_event_at       timestamptz NOT NULL,
	acknowledged_at     timestamptz,
	acknowledged_by     uuid        REFERENCES person (id) ON DELETE SET NULL,
	cleared_at          timestamptz,
	reminders           integer     NOT NULL DEFAULT 0,
	notified_at         timestamptz,
	cleared_notified_at timestamptz
);

CREATE UNIQUE INDEX alert_open ON alert (rule, sentinel_id, episode) WHERE cleared_at IS NULL;

CREATE INDEX alert_site_opened ON alert (site_id, opened_at DESC);

ALTER TABLE site ADD COLUMN alert_rules jsonb;
