-- Active stances (docs/04, "Stances"): each one belfry asked a sentinel to
-- run, who asked and why, and how it ended. A stance is live until
-- ended_at is set, and a sentinel has at most one live stance. belfry
-- sends stance.set until the sentinel answers it, and stance.stop while a
-- stop is asked for; both are worked out from these rows (docs/05,
-- "Commands").
--
-- sealed is a network password sealed to the sentinel's key, kept only
-- until the sentinel has accepted the stance.

CREATE TABLE stance (
    id                uuid PRIMARY KEY,
    sentinel_id       uuid NOT NULL REFERENCES sentinel (id),
    site_id           uuid NOT NULL REFERENCES site (id),
    kind              text NOT NULL,
    params            jsonb,
    sealed            bytea,
    until             timestamptz NOT NULL,
    audit_id          uuid NOT NULL,
    by_kind           text NOT NULL,
    by_id             text NOT NULL,
    by_label          text NOT NULL,
    on_behalf_of      text NOT NULL DEFAULT '',
    reason            text NOT NULL DEFAULT '',
    created_at        timestamptz NOT NULL,
    accepted_at       timestamptz,
    stop_requested_at timestamptz,
    ended_at          timestamptz,
    end_reason        text NOT NULL DEFAULT ''
);

CREATE UNIQUE INDEX stance_live ON stance (sentinel_id) WHERE ended_at IS NULL;
CREATE INDEX stance_site_created ON stance (site_id, created_at DESC);

-- The active stance a sentinel last reported in a batch, NULL while it
-- reports none (passive, or a sentinel from before stances).
ALTER TABLE sentinel ADD COLUMN reported_stance jsonb;
