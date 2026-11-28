-- Sentinels: how one is enrolled, its keys, and what it reports (docs/05).
--
-- An enrolment code is stored only as a hash, and claimed in one statement.
-- A sentinel's keys are their own record (docs/02), so a sentinel can be
-- given new ones later without a new sentinel; for now each has one.

CREATE TABLE enrolment_code (
	id          uuid        PRIMARY KEY,
	site_id     uuid        NOT NULL REFERENCES site (id) ON DELETE CASCADE,
	hash        bytea       NOT NULL UNIQUE,
	name        text        NOT NULL,
	profile     text        NOT NULL,
	created_by  uuid        NOT NULL,
	created_at  timestamptz NOT NULL,
	expires_at  timestamptz NOT NULL,
	used_at     timestamptz,
	sentinel_id uuid
);

CREATE INDEX enrolment_code_site ON enrolment_code (site_id, created_at DESC);

CREATE TABLE sentinel (
	id              uuid        PRIMARY KEY,
	site_id         uuid        NOT NULL REFERENCES site (id),
	name            text        NOT NULL,
	profile         text        NOT NULL,
	enrolled_at     timestamptz NOT NULL,
	retired_at      timestamptz,
	version         text        NOT NULL DEFAULT '',
	os              text        NOT NULL DEFAULT '',
	arch            text        NOT NULL DEFAULT '',
	hostname        text        NOT NULL DEFAULT '',
	last_seq        bigint      NOT NULL DEFAULT 0,
	last_seen_at    timestamptz,
	clock_offset_ms bigint      NOT NULL DEFAULT 0
);

-- A name is one sentinel's at a time; a retired sentinel frees it.
CREATE UNIQUE INDEX sentinel_name ON sentinel (site_id, name) WHERE retired_at IS NULL;

CREATE TABLE sentinel_key (
	id          uuid        PRIMARY KEY,
	sentinel_id uuid        NOT NULL REFERENCES sentinel (id) ON DELETE CASCADE,
	sign_key    bytea       NOT NULL CHECK (length(sign_key) = 32),
	seal_key    bytea       NOT NULL CHECK (length(seal_key) = 32),
	created_at  timestamptz NOT NULL,
	revoked_at  timestamptz
);

CREATE UNIQUE INDEX sentinel_key_live ON sentinel_key (sentinel_id) WHERE revoked_at IS NULL;

-- What sentinels report, partitioned by month on the time it happened
-- (docs/02, "Storage in Postgres"). belfry makes each month's partitions
-- ahead of time; retention will drop whole months. No foreign keys, for
-- the same reason the audit log has none: dropping a partition must not
-- have to look anywhere else. seq is the sentinel's own sequence number.

CREATE TABLE observation (
	sentinel_id uuid             NOT NULL,
	site_id     uuid             NOT NULL,
	at          timestamptz      NOT NULL,
	seq         bigint           NOT NULL,
	iface       text             NOT NULL DEFAULT '',
	metric      text             NOT NULL,
	stance      text             NOT NULL DEFAULT '',
	n           integer          NOT NULL,
	min         double precision NOT NULL,
	max         double precision NOT NULL,
	mean        double precision NOT NULL,
	last        double precision NOT NULL
) PARTITION BY RANGE (at);

CREATE INDEX observation_sentinel_at ON observation (sentinel_id, metric, at DESC);

CREATE TABLE event (
	sentinel_id uuid        NOT NULL,
	site_id     uuid        NOT NULL,
	at          timestamptz NOT NULL,
	seq         bigint      NOT NULL,
	iface       text        NOT NULL DEFAULT '',
	type        text        NOT NULL,
	body        jsonb
) PARTITION BY RANGE (at);

CREATE INDEX event_sentinel_at ON event (sentinel_id, at DESC);
CREATE INDEX event_site_at ON event (site_id, at DESC);

CREATE TABLE log_line (
	sentinel_id uuid        NOT NULL,
	site_id     uuid        NOT NULL,
	at          timestamptz NOT NULL,
	seq         bigint      NOT NULL,
	source      text        NOT NULL DEFAULT '',
	line        text        NOT NULL
) PARTITION BY RANGE (at);

CREATE INDEX log_line_sentinel_at ON log_line (sentinel_id, at DESC);

CREATE TABLE link (
	sentinel_id uuid        NOT NULL,
	site_id     uuid        NOT NULL,
	at          timestamptz NOT NULL,
	seq         bigint      NOT NULL,
	iface       text        NOT NULL DEFAULT '',
	state       jsonb       NOT NULL
) PARTITION BY RANGE (at);

CREATE INDEX link_sentinel_at ON link (sentinel_id, iface, at DESC);

CREATE TABLE scan (
	sentinel_id uuid        NOT NULL,
	site_id     uuid        NOT NULL,
	at          timestamptz NOT NULL,
	seq         bigint      NOT NULL,
	iface       text        NOT NULL DEFAULT '',
	aps         jsonb       NOT NULL
) PARTITION BY RANGE (at);

CREATE INDEX scan_sentinel_at ON scan (sentinel_id, at DESC);
