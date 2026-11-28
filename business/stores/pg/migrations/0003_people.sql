-- People, their sign-in codes and sessions, and the claim on the bootstrap
-- secret (docs/03, "Signing in").
--
-- Every secret is stored as a SHA-256 of itself, never in a form that could
-- be presented back. Times are timestamptz, stored in UTC.

CREATE TABLE person (
	id         uuid        PRIMARY KEY,
	email      text        NOT NULL,
	name       text        NOT NULL DEFAULT '',
	disabled   boolean     NOT NULL DEFAULT false,
	created_at timestamptz NOT NULL
);

-- One person per address, however it is capitalised.
CREATE UNIQUE INDEX person_email ON person (lower(email));

CREATE TABLE signin_code (
	id         uuid        PRIMARY KEY,
	person_id  uuid        NOT NULL REFERENCES person (id) ON DELETE CASCADE,
	hash       bytea       NOT NULL,
	tries      integer     NOT NULL DEFAULT 0,
	created_at timestamptz NOT NULL,
	expires_at timestamptz NOT NULL,
	used_at    timestamptz
);

CREATE INDEX signin_code_person ON signin_code (person_id, created_at DESC);

CREATE TABLE session (
	id           uuid        PRIMARY KEY,
	person_id    uuid        NOT NULL REFERENCES person (id) ON DELETE CASCADE,
	hash         bytea       NOT NULL,
	created_at   timestamptz NOT NULL,
	expires_at   timestamptz NOT NULL,
	last_seen_at timestamptz NOT NULL
);

CREATE INDEX session_person ON session (person_id);

-- The bootstrap secret's single use (docs/03, "The first owner"): one row,
-- ever. Claiming it is one INSERT … ON CONFLICT DO NOTHING.
CREATE TABLE bootstrap (
	id         integer     PRIMARY KEY CHECK (id = 1),
	person_id  uuid        NOT NULL REFERENCES person (id),
	claimed_at timestamptz NOT NULL
);
