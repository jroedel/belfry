-- Sites, who may reach them, and invitations (docs/03, "Roles").
--
-- Owner is a role of its own, as decided for docs/03's open question, held
-- deployment-wide: an owner's membership names no site. Site admins and
-- viewers hold one row per site. The CHECK keeps the two shapes apart.

CREATE TABLE site (
	id          uuid        PRIMARY KEY,
	name        text        NOT NULL,
	time_zone   text        NOT NULL DEFAULT 'UTC',
	created_at  timestamptz NOT NULL,
	archived_at timestamptz
);

CREATE UNIQUE INDEX site_name ON site (lower(name)) WHERE archived_at IS NULL;

CREATE TABLE membership (
	person_id  uuid        NOT NULL REFERENCES person (id) ON DELETE CASCADE,
	site_id    uuid        REFERENCES site (id) ON DELETE CASCADE,
	role       text        NOT NULL CHECK (role IN ('owner', 'admin', 'viewer')),
	granted_by uuid,
	granted_at timestamptz NOT NULL,
	CHECK ((role = 'owner') = (site_id IS NULL))
);

-- One role per person per site, and one owner row per person.
CREATE UNIQUE INDEX membership_site ON membership (person_id, site_id) WHERE site_id IS NOT NULL;
CREATE UNIQUE INDEX membership_owner ON membership (person_id) WHERE site_id IS NULL;
CREATE INDEX membership_by_site ON membership (site_id);

CREATE TABLE invitation (
	id           uuid        PRIMARY KEY,
	site_id      uuid        NOT NULL REFERENCES site (id) ON DELETE CASCADE,
	email        text        NOT NULL,
	role         text        NOT NULL CHECK (role IN ('admin', 'viewer')),
	hash         bytea       NOT NULL,
	created_by   uuid        NOT NULL,
	created_at   timestamptz NOT NULL,
	expires_at   timestamptz NOT NULL,
	used_at      timestamptz,
	withdrawn_at timestamptz
);

CREATE INDEX invitation_site ON invitation (site_id, created_at DESC);

-- Whoever claimed the bootstrap before this migration becomes the owner it
-- promised. From now on the claim and the owner role are written together.
INSERT INTO membership (person_id, site_id, role, granted_at)
SELECT person_id, NULL, 'owner', claimed_at FROM bootstrap
ON CONFLICT DO NOTHING;
