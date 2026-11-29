-- Declared state (docs/06): each site's approved versions, numbered from
-- 1, and the one draft an admin works on before approving the next. A
-- version is never changed once written; a new one is approved instead,
-- so (site_id, version) is also what makes two approvals of the same draft
-- collide.

CREATE TABLE declared_version (
	site_id     uuid        NOT NULL REFERENCES site (id) ON DELETE CASCADE,
	version     integer     NOT NULL CHECK (version > 0),
	doc         jsonb       NOT NULL,
	approved_at timestamptz NOT NULL,
	approved_by uuid        REFERENCES person (id) ON DELETE SET NULL,
	note        text        NOT NULL DEFAULT '',
	PRIMARY KEY (site_id, version)
);

-- base_version is the version the draft was made from, 0 for a site with
-- none yet. findings are adoption's (docs/06, "Adopt, then review").
CREATE TABLE declared_draft (
	site_id      uuid        PRIMARY KEY REFERENCES site (id) ON DELETE CASCADE,
	base_version integer     NOT NULL CHECK (base_version >= 0),
	doc          jsonb       NOT NULL,
	findings     jsonb       NOT NULL DEFAULT '[]',
	made_at      timestamptz NOT NULL,
	made_by      uuid        REFERENCES person (id) ON DELETE SET NULL
);
