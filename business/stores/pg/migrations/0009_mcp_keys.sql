-- MCP keys (docs/03, "MCP authorization"): what Claude presents at /mcp,
-- each bound to one person. Like a session, only the secret's hash is kept.
-- A key is revoked, never deleted, so its audit entries keep naming
-- something.

CREATE TABLE mcp_key (
	id           uuid        PRIMARY KEY,
	person_id    uuid        NOT NULL REFERENCES person (id) ON DELETE CASCADE,
	name         text        NOT NULL,
	client_id    text        NOT NULL DEFAULT '',
	hash         bytea       NOT NULL,
	created_at   timestamptz NOT NULL,
	last_used_at timestamptz,
	revoked_at   timestamptz
);

CREATE INDEX mcp_key_person ON mcp_key (person_id);
