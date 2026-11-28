-- OAuth authorization codes (docs/03, "MCP authorization"): issued when a
-- person approves a client, redeemed once at the token endpoint for an MCP
-- key. Kept as a hash, like every credential; claimed in one statement.

CREATE TABLE oauth_code (
	id           uuid        PRIMARY KEY,
	person_id    uuid        NOT NULL REFERENCES person (id) ON DELETE CASCADE,
	hash         bytea       NOT NULL,
	client_id    text        NOT NULL,
	client_name  text        NOT NULL,
	redirect_uri text        NOT NULL,
	challenge    text        NOT NULL,
	created_at   timestamptz NOT NULL,
	expires_at   timestamptz NOT NULL,
	used_at      timestamptz
);
