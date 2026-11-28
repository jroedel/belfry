-- The audit log and the security log (docs/03, "The audit log").
--
-- Append-only: no code path updates or deletes a row, except retention,
-- which drops what is older than the period docs/06 gives (two years for
-- audit, one for security). No foreign keys: an entry outlives the person,
-- site or sentinel it names, which is why the actor's label is kept.

CREATE TABLE audit_entry (
	id                uuid        PRIMARY KEY,
	at                timestamptz NOT NULL,
	actor_kind        text        NOT NULL,
	actor_id          text        NOT NULL DEFAULT '',
	actor_on_behalf_of text       NOT NULL DEFAULT '',
	actor_label       text        NOT NULL DEFAULT '',
	verb              text        NOT NULL,
	site_id           uuid,
	object_type       text        NOT NULL DEFAULT '',
	object_id         text        NOT NULL DEFAULT '',
	before            jsonb,
	after             jsonb,
	reason            text        NOT NULL DEFAULT ''
);

CREATE INDEX audit_entry_site_at ON audit_entry (site_id, at DESC);
CREATE INDEX audit_entry_at ON audit_entry (at DESC);

CREATE TABLE security_log (
	id        uuid        PRIMARY KEY,
	at        timestamptz NOT NULL,
	kind      text        NOT NULL,
	person_id text        NOT NULL DEFAULT '',
	address   text        NOT NULL DEFAULT '',
	source    text        NOT NULL DEFAULT '',
	detail    text        NOT NULL DEFAULT ''
);

CREATE INDEX security_log_at ON security_log (at DESC);
CREATE INDEX security_log_address_at ON security_log (lower(address), at DESC);
