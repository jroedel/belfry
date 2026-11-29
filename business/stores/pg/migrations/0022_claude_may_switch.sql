-- Whether Claude may change how a site's sentinels connect, and check and
-- scan on demand, without asking (docs/08, "Investigating directly"). On
-- by default; any of the site's admins turns it off in the site's settings.

ALTER TABLE site ADD COLUMN claude_may_switch boolean NOT NULL DEFAULT true;
