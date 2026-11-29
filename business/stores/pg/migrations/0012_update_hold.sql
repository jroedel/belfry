-- Self-update (docs/11): the highest version a site's sentinels may install,
-- NULL for no hold; and when a person asked a sentinel to look for an update
-- now, cleared when it answers.

ALTER TABLE site ADD COLUMN update_hold text;
ALTER TABLE sentinel ADD COLUMN update_check_requested_at timestamptz;
