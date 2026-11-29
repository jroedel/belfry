-- Alert mail (docs/07, "Email"): who is told about a site's alerts, when
-- they would rather not be, what each of them has been sent, and the
-- single-use links that acknowledge an alert from a message.

-- A person's choice for a site. No row means the default: on for the
-- site's admins and for owners, off for viewers.
CREATE TABLE alert_subscription (
	person_id  uuid        NOT NULL REFERENCES person (id) ON DELETE CASCADE,
	site_id    uuid        NOT NULL REFERENCES site (id) ON DELETE CASCADE,
	subscribed boolean     NOT NULL,
	changed_at timestamptz NOT NULL,
	PRIMARY KEY (person_id, site_id)
);

-- A person's quiet hours, as minutes after midnight in each site's own
-- time zone. start > end runs through midnight (22:00 to 07:00).
CREATE TABLE alert_quiet (
	person_id    uuid    PRIMARY KEY REFERENCES person (id) ON DELETE CASCADE,
	start_minute integer NOT NULL CHECK (start_minute BETWEEN 0 AND 1439),
	end_minute   integer NOT NULL CHECK (end_minute BETWEEN 0 AND 1439),
	CHECK (start_minute <> end_minute)
);

-- What one person has been sent about one alert. A row is made for each
-- person subscribed when the alert is first seen (alert.notified_at), so
-- subscribing later doesn't bring old alerts.
CREATE TABLE alert_delivery (
	alert_id        uuid        NOT NULL REFERENCES alert (id) ON DELETE CASCADE,
	person_id       uuid        NOT NULL REFERENCES person (id) ON DELETE CASCADE,
	opened_sent_at  timestamptz,
	last_sent_at    timestamptz,
	reminders       integer     NOT NULL DEFAULT 0,
	cleared_sent_at timestamptz,
	PRIMARY KEY (alert_id, person_id)
);

-- An acknowledge link: the token's hash only, bound to the alert and the
-- person it was sent to, spent in one statement.
CREATE TABLE alert_ack_link (
	id         uuid        PRIMARY KEY,
	alert_id   uuid        NOT NULL REFERENCES alert (id) ON DELETE CASCADE,
	person_id  uuid        NOT NULL REFERENCES person (id) ON DELETE CASCADE,
	hash       bytea       NOT NULL,
	created_at timestamptz NOT NULL,
	expires_at timestamptz NOT NULL,
	used_at    timestamptz
);

CREATE INDEX alert_unnotified ON alert (opened_at) WHERE notified_at IS NULL;
