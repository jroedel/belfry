-- Mail about new proposals (docs/07, "Email"): a site's admins may ask for
-- one message per new proposal. Off by default, so a row means on. A
-- proposal is mailed once: mailed_at is claimed before it goes.

CREATE TABLE proposal_subscription (
    person_id     uuid        NOT NULL REFERENCES person (id) ON DELETE CASCADE,
    site_id       uuid        NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    subscribed_at timestamptz NOT NULL,
    PRIMARY KEY (person_id, site_id)
);

ALTER TABLE proposal ADD COLUMN mailed_at timestamptz;
