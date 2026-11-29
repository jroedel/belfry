-- A site's saved Wi-Fi passwords (docs/05, "Credentials"): one per network
-- name, encrypted under a key from belfry's runtime secrets that is never
-- in the database, so a dump holds no readable password. key_id names that
-- key, so a second can replace the first without re-encrypting at once.
-- The site's id and the network name are bound into each ciphertext, so a
-- row copied elsewhere doesn't open.

CREATE TABLE wifi_password (
    site_id    uuid NOT NULL REFERENCES site (id),
    ssid       text NOT NULL,
    key_id     text NOT NULL,
    nonce      bytea NOT NULL,
    ciphertext bytea NOT NULL,
    set_by     uuid NOT NULL REFERENCES person (id),
    set_at     timestamptz NOT NULL,
    PRIMARY KEY (site_id, ssid)
);
