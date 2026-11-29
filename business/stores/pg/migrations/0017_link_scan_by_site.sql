-- Adopting a site's declared state reads a week of its link rows and scans
-- (docs/06, "Adopt, then review"), and drift reads the newest of them every
-- minute. Their indexes lead with sentinel_id, so a site's rows meant one
-- index scan per sentinel; these lead with the site, as event's already
-- does. Made on the partitioned parents, so every month's partition gets
-- one, now and when it is made.

CREATE INDEX link_site_at ON link (site_id, at);

CREATE INDEX scan_site_at ON scan (site_id, at);
