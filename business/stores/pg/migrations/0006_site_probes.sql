-- A site's probe targets (docs/04, "Probe targets").
--
-- NULL means the site uses belfry's defaults, which belfry works out when it
-- is asked rather than copying into each site. A site that never changed
-- them follows the defaults when a later belfry changes them; a site that
-- did keeps its own.

ALTER TABLE site ADD COLUMN probes jsonb;
