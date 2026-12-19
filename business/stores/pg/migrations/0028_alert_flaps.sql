-- Flap damping (docs/07, "Noise"): an alert that would open again within
-- 15 minutes of the same rule, sentinel and episode clearing reopens that
-- alert instead, and counts it here. The previous binary doesn't read it.

ALTER TABLE alert ADD COLUMN flaps integer NOT NULL DEFAULT 0;

CREATE INDEX alert_recently_cleared ON alert (rule, sentinel_id, episode, cleared_at DESC) WHERE cleared_at IS NOT NULL;
