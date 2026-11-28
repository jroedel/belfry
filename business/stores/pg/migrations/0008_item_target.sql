-- Which server an observation or an event is about, when there is one: the
-- DNS server a probe.dns.ms measured, the time server behind a
-- clock.offset_ms (docs/04, "Passive"). Empty for everything else, and for
-- rows from sentinels that don't send it.
--
-- Added to the partitioned parents, which adds it to every partition.

ALTER TABLE observation ADD COLUMN target text NOT NULL DEFAULT '';
ALTER TABLE event ADD COLUMN target text NOT NULL DEFAULT '';
