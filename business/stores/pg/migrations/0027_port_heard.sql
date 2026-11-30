-- Port listen (docs/04, R8): each sentinel sends, every minute and for
-- each wired interface it hears, what arrived on its port without asking
-- (spanning-tree BPDUs, its LLDP neighbour, DHCP servers' replies, router
-- advertisements). Drift reads the last 15 minutes of them for the Port
-- part of the declared state, and adoption a week. Partitioned by month
-- like link and scan, whose partitions KeepPartitions makes.

CREATE TABLE port_heard (
	sentinel_id uuid        NOT NULL,
	site_id     uuid        NOT NULL,
	at          timestamptz NOT NULL,
	seq         bigint      NOT NULL,
	iface       text        NOT NULL DEFAULT '',
	heard       jsonb       NOT NULL
) PARTITION BY RANGE (at);

CREATE INDEX port_heard_site_at ON port_heard (site_id, at);

CREATE INDEX port_heard_sentinel_at ON port_heard (sentinel_id, iface, at DESC);
