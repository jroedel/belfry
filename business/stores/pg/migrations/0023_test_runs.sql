-- Test runs (docs/02, "Test run"): an active test's parameters, its
-- stance, and the summary the sentinel sent when it finished; and its
-- samples, one per join of a join loop (later, one per second of a
-- walkabout). A run belongs to the stance that ran it. Samples are kept 90
-- days, in monthly partitions belfry makes itself, like observations; the
-- runs, with their summaries, for two years (docs/06, "Retention").

CREATE TABLE test_run (
    id          uuid PRIMARY KEY,
    site_id     uuid NOT NULL REFERENCES site (id),
    sentinel_id uuid NOT NULL REFERENCES sentinel (id),
    stance_id   uuid NOT NULL REFERENCES stance (id),
    kind        text NOT NULL,
    params      jsonb,
    started_at  timestamptz NOT NULL,
    finished_at timestamptz,
    summary     jsonb
);

CREATE UNIQUE INDEX test_run_stance ON test_run (stance_id);
CREATE INDEX test_run_site_started ON test_run (site_id, started_at DESC);

CREATE TABLE test_sample (
	sentinel_id uuid        NOT NULL,
	site_id     uuid        NOT NULL,
	run_id      uuid        NOT NULL,
	at          timestamptz NOT NULL,
	seq         bigint      NOT NULL,
	iface       text        NOT NULL DEFAULT '',
	type        text        NOT NULL DEFAULT '',
	body        jsonb
) PARTITION BY RANGE (at);

CREATE INDEX test_sample_run_at ON test_sample (run_id, at);
