-- What each of a sentinel's interfaces can do, as it last said (docs/04,
-- "Hardware"): a JSON list of wire.Capability. NULL until a sentinel new
-- enough to say has said; belfry offers stances only by what it holds.

ALTER TABLE sentinel ADD COLUMN capabilities jsonb;
