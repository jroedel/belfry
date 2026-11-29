-- Events grouped into episodes (docs/07): the key that ties "DoT failing"
-- to the "DoT recovered" that ends it, empty for an event that stands
-- alone. And what belfry last said about each sentinel's reporting, so
-- sentinel.silent, sentinel.offline and sentinel.back are each said once.

ALTER TABLE event ADD COLUMN episode text NOT NULL DEFAULT '';

CREATE INDEX event_site_episode ON event (site_id, episode, at DESC);

ALTER TABLE sentinel ADD COLUMN health text NOT NULL DEFAULT 'reporting';
