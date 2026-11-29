-- Walkabouts (docs/04, "Stances"; docs/09, "On a phone"). A site's places
-- are the names a person tags during a walkabout: "kitchen", "hall,
-- upstairs". They are kept in order, as the admins arranged them, on the
-- site's row.
--
-- A tag says "now in this place", from the time it was tapped. belfry
-- sends the run's current tag to the sentinel as place.tag, and the
-- sentinel stamps each sample with it; tag_sent is the id of the last
-- place.tag the sentinel answered, so belfry knows when there is a newer
-- one to send. A tag undone within its minute (undone_at) counts for
-- nothing: its samples belong to the tag before it.

ALTER TABLE site ADD COLUMN places text[] NOT NULL DEFAULT '{}';

CREATE TABLE place_tag (
    id        uuid PRIMARY KEY,
    run_id    uuid NOT NULL REFERENCES test_run (id),
    place     text NOT NULL,
    at        timestamptz NOT NULL,
    by_kind   text NOT NULL,
    by_id     text NOT NULL,
    by_label  text NOT NULL,
    undone_at timestamptz
);

CREATE INDEX place_tag_run_at ON place_tag (run_id, at);

ALTER TABLE test_run ADD COLUMN tag_sent text NOT NULL DEFAULT '';
