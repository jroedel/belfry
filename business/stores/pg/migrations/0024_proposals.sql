-- Proposals (docs/08, "A proposal's life"): what Claude asks a site's
-- admins to do, why, and what came of it. A proposal is proposed until an
-- admin approves or declines it, or it expires after 24 hours or when
-- overtaken. Approving a stance applies it at once; the stance it started
-- is kept here, and says whether it has finished or failed since.

CREATE TABLE proposal (
    id             uuid PRIMARY KEY,
    site_id        uuid NOT NULL REFERENCES site (id),
    sentinel_id    uuid REFERENCES sentinel (id),
    kind           text NOT NULL,
    params         jsonb NOT NULL,
    reasoning      text NOT NULL,
    effect         text NOT NULL,
    needs_password boolean NOT NULL DEFAULT false,
    undeclared     boolean NOT NULL DEFAULT false,
    by_kind        text NOT NULL,
    by_id          text NOT NULL,
    by_label       text NOT NULL,
    on_behalf_of   text NOT NULL DEFAULT '',
    created_at     timestamptz NOT NULL,
    expires_at     timestamptz NOT NULL,
    state          text NOT NULL,
    decided_at     timestamptz,
    decided_by     text NOT NULL DEFAULT '',
    decided_label  text NOT NULL DEFAULT '',
    note           text NOT NULL DEFAULT '',
    changed        boolean NOT NULL DEFAULT false,
    stance_id      uuid REFERENCES stance (id),
    result         text NOT NULL DEFAULT ''
);

CREATE INDEX proposal_site_created ON proposal (site_id, created_at DESC);
CREATE INDEX proposal_waiting ON proposal (expires_at) WHERE state = 'proposed';
