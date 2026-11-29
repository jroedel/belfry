package proposaldb

import (
	"context"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"github.com/jroedel/belfry/business/domain/proposalbus"
)

func (s *Store) MailSubscriptions(ctx context.Context, personID uuid.UUID) (map[uuid.UUID]bool, error) {
	rows, err := s.db.Query(ctx, "SELECT site_id FROM proposal_subscription WHERE person_id = $1", personID)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	out := make(map[uuid.UUID]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	return out, err
}

func (s *Store) SetMailSubscription(ctx context.Context, personID, siteID uuid.UUID, on bool, at time.Time) error {
	var err error
	if on {
		_, err = s.db.Exec(ctx, `
			INSERT INTO proposal_subscription (person_id, site_id, subscribed_at) VALUES ($1, $2, $3)
			ON CONFLICT DO NOTHING`, personID, siteID, at)
	} else {
		_, err = s.db.Exec(ctx, "DELETE FROM proposal_subscription WHERE person_id = $1 AND site_id = $2", personID, siteID)
	}
	return err
}

// Unmailed is every waiting proposal made since since that hasn't been
// mailed, with its site's and sentinel's names.
func (s *Store) Unmailed(ctx context.Context, since time.Time) ([]proposalbus.Unmailed, error) {
	rows, err := s.db.Query(ctx, `
		SELECT p.id, site.name, coalesce(sn.name, ''), site.time_zone
		FROM proposal p JOIN site ON site.id = p.site_id LEFT JOIN sentinel sn ON sn.id = p.sentinel_id
		WHERE p.mailed_at IS NULL AND p.state = 'proposed' AND p.created_at >= $1
		ORDER BY p.created_at`, since)
	if err != nil {
		return nil, err
	}
	type row struct {
		ID                       uuid.UUID
		Site, Sentinel, TimeZone string
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[row])
	if err != nil {
		return nil, err
	}
	out := make([]proposalbus.Unmailed, 0, len(list))
	for _, r := range list {
		p, err := s.ByID(ctx, r.ID)
		if err != nil {
			return nil, err
		}
		out = append(out, proposalbus.Unmailed{Proposal: p, SiteName: r.Site, SentinelName: r.Sentinel, TimeZone: r.TimeZone})
	}
	return out, nil
}

func (s *Store) ClaimMail(ctx context.Context, id uuid.UUID, at time.Time) (bool, error) {
	tag, err := s.db.Exec(ctx, "UPDATE proposal SET mailed_at = $2 WHERE id = $1 AND mailed_at IS NULL", id, at)
	return tag.RowsAffected() == 1, err
}

// MailSubscribers is everyone subscribed to a site's proposals whose
// account is in use.
func (s *Store) MailSubscribers(ctx context.Context, siteID uuid.UUID) ([]proposalbus.Recipient, error) {
	rows, err := s.db.Query(ctx, `
		SELECT p.id, p.email FROM proposal_subscription ps JOIN person p ON p.id = ps.person_id
		WHERE ps.site_id = $1 AND NOT p.disabled ORDER BY p.id`, siteID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[proposalbus.Recipient])
}
