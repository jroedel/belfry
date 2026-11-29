package alertbus

import (
	"context"
	"errors"
	"fmt"
	"time"
	"uuid"

	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/business/domain/userbus"
	"github.com/jroedel/belfry/foundation/credential"
	"github.com/jroedel/belfry/foundation/pgdb"
)

// Who is told, and when (docs/07, "Email"). These are a person's own
// settings, changed on their own page; like their MCP keys' names, they
// change nothing at a site, so they are not in the site's audit log.

// Subscription is whether a person gets a site's alert mail.
type Subscription struct {
	Subscribed bool
	// Default is whether that is the default for their role, rather than
	// their own choice.
	Default bool
}

// defaultFor is whether a person is subscribed to a site's alerts without
// having said: owners and the site's admins are, viewers aren't. Owners
// count as admins of every site, and a site's creator is an owner who
// holds no role there, so without them nobody might hear of a new site's
// alerts.
func defaultFor(a sitebus.Access, siteID uuid.UUID) bool {
	return a.CanAdmin(siteID)
}

// Subscriptions is the person's choice for each site they may see.
func (b *Business) Subscriptions(ctx context.Context, personID uuid.UUID, a sitebus.Access, sites []uuid.UUID) (map[uuid.UUID]Subscription, error) {
	chosen, err := b.storer.Subscriptions(ctx, personID)
	if err != nil {
		return nil, fmt.Errorf("reading subscriptions: %w", err)
	}
	out := map[uuid.UUID]Subscription{}
	for _, site := range sites {
		if !a.CanView(site) {
			continue
		}
		on, ok := chosen[site]
		if !ok {
			on = defaultFor(a, site)
		}
		out[site] = Subscription{Subscribed: on, Default: !ok}
	}
	return out, nil
}

// SetSubscription records whether the person wants a site's alert mail.
func (b *Business) SetSubscription(ctx context.Context, now time.Time, personID uuid.UUID, a sitebus.Access, siteID uuid.UUID, on bool) error {
	if !a.CanView(siteID) {
		return sitebus.ErrNotFound
	}
	if err := b.storer.SetSubscription(ctx, personID, siteID, on, now); err != nil {
		return fmt.Errorf("changing a subscription: %w", err)
	}
	return nil
}

// QuietHours is the person's quiet hours, nil for none.
func (b *Business) QuietHours(ctx context.Context, personID uuid.UUID) (*Quiet, error) {
	q, err := b.storer.Quiet(ctx, personID)
	if err != nil {
		return nil, fmt.Errorf("reading quiet hours: %w", err)
	}
	return q, nil
}

// SetQuietHours sets the person's quiet hours; nil removes them.
func (b *Business) SetQuietHours(ctx context.Context, personID uuid.UUID, q *Quiet) error {
	if q != nil {
		clean, err := q.Check()
		if err != nil {
			return err
		}
		q = &clean
	}
	if err := b.storer.SetQuiet(ctx, personID, q); err != nil {
		return fmt.Errorf("changing quiet hours: %w", err)
	}
	return nil
}

// Acknowledging from a message -------------------------------------------

// AckLink is an acknowledge link as kept: its token's hash, not the token.
type AckLink struct {
	ID, AlertID, PersonID uuid.UUID
	Hash                  []byte
	CreatedAt, ExpiresAt  time.Time
	UsedAt                time.Time
}

// LinkView is what an acknowledge link's page shows.
type LinkView struct {
	Alert    Alert
	SiteName string
	Person   userbus.Person
}

// ByLink reads the alert an acknowledge link is for. A token that is
// malformed, wrong, spent or expired, or whose person is disabled, is
// ErrNotFound, whichever it was. Reading it changes nothing: a mail
// scanner that opens the link acknowledges nothing.
func (b *Business) ByLink(ctx context.Context, now time.Time, token string) (LinkView, error) {
	id, secret, err := credential.Split(token)
	if err != nil {
		return LinkView{}, ErrNotFound
	}
	l, view, err := b.storer.AckLink(ctx, id)
	switch {
	case errors.Is(err, ErrNotFound):
		return LinkView{}, ErrNotFound
	case err != nil:
		return LinkView{}, fmt.Errorf("reading an acknowledge link: %w", err)
	case !credential.Verify(l.Hash, secret), !l.UsedAt.IsZero(), !now.Before(l.ExpiresAt), view.Person.Disabled:
		return LinkView{}, ErrNotFound
	}
	return view, nil
}

// AcknowledgeByLink acknowledges the link's alert as the person it was
// sent to, and spends the link. That person must still be an admin of the
// site; the link is theirs, so nobody signs in.
func (b *Business) AcknowledgeByLink(ctx context.Context, now time.Time, token string) (LinkView, error) {
	view, err := b.ByLink(ctx, now, token)
	if err != nil {
		return LinkView{}, err
	}
	if b.accessOf == nil {
		return LinkView{}, errors.New("alerts can't read a person's access")
	}
	a, err := b.accessOf(ctx, view.Person.ID)
	switch {
	case err != nil:
		return LinkView{}, fmt.Errorf("reading access: %w", err)
	case !a.CanAdmin(view.Alert.SiteID):
		return LinkView{}, sitebus.ErrForbidden
	}

	id, _, _ := credential.Split(token)
	err = b.inTx(ctx, func(tx pgdb.DB) error {
		store := b.storer.WithTx(tx)
		spent, err := store.UseAckLink(ctx, id, now)
		switch {
		case err != nil:
			return err
		case !spent:
			return ErrNotFound
		}
		return b.acknowledgeIn(ctx, tx, store, now, view.Person, view.Alert, "by the link in an alert's email")
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return LinkView{}, ErrNotFound
		}
		return LinkView{}, fmt.Errorf("acknowledging by link: %w", err)
	}
	return view, nil
}

// acknowledgeIn records the acknowledgement inside tx, with its audit
// entry, and clears an alert whose rule clears on acknowledgement. An
// alert acknowledged or cleared already changes nothing.
func (b *Business) acknowledgeIn(ctx context.Context, tx pgdb.DB, store Storer, now time.Time, actor userbus.Person, al Alert, reason string) error {
	ok, err := store.Acknowledge(ctx, al.ID, actor.ID, now)
	if err != nil || !ok {
		return err
	}
	if clearsOnAcknowledge(al.Rule) {
		if err := store.Clear(ctx, al.ID, now); err != nil {
			return err
		}
	}
	return b.audit.NewWithTx(tx).Record(ctx, auditbus.Entry{
		Actor:      auditbus.Actor{Kind: auditbus.ActorPerson, ID: actor.ID.String(), Label: actor.Label()},
		Verb:       auditbus.AlertAcknowledge,
		SiteID:     al.SiteID,
		ObjectType: "alert",
		ObjectID:   al.ID.String(),
		Before:     auditbus.JSON(map[string]string{"rule": al.Rule.String(), "summary": al.Summary}),
		Reason:     reason,
	})
}

// Reread is al as it is now, after a change.
func (b *Business) Reread(ctx context.Context, al Alert) (Alert, error) {
	now, err := b.storer.Alert(ctx, al.ID)
	if err != nil {
		return al, fmt.Errorf("reading an alert: %w", err)
	}
	return now, nil
}
