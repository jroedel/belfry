package userbus

import (
	"context"
	"crypto/subtle"
	"fmt"
	"strings"
	"time"

	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/foundation/pgdb"
)

// The first owner (docs/03, "The first owner"). The config holds a one-time
// bootstrap secret. Whoever presents it, and then signs in with a code sent
// to the address they gave, becomes the first owner, and the secret stops
// working.
//
// Two steps, because the address could be mistyped: the claim is made when
// the code is redeemed, not when the secret is presented. Until then the
// secret still works, so a typo costs a second try rather than a database
// edit. The claim is one row, inserted with ON CONFLICT DO NOTHING, so two
// people racing with the secret can't both win.
//
// The owner role itself is sitebus's: it grants it to whoever holds the
// claim.

// BootstrapRequest checks the secret and, while the bootstrap is unclaimed,
// ensures a person for email and returns a sign-in code for them.
func (b *Business) BootstrapRequest(ctx context.Context, now time.Time, configured, presented, email, name, source string) (SignInRequest, error) {
	if err := b.checkBootstrap(ctx, configured, presented); err != nil {
		return SignInRequest{}, err
	}

	if _, err := b.EnsurePerson(ctx, now, email, name); err != nil {
		return SignInRequest{}, err
	}

	return b.RequestSignIn(ctx, now, email, source)
}

// ClaimBootstrap makes p the bootstrap's claimant, with its audit entry, in
// one transaction. It reports false, with no error, when someone claimed it
// first.
func (b *Business) ClaimBootstrap(ctx context.Context, now time.Time, configured, presented string, p Person) (bool, error) {
	if err := b.checkBootstrap(ctx, configured, presented); err != nil {
		return false, err
	}

	var claimed bool
	err := b.inTx(ctx, func(tx pgdb.DB) error {
		var err error
		claimed, err = b.storer.WithTx(tx).ClaimBootstrap(ctx, p.ID, now)
		if err != nil || !claimed {
			return err
		}

		if b.onClaim != nil {
			if err := b.onClaim(ctx, tx, now, p); err != nil {
				return err
			}
		}

		return b.audit.NewWithTx(tx).Record(ctx, auditbus.Entry{
			Actor:      auditbus.Actor{Kind: auditbus.ActorPerson, ID: p.ID.String(), Label: p.Label()},
			Verb:       auditbus.OwnerBootstrap,
			ObjectType: "person",
			ObjectID:   p.ID.String(),
			Reason:     "signed in with the bootstrap secret",
		})
	})
	if err != nil {
		return false, fmt.Errorf("claiming the bootstrap: %w", err)
	}

	return claimed, nil
}

// OnBootstrapClaim sets fn to run inside the claim's transaction, after the
// claim and before its audit entry. sitebus uses it to make the claimant an
// owner: roles are sitebus's, and userbus can't import it, so the claim and
// the role it grants still commit together or not at all. Call it once,
// before serving.
func (b *Business) OnBootstrapClaim(fn func(ctx context.Context, tx pgdb.DB, now time.Time, p Person) error) {
	b.onClaim = fn
}

// BootstrapOpen reports whether the bootstrap page should be offered: a
// secret is configured and nobody has claimed it.
func (b *Business) BootstrapOpen(ctx context.Context, configured string) (bool, error) {
	if strings.TrimSpace(configured) == "" {
		return false, nil
	}

	claimed, err := b.storer.BootstrapClaimed(ctx)
	if err != nil {
		return false, fmt.Errorf("reading the bootstrap: %w", err)
	}

	return !claimed, nil
}

func (b *Business) checkBootstrap(ctx context.Context, configured, presented string) error {
	open, err := b.BootstrapOpen(ctx, configured)
	switch {
	case err != nil:
		return err
	case !open:
		return ErrBootstrapClaimed
	case subtle.ConstantTimeCompare([]byte(strings.TrimSpace(configured)), []byte(strings.TrimSpace(presented))) != 1:
		return ErrDenied
	}

	return nil
}
