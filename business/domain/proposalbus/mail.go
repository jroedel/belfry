package proposalbus

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"uuid"

	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/foundation/mail"
)

// Mail about new proposals (docs/07, "Email"): a site's admins may ask for
// one message per new proposal, with a link to it. Off by default; like
// alert mail, it is a person's own setting, changed on their page, and not
// in the site's audit log. Each proposal is mailed once, to the admins
// subscribed when the sweep first sees it, at once: an admin who asked
// for these wants to know a decision is waiting. Its text is Claude's, so
// it goes out as plain text with links taken apart.

// mailWindow is how old a proposal may be and still be mailed: one older
// has waited its 24 hours.
const mailWindow = life

// Recipient is a person subscribed to a site's proposals.
type Recipient struct {
	PersonID uuid.UUID
	Email    string
}

// Unmailed is a proposal not yet mailed, with the names its message uses.
type Unmailed struct {
	Proposal
	SiteName, SentinelName, TimeZone string
}

// MailStorer keeps who wants proposal mail, and what was mailed.
type MailStorer interface {
	MailSubscriptions(ctx context.Context, personID uuid.UUID) (map[uuid.UUID]bool, error)
	SetMailSubscription(ctx context.Context, personID, siteID uuid.UUID, on bool, at time.Time) error
	Unmailed(ctx context.Context, since time.Time) ([]Unmailed, error)
	ClaimMail(ctx context.Context, id uuid.UUID, at time.Time) (bool, error)
	MailSubscribers(ctx context.Context, siteID uuid.UUID) ([]Recipient, error)
}

// UseMail sets how proposals are mailed: the relay, belfry's address for
// the links, and each person's access, so only someone still an admin of
// the site is mailed. Once, while wiring; without it nothing is mailed.
func (b *Business) UseMail(sender mail.Sender, baseURL string, accessOf func(ctx context.Context, personID uuid.UUID) (sitebus.Access, error)) {
	b.mail, b.baseURL, b.accessOf = sender, baseURL, accessOf
}

// MailSubscriptions is whether the person gets each site's proposal mail,
// for the sites they administer.
func (b *Business) MailSubscriptions(ctx context.Context, personID uuid.UUID, a sitebus.Access, sites []uuid.UUID) (map[uuid.UUID]bool, error) {
	chosen, err := b.storer.MailSubscriptions(ctx, personID)
	if err != nil {
		return nil, fmt.Errorf("reading proposal mail: %w", err)
	}
	out := map[uuid.UUID]bool{}
	for _, site := range sites {
		if a.CanAdmin(site) {
			out[site] = chosen[site]
		}
	}
	return out, nil
}

// SetMailSubscription turns a site's proposal mail on or off for the
// person, an admin of it.
func (b *Business) SetMailSubscription(ctx context.Context, now time.Time, personID uuid.UUID, a sitebus.Access, siteID uuid.UUID, on bool) error {
	switch {
	case !a.CanView(siteID):
		return sitebus.ErrNotFound
	case !a.CanAdmin(siteID):
		return fmt.Errorf("%w: proposals are decided by a site's admins, so only they are mailed them", sitebus.ErrForbidden)
	}
	if err := b.storer.SetMailSubscription(ctx, personID, siteID, on, now); err != nil {
		return fmt.Errorf("changing proposal mail: %w", err)
	}
	return nil
}

// Notify mails each new proposal to its site's subscribed admins, and
// says how many messages went. A proposal is claimed before it is mailed,
// so a failure to send loses that message rather than repeats it.
func (b *Business) Notify(ctx context.Context, now time.Time) (int, error) {
	if b.mail == nil {
		return 0, nil
	}
	list, err := b.storer.Unmailed(ctx, now.Add(-mailWindow))
	if err != nil {
		return 0, fmt.Errorf("reading proposals to mail: %w", err)
	}
	var (
		errs []error
		sent int
	)
	for _, u := range list {
		claimed, err := b.storer.ClaimMail(ctx, u.ID, now)
		if err != nil || !claimed {
			errs = append(errs, err)
			continue
		}
		people, err := b.storer.MailSubscribers(ctx, u.SiteID)
		if err != nil {
			errs = append(errs, fmt.Errorf("reading who wants a site's proposals: %w", err))
			continue
		}
		for _, r := range people {
			if a, err := b.accessOf(ctx, r.PersonID); err != nil || !a.CanAdmin(u.SiteID) {
				errs = append(errs, err)
				continue
			}
			if err := b.mail.Send(ctx, b.message(u, r)); err != nil {
				errs = append(errs, fmt.Errorf("mailing a proposal to %s: %w", r.Email, err))
				continue
			}
			sent++
		}
		b.log.Info("a proposal was mailed", "proposal", u.ID.String(), "to", len(people))
	}
	return sent, errors.Join(errs...)
}

func (b *Business) message(u Unmailed, r Recipient) mail.Message {
	loc, err := time.LoadLocation(u.TimeZone)
	if err != nil {
		loc = time.UTC
	}
	who := u.By.Label
	if u.By.Kind == auditbus.ActorClaude {
		who = "Claude, on behalf of " + u.By.Label
	}
	about := u.SentinelName
	if about == "" {
		about = "the site"
	}
	link := b.baseURL + "/sites/" + u.SiteID.String() + "/proposals/" + u.ID.String()
	if base, err := url.Parse(b.baseURL); err == nil {
		link = base.JoinPath("sites", u.SiteID.String(), "proposals", u.ID.String()).String()
	}

	var t strings.Builder
	fmt.Fprintf(&t, "%s proposes a change at %s, for %s, and it waits for an admin's decision.\n\n", who, u.SiteName, about)
	fmt.Fprintf(&t, "What will happen:\n%s\n\n", defang(u.Effect))
	fmt.Fprintf(&t, "Why:\n%s\n\n", defang(u.Reasoning))
	if u.Undeclared {
		t.WriteString("It joins a network the site's declared state doesn't name: approving says the site's admins are authorised to test it.\n")
	}
	if u.NeedsPassword {
		t.WriteString("Approving needs the network's password, which the site hasn't saved.\n")
	}
	fmt.Fprintf(&t, "\nApprove or decline it in belfry, before %s (%s):\n%s\n\n", u.ExpiresAt.In(loc).Format("2006-01-02 15:04"), loc.String(), link)
	t.WriteString("Nothing changes until an admin approves it. You get this because you asked for this site's proposals on your page in belfry.\n")

	return mail.Message{
		To:      r.Email,
		Subject: u.SiteName + " · " + about + ": proposed: " + clip(oneLine(defang(u.Effect)), 120),
		Text:    t.String(),
	}
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// defang takes apart what a mail client would make a link of: Claude's
// words may quote a network name, which anyone nearby chooses.
func defang(s string) string {
	s = strings.ReplaceAll(s, "://", "[:]//")
	return strings.ReplaceAll(s, "www.", "www[.]")
}
