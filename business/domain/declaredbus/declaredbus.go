// Package declaredbus is a site's declared state (docs/06): what the site
// should look like from its sentinels' perspectives, kept as a series of
// approved versions, and the one draft an admin works on before approving
// the next.
//
// Nothing here is checked against what sentinels report yet; that is
// drift. A version is approved by a person in the console, never by a key
// (docs/03): approving one says the site's admins are authorised to test
// the networks it declares (docs/12).
package declaredbus

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode/utf8"
	"uuid"

	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/business/domain/userbus"
	"github.com/jroedel/belfry/foundation/pgdb"
)

// Errors a caller can tell apart.
var (
	// ErrInvalid wraps a sentence that says what to change.
	ErrInvalid = errors.New("invalid")
	// ErrStale means the draft was made from a version that is no longer
	// the current one: someone approved another in the meantime.
	ErrStale = errors.New("the declared state changed since this draft was made")
	// ErrNoDraft means there is no draft to approve or discard.
	ErrNoDraft = errors.New("no draft")
)

func isNoDraft(err error) bool { return errors.Is(err, ErrNoDraft) }

// maxNote caps an approval's note.
const maxNote = 2000

// Version is one approved declared state.
type Version struct {
	SiteID uuid.UUID
	// Number counts from 1; 0 is "no version yet".
	Number int
	Doc    Doc

	ApprovedAt time.Time
	ApprovedBy uuid.UUID
	// ApprovedByLabel is who approved it, as their name or email.
	ApprovedByLabel string
	// Note is the approver's why.
	Note string
}

// Draft is the declared state an admin is working on, made from version
// Base (0 when there is none yet).
type Draft struct {
	SiteID   uuid.UUID
	Base     int
	Doc      Doc
	Findings []Finding

	MadeAt      time.Time
	MadeBy      uuid.UUID
	MadeByLabel string

	// Saved is false for a draft that exists only to be edited: the
	// current version, before anyone saved a change to it.
	Saved bool
}

// Finding is something adoption saw that shouldn't be declared as normal
// without a look: one name heard with two securities, a wired link at
// 10 Mbit/s (docs/06, "Adopt, then review").
//
// Seen marks a note that is not a finding, only how often a drafted item
// was seen ("heard in 96% of scans, at best −52 dBm"), for the reviewer.
type Finding struct {
	Part     Part      `json:"part"`
	Sentinel uuid.UUID `json:"sentinel,omitzero"`
	Item     string    `json:"item,omitzero"`
	Says     string    `json:"says"`
	Seen     bool      `json:"seen,omitzero"`
}

// Storer is what declaredbus needs from storage.
type Storer interface {
	WithTx(tx pgdb.DB) Storer

	// Current is the site's newest version; Number 0 when it has none.
	Current(ctx context.Context, siteID uuid.UUID) (Version, error)
	// Version is one version, or ErrNotFound.
	Version(ctx context.Context, siteID uuid.UUID, number int) (Version, error)
	// Versions is every version, newest first, without their documents.
	Versions(ctx context.Context, siteID uuid.UUID) ([]Version, error)
	// InsertVersion writes a version, and reports false when that number
	// is already taken: someone approved first.
	InsertVersion(ctx context.Context, v Version) (bool, error)

	// Draft is the site's draft, or ErrNoDraft.
	Draft(ctx context.Context, siteID uuid.UUID) (Draft, error)
	SaveDraft(ctx context.Context, d Draft) error
	// DeleteDraft removes the draft, and reports whether there was one.
	DeleteDraft(ctx context.Context, siteID uuid.UUID) (bool, error)

	// Sentinels is every sentinel the site has had, retired ones too: a
	// version may still name one.
	Sentinels(ctx context.Context, siteID uuid.UUID) ([]uuid.UUID, error)

	// Earliest is the time of the site's oldest link or scan since since;
	// zero for none.
	Earliest(ctx context.Context, siteID uuid.UUID, since time.Time) (time.Time, error)
	// Links is the site's link rows since since, with the row each
	// interface was last in before then, by sentinel, interface and time.
	Links(ctx context.Context, siteID uuid.UUID, since time.Time) ([]LinkRow, error)
	// Scans is the site's scans since since.
	Scans(ctx context.Context, siteID uuid.UUID, since time.Time) ([]ScanRow, error)
	// Ports is the site's port listen minutes since since, in time order.
	Ports(ctx context.Context, siteID uuid.UUID, since time.Time) ([]PortRow, error)

	DriftStorer
}

// InTx runs fn in one transaction.
type InTx func(ctx context.Context, fn func(tx pgdb.DB) error) error

// Business is declared state.
type Business struct {
	log    *slog.Logger
	storer Storer
	audit  *auditbus.Business
	inTx   InTx

	onApproved []func(siteID uuid.UUID)
}

// New is a Business on storer.
func New(log *slog.Logger, storer Storer, audit *auditbus.Business, inTx InTx) *Business {
	return &Business{log: log, storer: storer, audit: audit, inTx: inTx}
}

// OnApproved runs fn, after the commit, each time a site gets a new
// version. It is how drift is checked again at once, and how sentinels
// hear of new thresholds. Call it before belfry starts serving.
func (b *Business) OnApproved(fn func(siteID uuid.UUID)) {
	b.onApproved = append(b.onApproved, fn)
}

// Current is the site's current version, for a person who may see the
// site; Number 0 when nothing has been approved yet.
func (b *Business) Current(ctx context.Context, a sitebus.Access, siteID uuid.UUID) (Version, error) {
	if !a.CanView(siteID) {
		return Version{}, sitebus.ErrNotFound
	}
	v, err := b.storer.Current(ctx, siteID)
	if err != nil {
		return Version{}, fmt.Errorf("reading the declared state: %w", err)
	}
	return v, nil
}

// SiteThresholds is the site's declared thresholds, zero where its current
// version says nothing or there is none. It is belfry's own read, for the
// settings sentinels are sent, so it takes no person's access.
func (b *Business) SiteThresholds(ctx context.Context, siteID uuid.UUID) (Thresholds, error) {
	v, err := b.storer.Current(ctx, siteID)
	if err != nil {
		return Thresholds{}, fmt.Errorf("reading the declared thresholds: %w", err)
	}
	return v.Doc.Thresholds, nil
}

// SiteNetwork is the network called ssid in the site's current version;
// ok is false when the version doesn't declare it, or there is none. It is
// belfry's own read, for the bus that lets a sentinel join only the
// site's own networks (docs/08), so it takes no person's access.
func (b *Business) SiteNetwork(ctx context.Context, siteID uuid.UUID, ssid string) (n Network, ok bool, err error) {
	v, err := b.storer.Current(ctx, siteID)
	if err != nil {
		return Network{}, false, fmt.Errorf("reading the declared networks: %w", err)
	}
	for _, n := range v.Doc.Networks {
		if n.SSID == ssid {
			return n, true, nil
		}
	}
	return Network{}, false, nil
}

// Version is one of the site's versions, for a person who may see it.
func (b *Business) Version(ctx context.Context, a sitebus.Access, siteID uuid.UUID, number int) (Version, error) {
	if !a.CanView(siteID) {
		return Version{}, sitebus.ErrNotFound
	}
	v, err := b.storer.Version(ctx, siteID, number)
	if err != nil {
		return Version{}, fmt.Errorf("reading version %d of the declared state: %w", number, err)
	}
	return v, nil
}

// Versions is the site's versions, newest first, without their documents.
func (b *Business) Versions(ctx context.Context, a sitebus.Access, siteID uuid.UUID) ([]Version, error) {
	if !a.CanView(siteID) {
		return nil, sitebus.ErrNotFound
	}
	vs, err := b.storer.Versions(ctx, siteID)
	if err != nil {
		return nil, fmt.Errorf("listing versions of the declared state: %w", err)
	}
	return vs, nil
}

// Draft is the site's saved draft, if it has one.
func (b *Business) Draft(ctx context.Context, a sitebus.Access, siteID uuid.UUID) (Draft, bool, error) {
	if !a.CanView(siteID) {
		return Draft{}, false, sitebus.ErrNotFound
	}
	d, err := b.storer.Draft(ctx, siteID)
	switch {
	case errors.Is(err, ErrNoDraft):
		return Draft{}, false, nil
	case err != nil:
		return Draft{}, false, fmt.Errorf("reading the draft declared state: %w", err)
	}
	return d, true, nil
}

// Working is what an admin edits: the saved draft, or else the current
// version as an unsaved draft.
func (b *Business) Working(ctx context.Context, a sitebus.Access, siteID uuid.UUID) (Draft, error) {
	d, ok, err := b.Draft(ctx, a, siteID)
	if err != nil || ok {
		return d, err
	}
	v, err := b.Current(ctx, a, siteID)
	if err != nil {
		return Draft{}, err
	}
	return Draft{SiteID: siteID, Base: v.Number, Doc: v.Doc}, nil
}

// SaveDraft keeps doc as the site's draft, made from version base. Only
// the site's admins and owners may. A draft is work in progress: saving
// one changes nothing a sentinel or an alert sees, so it isn't audited;
// approving it is.
func (b *Business) SaveDraft(ctx context.Context, now time.Time, actor userbus.Person, a sitebus.Access, siteID uuid.UUID, base int, doc Doc) error {
	switch {
	case !a.CanView(siteID):
		return sitebus.ErrNotFound
	case !a.CanAdmin(siteID):
		return sitebus.ErrForbidden
	}

	err := b.inTx(ctx, func(tx pgdb.DB) error {
		store := b.storer.WithTx(tx)

		cur, err := store.Current(ctx, siteID)
		if err != nil {
			return err
		}
		if base != cur.Number {
			return ErrStale
		}
		sentinels, err := store.Sentinels(ctx, siteID)
		if err != nil {
			return err
		}
		clean, err := Check(doc, sentinels)
		if err != nil {
			return err
		}

		d := Draft{SiteID: siteID, Base: base, Doc: clean, MadeAt: now.UTC(), MadeBy: actor.ID}
		if old, err := store.Draft(ctx, siteID); err == nil && old.Base == base {
			d.Findings = old.Findings
		}
		return store.SaveDraft(ctx, d)
	})
	if err != nil {
		return fmt.Errorf("saving the draft declared state: %w", err)
	}
	return nil
}

// Discard throws the site's draft away. Only admins and owners may.
func (b *Business) Discard(ctx context.Context, a sitebus.Access, siteID uuid.UUID) error {
	switch {
	case !a.CanView(siteID):
		return sitebus.ErrNotFound
	case !a.CanAdmin(siteID):
		return sitebus.ErrForbidden
	}
	found, err := b.storer.DeleteDraft(ctx, siteID)
	switch {
	case err != nil:
		return fmt.Errorf("discarding the draft declared state: %w", err)
	case !found:
		return ErrNoDraft
	}
	return nil
}

// Approve makes the site's draft its next version. Only the site's admins
// and owners may, and only in the console: authorised is the approver
// ticking that the site's admins are authorised to test the networks it
// declares (docs/12, "Authorisation"). The version and its audit entry,
// with the note as its reason, are written in one transaction.
func (b *Business) Approve(ctx context.Context, now time.Time, actor userbus.Person, a sitebus.Access, siteID uuid.UUID, note string, authorised bool) (Version, error) {
	return b.approve(ctx, now, actor, a, siteID, note, authorised, nil, nil)
}

// Proposed is a declared state Claude proposed: a whole document, made
// from version Base.
type Proposed struct {
	Base int
	Doc  Doc
}

// CheckProposed checks a proposed document against the site's current
// version and sentinels, for a person who may see the site, and returns it
// clean with what it changes. A base that isn't the current version is
// ErrStale.
func (b *Business) CheckProposed(ctx context.Context, a sitebus.Access, siteID uuid.UUID, p Proposed) (Proposed, []Change, error) {
	if !a.CanView(siteID) {
		return Proposed{}, nil, sitebus.ErrNotFound
	}
	cur, err := b.storer.Current(ctx, siteID)
	if err != nil {
		return Proposed{}, nil, fmt.Errorf("reading the declared state: %w", err)
	}
	if p.Base != cur.Number {
		return Proposed{}, nil, ErrStale
	}
	sentinels, err := b.storer.Sentinels(ctx, siteID)
	if err != nil {
		return Proposed{}, nil, fmt.Errorf("reading the site's sentinels: %w", err)
	}
	clean, err := Check(p.Doc, sentinels)
	if err != nil {
		return Proposed{}, nil, err
	}
	changes := Diff(cur.Doc, clean)
	if len(changes) == 0 {
		return Proposed{}, nil, invalid("the proposed state is the same as version %d", cur.Number)
	}
	return Proposed{Base: p.Base, Doc: clean}, changes, nil
}

// ApproveProposed makes a proposed document the next version, as an
// admin approving it, with then in the same transaction. It leaves any
// draft alone, which can't be approved afterwards, as after any approval.
func (b *Business) ApproveProposed(ctx context.Context, now time.Time, actor userbus.Person, a sitebus.Access, siteID uuid.UUID, p Proposed, note string, authorised bool, then func(ctx context.Context, tx pgdb.DB) error) (Version, error) {
	return b.approve(ctx, now, actor, a, siteID, note, authorised, &p, then)
}

func (b *Business) approve(ctx context.Context, now time.Time, actor userbus.Person, a sitebus.Access, siteID uuid.UUID, note string, authorised bool, proposed *Proposed, then func(ctx context.Context, tx pgdb.DB) error) (Version, error) {
	switch {
	case !a.CanView(siteID):
		return Version{}, sitebus.ErrNotFound
	case !a.CanAdmin(siteID):
		return Version{}, sitebus.ErrForbidden
	case !authorised:
		return Version{}, invalid("approving says this site's admins are authorised to test the networks it declares; tick that, or don't approve")
	}
	note = strings.TrimSpace(note)
	if utf8.RuneCountInString(note) > maxNote {
		return Version{}, invalid("a note is at most %d characters", maxNote)
	}

	var v Version
	err := b.inTx(ctx, func(tx pgdb.DB) error {
		store := b.storer.WithTx(tx)

		var (
			d   Draft
			err error
		)
		if proposed != nil {
			d = Draft{Base: proposed.Base, Doc: proposed.Doc}
		} else if d, err = store.Draft(ctx, siteID); err != nil {
			return err
		}
		cur, err := store.Current(ctx, siteID)
		if err != nil {
			return err
		}
		if d.Base != cur.Number {
			return ErrStale
		}
		// The site's sentinels may have changed since the draft was saved.
		sentinels, err := store.Sentinels(ctx, siteID)
		if err != nil {
			return err
		}
		clean, err := Check(d.Doc, sentinels)
		if err != nil {
			return err
		}

		v = Version{SiteID: siteID, Number: d.Base + 1, Doc: clean, ApprovedAt: now.UTC(), ApprovedBy: actor.ID, ApprovedByLabel: actor.Label(), Note: note}
		ok, err := store.InsertVersion(ctx, v)
		switch {
		case err != nil:
			return err
		case !ok:
			return ErrStale
		}
		if proposed == nil {
			if _, err := store.DeleteDraft(ctx, siteID); err != nil {
				return err
			}
		}

		var before any
		if cur.Number > 0 {
			before = map[string]any{"version": cur.Number, "declared": cur.Doc}
		}
		err = b.audit.NewWithTx(tx).Record(ctx, auditbus.Entry{
			Actor:      auditbus.Actor{Kind: auditbus.ActorPerson, ID: actor.ID.String(), Label: actor.Label()},
			Verb:       auditbus.DeclaredApprove,
			SiteID:     siteID,
			ObjectType: "declared_state",
			ObjectID:   siteID.String(),
			Before:     auditbus.JSON(before),
			After:      auditbus.JSON(map[string]any{"version": v.Number, "declared": v.Doc, "authorised": true}),
			Reason:     note,
		})
		if err == nil && then != nil {
			err = then(ctx, tx)
		}
		return err
	})
	if err != nil {
		return Version{}, fmt.Errorf("approving the declared state: %w", err)
	}

	for _, fn := range b.onApproved {
		fn(siteID)
	}
	return v, nil
}
