// Package sentinelbus is sentinels: how one is enrolled and retired, how its
// requests are checked, and what it reports (docs/05).
//
// Access to a site's sentinels is sitebus's rule, asked through Access:
// viewers list them, admins enrol and retire them.
package sentinelbus

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
	"uuid"

	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/business/domain/userbus"
	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/pgdb"
)

// docs/05's numbers, and the limits it leaves to the code.
const (
	// codeLife is how long an enrolment code works.
	codeLife = 30 * time.Minute

	// acceptPast and acceptFuture bound an item's time. Outside them an item
	// is dropped (and acknowledged, so the sentinel doesn't send it
	// forever): its clock is wrong beyond what docs/05's correction
	// covers, or it was held offline longer than the outbox keeps. The
	// partitions kept ahead cover the whole window.
	acceptPast   = 35 * 24 * time.Hour
	acceptFuture = 24 * time.Hour

	// maxLine and maxJSON cap one item's text and one item's JSON.
	maxLine = 4 << 10
	maxJSON = 64 << 10

	// batchSeconds is how often a sentinel sends when nothing hurries it.
	batchSeconds = 60
)

// Tables is every table partitioned by month that KeepPartitions keeps.
var Tables = []string{"observation", "event", "log_line", "link", "scan", "test_sample", "port_heard"}

// Errors a caller can tell apart.
var (
	ErrNotFound = errors.New("not found")
	ErrInvalid  = errors.New("invalid")
	// ErrCode covers every way an enrolment code can fail: wrong, used or
	// expired get one answer (docs/05).
	ErrCode = errors.New("that enrolment code is not valid")
	// ErrNameTaken means a sentinel in use at the site already has the
	// name.
	ErrNameTaken = errors.New("a sentinel at this site already has that name")
	// ErrUnauthorized covers every way a sentinel's request can fail its
	// check. Which way is logged, never answered.
	ErrUnauthorized = errors.New("the request is not from an enrolled sentinel")
	// ErrRetired means the request is signed by a sentinel that was retired.
	// Unlike ErrUnauthorized it is answered as such, so the sentinel stops
	// rather than trying again forever (docs/05, "Retiring").
	ErrRetired = errors.New("the sentinel was retired")
	// ErrProtocol means the sentinel speaks a protocol this belfry no longer
	// accepts.
	ErrProtocol = errors.New("this sentinel is too old for belfry; update it")
	// ErrNoPartition means an item's month has no partition yet.
	ErrNoPartition = errors.New("no partition for that month")
	// ErrItemRefused means the database refused one item's values (a number
	// beyond its range, say). The item is dropped, not the batch.
	ErrItemRefused = errors.New("the database refused the item")
)

// Sentinel is one enrolled box.
type Sentinel struct {
	ID         uuid.UUID
	SiteID     uuid.UUID
	Name       string
	Profile    Profile
	EnrolledAt time.Time
	RetiredAt  time.Time // zero while in use

	// UninstallRequestedAt is when a person asked the sentinel to uninstall
	// itself; zero when nobody has. It is retired once it answers.
	UninstallRequestedAt time.Time

	// Health is what belfry last said of its reporting: reporting, silent
	// or offline (health.go).
	Health string

	// UpdateCheckRequestedAt is when a person asked the sentinel to look
	// for an update now; zero when nobody has, or it has answered.
	UpdateCheckRequestedAt time.Time
	Version                string
	OS, Arch               string
	Hostname               string
	LastSeq                int64
	LastSeenAt             time.Time // zero until its first batch
	ClockOffsetMS          int64

	// SettingsVersion is the settings it last acknowledged, or was enrolled
	// with.
	SettingsVersion string

	// Capabilities is what its interfaces can do, as it last said; nil
	// until it has said (a sentinel from before they were sent never does).
	Capabilities []wire.Capability

	// ReportedStance is the active stance its last batch reported; nil
	// while it reports none.
	ReportedStance *wire.CurrentStance

	// Failing is the probe episodes its last batch said are failing now;
	// nil when it couldn't say.
	Failing []FailingProbe
}

// FailingProbe is a probe failing now, with the episode its events belong
// to.
type FailingProbe struct {
	Episode string    `json:"episode"`
	Probe   string    `json:"probe"`
	Iface   string    `json:"iface,omitzero"`
	Target  string    `json:"target"`
	Since   time.Time `json:"since"`
}

// Key is a sentinel's public keys.
type Key struct {
	ID         uuid.UUID
	SentinelID uuid.UUID
	SignKey    ed25519.PublicKey
	SealKey    []byte
	CreatedAt  time.Time
	RevokedAt  time.Time
}

// EnrolmentCode is a code's record. The code itself is not in it.
type EnrolmentCode struct {
	ID         uuid.UUID
	SiteID     uuid.UUID
	Hash       []byte
	Name       string
	Profile    Profile
	CreatedBy  uuid.UUID
	CreatedAt  time.Time
	ExpiresAt  time.Time
	UsedAt     time.Time
	SentinelID uuid.UUID
}

// Storer is where sentinels and what they report are kept. sentineldb is the
// Postgres one.
type Storer interface {
	WithTx(tx pgdb.DB) Storer

	InsertEnrolmentCode(ctx context.Context, c EnrolmentCode) error
	// NameInUse reports whether a sentinel in use, or an open code, at the
	// site has the name.
	NameInUse(ctx context.Context, siteID uuid.UUID, name string, now time.Time) (bool, error)
	// ClaimEnrolmentCode spends an open code in one statement and records
	// the sentinel it made, or returns ErrCode.
	ClaimEnrolmentCode(ctx context.Context, hash []byte, sentinelID uuid.UUID, now time.Time) (EnrolmentCode, error)

	// InsertSentinel returns ErrNameTaken when the name is in use.
	InsertSentinel(ctx context.Context, s Sentinel) error
	InsertKey(ctx context.Context, k Key) error
	SentinelByID(ctx context.Context, id uuid.UUID) (Sentinel, error)
	// LiveKey is the sentinel's key that is not revoked.
	LiveKey(ctx context.Context, sentinelID uuid.UUID) (Key, error)
	// Sentinels lists a site's sentinels in use, by name.
	Sentinels(ctx context.Context, siteID uuid.UUID) ([]Sentinel, error)
	// Retire retires the sentinel and revokes its keys, and reports false
	// when it was already retired.
	Retire(ctx context.Context, id uuid.UUID, now time.Time) (bool, error)

	// RequestUninstall marks the sentinel as asked to uninstall itself, and
	// reports false when it was already asked, or is retired.
	RequestUninstall(ctx context.Context, id uuid.UUID, now time.Time) (bool, error)

	// LatestKey is the sentinel's newest key, revoked or not.
	LatestKey(ctx context.Context, sentinelID uuid.UUID) (Key, error)

	// Watched is every sentinel in use that has reported at least once.
	Watched(ctx context.Context) ([]Sentinel, error)

	// InsertEvent keeps an event belfry raised about the sentinel, at at.
	InsertEvent(ctx context.Context, s Sentinel, at time.Time, typ string, body []byte) error

	// SetHealth keeps what belfry last said of the sentinel's reporting.
	SetHealth(ctx context.Context, id uuid.UUID, health string) error

	// SetUpdateCheck marks the sentinel as asked to look for an update now,
	// or, with the zero time, as having answered.
	SetUpdateCheck(ctx context.Context, id uuid.UUID, at time.Time) error

	// LockSentinel reads the sentinel and holds its row until the
	// transaction ends, so two batches from one sentinel are stored one
	// after the other.
	LockSentinel(ctx context.Context, id uuid.UUID) (Sentinel, error)
	// SetSettingsVersion records the settings a sentinel acknowledged.
	SetSettingsVersion(ctx context.Context, id uuid.UUID, version string) error
	// Seen records a batch's arrival and the highest sequence stored.
	Seen(ctx context.Context, s Sentinel) error

	// The stances belfry asked sentinels to run (stance.go). LiveStance is
	// ErrNotFound while the sentinel is passive; EndStance and RequestStop
	// change only a live stance, and say whether they did.
	InsertStance(ctx context.Context, st Stance) error
	StanceByID(ctx context.Context, id uuid.UUID) (Stance, error)
	LiveStance(ctx context.Context, sentinelID uuid.UUID) (Stance, error)
	LiveStances(ctx context.Context, siteID uuid.UUID) ([]Stance, error)
	AcceptStance(ctx context.Context, id uuid.UUID, at time.Time) error
	RequestStop(ctx context.Context, id uuid.UUID, at time.Time) (bool, error)
	EndStance(ctx context.Context, id uuid.UUID, at time.Time, reason string) (bool, error)
	// CountStancesBy counts the sentinel's stances of a kind (any, when
	// zero) started by a kind of actor since a time, ended or not: the
	// switches and join loops Claude has made.
	CountStancesBy(ctx context.Context, sentinelID uuid.UUID, by auditbus.ActorKind, kind wire.Stance, since time.Time) (int, error)

	// Test runs (testrun.go). FinishTestRun records a run's summary once,
	// and says whether it did.
	InsertTestRun(ctx context.Context, r TestRun) error
	TestRunByID(ctx context.Context, id uuid.UUID) (TestRun, error)
	TestRuns(ctx context.Context, siteID, sentinelID uuid.UUID, limit int) ([]TestRun, error)
	TestSamples(ctx context.Context, runID uuid.UUID, since time.Time, limit int) ([]TestSample, error)
	FinishTestRun(ctx context.Context, sentinelID, runID uuid.UUID, at time.Time, summary jsontext.Value) (bool, error)
	// A walkabout's place tags (walkabout.go), oldest first.
	// UndoPlaceTag undoes one tapped after since, and says whether it did;
	// SetTagSent records the last place.tag the sentinel answered.
	InsertPlaceTag(ctx context.Context, t PlaceTag) error
	UndoPlaceTag(ctx context.Context, runID, tagID uuid.UUID, at, since time.Time) (bool, error)
	PlaceTags(ctx context.Context, runID uuid.UUID) ([]PlaceTag, error)
	SetTagSent(ctx context.Context, sentinelID, runID uuid.UUID, command string) error
	// ScansSince is each radio's newest scan stamped at or after since.
	ScansSince(ctx context.Context, sentinelID uuid.UUID, since time.Time) ([]Scan, error)
	// InsertItem stores one item inside the caller's transaction, or
	// returns ErrNoPartition or ErrItemRefused and leaves the transaction
	// usable.
	InsertItem(ctx context.Context, s Sentinel, kind wire.Kind, item wire.Item) error

	// Report reads a sentinel's newest links, scan, metrics, events and log
	// lines since a time, at most rows of events and of log lines.
	Report(ctx context.Context, sentinelID uuid.UUID, since time.Time, rows int) (Report, error)

	HistoryStorer

	// EnsureMonth makes every partitioned table's partition for t's month.
	EnsureMonth(ctx context.Context, t time.Time) error
}

// InTx runs fn inside one transaction. pgdb.Transactor makes one from a pool.
type InTx func(ctx context.Context, fn func(tx pgdb.DB) error) error

// ProbeSource is a site's probe targets. sitebus keeps them; belfry hands
// its SiteProbes in, so the two buses don't import each other.
type ProbeSource func(ctx context.Context, siteID uuid.UUID) (wire.Probes, error)

// Business keeps sentinels.
type Business struct {
	log    *slog.Logger
	storer Storer
	audit  *auditbus.Business
	inTx   InTx
	probes ProbeSource
	wake   waker

	// heard wakes whoever waits for a sentinel's next batch or answer
	// (connect.go), and asked holds the checks and scans asked for now.
	heard waker
	asked askedNow

	// connect is where Connect reads the site's networks, passwords and
	// setting (connect.go); set once while wiring.
	connect ConnectSources

	// hold reads a site's hold on sentinel versions, thresholds its
	// declared thresholds (settings.go), and onRolledBack hears of a
	// sentinel that rolled an update back (hold.go). All are set once,
	// while wiring, before any request.
	hold         func(ctx context.Context, siteID uuid.UUID) (string, error)
	thresholds   func(ctx context.Context, siteID uuid.UUID) (wire.Thresholds, error)
	onRolledBack []func(ctx context.Context, siteID uuid.UUID, sentinel, from, to string)

	// onSegmented hears of each segmentation run that sums up (segmentation.go).
	onSegmented []func(ctx context.Context, s Segmented)
}

// New is a Business.
func New(log *slog.Logger, storer Storer, audit *auditbus.Business, inTx InTx, probes ProbeSource) *Business {
	return &Business{log: log, storer: storer, audit: audit, inTx: inTx, probes: probes}
}

func personActor(p userbus.Person) auditbus.Actor {
	return auditbus.Actor{Kind: auditbus.ActorPerson, ID: p.ID.String(), Label: p.Label()}
}

// nameRule is a sentinel's name: it becomes part of a tailnet host name
// (sentinel-<site>-<name>), so lower-case letters, digits and inner hyphens.
var nameRule = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$`)

// NewEnrolmentCode makes a code for a sentinel called name at a site, and
// returns it as shown (XXXX-XXXX). Only the site's admins and owners may.
func (b *Business) NewEnrolmentCode(ctx context.Context, now time.Time, actor userbus.Person, a sitebus.Access, siteID uuid.UUID, name string, profile Profile) (string, EnrolmentCode, error) {
	name = strings.TrimSpace(name)

	switch {
	case !a.CanView(siteID):
		return "", EnrolmentCode{}, sitebus.ErrNotFound
	case !a.CanAdmin(siteID):
		return "", EnrolmentCode{}, sitebus.ErrForbidden
	case !nameRule.MatchString(name):
		return "", EnrolmentCode{}, fmt.Errorf("%w: a sentinel's name is up to 32 lower-case letters, digits and hyphens, like a-office", ErrInvalid)
	case profile.IsZero():
		return "", EnrolmentCode{}, fmt.Errorf("%w: choose the sentinel's hardware profile", ErrInvalid)
	}

	taken, err := b.storer.NameInUse(ctx, siteID, name, now)
	switch {
	case err != nil:
		return "", EnrolmentCode{}, fmt.Errorf("checking the name: %w", err)
	case taken:
		return "", EnrolmentCode{}, ErrNameTaken
	}

	code := mintCode()
	c := EnrolmentCode{
		ID:        uuid.NewV7(),
		SiteID:    siteID,
		Hash:      codeHash(code),
		Name:      name,
		Profile:   profile,
		CreatedBy: actor.ID,
		CreatedAt: now,
		ExpiresAt: now.Add(codeLife),
	}

	err = b.inTx(ctx, func(tx pgdb.DB) error {
		if err := b.storer.WithTx(tx).InsertEnrolmentCode(ctx, c); err != nil {
			return err
		}

		return b.audit.NewWithTx(tx).Record(ctx, auditbus.Entry{
			Actor:      personActor(actor),
			Verb:       auditbus.EnrolmentCode,
			SiteID:     siteID,
			ObjectType: "enrolment_code",
			ObjectID:   c.ID.String(),
			After:      auditbus.JSON(map[string]string{"name": name, "profile": profile.String()}),
		})
	})
	if err != nil {
		return "", EnrolmentCode{}, fmt.Errorf("making an enrolment code: %w", err)
	}

	return code, c, nil
}

// Enrol turns a good code into a sentinel with the keys it presented, with
// its audit entry, in one transaction.
func (b *Business) Enrol(ctx context.Context, now time.Time, req wire.EnrolRequest) (Sentinel, wire.EnrolAnswer, error) {
	switch {
	case len(req.SignKey) != ed25519.PublicKeySize:
		return Sentinel{}, wire.EnrolAnswer{}, fmt.Errorf("%w: sign_key must be a 32-byte Ed25519 public key", ErrInvalid)
	case len(req.SealKey) != 32:
		return Sentinel{}, wire.EnrolAnswer{}, fmt.Errorf("%w: seal_key must be a 32-byte X25519 public key", ErrInvalid)
	case len(normaliseCode(req.Code)) != 8:
		return Sentinel{}, wire.EnrolAnswer{}, ErrCode
	}

	s := Sentinel{
		ID:         uuid.NewV7(),
		EnrolledAt: now,
		Version:    clip(req.Version, 64),
		OS:         clip(req.OS, 32),
		Arch:       clip(req.Arch, 32),
		Hostname:   clip(req.Hostname, 255),
	}

	var settings wire.Settings

	err := b.inTx(ctx, func(tx pgdb.DB) error {
		store := b.storer.WithTx(tx)

		code, err := store.ClaimEnrolmentCode(ctx, codeHash(req.Code), s.ID, now)
		if err != nil {
			return err
		}
		s.SiteID, s.Name, s.Profile = code.SiteID, code.Name, code.Profile

		// The settings go in the answer, so the sentinel is recorded as
		// having them. Failing to read them fails the enrolment, and the
		// code with it is still unused.
		if settings, err = b.Settings(ctx, s.SiteID); err != nil {
			return err
		}
		s.SettingsVersion = settings.Version

		if err := store.InsertSentinel(ctx, s); err != nil {
			return err
		}

		err = store.InsertKey(ctx, Key{
			ID:         uuid.NewV7(),
			SentinelID: s.ID,
			SignKey:    ed25519.PublicKey(req.SignKey),
			SealKey:    req.SealKey,
			CreatedAt:  now,
		})
		if err != nil {
			return err
		}

		return b.audit.NewWithTx(tx).Record(ctx, auditbus.Entry{
			Actor:      auditbus.Actor{Kind: auditbus.ActorSentinel, ID: s.ID.String(), Label: s.Name},
			Verb:       auditbus.SentinelEnrol,
			SiteID:     s.SiteID,
			ObjectType: "sentinel",
			ObjectID:   s.ID.String(),
			After: auditbus.JSON(map[string]string{
				"name": s.Name, "profile": s.Profile.String(), "version": s.Version,
				"os": s.OS, "arch": s.Arch, "hostname": s.Hostname,
			}),
			Reason: "enrolment code " + code.ID.String(),
		})
	})
	if err != nil {
		return Sentinel{}, wire.EnrolAnswer{}, fmt.Errorf("enrolling: %w", err)
	}

	return s, wire.EnrolAnswer{
		Sentinel: s.ID.String(),
		Site:     s.SiteID.String(),
		Name:     s.Name,
		Profile:  s.Profile.String(),
		Settings: settings,
	}, nil
}

// clip keeps s to n bytes of valid UTF-8 with no NUL, which Postgres text
// can't hold.
// maxCapabilities is the most interfaces belfry keeps the abilities of.
const maxCapabilities = 64

// cleanCapabilities keeps what belfry can use of what a sentinel said its
// interfaces can do: named interfaces, known bands, and no more than
// maxCapabilities of them. Never nil, so "none" stays apart from "not
// said".
func cleanCapabilities(in []wire.Capability) []wire.Capability {
	out := make([]wire.Capability, 0, min(len(in), maxCapabilities))
	for _, c := range in {
		if c.Iface == "" || len(out) == maxCapabilities {
			continue
		}
		clean := wire.Capability{Iface: clip(c.Iface, 32), Wireless: c.Wireless, Monitor: c.Monitor, VLAN: c.VLAN}
		for _, band := range []string{"2.4", "5", "6"} {
			if slices.Contains(c.Bands, band) {
				clean.Bands = append(clean.Bands, band)
			}
		}
		out = append(out, clean)
	}
	return out
}

// maxFailing is far above the targets a site can have (sitebus.maxTargets
// of each kind), twice over for a connect stance's prober.
const maxFailing = 128

// cleanFailing is the probes a batch said are failing, each with its
// episode. nil, "it couldn't say", stays nil, and so is a list too long to
// be true: cut short, it would say that what was cut isn't failing.
func cleanFailing(now time.Time, in []wire.FailingProbe) []FailingProbe {
	if in == nil || len(in) > maxFailing {
		return nil
	}
	out := make([]FailingProbe, 0, len(in))
	for _, f := range in {
		clean := FailingProbe{Probe: clip(f.Probe, 32), Iface: clip(f.Iface, 32), Target: strings.ReplaceAll(f.Target, "\x00", ""), Since: f.Since.UTC()}
		if clean.Since.After(now) {
			clean.Since = now.UTC()
		}
		clean.Episode = probeEpisode(clean.Iface, clean.Probe, clean.Target)
		out = append(out, clean)
	}
	return out
}

func clip(s string, n int) string {
	s = strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "�")
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// Sentinels lists a site's sentinels in use.
func (b *Business) Sentinels(ctx context.Context, a sitebus.Access, siteID uuid.UUID) ([]Sentinel, error) {
	if !a.CanView(siteID) {
		return nil, sitebus.ErrNotFound
	}

	ss, err := b.storer.Sentinels(ctx, siteID)
	if err != nil {
		return nil, fmt.Errorf("listing sentinels: %w", err)
	}
	return ss, nil
}

// Retire stops a sentinel: its key is revoked and nothing it sends is taken
// (docs/05). Only the site's admins and owners may.
func (b *Business) Retire(ctx context.Context, now time.Time, actor userbus.Person, a sitebus.Access, siteID, sentinelID uuid.UUID) error {
	switch {
	case !a.CanView(siteID):
		return sitebus.ErrNotFound
	case !a.CanAdmin(siteID):
		return sitebus.ErrForbidden
	}

	s, err := b.storer.SentinelByID(ctx, sentinelID)
	switch {
	case errors.Is(err, ErrNotFound) || (err == nil && s.SiteID != siteID):
		return sitebus.ErrNotFound
	case err != nil:
		return fmt.Errorf("reading a sentinel: %w", err)
	}

	err = b.inTx(ctx, func(tx pgdb.DB) error {
		retired, err := b.storer.WithTx(tx).Retire(ctx, sentinelID, now)
		if err != nil || !retired {
			return err
		}

		return b.audit.NewWithTx(tx).Record(ctx, auditbus.Entry{
			Actor:      personActor(actor),
			Verb:       auditbus.SentinelRetire,
			SiteID:     siteID,
			ObjectType: "sentinel",
			ObjectID:   sentinelID.String(),
			Before:     auditbus.JSON(map[string]string{"name": s.Name}),
		})
	})
	if err != nil {
		return fmt.Errorf("retiring a sentinel: %w", err)
	}

	return nil
}

// RequestUninstall asks a sentinel to uninstall itself from its machine
// (docs/05, "Commands"). It gets the command the next time it asks for
// commands, and is retired once it answers. Only the site's admins and
// owners may; asking twice is not an error.
func (b *Business) RequestUninstall(ctx context.Context, now time.Time, actor userbus.Person, a sitebus.Access, siteID, sentinelID uuid.UUID) error {
	switch {
	case !a.CanView(siteID):
		return sitebus.ErrNotFound
	case !a.CanAdmin(siteID):
		return sitebus.ErrForbidden
	}

	s, err := b.storer.SentinelByID(ctx, sentinelID)
	switch {
	case errors.Is(err, ErrNotFound) || (err == nil && s.SiteID != siteID):
		return sitebus.ErrNotFound
	case err != nil:
		return fmt.Errorf("reading a sentinel: %w", err)
	case !s.RetiredAt.IsZero():
		return fmt.Errorf("%w: %s is retired already; uninstall it on the machine with sudo /opt/sentinel/sentinel uninstall", ErrInvalid, s.Name)
	}

	err = b.inTx(ctx, func(tx pgdb.DB) error {
		asked, err := b.storer.WithTx(tx).RequestUninstall(ctx, sentinelID, now)
		if err != nil || !asked {
			return err
		}

		return b.audit.NewWithTx(tx).Record(ctx, auditbus.Entry{
			Actor:      personActor(actor),
			Verb:       auditbus.SentinelUninstall,
			SiteID:     siteID,
			ObjectType: "sentinel",
			ObjectID:   sentinelID.String(),
			Before:     auditbus.JSON(map[string]string{"name": s.Name}),
		})
	})
	if err != nil {
		return fmt.Errorf("asking a sentinel to uninstall: %w", err)
	}

	b.WakeSite(siteID)
	return nil
}

// Goodbye retires s at its own word: it is being uninstalled on its machine
// (docs/05, "Retiring").
func (b *Business) Goodbye(ctx context.Context, now time.Time, s Sentinel) error {
	return b.retireBySentinel(ctx, now, s, "uninstalled on its machine")
}

// retireBySentinel retires s, recording the sentinel itself as who did it,
// and why.
func (b *Business) retireBySentinel(ctx context.Context, now time.Time, s Sentinel, why string) error {
	err := b.inTx(ctx, func(tx pgdb.DB) error {
		retired, err := b.storer.WithTx(tx).Retire(ctx, s.ID, now)
		if err != nil || !retired {
			return err
		}

		return b.audit.NewWithTx(tx).Record(ctx, auditbus.Entry{
			Actor:      auditbus.Actor{Kind: auditbus.ActorSentinel, ID: s.ID.String(), Label: s.Name},
			Verb:       auditbus.SentinelRetire,
			SiteID:     s.SiteID,
			ObjectType: "sentinel",
			ObjectID:   s.ID.String(),
			Before:     auditbus.JSON(map[string]string{"name": s.Name}),
			Reason:     why,
		})
	})
	if err != nil {
		return fmt.Errorf("retiring a sentinel: %w", err)
	}
	return nil
}

// Authenticate checks a signed request and returns the sentinel that made
// it. Every failure is ErrUnauthorized, wrapping the reason for the log,
// but one: a request truly signed by a retired sentinel is ErrRetired.
func (b *Business) Authenticate(ctx context.Context, now time.Time, header, method, pathQuery string, body []byte) (Sentinel, error) {
	sig, err := wire.ParseAuthorization(header)
	if err != nil {
		return Sentinel{}, fmt.Errorf("%w: %w", ErrUnauthorized, err)
	}

	id, err := uuid.Parse(sig.ID)
	if err != nil {
		return Sentinel{}, fmt.Errorf("%w: %q is not a sentinel id", ErrUnauthorized, sig.ID)
	}

	key, err := b.storer.LiveKey(ctx, id)
	switch {
	case errors.Is(err, ErrNotFound):
		return Sentinel{}, b.whyNoKey(ctx, now, id, sig, method, pathQuery, body)
	case err != nil:
		return Sentinel{}, fmt.Errorf("reading a sentinel's key: %w", err)
	}

	if err := sig.Verify(key.SignKey, now, method, pathQuery, body); err != nil {
		return Sentinel{}, fmt.Errorf("%w: sentinel %s: %w", ErrUnauthorized, id, err)
	}

	s, err := b.storer.SentinelByID(ctx, id)
	switch {
	case err != nil:
		return Sentinel{}, fmt.Errorf("reading a sentinel: %w", err)
	case !s.RetiredAt.IsZero():
		return Sentinel{}, fmt.Errorf("%w: sentinel %s", ErrRetired, id)
	}

	return s, nil
}

// whyNoKey says why sentinel id has no live key: ErrRetired when it was
// retired and the request really is its own, which only its last key's
// signature proves; ErrUnauthorized otherwise. Without that proof, saying
// "retired" would tell anyone who guessed an id what became of it.
func (b *Business) whyNoKey(ctx context.Context, now time.Time, id uuid.UUID, sig wire.Signature, method, pathQuery string, body []byte) error {
	key, err := b.storer.LatestKey(ctx, id)
	switch {
	case errors.Is(err, ErrNotFound):
		return fmt.Errorf("%w: sentinel %s has no key", ErrUnauthorized, id)
	case err != nil:
		return fmt.Errorf("reading a sentinel's key: %w", err)
	}
	if err := sig.Verify(key.SignKey, now, method, pathQuery, body); err != nil {
		return fmt.Errorf("%w: sentinel %s has no live key, and: %w", ErrUnauthorized, id, err)
	}

	s, err := b.storer.SentinelByID(ctx, id)
	switch {
	case err != nil:
		return fmt.Errorf("reading a sentinel: %w", err)
	case s.RetiredAt.IsZero():
		return fmt.Errorf("%w: sentinel %s has no live key", ErrUnauthorized, id)
	}
	return fmt.Errorf("%w: sentinel %s", ErrRetired, id)
}

// IngestResult is what Ingest did with a batch.
type IngestResult struct {
	// Stored is the highest sequence number belfry has for the sentinel,
	// which is the answer the sentinel acts on.
	Stored int64

	// New, Repeats and Dropped count the batch's items: stored now, stored
	// before, and refused (an unknown kind, a time out of range, too big).
	New, Repeats, Dropped int
}

// Ingest stores a batch from s (docs/05, "What is sent"): every item past
// the highest sequence number already stored, in one transaction, and the
// new highest. A repeat is ignored, so a sentinel resending after a timeout
// is always safe. A dropped item is still acknowledged: a sentinel that
// resent it would only be refused again.
func (b *Business) Ingest(ctx context.Context, now time.Time, s Sentinel, batch wire.Batch) (IngestResult, error) {
	if batch.Sentinel != s.ID.String() {
		return IngestResult{}, fmt.Errorf("%w: the batch names sentinel %q, but %s signed it", ErrInvalid, batch.Sentinel, s.ID)
	}

	res, err := b.ingest(ctx, now, s, batch, false)
	if errors.Is(err, ErrNoPartition) {
		// The timer that makes partitions ahead of time hasn't run, or
		// failed. Make them, and try once more; an item that still has
		// nowhere to go is dropped rather than holding up the outbox.
		if err := b.KeepPartitions(ctx, now); err != nil {
			return IngestResult{}, err
		}
		res, err = b.ingest(ctx, now, s, batch, true)
	}
	if err != nil {
		return IngestResult{}, fmt.Errorf("storing a batch: %w", err)
	}

	b.heardRollbacks(ctx, s, batch)
	b.heardSegmentations(ctx, s, batch)
	b.heard.wake(s.ID)

	if batch.Protocol != wire.Protocol && batch.Protocol != wire.Protocol-1 {
		return res, ErrProtocol
	}

	return res, nil
}

// ingest stores a batch in one transaction. With lastTry, an item whose
// month has no partition is dropped instead of failing the batch.
func (b *Business) ingest(ctx context.Context, now time.Time, s Sentinel, batch wire.Batch, lastTry bool) (IngestResult, error) {
	var res IngestResult

	err := b.inTx(ctx, func(tx pgdb.DB) error {
		res = IngestResult{}
		store := b.storer.WithTx(tx)

		cur, err := store.LockSentinel(ctx, s.ID)
		if err != nil {
			return err
		}

		highest := cur.LastSeq
		supported := batch.Protocol == wire.Protocol || batch.Protocol == wire.Protocol-1

		// Heard again after belfry said it was silent or offline.
		if cur.Health != "" && Status(cur.Health) != StatusReporting {
			body, _ := json.Marshal(map[string]string{
				"was": cur.Health, "quiet_s": strconv.Itoa(int(now.Sub(cur.LastSeenAt).Seconds())),
			})
			if err := store.InsertEvent(ctx, cur, now, "sentinel.back", body); err != nil {
				return err
			}
			if err := store.SetHealth(ctx, cur.ID, string(StatusReporting)); err != nil {
				return err
			}
		}

		// An unsupported protocol still counts as a heartbeat, with its
		// version, so belfry can say "needs update" rather than "offline"
		// (docs/05, "Versions"). Its items wait in the sentinel's outbox.
		for _, item := range batch.Items {
			if !supported {
				break
			}

			switch {
			case item.Seq <= cur.LastSeq:
				res.Repeats++
				continue
			case item.Seq > highest:
				highest = item.Seq
			}

			item = filled(withoutNUL(item))
			kind, why := acceptable(now, item)
			if why != "" {
				// Which item and why, never what it said: the size and the
				// check are enough to tell a sentinel's bug from belfry's.
				b.log.Warn("an item was dropped", "sentinel", cur.ID.String(), "seq", item.Seq,
					"kind", clip(item.Kind, 32), "why", why, "bytes", len(item.Body)+len(item.State)+len(item.APs)+len(item.Line))
				res.Dropped++
				continue
			}

			item.Iface, item.Metric, item.Stance = clip(item.Iface, 32), clip(item.Metric, 64), clip(item.Stance, 32)
			item.Run = clip(item.Run, 64)
			item.Type, item.Source, item.Line = clip(item.Type, 64), clip(item.Source, 64), clip(item.Line, maxLine)

			// One item the database won't take is dropped, and the batch
			// goes on: docs/05 has belfry acknowledge what it can't keep,
			// and a sentinel resends its oldest items first, so failing
			// the batch would hold everything behind it until the outbox
			// ages it out.
			err := store.InsertItem(ctx, cur, kind, item)
			switch {
			case errors.Is(err, ErrItemRefused), errors.Is(err, ErrNoPartition) && lastTry:
				b.log.Warn("an item was refused", "sentinel", cur.ID.String(), "seq", item.Seq, "kind", kind.String(), "err", err)
				res.Dropped++
				continue
			case err != nil:
				return err
			}
			res.New++

			if kind == wire.KindEvent {
				if err := b.stanceEnded(ctx, tx, cur, item); err != nil {
					return err
				}
				if err := b.testFinished(ctx, tx, cur, item); err != nil {
					return err
				}
			}
		}

		cur.LastSeq, cur.LastSeenAt = highest, now
		cur.Version, cur.ClockOffsetMS = clip(batch.Version, 64), batch.ClockOffsetMS
		if batch.Capabilities != nil {
			cur.Capabilities = cleanCapabilities(batch.Capabilities)
		}
		cur.ReportedStance = nil
		if st := batch.Stance; st != nil && supported {
			cur.ReportedStance = &wire.CurrentStance{ID: clip(st.ID, 64), Stance: wire.Stance{}, Until: st.Until}
			if st.Stance.Known() {
				cur.ReportedStance.Stance = st.Stance
			}
		}
		cur.Failing = nil
		if supported {
			cur.Failing = cleanFailing(now, batch.Failing)
		}
		res.Stored = highest

		return store.Seen(ctx, cur)
	})

	return res, err
}

// acceptable reports an item's kind, and why it can't be stored ("" when
// it can). The reasons go into belfry's log, so they name the check.
func acceptable(now time.Time, item wire.Item) (wire.Kind, string) {
	kind, ok := item.KindOf()

	switch {
	case !ok:
		return wire.Kind{}, "a kind belfry doesn't know"
	case kind == wire.KindTest && !isUUID(item.Run):
		// A test result is kept with its run; the store checks the run
		// is the sentinel's.
		return wire.Kind{}, "a test result outside a test run"
	case item.At.Before(now.Add(-acceptPast)):
		return wire.Kind{}, "stamped more than 35 days ago"
	case item.At.After(now.Add(acceptFuture)):
		return wire.Kind{}, "stamped more than a day ahead"
	}

	var doc []byte
	switch kind {
	case wire.KindObservation:
		if item.Metric == "" || item.N <= 0 {
			return wire.Kind{}, "an observation with no metric or no samples"
		}
		return kind, ""
	case wire.KindEvent:
		if item.Type == "" {
			return wire.Kind{}, "an event with no type"
		}
		doc = item.Body
	case wire.KindLink, wire.KindPort:
		doc = item.State
	case wire.KindScan:
		doc = item.APs
	case wire.KindTest:
		doc = item.Body
	case wire.KindLog:
		if item.Line == "" {
			return wire.Kind{}, "an empty log line"
		}
		return kind, ""
	}

	// jsonb can't hold a NUL character, and one item's JSON is capped.
	switch {
	case kind != wire.KindEvent && len(doc) == 0:
		return wire.Kind{}, "no JSON where it needs some"
	case len(doc) > maxJSON:
		return wire.Kind{}, "JSON over 64 KiB"
	case bytes.Contains(doc, []byte(`\u0000`)):
		return wire.Kind{}, "a NUL that couldn't be taken out"
	}
	return kind, ""
}

// filled gives a scan with no aps and a link with no state the empty
// document they meant. v0.1.0 sentinels encoded both with json/v2's
// omitempty, which leaves out [] and {}, so a scan that heard nothing and
// an interface that went away arrived with nothing, and were dropped.
func filled(item wire.Item) wire.Item {
	switch {
	case item.Kind == wire.KindScan.String() && len(item.APs) == 0:
		item.APs = jsontext.Value(`[]`)
	case (item.Kind == wire.KindLink.String() || item.Kind == wire.KindPort.String()) && len(item.State) == 0:
		item.State = jsontext.Value(`{}`)
	}
	return item
}

// withoutNUL takes NUL characters out of an item's text and JSON, since
// Postgres keeps neither in text nor in jsonb. A sentinel can be sent one
// by the network itself: a hidden network often names itself in NUL bytes,
// and v0.1.0 sentinels passed a scan's names on as heard, so every scan
// from a radio within reach of one was dropped whole. Sentinels clean names
// themselves now (foundation/wifi.SSID), but belfry can't wait for every
// sentinel to update, and an older one keeps sending what it has queued.
// A JSON document that can't be read token by token is left as it is, and
// acceptable refuses it. Text fields are clip's.
func withoutNUL(item wire.Item) wire.Item {
	item.Body, item.State, item.APs = jsonWithoutNUL(item.Body), jsonWithoutNUL(item.State), jsonWithoutNUL(item.APs)
	return item
}

// jsonWithoutNUL rewrites doc with NUL taken out of every string, names
// included, and keeps everything else (numbers, order) as it was written.
func jsonWithoutNUL(doc []byte) []byte {
	if !bytes.Contains(doc, []byte(`\u0000`)) {
		return doc
	}

	dec := jsontext.NewDecoder(bytes.NewReader(doc))
	var out bytes.Buffer
	enc := jsontext.NewEncoder(&out)
	for {
		tok, err := dec.ReadToken()
		switch {
		case errors.Is(err, io.EOF):
			return bytes.TrimSpace(out.Bytes())
		case err != nil:
			return doc
		}
		if tok.Kind() == '"' {
			tok = jsontext.String(strings.ReplaceAll(tok.String(), "\x00", ""))
		}
		if err := enc.WriteToken(tok); err != nil {
			return doc
		}
	}
}

// KeepPartitions makes the partitions for every month an item may be
// stamped with: from acceptPast ago to a month ahead. belfry runs it at
// start and then every hour, so a month's partitions exist well before its
// first item. Every month in the window, not a few sampled dates: a belfry
// first started on the 3rd must still take an item from the 20th of the
// month before.
func (b *Business) KeepPartitions(ctx context.Context, now time.Time) error {
	now = now.UTC()
	from := now.Add(-acceptPast)
	month := time.Date(from.Year(), from.Month(), 1, 0, 0, 0, 0, time.UTC)
	last := now.AddDate(0, 1, 0)

	for ; !month.After(last); month = month.AddDate(0, 1, 0) {
		if err := b.storer.EnsureMonth(ctx, month); err != nil {
			return err
		}
	}
	return nil
}

func isUUID(s string) bool {
	_, err := uuid.Parse(s)
	return err == nil
}
