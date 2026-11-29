package sitebus

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/userbus"
	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/pgdb"
)

// maxTargets caps each list of probe targets. Every target is probed about
// once a minute by every sentinel at the site, and a probe is meant to be
// small and steady (docs/04, R10), not a survey.
const maxTargets = 8

// DefaultProbes is what a site probes until an admin changes it: belfry
// itself, and a few public services, besides the link's own gateway and DNS
// servers that every sentinel probes anyway (decided for docs/04's open
// question). Probing belfry tells whether this hub is reachable; probing
// the public ones tells whether the internet is, which is what a site's
// people feel.
//
// hub is belfry's public address. Without one (a test), belfry is left out.
func DefaultProbes(hub string) wire.Probes {
	p := wire.Probes{
		DNSName: "example.org",
		DNS:     []string{"1.1.1.1", "9.9.9.9"},
		DoT:     []string{"one.one.one.one", "dns.quad9.net"},
		HTTP:    []string{"http://connectivitycheck.gstatic.com/generate_204"},
		NTP:     []string{"pool.ntp.org"},
	}

	if u, err := url.Parse(hub); err == nil && u.Hostname() != "" {
		p.DNSName = u.Hostname()
		p.HTTP = append([]string{u.Scheme + "://" + u.Host + wire.Path204}, p.HTTP...)
	}

	return p
}

// ProbeSettings is a site's probe targets as the console shows them.
type ProbeSettings struct {
	Probes wire.Probes

	// Default is true while the site uses belfry's defaults.
	Default bool
}

// SiteProbes is the probe targets a site's sentinels use. It checks no
// access: it is how belfry builds a sentinel's settings, after the
// sentinel's own signature was checked.
func (b *Business) SiteProbes(ctx context.Context, siteID uuid.UUID) (wire.Probes, error) {
	p, err := b.storer.Probes(ctx, siteID)
	if err != nil {
		return wire.Probes{}, fmt.Errorf("reading a site's probe targets: %w", err)
	}
	if p == nil {
		return DefaultProbes(b.hub), nil
	}
	return *p, nil
}

// Probes reads a site's probe targets for a person who may see the site.
func (b *Business) Probes(ctx context.Context, a Access, siteID uuid.UUID) (ProbeSettings, error) {
	if !a.CanView(siteID) {
		return ProbeSettings{}, ErrNotFound
	}

	p, err := b.storer.Probes(ctx, siteID)
	if err != nil {
		return ProbeSettings{}, fmt.Errorf("reading a site's probe targets: %w", err)
	}
	if p == nil {
		return ProbeSettings{Probes: DefaultProbes(b.hub), Default: true}, nil
	}
	return ProbeSettings{Probes: *p}, nil
}

// SetProbes changes a site's probe targets; nil returns the site to
// belfry's defaults. Only the site's admins and owners may.
//
// A sentinel hears of the change the next time it asks for commands, as a
// settings.update (docs/05, "Commands").
func (b *Business) SetProbes(ctx context.Context, now time.Time, actor userbus.Person, a Access, siteID uuid.UUID, p *wire.Probes) error {
	return b.SetProbesThen(ctx, now, actor, a, siteID, p, nil)
}

// SetProbesThen is SetProbes with then run in its transaction: approving a
// proposal records the approval with the change it makes.
func (b *Business) SetProbesThen(ctx context.Context, now time.Time, actor userbus.Person, a Access, siteID uuid.UUID, p *wire.Probes, then func(ctx context.Context, tx pgdb.DB) error) error {
	switch {
	case !a.CanView(siteID):
		return ErrNotFound
	case !a.CanAdmin(siteID):
		return ErrForbidden
	}

	if p != nil {
		clean, err := CheckProbes(*p)
		if err != nil {
			return err
		}
		p = &clean
	}

	err := b.inTx(ctx, func(tx pgdb.DB) error {
		store := b.storer.WithTx(tx)

		before, err := store.Probes(ctx, siteID)
		if err != nil {
			return err
		}
		if err := store.SetProbes(ctx, siteID, p); err != nil {
			return err
		}

		err = b.audit.NewWithTx(tx).Record(ctx, auditbus.Entry{
			Actor:      personActor(actor),
			Verb:       auditbus.SiteUpdate,
			SiteID:     siteID,
			ObjectType: "site",
			ObjectID:   siteID.String(),
			Before:     auditbus.JSON(map[string]any{"probes": before}),
			After:      auditbus.JSON(map[string]any{"probes": p}),
		})
		if err == nil && then != nil {
			err = then(ctx, tx)
		}
		return err
	})
	if err != nil {
		return fmt.Errorf("changing a site's probe targets: %w", err)
	}

	for _, fn := range b.onProbes {
		fn(siteID)
	}
	return nil
}

// OnProbesChanged runs fn, after the commit, each time a site's probe
// targets change. belfry uses it to wake the site's sentinels' long polls.
func (b *Business) OnProbesChanged(fn func(siteID uuid.UUID)) {
	b.onProbes = append(b.onProbes, fn)
}

// CheckProbes returns p as it is kept: each entry trimmed, blanks and
// repeats dropped, and every entry one a sentinel can probe.
func CheckProbes(p wire.Probes) (wire.Probes, error) {
	var err error

	p.DNSName = strings.TrimSuffix(strings.TrimSpace(p.DNSName), ".")
	if !hostName(p.DNSName) {
		return p, fmt.Errorf("%w: the name to look up must be a host name, like example.org", ErrInvalid)
	}

	if p.DNS, err = targets("DNS servers", p.DNS, address); err != nil {
		return p, err
	}
	if p.DoT, err = targets("encrypted-DNS servers", p.DoT, func(s string) bool { return host(s, false) }); err != nil {
		return p, err
	}
	if p.HTTP, err = targets("HTTP addresses", p.HTTP, httpTarget); err != nil {
		return p, err
	}
	if p.NTP, err = targets("time servers", p.NTP, func(s string) bool { return host(s, true) }); err != nil {
		return p, err
	}

	return p, nil
}

func targets(what string, in []string, ok func(string) bool) ([]string, error) {
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))

	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		if !ok(s) {
			return nil, fmt.Errorf("%w: %q is not one of the %s a sentinel can probe", ErrInvalid, s, what)
		}
		seen[s] = true
		out = append(out, s)
	}

	if len(out) > maxTargets {
		return nil, fmt.Errorf("%w: at most %d %s", ErrInvalid, maxTargets, what)
	}
	return out, nil
}

// address is an IP address with an optional port.
func address(s string) bool {
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	ap, err := netip.ParseAddrPort(s)
	return err == nil && ap.Port() != 0
}

// host is a host name, or with orAddress an IP address, with an optional
// port.
func host(s string, orAddress bool) bool {
	if _, err := netip.ParseAddr(s); err == nil {
		return orAddress
	}

	h, port, err := net.SplitHostPort(s)
	if err != nil {
		return hostName(s)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return orAddress
	}
	return hostName(h)
}

// hostName is a DNS name of letters, digits and hyphens, with at least one
// dot: a single label would be looked up in whatever search domain the
// site's network hands out, which is not what an admin who typed it meant.
func hostName(s string) bool {
	if len(s) == 0 || len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}

	for label := range strings.SplitSeq(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

// httpTarget is an http or https address with a host and no credentials.
func httpTarget(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.User != nil || u.Fragment != "" {
		return false
	}
	return (u.Scheme == "http" || u.Scheme == "https") && host(u.Host, true)
}
