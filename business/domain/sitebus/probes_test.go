package sitebus

import (
	"errors"
	"testing"

	"github.com/jroedel/belfry/business/wire"
)

func TestCheckProbes(t *testing.T) {
	good := DefaultProbes("https://belfry.example.org")

	tests := []struct {
		name string
		edit func(p *wire.Probes)
		ok   bool
	}{
		{"the defaults", func(p *wire.Probes) {}, true},
		{"a DNS server with a port", func(p *wire.Probes) { p.DNS = []string{"192.0.2.1:5353"} }, true},
		{"an IPv6 DNS server", func(p *wire.Probes) { p.DNS = []string{"2001:db8::1"} }, true},
		{"a DNS server by name", func(p *wire.Probes) { p.DNS = []string{"dns.example.org"} }, false},
		{"a DoT server by address", func(p *wire.Probes) { p.DoT = []string{"192.0.2.1"} }, false},
		{"a DoT server with a port", func(p *wire.Probes) { p.DoT = []string{"dns.example.org:8853"} }, true},
		{"a single-label name", func(p *wire.Probes) { p.NTP = []string{"timeserver"} }, false},
		{"an NTP server by address", func(p *wire.Probes) { p.NTP = []string{"192.0.2.123"} }, true},
		{"a port out of range", func(p *wire.Probes) { p.NTP = []string{"time.example.org:70000"} }, false},
		{"an address with a password", func(p *wire.Probes) { p.HTTP = []string{"https://u:p@example.org/"} }, false},
		{"no name to look up", func(p *wire.Probes) { p.DNSName = "" }, false},
		{"a name with a space", func(p *wire.Probes) { p.DNSName = "exa mple.org" }, false},
		{"nine of one kind", func(p *wire.Probes) {
			p.NTP = []string{"a.example.org", "b.example.org", "c.example.org", "d.example.org", "e.example.org",
				"f.example.org", "g.example.org", "h.example.org", "i.example.org"}
		}, false},
		{"empty lists", func(p *wire.Probes) { p.DNS, p.DoT, p.HTTP, p.NTP = nil, nil, nil, nil }, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := good
			p.DNS, p.DoT, p.HTTP, p.NTP = clone(p.DNS), clone(p.DoT), clone(p.HTTP), clone(p.NTP)
			tt.edit(&p)

			_, err := CheckProbes(p)
			switch {
			case tt.ok && err != nil:
				t.Errorf("CheckProbes = %v, want it accepted", err)
			case !tt.ok && !errors.Is(err, ErrInvalid):
				t.Errorf("CheckProbes = %v, want ErrInvalid", err)
			}
		})
	}
}

func clone(s []string) []string { return append([]string(nil), s...) }
