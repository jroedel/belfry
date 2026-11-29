package declaredbus

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/pgdb"
)

// Segmentation drift (docs/06, "Drift"): VLANs and reachability are judged
// when a segmentation run sums up, not by the minute sweep, because only a
// run brings a VLAN up from inside. A run opens drift for what it found
// different, clears what it found as declared, and leaves alone what it
// couldn't try.
//
// Keys: a VLAN is "<sentinel>/<trunk>/<id>", and a reachability target is
// that with "/<target>" after it, so each target's drift opens and clears
// on its own.

// SegVLANs is the VLANs the current version names on a sentinel's trunk
// ports, by trunk interface, as a segmentation run tries them. It checks
// no access: the bus that starts the run has.
func (b *Business) SegVLANs(ctx context.Context, siteID, sentinelID uuid.UUID) (map[string][]wire.SegVLAN, error) {
	v, err := b.storer.Current(ctx, siteID)
	if err != nil {
		return nil, fmt.Errorf("reading the declared state: %w", err)
	}
	out := map[string][]wire.SegVLAN{}
	for _, vl := range v.Doc.VLANs {
		if vl.Sentinel != sentinelID {
			continue
		}
		sv := wire.SegVLAN{ID: vl.ID, Name: vl.Name}
		if vl.Gateway.IsValid() {
			sv.Gateway = vl.Gateway.String()
		}
		for _, list := range []struct {
			in  []Target
			out *[]wire.SegTarget
		}{{vl.Must, &sv.Must}, {vl.MustNot, &sv.MustNot}} {
			for _, t := range list.in {
				*list.out = append(*list.out, wire.SegTarget{Host: t.Host, VLAN: t.VLAN, Internet: t.Internet, Port: t.Port, Label: t.String()})
			}
		}
		out[vl.Iface] = append(out[vl.Iface], sv)
	}
	return out, nil
}

func segKey(sentinel uuid.UUID, iface string, id int) string {
	return sentinel.String() + "/" + iface + "/" + strconv.Itoa(id)
}

// segDeclared reports whether doc still declares the VLAN, or the VLAN's
// target, that a segmentation drift's key names.
func segDeclared(doc Doc, d Drift) bool {
	parts := strings.SplitN(d.Key, "/", 4)
	if len(parts) < 3 {
		return false
	}
	id, _ := strconv.Atoi(parts[2])
	i := slices.IndexFunc(doc.VLANs, func(v VLAN) bool {
		return v.Sentinel.String() == parts[0] && v.Iface == parts[1] && v.ID == id
	})
	if i < 0 {
		return false
	}
	if d.Part != PartReachability || len(parts) < 4 {
		return true
	}
	list := doc.VLANs[i].Must
	if d.Field == "must not reach" {
		list = doc.VLANs[i].MustNot
	}
	return slices.ContainsFunc(list, func(t Target) bool { return t.String() == parts[3] })
}

// Segmented judges a segmentation run's results against the current
// version: drift opens for each VLAN that didn't come up as declared and
// each target reached or not as it mustn't be, and clears for each the
// run found as declared.
func (b *Business) Segmented(ctx context.Context, now time.Time, siteID, sentinelID, runID uuid.UUID, iface string, results []wire.SegVLANResult) (opened, cleared int, err error) {
	v, err := b.storer.Current(ctx, siteID)
	if err != nil || v.Number == 0 {
		return 0, 0, err
	}

	var (
		diffs     []difference
		evaluated = map[string]bool{}
	)
	diff := func(p Part, key, item, field, declared, observed string) {
		diffs = append(diffs, difference{part: p, sentinel: sentinelID, key: key, iface: iface, item: item, field: field, declared: declared, observed: observed})
	}
	for _, r := range results {
		i := slices.IndexFunc(v.Doc.VLANs, func(dv VLAN) bool { return dv.Sentinel == sentinelID && dv.Iface == iface && dv.ID == r.VLAN })
		if i < 0 {
			continue
		}
		dv := v.Doc.VLANs[i]
		key, item := segKey(sentinelID, iface, r.VLAN), fmt.Sprintf("%s vlan %d", iface, r.VLAN)

		evaluated[id(PartVLANs, key, "dhcp")] = true
		if r.Failed != "" {
			step := map[string]string{"vlan": "couldn't be brought up", "dhcp": "got no address"}[r.Failed]
			diff(PartVLANs, key, item, "dhcp", "an address by DHCP", step+": "+clipText(r.Reason, 200))
			continue
		}
		if dv.Subnet.IsValid() {
			evaluated[id(PartVLANs, key, "subnet")] = true
			if a, err := netip.ParsePrefix(r.Addr); err != nil || !dv.Subnet.Contains(a.Addr()) {
				diff(PartVLANs, key, item, "subnet", dv.Subnet.String(), r.Addr)
			}
		}
		if dv.Gateway.IsValid() {
			evaluated[id(PartVLANs, key, "gateway")] = true
			if r.Gateway != dv.Gateway.String() {
				diff(PartVLANs, key, item, "gateway", dv.Gateway.String(), cmp.Or(r.Gateway, "none"))
			}
		}
		for _, t := range r.Tries {
			field, list, declared := "must reach", dv.Must, "reachable"
			if t.Want == "must_not" {
				field, list, declared = "must not reach", dv.MustNot, "not reachable"
			}
			if t.Got == "" || !slices.ContainsFunc(list, func(x Target) bool { return x.String() == t.Target }) {
				continue
			}
			tkey := key + "/" + t.Target
			evaluated[id(PartReachability, tkey, field)] = true
			if !t.Pass {
				observed := t.Got
				if t.Addr != "" {
					observed += " (" + t.Addr + ")"
				}
				diff(PartReachability, tkey, item+" → "+t.Target, field, declared, observed)
			}
		}
	}

	prefix := sentinelID.String() + "/" + iface + "/"
	err = b.inTx(ctx, func(tx pgdb.DB) error {
		opened, cleared = 0, 0
		store := b.storer.WithTx(tx)
		open, err := store.OpenDrift(ctx, siteID)
		if err != nil {
			return err
		}
		isOpen := map[string]Drift{}
		for _, d := range open {
			if (d.Part == PartVLANs || d.Part == PartReachability) && strings.HasPrefix(d.Key, prefix) {
				isOpen[id(d.Part, d.Key, d.Field)] = d
			}
		}
		found := map[string]bool{}
		for _, df := range diffs {
			found[df.id()] = true
			if d, ok := isOpen[df.id()]; ok {
				if err := store.TouchDrift(ctx, d.ID, now, df.observed); err != nil {
					return err
				}
				continue
			}
			d := Drift{ID: uuid.NewV7(), SiteID: siteID, SentinelID: sentinelID, Part: df.part, Key: df.key, Iface: iface,
				Item: df.item, Field: df.field, Declared: df.declared, Observed: df.observed, Version: v.Number, OpenedAt: now, LastSeenAt: now}
			ok, err := store.InsertDrift(ctx, d)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			if err := store.InsertEvent(ctx, segEvent(d, "open", "", runID, now)); err != nil {
				return err
			}
			opened++
		}
		for k, d := range isOpen {
			var reason string
			switch {
			case found[k]:
				continue
			case !segDeclared(v.Doc, d):
				reason = "the declared state changed (version " + strconv.Itoa(v.Number) + ")"
			case evaluated[k]:
				reason = "a segmentation run found it as declared"
			default:
				// Not tried this time: no evidence either way.
				continue
			}
			ok, err := store.ClearDrift(ctx, d.ID, now, reason)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			if err := store.InsertEvent(ctx, segEvent(d, "cleared", reason, runID, now)); err != nil {
				return err
			}
			cleared++
		}
		return nil
	})
	if err != nil {
		return 0, 0, fmt.Errorf("judging a segmentation run: %w", err)
	}
	return opened, cleared, nil
}

// segEvent is driftEvent with the run that found it, as the evidence
// (docs/06, "Drift").
func segEvent(d Drift, state, reason string, run uuid.UUID, at time.Time) Event {
	ev := driftEvent(d, "", state, reason, at)
	var body map[string]any
	json.Unmarshal(ev.Body, &body)
	body["run"] = run.String()
	ev.Body, _ = json.Marshal(body)
	return ev
}

func clipText(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}
