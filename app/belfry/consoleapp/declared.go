package consoleapp

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"uuid"

	"github.com/jroedel/belfry/business/domain/declaredbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
)

// errForm is a form field the console can't read, before the bus sees
// it: "invalid: <what to do>", shown as a 422 like a bus's ErrInvalid.
var errForm = errors.New("invalid")

// blankRows is how many empty rows the edit form offers for adding links
// and networks; saving with more needs only another save.
const blankRows = 2

// The declared state page ------------------------------------------------

type declaredView struct {
	Site     sitebus.Site
	Current  declaredbus.Version
	Versions []versionRow
	// Next is the number the draft would be approved as.
	Next int

	// Draft is the saved draft, with what it changes from Current.
	Draft        declaredbus.Draft
	HasDraft     bool
	DraftChanges []changeRow
	Findings     []changeRow
	// Seen is how often each drafted item was seen, from adoption.
	Seen []changeRow

	// Ready is whether the sentinels have reported long enough to draft
	// from; Hours is how long they have.
	Ready declaredbus.Readiness
	Hours int

	// Diff is between versions From and To, when asked for.
	Diff     []changeRow
	From, To int

	// Names is the site's sentinels' names, by id.
	Names map[uuid.UUID]string
	Admin bool
}

// declared is a site's declared state: the current version, the draft
// waiting for approval with what it changes, and the versions before.
// ?from=1&to=2 shows the difference between two versions.
func (a app) declared(w http.ResponseWriter, r request) {
	id, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}

	s, err := a.Sites.Site(r.ctx(), r.access, id)
	if !a.answer(w, r, "reading a site", err) {
		return
	}
	v := declaredView{Site: s, Admin: r.access.CanAdmin(id)}

	if v.Current, err = a.Declared.Current(r.ctx(), r.access, id); !a.answer(w, r, "reading the declared state", err) {
		return
	}
	versions, err := a.Declared.Versions(r.ctx(), r.access, id)
	if !a.answer(w, r, "listing versions", err) {
		return
	}
	for _, ver := range versions {
		v.Versions = append(v.Versions, versionRow{Version: ver, Prev: ver.Number - 1})
	}
	if v.Draft, v.HasDraft, err = a.Declared.Draft(r.ctx(), r.access, id); !a.answer(w, r, "reading the draft", err) {
		return
	}
	if v.Names, err = a.sentinelNames(r, id); !a.answer(w, r, "listing sentinels", err) {
		return
	}
	if v.HasDraft {
		v.Next = v.Draft.Base + 1
		v.DraftChanges = changeRows(declaredbus.Diff(v.Current.Doc, v.Draft.Doc), v.Names)
		for _, f := range v.Draft.Findings {
			row := changeRow{Part: f.Part.String(), Item: where(f.Part, f.Sentinel, f.Item, v.Names), To: f.Says}
			if f.Seen {
				v.Seen = append(v.Seen, row)
			} else {
				v.Findings = append(v.Findings, row)
			}
		}
	} else if v.Admin {
		if v.Ready, err = a.Declared.Ready(r.ctx(), a.Now(), r.access, id); !a.answer(w, r, "reading when sentinels started reporting", err) {
			return
		}
		if !v.Ready.Since.IsZero() {
			v.Hours = int(a.Now().Sub(v.Ready.Since).Hours())
		}
	}

	from, errFrom := strconv.Atoi(r.URL.Query().Get("from"))
	to, errTo := strconv.Atoi(r.URL.Query().Get("to"))
	if errFrom == nil && errTo == nil && from > 0 && to > 0 {
		older, err := a.Declared.Version(r.ctx(), r.access, id, from)
		if !a.answer(w, r, "reading a version", err) {
			return
		}
		newer, err := a.Declared.Version(r.ctx(), r.access, id, to)
		if !a.answer(w, r, "reading a version", err) {
			return
		}
		v.Diff, v.From, v.To = changeRows(declaredbus.Diff(older.Doc, newer.Doc), v.Names), from, to
	}

	a.render(w, r, http.StatusOK, "declared", "Declared state", v)
}

// versionRow is a version in the list, with the one before it to diff
// against (0 for the first).
type versionRow struct {
	declaredbus.Version
	Prev int
}

// changeRow is a Change as the page shows it, with the sentinel named.
type changeRow struct {
	Part, Item, Field, From, To string
}

func changeRows(changes []declaredbus.Change, names map[uuid.UUID]string) []changeRow {
	out := make([]changeRow, len(changes))
	for i, c := range changes {
		if c.Part == declaredbus.PartNetworks {
			c.From, c.To = namedSentinels(c.From, names), namedSentinels(c.To, names)
		}
		out[i] = changeRow{Part: c.Part.String(), Item: where(c.Part, c.Sentinel, c.Item, names), Field: c.Field, From: c.From, To: c.To}
	}
	return out
}

// namedSentinels puts the sentinels' names in place of their ids, which is
// how a network's change says who should hear it.
func namedSentinels(s string, names map[uuid.UUID]string) string {
	for id, name := range names {
		s = strings.ReplaceAll(s, id.String(), name)
	}
	return s
}

// where names an item for a person: the sentinel and interface, or the
// network.
func where(p declaredbus.Part, sentinel uuid.UUID, item string, names map[uuid.UUID]string) string {
	name := names[sentinel]
	if name == "" {
		name = "a retired sentinel"
	}
	switch p {
	case declaredbus.PartSentinels:
		return name
	case declaredbus.PartLinks, declaredbus.PartVLANs, declaredbus.PartReachability, declaredbus.PartPort:
		return name + " " + item
	case declaredbus.PartNetworks, declaredbus.PartNeighbours:
		if item == "" {
			return "the hidden network"
		}
	}
	return item
}

func (a app) sentinelNames(r request, siteID uuid.UUID) (map[uuid.UUID]string, error) {
	list, err := a.Sentinels.Sentinels(r.ctx(), r.access, siteID)
	if err != nil {
		return nil, err
	}
	names := make(map[uuid.UUID]string, len(list))
	for _, s := range list {
		names[s.ID] = s.Name
	}
	return names, nil
}

// approveDeclared makes the draft the next version.
func (a app) approveDeclared(w http.ResponseWriter, r request) {
	id, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}
	_, err := a.Declared.Approve(r.ctx(), a.Now(), r.person, r.access, id, r.PostFormValue("note"), r.PostFormValue("authorised") == "1")
	if !a.answer(w, r, "approving the declared state", err) {
		return
	}
	see(w, r, "/sites/"+id.String()+"/declared")
}

// adoptDeclared drafts the declared state from what the site's sentinels
// reported; anyway=1 drafts before a day of reports.
func (a app) adoptDeclared(w http.ResponseWriter, r request) {
	id, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}
	_, err := a.Declared.Adopt(r.ctx(), a.Now(), r.person, r.access, id, r.PostFormValue("anyway") == "1")
	if !a.answer(w, r, "drafting the declared state", err) {
		return
	}
	see(w, r, "/sites/"+id.String()+"/declared")
}

// discardDeclared throws the draft away.
func (a app) discardDeclared(w http.ResponseWriter, r request) {
	id, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}
	if !a.answer(w, r, "discarding the draft", a.Declared.Discard(r.ctx(), r.access, id)) {
		return
	}
	see(w, r, "/sites/"+id.String()+"/declared")
}

// The edit form ----------------------------------------------------------

type declaredEditView struct {
	Site sitebus.Site
	Base int

	Sentinels  []sentinelRef
	Places     map[uuid.UUID]string
	Links      []declaredLinkRow
	Networks   []declaredNetworkRow
	VLANs      []declaredVLANRow
	Ports      []declaredPortRow
	Neighbours string
	Thresholds declaredbus.Thresholds
	Defaults   declaredbus.Thresholds

	Securities, PMFs []string
}

type sentinelRef struct {
	ID   uuid.UUID
	Name string
}

// declaredLinkRow and declaredNetworkRow are one row of the form, as text.
type declaredLinkRow struct {
	Sentinel                                         uuid.UUID
	Iface, SSID, Bands, VLAN, Subnet, Gateway, Speed string
	Duplex                                           string
}

// declaredVLANRow is one VLAN on a trunk, with what it must and must not
// reach written as ParseTargets reads it.
type declaredVLANRow struct {
	Sentinel                                        uuid.UUID
	Iface, ID, Name, Subnet, Gateway, Must, MustNot string
}

// declaredPortRow is what one wired interface should hear on its port.
type declaredPortRow struct {
	Sentinel                                     uuid.UUID
	Iface, BPDUs, Neighbour, NeighbourPort, DHCP string
}

type declaredNetworkRow struct {
	SSID            string
	Hidden, FT      bool
	Security, PMF   string
	Bands, Channels string
	// HeardBy is the sentinels ticked as expected to hear it.
	HeardBy map[uuid.UUID]bool
}

// editDeclared is the form for the draft: the saved one, or else the
// current version, with empty rows to add links and networks.
func (a app) editDeclared(w http.ResponseWriter, r request) {
	id, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}
	if !r.access.CanAdmin(id) {
		a.answer(w, r, "", sitebus.ErrForbidden)
		return
	}

	s, err := a.Sites.Site(r.ctx(), r.access, id)
	if !a.answer(w, r, "reading a site", err) {
		return
	}
	d, err := a.Declared.Working(r.ctx(), r.access, id)
	if !a.answer(w, r, "reading the draft", err) {
		return
	}
	list, err := a.Sentinels.Sentinels(r.ctx(), r.access, id)
	if !a.answer(w, r, "listing sentinels", err) {
		return
	}

	v := declaredEditView{
		Site: s, Base: d.Base, Places: map[uuid.UUID]string{},
		Neighbours: strings.Join(d.Doc.Neighbours, "\n"), Thresholds: d.Doc.Thresholds, Defaults: declaredbus.DefaultThresholds,
		Securities: declaredbus.Securities, PMFs: declaredbus.PMFs,
	}
	for _, s := range list {
		v.Sentinels = append(v.Sentinels, sentinelRef{ID: s.ID, Name: s.Name})
	}
	for _, p := range d.Doc.Sentinels {
		v.Places[p.Sentinel] = p.Place
	}
	for _, l := range d.Doc.Links {
		v.Links = append(v.Links, toDeclaredLinkRow(l))
		// A link for a sentinel since retired keeps its sentinel: without
		// an option for it, the form would quietly move the link to
		// whichever sentinel comes first.
		if !slices.ContainsFunc(v.Sentinels, func(s sentinelRef) bool { return s.ID == l.Sentinel }) {
			v.Sentinels = append(v.Sentinels, sentinelRef{ID: l.Sentinel, Name: "a retired sentinel"})
		}
	}
	for _, n := range d.Doc.Networks {
		v.Networks = append(v.Networks, toDeclaredNetworkRow(n))
		for _, id := range n.HeardBy {
			if !slices.ContainsFunc(v.Sentinels, func(s sentinelRef) bool { return s.ID == id }) {
				v.Sentinels = append(v.Sentinels, sentinelRef{ID: id, Name: "a retired sentinel"})
			}
		}
	}
	for _, vl := range d.Doc.VLANs {
		row := declaredVLANRow{Sentinel: vl.Sentinel, Iface: vl.Iface, ID: strconv.Itoa(vl.ID), Name: vl.Name,
			Must: declaredbus.Targets(vl.Must), MustNot: declaredbus.Targets(vl.MustNot)}
		if vl.Subnet.IsValid() {
			row.Subnet = vl.Subnet.String()
		}
		if vl.Gateway.IsValid() {
			row.Gateway = vl.Gateway.String()
		}
		v.VLANs = append(v.VLANs, row)
		if !slices.ContainsFunc(v.Sentinels, func(s sentinelRef) bool { return s.ID == vl.Sentinel }) {
			v.Sentinels = append(v.Sentinels, sentinelRef{ID: vl.Sentinel, Name: "a retired sentinel"})
		}
	}
	for _, p := range d.Doc.Ports {
		row := declaredPortRow{Sentinel: p.Sentinel, Iface: p.Iface, BPDUs: p.BPDUs, Neighbour: p.Neighbour, NeighbourPort: p.NeighbourPort}
		if p.DHCP.IsValid() {
			row.DHCP = p.DHCP.String()
		}
		v.Ports = append(v.Ports, row)
		if !slices.ContainsFunc(v.Sentinels, func(s sentinelRef) bool { return s.ID == p.Sentinel }) {
			v.Sentinels = append(v.Sentinels, sentinelRef{ID: p.Sentinel, Name: "a retired sentinel"})
		}
	}
	for range blankRows {
		v.Ports = append(v.Ports, declaredPortRow{})
		v.Links = append(v.Links, declaredLinkRow{})
		v.Networks = append(v.Networks, declaredNetworkRow{})
		v.VLANs = append(v.VLANs, declaredVLANRow{})
	}

	a.render(w, r, http.StatusOK, "declared_edit", "Edit the declared state", v)
}

func toDeclaredLinkRow(l declaredbus.Link) declaredLinkRow {
	row := declaredLinkRow{Sentinel: l.Sentinel, Iface: l.Iface, SSID: l.SSID, Bands: strings.Join(l.Bands, " "), Duplex: l.Duplex}
	if l.VLAN != 0 {
		row.VLAN = strconv.Itoa(l.VLAN)
	}
	if l.Subnet.IsValid() {
		row.Subnet = l.Subnet.String()
	}
	if l.Gateway.IsValid() {
		row.Gateway = l.Gateway.String()
	}
	if l.SpeedMbps != 0 {
		row.Speed = strconv.Itoa(l.SpeedMbps)
	}
	return row
}

func toDeclaredNetworkRow(n declaredbus.Network) declaredNetworkRow {
	cs := make([]string, len(n.Channels))
	for i, c := range n.Channels {
		cs[i] = strconv.Itoa(c)
	}
	heardBy := make(map[uuid.UUID]bool, len(n.HeardBy))
	for _, id := range n.HeardBy {
		heardBy[id] = true
	}
	return declaredNetworkRow{SSID: n.SSID, HeardBy: heardBy, Hidden: n.SSID == "", FT: n.FT, Security: n.Security, PMF: n.PMF,
		Bands: strings.Join(n.Bands, " "), Channels: strings.Join(cs, " ")}
}

// saveDeclared keeps the form as the site's draft.
func (a app) saveDeclared(w http.ResponseWriter, r request) {
	id, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}
	base, doc, err := readDeclared(r)
	if !a.answer(w, r, "", err) {
		return
	}
	if !a.answer(w, r, "saving the draft", a.Declared.SaveDraft(r.ctx(), a.Now(), r.person, r.access, id, base, doc)) {
		return
	}
	see(w, r, "/sites/"+id.String()+"/declared")
}

// readDeclared reads the edit form. Rows are numbered (link0_iface,
// net0_ssid, ...), with their counts in links and networks. A row left
// empty, or ticked for removal, is left out; the bus checks the rest.
func readDeclared(r request) (int, declaredbus.Doc, error) {
	var d declaredbus.Doc
	f := r.PostFormValue

	base, err := strconv.Atoi(f("base"))
	if err != nil || base < 0 {
		return 0, d, fmt.Errorf("%w: reload the page and make the change again", errForm)
	}

	for key, values := range r.PostForm {
		if raw, found := strings.CutPrefix(key, "place_"); found {
			sid, err := uuid.Parse(raw)
			if err != nil {
				continue
			}
			d.Sentinels = append(d.Sentinels, declaredbus.Placement{Sentinel: sid, Place: values[0]})
		}
	}

	links, _ := strconv.Atoi(f("links"))
	for i := range min(links, 200) {
		at := func(name string) string { return strings.TrimSpace(f("link" + strconv.Itoa(i) + "_" + name)) }
		if at("remove") == "1" || at("iface") == "" {
			continue
		}
		l := declaredbus.Link{Iface: at("iface"), SSID: at("ssid"), Bands: strings.Fields(at("bands")), Duplex: at("duplex")}
		if l.Sentinel, err = uuid.Parse(at("sentinel")); err != nil {
			return 0, d, fmt.Errorf("%w: choose the sentinel for %s", errForm, l.Iface)
		}
		if l.VLAN, err = wholeNumber(at("vlan"), "a VLAN"); err != nil {
			return 0, d, err
		}
		if l.SpeedMbps, err = wholeNumber(at("speed"), "a speed"); err != nil {
			return 0, d, err
		}
		if s := at("subnet"); s != "" {
			if l.Subnet, err = netip.ParsePrefix(s); err != nil {
				return 0, d, fmt.Errorf("%w: write a subnet as 192.0.2.0/24", errForm)
			}
		}
		if s := at("gateway"); s != "" {
			if l.Gateway, err = netip.ParseAddr(s); err != nil {
				return 0, d, fmt.Errorf("%w: write a gateway as an address, such as 192.0.2.1", errForm)
			}
		}
		d.Links = append(d.Links, l)
	}

	networks, _ := strconv.Atoi(f("networks"))
	for i := range min(networks, 200) {
		at := func(name string) string { return f("net" + strconv.Itoa(i) + "_" + name) }
		hidden := at("hidden") == "1"
		name := at("ssid")
		if at("remove") == "1" || (strings.TrimSpace(name) == "" && !hidden) {
			continue
		}
		if hidden {
			name = ""
		}
		n := declaredbus.Network{SSID: name, Security: at("security"), PMF: at("pmf"), FT: at("ft") == "1", Bands: strings.Fields(at("bands"))}
		if ch := strings.TrimSpace(at("channels")); ch != "" && ch != "auto" {
			for c := range strings.FieldsSeq(strings.ReplaceAll(ch, ",", " ")) {
				v, err := wholeNumber(c, "a channel")
				if err != nil {
					return 0, d, err
				}
				n.Channels = append(n.Channels, v)
			}
		}
		for _, raw := range r.PostForm["net"+strconv.Itoa(i)+"_heard_by"] {
			sid, err := uuid.Parse(raw)
			if err != nil {
				return 0, d, fmt.Errorf("%w: reload the page and choose again who should hear the network", errForm)
			}
			n.HeardBy = append(n.HeardBy, sid)
		}
		d.Networks = append(d.Networks, n)
	}

	vlans, _ := strconv.Atoi(f("vlans"))
	for i := range min(vlans, 200) {
		at := func(name string) string { return strings.TrimSpace(f("vlan" + strconv.Itoa(i) + "_" + name)) }
		if at("remove") == "1" || at("id") == "" {
			continue
		}
		v := declaredbus.VLAN{Iface: at("iface"), Name: at("name")}
		if v.Sentinel, err = uuid.Parse(at("sentinel")); err != nil {
			return 0, d, fmt.Errorf("%w: choose the sentinel for VLAN %s", errForm, at("id"))
		}
		if v.ID, err = wholeNumber(at("id"), "a VLAN's id"); err != nil {
			return 0, d, err
		}
		if s := at("subnet"); s != "" {
			if v.Subnet, err = netip.ParsePrefix(s); err != nil {
				return 0, d, fmt.Errorf("%w: write VLAN %d's subnet as 192.0.2.0/24", errForm, v.ID)
			}
		}
		if s := at("gateway"); s != "" {
			if v.Gateway, err = netip.ParseAddr(s); err != nil {
				return 0, d, fmt.Errorf("%w: write VLAN %d's gateway as an address, such as 192.0.2.1", errForm, v.ID)
			}
		}
		if v.Must, err = declaredbus.ParseTargets(at("must")); err != nil {
			return 0, d, err
		}
		if v.MustNot, err = declaredbus.ParseTargets(at("must_not")); err != nil {
			return 0, d, err
		}
		d.VLANs = append(d.VLANs, v)
	}

	ports, _ := strconv.Atoi(f("ports"))
	for i := range min(ports, 200) {
		at := func(name string) string { return strings.TrimSpace(f("port" + strconv.Itoa(i) + "_" + name)) }
		p := declaredbus.Port{Iface: at("iface"), BPDUs: at("bpdus"), Neighbour: at("neighbour"), NeighbourPort: at("neighbour_port")}
		if at("remove") == "1" || (p.BPDUs == "" && p.Neighbour == "" && p.NeighbourPort == "" && at("dhcp") == "") {
			continue
		}
		if p.Sentinel, err = uuid.Parse(at("sentinel")); err != nil {
			return 0, d, fmt.Errorf("%w: choose the sentinel for the port %s", errForm, p.Iface)
		}
		if s := at("dhcp"); s != "" {
			if p.DHCP, err = netip.ParseAddr(s); err != nil {
				return 0, d, fmt.Errorf("%w: write the DHCP server on %s as an address, such as 192.0.2.1", errForm, p.Iface)
			}
		}
		d.Ports = append(d.Ports, p)
	}

	d.Neighbours = lines(f("neighbours"))

	t := &d.Thresholds
	for _, th := range []struct {
		field *int
		name  string
		what  string
	}{
		{&t.WeakDBm, "weak_dbm", "a weak signal"},
		{&t.GatewayMS, "gateway_ms", "a slow gateway"},
		{&t.GatewayLossPct, "gateway_loss_pct", "gateway loss"},
		{&t.DNSMS, "dns_ms", "slow DNS"},
		{&t.DoTMS, "dot_ms", "slow DoT"},
		{&t.HTTPMS, "http_ms", "slow HTTP"},
	} {
		if *th.field, err = wholeNumber(f(th.name), th.what); err != nil {
			return 0, d, err
		}
	}

	slices.SortFunc(d.Sentinels, func(a, b declaredbus.Placement) int { return a.Sentinel.Compare(b.Sentinel) })
	return base, d, nil
}

// wholeNumber reads a whole number from a field; empty is 0, and
// anything else is an error that says what to write.
func wholeNumber(s, what string) (int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(strings.ReplaceAll(s, "−", "-"))
	if err != nil {
		return 0, fmt.Errorf("%w: write %s as a whole number", errForm, what)
	}
	return n, nil
}

// Drift --------------------------------------------------------------------

type driftView struct {
	Site  sitebus.Site
	Drift []declaredbus.Drift
}

// drift is a site's drift: what is open, then what cleared in the last 30
// days, each with what is declared and what was reported.
func (a app) drift(w http.ResponseWriter, r request) {
	id, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}
	s, err := a.Sites.Site(r.ctx(), r.access, id)
	if !a.answer(w, r, "reading a site", err) {
		return
	}
	list, err := a.Declared.Drifts(r.ctx(), a.Now(), r.access, id, 200)
	if !a.answer(w, r, "listing drift", err) {
		return
	}
	a.render(w, r, http.StatusOK, "drift", "Drift", driftView{Site: s, Drift: list})
}

// openDrift is the drift not cleared, of a list with the open ones first.
func openDrift(list []declaredbus.Drift) []declaredbus.Drift {
	var out []declaredbus.Drift
	for _, d := range list {
		if d.ClearedAt.IsZero() {
			out = append(out, d)
		}
	}
	return out
}
