package main

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/wire"
)

func TestAnAdminDeclaresTheSiteAndClaudeReadsIt(t *testing.T) {
	s := newServer(t, nil)
	owner := s.owner()
	site := s.createSite(owner, "Site A")
	siteID := strings.TrimPrefix(site, "/sites/")
	hall, hallKey := s.enrol(owner, site, "a-hall")

	if _, body := s.do("GET", site+"/declared", nil, owner); !strings.Contains(body, "Nothing is declared yet") || !strings.Contains(body, "Or declare it by hand") {
		t.Fatalf("a new site's declared state page:\n%s", body)
	}
	if resp, body := s.do("GET", site+"/declared/draft", nil, owner); resp.StatusCode != http.StatusOK || !strings.Contains(body, ">a-hall</option>") {
		t.Fatalf("the edit form = %d:\n%s", resp.StatusCode, body)
	}

	form := func(base, vlan string) url.Values {
		return url.Values{
			"base": {base}, "links": {"2"}, "networks": {"3"},
			"place_" + hall.Sentinel: {"upstairs hall"},
			"link0_sentinel":         {hall.Sentinel}, "link0_iface": {"wlan0"}, "link0_ssid": {"a-hall"}, "link0_bands": {"5"}, "link0_vlan": {vlan},
			"link1_sentinel": {hall.Sentinel}, "link1_iface": {""},
			"net0_ssid": {"a-hall"}, "net0_security": {"wpa3-sae"}, "net0_pmf": {"required"}, "net0_ft": {"1"}, "net0_channels": {"36 40"}, "net0_heard_by": {hall.Sentinel},
			"net1_ssid": {""}, "net1_hidden": {"1"}, "net1_security": {"wpa2-psk"}, "net1_pmf": {"capable"},
			"net2_ssid": {""}, "net2_security": {"open"}, "net2_pmf": {"off"},
			"neighbours": {"next-door\r\n\r\ncafe-guest"},
			"weak_dbm":   {"−70"}, "dns_ms": {""},
		}
	}

	if resp, body := s.do("POST", site+"/declared/draft", form("0", "10"), owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("saving the draft = %d:\n%s", resp.StatusCode, body)
	}
	_, body := s.do("GET", site+"/declared", nil, owner)
	if !strings.Contains(body, "A draft is waiting") || !strings.Contains(body, "Approve as version 1") || !strings.Contains(body, "cafe-guest") {
		t.Fatalf("the page with a draft:\n%s", body)
	}

	if resp, _ := s.do("POST", site+"/declared/approve", url.Values{"note": {"first"}}, owner); resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("approving without saying the admins are authorised = %d; want 422", resp.StatusCode)
	}
	if resp, _ := s.do("POST", site+"/declared/approve", url.Values{"note": {"first"}, "authorised": {"1"}}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("approving = %d", resp.StatusCode)
	}
	_, body = s.do("GET", site+"/declared", nil, owner)
	for _, want := range []string{"Version 1", "upstairs hall", "(hidden)", "-70 dBm", "36 40", "wpa3-sae", "first"} {
		if !strings.Contains(body, want) {
			t.Errorf("version 1's page doesn't show %q", want)
		}
	}

	// The approved weak signal reaches the sentinel in its settings.
	resp, cmdBody := s.call("GET", wire.PathCommands+"?wait=0", nil, false, hall.Sentinel, hallKey)
	var cmds wire.CommandsAnswer
	if resp.StatusCode != http.StatusOK || json.Unmarshal(cmdBody, &cmds) != nil || len(cmds.Commands) != 1 {
		t.Fatalf("commands after approving = %d: %s; want the settings", resp.StatusCode, cmdBody)
	}
	var settings wire.Settings
	if !cmds.Commands[0].Kind.Equal(wire.CommandSettings) || json.Unmarshal(cmds.Commands[0].Body, &settings) != nil || settings.Thresholds.WeakDBm != -70 {
		t.Errorf("the command = %+v; want settings with a weak signal of −70 dBm", cmds.Commands[0])
	}

	if resp, _ := s.do("POST", site+"/declared/draft", form("1", "ten"), owner); resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("a VLAN of \"ten\" = %d; want 422", resp.StatusCode)
	}

	if resp, _ := s.do("POST", site+"/declared/draft", form("1", "20"), owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatal("saving a second draft failed")
	}
	if _, body := s.do("GET", site+"/declared", nil, owner); !strings.Contains(body, "vlan: 10 → 20") {
		t.Errorf("the second draft's changes aren't shown:\n%s", body)
	}
	if resp, _ := s.do("POST", site+"/declared/approve", url.Values{"authorised": {"1"}}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatal("approving version 2 failed")
	}
	if _, body := s.do("GET", site+"/declared?from=1&to=2", nil, owner); !strings.Contains(body, "From version 1 to 2") || !strings.Contains(body, "vlan: 10 → 20") {
		t.Errorf("the diff between versions:\n%s", body)
	}
	if resp, _ := s.do("POST", site+"/declared/draft", form("1", "30"), owner); resp.StatusCode != http.StatusConflict {
		t.Errorf("a draft from version 1 after version 2 = %d; want 409", resp.StatusCode)
	}

	entries, err := s.audit.List(t.Context(), auditbus.Filter{Verb: auditbus.DeclaredApprove})
	if err != nil || len(entries) != 2 {
		t.Errorf("audit = %d entries, %v; want two approvals", len(entries), err)
	}

	session := s.connect(s.makeKey(owner))
	var got struct {
		Version  int
		Declared struct {
			Links []struct {
				VLAN     int
				Observed struct{ SSID string }
			}
			Networks []struct {
				Security string
				HeardBy  []string `json:"heard_by"`
			}
			Thresholds struct {
				WeakDBm int `json:"weak_dbm"`
			}
			Observed struct{ Neighbours []string }
		}
	}
	if msg := tool(t, session, "declared_state", map[string]any{"site": siteID}, &got); msg != "" {
		t.Fatalf("declared_state: %s", msg)
	}
	if got.Version != 2 || len(got.Declared.Links) != 1 || got.Declared.Links[0].VLAN != 20 || got.Declared.Links[0].Observed.SSID != "a-hall" ||
		len(got.Declared.Networks) != 2 || got.Declared.Thresholds.WeakDBm != -70 || len(got.Declared.Observed.Neighbours) != 2 {
		t.Errorf("declared_state = %+v", got)
	}

	// The hidden network comes first, and names no sentinel to hear it.
	if n := got.Declared.Networks; len(n) == 2 && (len(n[0].HeardBy) != 0 || !slices.Equal(n[1].HeardBy, []string{hall.Sentinel})) {
		t.Errorf("networks = %+v; want a-hall heard by the sentinel ticked", n)
	}

	// The form ticks it; unticked, the page says so by the sentinel's name.
	if resp, body := s.do("GET", site+"/declared/draft", nil, owner); resp.StatusCode != http.StatusOK || !strings.Contains(body, `name="net1_heard_by" value="`+hall.Sentinel+`" checked`) {
		t.Errorf("the edit form doesn't tick who hears a-hall:\n%s", body)
	}
	unticked := form("2", "20")
	unticked.Del("net0_heard_by")
	if resp, _ := s.do("POST", site+"/declared/draft", unticked, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatal("saving a draft that expects no one to hear a-hall failed")
	}
	if _, body := s.do("GET", site+"/declared", nil, owner); !strings.Contains(body, "heard by: a-hall → not declared") {
		t.Errorf("the draft's change to who hears a-hall:\n%s", body)
	}

	var diff struct {
		Changes []struct {
			Field    string
			Observed struct{ From, To string }
		}
	}
	if msg := tool(t, session, "declared_state", map[string]any{"site": siteID, "from": 1, "to": 2}, &diff); msg != "" {
		t.Fatalf("declared_state from 1 to 2: %s", msg)
	}
	if len(diff.Changes) != 1 || diff.Changes[0].Field != "vlan" || diff.Changes[0].Observed.To != "20" {
		t.Errorf("the changes from 1 to 2 = %+v", diff)
	}
}

func TestAnAdminDraftsTheDeclaredStateFromReports(t *testing.T) {
	s := newServer(t, nil)
	owner := s.owner()
	site := s.createSite(owner, "Site A")
	hall, priv := s.enrol(owner, site, "a-hall")

	if resp, body := s.do("POST", site+"/declared/adopt", nil, owner); resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "reported nothing") {
		t.Errorf("drafting with no reports = %d:\n%s", resp.StatusCode, body)
	}

	now := time.Now().UTC()
	batch, _ := json.Marshal(wire.Batch{
		Protocol: wire.Protocol, Sentinel: hall.Sentinel, Version: "v0.1.1",
		Items: []wire.Item{
			{Seq: 1, Kind: "link", At: now.Add(-2 * time.Hour), Iface: "eth0", State: jsontext.Value(`{"up":true,"carrier":true,"addresses":["192.0.2.10/24"],"gateway":"192.0.2.1","speed_mbps":1000,"duplex":"full"}`)},
			{Seq: 2, Kind: "scan", At: now.Add(-time.Hour), Iface: "wlan0", APs: jsontext.Value(`[{"ssid":"a-hall","bssid":"00:00:5e:00:53:01","band":"5","signal_dbm":-50,"security":"wpa2-psk","pmf":"capable"}]`)},
		},
	})
	if resp, body := s.call("POST", wire.PathBatch, batch, true, hall.Sentinel, priv); resp.StatusCode != http.StatusOK {
		t.Fatalf("the batch = %d: %s", resp.StatusCode, body)
	}

	if _, body := s.do("GET", site, nil, owner); strings.Contains(body, "reported for a day") {
		t.Error("the site page offers adoption after two hours")
	}
	if _, body := s.do("GET", site+"/declared", nil, owner); !strings.Contains(body, "Draft anyway") || !strings.Contains(body, "reported for 2 hours") {
		t.Errorf("the declared state page after two hours:\n%s", body)
	}
	if resp, _ := s.do("POST", site+"/declared/adopt", nil, owner); resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("drafting after two hours = %d; want 422", resp.StatusCode)
	}
	if resp, _ := s.do("POST", site+"/declared/adopt", url.Values{"anyway": {"1"}}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("drafting anyway = %d", resp.StatusCode)
	}
	_, body := s.do("GET", site+"/declared", nil, owner)
	for _, want := range []string{"A draft is waiting", "How often each item was seen", "heard in 100% of scans", "a-hall eth0"} {
		if !strings.Contains(body, want) {
			t.Errorf("the drafted page doesn't show %q", want)
		}
	}
}

func TestDriftShowsInTheConsoleAndToClaude(t *testing.T) {
	s := newServer(t, nil)
	owner := s.owner()
	site := s.createSite(owner, "Site A")
	siteID := strings.TrimPrefix(site, "/sites/")
	hall, priv := s.enrol(owner, site, "a-hall")

	resp, _ := s.do("POST", site+"/declared/draft", url.Values{
		"base": {"0"}, "links": {"1"}, "networks": {"0"},
		"link0_sentinel": {hall.Sentinel}, "link0_iface": {"eth0"}, "link0_vlan": {"10"},
	}, owner)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("saving the draft = %d", resp.StatusCode)
	}
	if resp, _ := s.do("POST", site+"/declared/approve", url.Values{"authorised": {"1"}}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatal("approving failed")
	}

	now := time.Now().UTC()
	batch, _ := json.Marshal(wire.Batch{
		Protocol: wire.Protocol, Sentinel: hall.Sentinel, Version: "v0.1.1",
		Items: []wire.Item{{Seq: 1, Kind: "link", At: now.Add(-time.Minute), Iface: "eth0", State: jsontext.Value(`{"up":true,"carrier":true,"vlan":30}`)}},
	})
	if resp, body := s.call("POST", wire.PathBatch, batch, true, hall.Sentinel, priv); resp.StatusCode != http.StatusOK {
		t.Fatalf("the batch = %d: %s", resp.StatusCode, body)
	}
	if o, _, err := s.declared.Check(t.Context(), now); err != nil || o != 1 {
		t.Fatalf("the check opened %d, %v; want the VLAN", o, err)
	}

	if _, body := s.do("GET", site, nil, owner); !strings.Contains(body, "Open drift") || !strings.Contains(body, "eth0 vlan, declared 10, reported 30") {
		t.Errorf("the site page doesn't show the drift:\n%s", body)
	}
	if _, body := s.do("GET", "/", nil, owner); !strings.Contains(body, `href="`+site+`/drift">1</a>`) {
		t.Errorf("the sites page doesn't count the drift:\n%s", body)
	}
	if _, body := s.do("GET", site+"/drift", nil, owner); !strings.Contains(body, "<td>30</td>") {
		t.Errorf("the drift page:\n%s", body)
	}

	session := s.connect(s.makeKey(owner))
	var got struct {
		Drift []struct {
			Field, Declared, State string
			Observed               struct{ Item, Reported string }
		}
	}
	if msg := tool(t, session, "drift", map[string]any{"site": siteID}, &got); msg != "" {
		t.Fatalf("drift: %s", msg)
	}
	if len(got.Drift) != 1 || got.Drift[0].Field != "vlan" || got.Drift[0].Declared != "10" || got.Drift[0].Observed.Reported != "30" || got.Drift[0].State != "open" {
		t.Errorf("drift = %+v", got)
	}
}
