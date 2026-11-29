package main

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jroedel/belfry/business/wire"
)

// call sends a protocol request the way a sentinel does: no cookie, no
// Origin, and signed when key is set.
func (s server) call(method, path string, body []byte, gz bool, id string, key ed25519.PrivateKey) (*http.Response, []byte) {
	s.t.Helper()

	if gz {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		zw.Write(body)
		zw.Close()
		body = buf.Bytes()
	}

	req, err := http.NewRequestWithContext(s.t.Context(), method, "http://belfry.test"+path, bytes.NewReader(body))
	if err != nil {
		s.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if gz {
		req.Header.Set("Content-Encoding", "gzip")
	}
	if key != nil {
		req.Header.Set("Authorization", wire.Sign(key, id, time.Now(), method, path, body))
	}

	resp, err := s.srv.Client().Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()

	out, _ := io.ReadAll(resp.Body)
	return resp, out
}

// shownCode finds the code in the command the page shows. It is anchored
// to the command: on its own, the code's shape also matches a run of the
// site's id, whose hex is sometimes all digits from 2 to 9 for eight
// characters around a hyphen, and the id comes first on the page.
var shownCode = regexp.MustCompile(`sentinel enrol --hub \S+ ([A-Z2-9]{4}-[A-Z2-9]{4})<`)

func TestASentinelEnrolsAndReports(t *testing.T) {
	s := newServer(t, nil)
	owner := s.owner()
	site := s.createSite(owner, "Site A")

	resp, page := s.do("POST", site+"/sentinels", url.Values{"name": {"a-office"}, "profile": {"pi5"}}, owner)
	code := enrolmentCode(page)
	if resp.StatusCode != http.StatusOK || code == "" || !strings.Contains(page, "--hub belfry.example.org") {
		t.Fatalf("adding a sentinel = %d:\n%s", resp.StatusCode, page)
	}

	pub, priv, _ := ed25519.GenerateKey(nil)
	req, _ := json.Marshal(wire.EnrolRequest{Code: code, SignKey: pub, SealKey: make([]byte, 32), Version: "v0.1.0", OS: "linux", Arch: "arm64", Hostname: "a-office"})

	resp, body := s.call("POST", wire.PathEnrol, req, false, "", nil)
	var enrolled wire.EnrolAnswer
	if resp.StatusCode != http.StatusCreated || json.Unmarshal(body, &enrolled) != nil || enrolled.Name != "a-office" {
		t.Fatalf("POST %s = %d: %s", wire.PathEnrol, resp.StatusCode, body)
	}

	if resp, _ := s.call("POST", wire.PathEnrol, req, false, "", nil); resp.StatusCode != http.StatusForbidden {
		t.Errorf("enrolling twice with one code = %d; want 403", resp.StatusCode)
	}

	batch, _ := json.Marshal(wire.Batch{
		Protocol: wire.Protocol, Sentinel: enrolled.Sentinel, Version: "v0.1.0",
		Items: []wire.Item{
			{Seq: 1, Kind: "log", At: time.Now(), Source: "kernel", Line: "wlan0: associated"},
			{Seq: 2, Kind: "link", At: time.Now(), Iface: "wlan0", State: jsontext.Value(`{"ssid":"<b>HOME-MAIN</b>","channel":36}`)},
		},
	})

	resp, body = s.call("POST", wire.PathBatch, batch, true, enrolled.Sentinel, priv)
	var stored wire.BatchAnswer
	if resp.StatusCode != http.StatusOK || json.Unmarshal(body, &stored) != nil || stored.Stored != 2 {
		t.Fatalf("POST %s = %d: %s", wire.PathBatch, resp.StatusCode, body)
	}

	_, stranger, _ := ed25519.GenerateKey(nil)
	if resp, _ := s.call("POST", wire.PathBatch, batch, true, enrolled.Sentinel, stranger); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("a batch signed by another key = %d; want 401", resp.StatusCode)
	}
	if resp, _ := s.call("POST", wire.PathBatch, batch, false, "", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("an unsigned batch = %d; want 401", resp.StatusCode)
	}

	if _, page := s.do("GET", site, nil, owner); !strings.Contains(page, "a-office") || !strings.Contains(page, "reporting") {
		t.Errorf("the site page doesn't show a-office reporting:\n%s", page)
	}

	// Its page shows what it sent, as text: a network name is observed
	// data, and markup in one is shown, not obeyed.
	resp, page = s.do("GET", site+"/sentinels/"+enrolled.Sentinel, nil, owner)
	for _, want := range []string{"wlan0: associated", "&lt;b&gt;HOME-MAIN&lt;/b&gt;", "36", "reporting"} {
		if !strings.Contains(page, want) {
			t.Errorf("the sentinel page (%d) lacks %q", resp.StatusCode, want)
		}
	}
	if strings.Contains(page, "<b>HOME-MAIN") {
		t.Error("the sentinel page put a network name's markup on the page")
	}

	if resp, _ := s.call("GET", wire.Path204, nil, false, "", nil); resp.StatusCode != http.StatusNoContent {
		t.Errorf("GET %s = %d, want 204", wire.Path204, resp.StatusCode)
	}

	resp, body = s.call("GET", wire.PathTime, nil, false, "", nil)
	var clock wire.TimeAnswer
	if resp.StatusCode != http.StatusOK || json.Unmarshal(body, &clock) != nil || time.Since(clock.Time) > time.Minute {
		t.Errorf("GET %s = %d: %s", wire.PathTime, resp.StatusCode, body)
	}

	// Retiring is confirmed first: a form from anywhere but the
	// confirmation page is sent to it.
	sentinelPage := site + "/sentinels/" + enrolled.Sentinel
	resp, _ = s.do("POST", sentinelPage+"/retire", url.Values{}, owner)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != sentinelPage+"/retire" {
		t.Fatalf("retiring unconfirmed = %d to %q; want the confirmation page", resp.StatusCode, resp.Header.Get("Location"))
	}
	if resp, page := s.do("GET", sentinelPage+"/retire", nil, owner); resp.StatusCode != http.StatusOK || !strings.Contains(page, `name="confirmed" value="yes"`) {
		t.Fatalf("the confirmation page = %d:\n%s", resp.StatusCode, page)
	}
	if resp, _ := s.call("POST", wire.PathBatch, batch, true, enrolled.Sentinel, priv); resp.StatusCode != http.StatusOK {
		t.Fatalf("before confirming, a batch = %d", resp.StatusCode)
	}
	resp, _ = s.do("POST", sentinelPage+"/retire", url.Values{"confirmed": {"yes"}}, owner)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("retiring = %d", resp.StatusCode)
	}

	// Retired, it can send nothing, and is told so: 410, which it stops on.
	resp, body = s.call("POST", wire.PathBatch, batch, true, enrolled.Sentinel, priv)
	if resp.StatusCode != http.StatusGone || !strings.Contains(string(body), "retired") {
		t.Errorf("a retired sentinel's batch = %d: %s; want 410", resp.StatusCode, body)
	}
	_, stranger2, _ := ed25519.GenerateKey(nil)
	if resp, _ := s.call("POST", wire.PathBatch, batch, true, enrolled.Sentinel, stranger2); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("another key for a retired sentinel = %d; want 401", resp.StatusCode)
	}
}

// Uninstall in the console: the sentinel gets the command, answers it, and
// is retired; then everything it sends is 410. A sentinel uninstalled on
// its machine says goodbye instead, and is retired the same.
func TestASentinelIsUninstalledFromTheConsole(t *testing.T) {
	s := newServer(t, nil)
	owner := s.owner()
	site := s.createSite(owner, "Site A")

	enrol := func(name string) (wire.EnrolAnswer, ed25519.PrivateKey) {
		t.Helper()
		_, page := s.do("POST", site+"/sentinels", url.Values{"name": {name}, "profile": {"pi5"}}, owner)
		pub, priv, _ := ed25519.GenerateKey(nil)
		req, _ := json.Marshal(wire.EnrolRequest{Code: enrolmentCode(page), SignKey: pub, SealKey: make([]byte, 32), Version: "v0.1.0", OS: "linux", Arch: "arm64"})
		resp, body := s.call("POST", wire.PathEnrol, req, false, "", nil)
		var enrolled wire.EnrolAnswer
		if resp.StatusCode != http.StatusCreated || json.Unmarshal(body, &enrolled) != nil {
			t.Fatalf("enrolling %s = %d: %s", name, resp.StatusCode, body)
		}
		return enrolled, priv
	}

	a, aKey := enrol("a-office")
	page := site + "/sentinels/" + a.Sentinel

	if resp, body := s.do("GET", page+"/uninstall", nil, owner); resp.StatusCode != http.StatusOK || !strings.Contains(body, "Uninstall a-office?") {
		t.Fatalf("the confirmation page = %d:\n%s", resp.StatusCode, body)
	}
	if resp, _ := s.do("POST", page+"/uninstall", url.Values{"confirmed": {"yes"}}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("asking for the uninstall = %d", resp.StatusCode)
	}
	if _, body := s.do("GET", page, nil, owner); !strings.Contains(body, "Uninstall asked for") {
		t.Errorf("the sentinel page doesn't show the uninstall asked for:\n%s", body)
	}

	resp, body := s.call("GET", wire.PathCommands+"?wait=0", nil, false, a.Sentinel, aKey)
	var cmds wire.CommandsAnswer
	if resp.StatusCode != http.StatusOK || json.Unmarshal(body, &cmds) != nil || len(cmds.Commands) != 1 || !cmds.Commands[0].Kind.Equal(wire.CommandUninstall) {
		t.Fatalf("commands = %d: %s; want the uninstall", resp.StatusCode, body)
	}

	ack, _ := json.Marshal(wire.AckRequest{Acks: []wire.Ack{{ID: cmds.Commands[0].ID, Outcome: wire.OutcomeDone}}})
	if resp, body := s.call("POST", wire.PathAck, ack, false, a.Sentinel, aKey); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("answering = %d: %s", resp.StatusCode, body)
	}
	if resp, _ := s.call("GET", wire.PathCommands+"?wait=0", nil, false, a.Sentinel, aKey); resp.StatusCode != http.StatusGone {
		t.Errorf("after answering, commands = %d; want 410", resp.StatusCode)
	}
	if _, body := s.do("GET", page, nil, owner); !strings.Contains(body, "retired") {
		t.Errorf("the sentinel page doesn't show it retired:\n%s", body)
	}
	if _, body := s.do("GET", "/audit", nil, owner); !strings.Contains(body, "sentinel.uninstall") || !strings.Contains(body, "sentinel.retire") {
		t.Errorf("the audit log lacks the uninstall or the retirement:\n%s", body)
	}

	// Uninstalled on its machine instead.
	b, bKey := enrol("a-hall")
	if resp, body := s.call("POST", wire.PathRetire, nil, false, b.Sentinel, bKey); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("goodbye = %d: %s", resp.StatusCode, body)
	}
	if resp, _ := s.call("POST", wire.PathRetire, nil, false, b.Sentinel, bKey); resp.StatusCode != http.StatusGone {
		t.Errorf("goodbye twice = %d; want 410", resp.StatusCode)
	}
}

func TestEnrolmentIsThrottled(t *testing.T) {
	s := newServer(t, nil)
	req, _ := json.Marshal(wire.EnrolRequest{Code: "ABCD-EFGH", SignKey: make([]byte, 32), SealKey: make([]byte, 32)})

	var last int
	for range 6 {
		resp, _ := s.call("POST", wire.PathEnrol, req, false, "", nil)
		last = resp.StatusCode
	}
	if last != http.StatusTooManyRequests {
		t.Errorf("the sixth wrong code in a row = %d; want 429", last)
	}
}

// enrolmentCode is the code shown on an enrolment page, or "".
func enrolmentCode(page string) string {
	if m := shownCode.FindStringSubmatch(page); m != nil {
		return m[1]
	}
	return ""
}

// Updates in the console: an admin holds the site's sentinels at a version,
// which reaches them in their settings and MCP's site_status, and asks one
// to check now, which reaches it as update.check.
func TestUpdatesFromTheConsole(t *testing.T) {
	s := newServer(t, nil)
	owner := s.owner()
	site := s.createSite(owner, "Site A")

	_, page := s.do("POST", site+"/sentinels", url.Values{"name": {"a-office"}, "profile": {"pi5"}}, owner)
	pub, priv, _ := ed25519.GenerateKey(nil)
	req, _ := json.Marshal(wire.EnrolRequest{Code: enrolmentCode(page), SignKey: pub, SealKey: make([]byte, 32), Version: "v0.1.0", OS: "linux", Arch: "arm64"})
	resp, body := s.call("POST", wire.PathEnrol, req, false, "", nil)
	var enrolled wire.EnrolAnswer
	if resp.StatusCode != http.StatusCreated || json.Unmarshal(body, &enrolled) != nil {
		t.Fatalf("enrolling = %d: %s", resp.StatusCode, body)
	}

	if resp, _ := s.do("POST", site+"/update-hold", url.Values{"version": {"v0.3.1"}}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("holding = %d", resp.StatusCode)
	}
	if _, page := s.do("GET", site, nil, owner); !strings.Contains(page, "held at <strong>v0.3.1</strong>") {
		t.Errorf("the site page doesn't show the hold:\n%s", page)
	}
	if resp, _ := s.do("POST", site+"/update-hold", url.Values{"version": {"latest"}}, owner); resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("a hold that isn't a version = %d; want 422", resp.StatusCode)
	}

	sentinelPage := site + "/sentinels/" + enrolled.Sentinel
	if resp, _ := s.do("POST", sentinelPage+"/update-check", url.Values{}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("asking for a check = %d", resp.StatusCode)
	}

	resp, body = s.call("GET", wire.PathCommands+"?wait=0", nil, false, enrolled.Sentinel, priv)
	var cmds wire.CommandsAnswer
	if resp.StatusCode != http.StatusOK || json.Unmarshal(body, &cmds) != nil || len(cmds.Commands) != 2 {
		t.Fatalf("commands = %d: %s; want the settings and the check", resp.StatusCode, body)
	}
	var settings wire.Settings
	if !cmds.Commands[0].Kind.Equal(wire.CommandSettings) || json.Unmarshal(cmds.Commands[0].Body, &settings) != nil || settings.UpdateHold != "v0.3.1" {
		t.Errorf("the first command = %+v; want settings holding at v0.3.1", cmds.Commands[0])
	}
	if !cmds.Commands[1].Kind.Equal(wire.CommandUpdateCheck) {
		t.Errorf("the second command = %+v; want update.check", cmds.Commands[1])
	}
}

// A rollback a sentinel reports becomes an alert the console shows, an
// admin acknowledges, and that clears; the site's rules are edited beside
// it.
func TestAlertsInTheConsole(t *testing.T) {
	s := newServer(t, nil)
	owner := s.owner()
	site := s.createSite(owner, "Site A")

	_, page := s.do("POST", site+"/sentinels", url.Values{"name": {"a-office"}, "profile": {"pi5"}}, owner)
	pub, priv, _ := ed25519.GenerateKey(nil)
	req, _ := json.Marshal(wire.EnrolRequest{Code: enrolmentCode(page), SignKey: pub, SealKey: make([]byte, 32), Version: "v0.1.0", OS: "linux", Arch: "arm64"})
	resp, body := s.call("POST", wire.PathEnrol, req, false, "", nil)
	var enrolled wire.EnrolAnswer
	if resp.StatusCode != http.StatusCreated || json.Unmarshal(body, &enrolled) != nil {
		t.Fatalf("enrolling = %d: %s", resp.StatusCode, body)
	}

	if _, page := s.do("GET", "/", nil, owner); !strings.Contains(page, "Open alerts") || strings.Contains(page, site+"/alerts") {
		t.Errorf("before any alert, the Sites list shows:\n%s", page)
	}

	batch, _ := json.Marshal(wire.Batch{
		Protocol: wire.Protocol, Sentinel: enrolled.Sentinel, Version: "v0.1.0",
		Items: []wire.Item{{Seq: 1, Kind: "event", At: time.Now(), Type: "sentinel.update_rolled_back", Body: jsontext.Value(`{"from":"v0.1.0","to":"<b>v0.1.1</b>"}`)}},
	})
	if resp, body := s.call("POST", wire.PathBatch, batch, true, enrolled.Sentinel, priv); resp.StatusCode != http.StatusOK {
		t.Fatalf("POST %s = %d: %s", wire.PathBatch, resp.StatusCode, body)
	}
	if opened, _, err := s.alerts.Evaluate(t.Context(), time.Now()); err != nil || opened != 1 {
		t.Fatalf("evaluating opened %d, %v", opened, err)
	}

	if _, page := s.do("GET", "/", nil, owner); !strings.Contains(page, `href="`+site+`/alerts">1</a>`) {
		t.Errorf("the Sites list doesn't count the alert:\n%s", page)
	}
	_, page = s.do("GET", site, nil, owner)
	if !strings.Contains(page, "Open alerts") || !strings.Contains(page, "a-office: rolled back the update to &lt;b&gt;v0.1.1&lt;/b&gt;") {
		t.Errorf("the site page doesn't show the alert, escaped:\n%s", page)
	}
	ack := regexp.MustCompile(`action="(/sites/[^"]+/alerts/[^"]+/acknowledge)"`).FindStringSubmatch(page)
	if ack == nil {
		t.Fatalf("the site page has no Acknowledge button:\n%s", page)
	}

	if resp, page := s.do("GET", site+"/alerts", nil, owner); resp.StatusCode != http.StatusOK || !strings.Contains(page, `class="status open"`) || !strings.Contains(page, "uses belfry's rules") {
		t.Fatalf("GET alerts = %d:\n%s", resp.StatusCode, page)
	}
	if resp, _ := s.do("POST", ack[1], url.Values{"back": {"site"}}, owner); resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != site {
		t.Fatalf("acknowledging = %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if _, page := s.do("GET", site+"/alerts", nil, owner); !strings.Contains(page, `class="status cleared"`) || !strings.Contains(page, "by Owner") {
		t.Errorf("after acknowledging, the alerts page shows:\n%s", page)
	}

	rules := url.Values{"offline": {"1"}, "gateway_minutes": {"5"}, "other_minutes": {"10"}, "join_count": {"0"}, "join_within_minutes": {"10"}, "join_clear_minutes": {"30"}, "drift_minutes": {"30"}}
	if resp, _ := s.do("POST", site+"/alert-rules", rules, owner); resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("zero failed joins = %d; want 422", resp.StatusCode)
	}
	rules.Set("join_count", "3")
	if resp, _ := s.do("POST", site+"/alert-rules", rules, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("saving rules = %d", resp.StatusCode)
	}
	if _, page := s.do("GET", site+"/alerts", nil, owner); !strings.Contains(page, "has its own rules") || strings.Contains(page, `name="probe" value="1" checked`) {
		t.Errorf("after saving the rules, the page shows:\n%s", page)
	}
}

// An alert's email reaches the owner with a link that works signed out:
// opening it shows the alert and changes nothing, confirming acknowledges
// it once. The owner's page turns the mail off and sets quiet hours.
func TestAlertMailAndItsLink(t *testing.T) {
	s := newServer(t, nil)
	owner := s.owner()
	site := s.createSite(owner, "Site A")

	_, page := s.do("POST", site+"/sentinels", url.Values{"name": {"a-office"}, "profile": {"pi5"}}, owner)
	pub, priv, _ := ed25519.GenerateKey(nil)
	req, _ := json.Marshal(wire.EnrolRequest{Code: enrolmentCode(page), SignKey: pub, SealKey: make([]byte, 32), Version: "v0.1.0", OS: "linux", Arch: "arm64"})
	resp, body := s.call("POST", wire.PathEnrol, req, false, "", nil)
	var enrolled wire.EnrolAnswer
	if resp.StatusCode != http.StatusCreated || json.Unmarshal(body, &enrolled) != nil {
		t.Fatalf("enrolling = %d: %s", resp.StatusCode, body)
	}
	batch, _ := json.Marshal(wire.Batch{
		Protocol: wire.Protocol, Sentinel: enrolled.Sentinel, Version: "v0.1.0",
		Items: []wire.Item{{Seq: 1, Kind: "event", At: time.Now(), Type: "sentinel.update_rolled_back", Body: jsontext.Value(`{"from":"v0.1.0","to":"v0.1.1"}`)}},
	})
	if resp, body := s.call("POST", wire.PathBatch, batch, true, enrolled.Sentinel, priv); resp.StatusCode != http.StatusOK {
		t.Fatalf("POST %s = %d: %s", wire.PathBatch, resp.StatusCode, body)
	}

	before := s.mail.Len()
	if _, _, err := s.alerts.Evaluate(t.Context(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if sent, err := s.alerts.Notify(t.Context(), time.Now()); err != nil || sent != 1 {
		t.Fatalf("notify sent %d, %v", sent, err)
	}
	m, _ := s.awaitMail(before)
	link := regexp.MustCompile(`https://belfry\.example\.org(/alerts/acknowledge\?token=\S+)`).FindStringSubmatch(m.Text)
	if m.To != "owner@example.org" || link == nil {
		t.Fatalf("the alert's message to %q:\n%s", m.To, m.Text)
	}

	resp, page = s.do("GET", link[1], nil, "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, "Acknowledge this alert?") || !strings.Contains(page, `class="status open"`) {
		t.Fatalf("opening the link signed out = %d:\n%s", resp.StatusCode, page)
	}
	token, _ := url.QueryUnescape(strings.TrimPrefix(link[1], "/alerts/acknowledge?token="))
	resp, page = s.do("POST", "/alerts/acknowledge", url.Values{"token": {token}}, "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, "You acknowledged this alert") || !strings.Contains(page, `class="status cleared"`) {
		t.Fatalf("confirming = %d:\n%s", resp.StatusCode, page)
	}
	if resp, _ := s.do("POST", "/alerts/acknowledge", url.Values{"token": {token}}, ""); resp.StatusCode != http.StatusNotFound {
		t.Errorf("confirming twice = %d; want 404", resp.StatusCode)
	}

	resp, page = s.do("GET", "/me", nil, owner)
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, "(the default)") || !strings.Contains(page, "Stop mail") {
		t.Fatalf("the owner's page = %d:\n%s", resp.StatusCode, page)
	}
	if resp, _ := s.do("POST", "/me/subscriptions/"+strings.TrimPrefix(site, "/sites/"), url.Values{"on": {"0"}}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("stopping mail = %d", resp.StatusCode)
	}
	if resp, _ := s.do("POST", "/me/quiet", url.Values{"start": {"22:00"}, "end": {"25:00"}}, owner); resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("a time that isn't one = %d; want 422", resp.StatusCode)
	}
	if resp, _ := s.do("POST", "/me/quiet", url.Values{"start": {"22:00"}, "end": {"07:00"}}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("setting quiet hours = %d", resp.StatusCode)
	}
	if _, page := s.do("GET", "/me", nil, owner); !strings.Contains(page, "Mail me") || !strings.Contains(page, `value="22:00"`) || !strings.Contains(page, `value="07:00"`) {
		t.Errorf("after the changes, the owner's page:\n%s", page)
	}
}
