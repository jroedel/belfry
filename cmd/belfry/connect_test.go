package main

import (
	"bytes"
	"compress/gzip"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/sentinelbus"
	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/seal"
)

// fakeSentinel answers commands the way a sentinel does, from a goroutine,
// while a tool waits for it. answer says what it does with each command:
// its ack, and the items it reports after.
type fakeSentinel struct {
	s      server
	id     string
	key    ed25519.PrivateKey
	sealer *ecdh.PrivateKey

	mu     sync.Mutex
	seq    int64
	answer func(wire.Command) (wire.Ack, []wire.Item)
	seen   []wire.Command
}

// enrolSealed enrols a sentinel whose seal key is real, so a test can open
// what belfry seals to it.
func (s server) enrolSealed(owner, site, name string) *fakeSentinel {
	s.t.Helper()
	_, page := s.do("POST", site+"/sentinels", url.Values{"name": {name}, "profile": {"pi5"}}, owner)
	pub, priv, _ := ed25519.GenerateKey(nil)
	sealer, _ := ecdh.X25519().GenerateKey(nil)
	req, _ := json.Marshal(wire.EnrolRequest{Code: enrolmentCode(page), SignKey: pub, SealKey: sealer.PublicKey().Bytes(), Version: "v0.2.0", OS: "linux", Arch: "arm64"})
	resp, body := s.call("POST", wire.PathEnrol, req, false, "", nil)
	var ans wire.EnrolAnswer
	if resp.StatusCode != http.StatusCreated || json.Unmarshal(body, &ans) != nil {
		s.t.Fatalf("enrolling = %d: %s", resp.StatusCode, body)
	}
	return &fakeSentinel{s: s, id: ans.Sentinel, key: priv, sealer: sealer}
}

// signed is one signed request, without the test's Fatal, for the
// sentinel's goroutine.
func (f *fakeSentinel) signed(method, path string, body []byte) (int, []byte, error) {
	if path == wire.PathBatch {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		zw.Write(body)
		zw.Close()
		body = buf.Bytes()
	}
	req, err := http.NewRequest(method, "http://belfry.test"+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if path == wire.PathBatch {
		req.Header.Set("Content-Encoding", "gzip")
	}
	req.Header.Set("Authorization", wire.Sign(f.key, f.id, time.Now(), method, path, body))
	resp, err := f.s.srv.Client().Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out, nil
}

// report sends items in a batch, numbered after the last.
func (f *fakeSentinel) report(items ...wire.Item) error {
	f.mu.Lock()
	for i := range items {
		f.seq++
		items[i].Seq = f.seq
		if items[i].At.IsZero() {
			items[i].At = time.Now().UTC()
		}
	}
	f.mu.Unlock()
	b, _ := json.Marshal(wire.Batch{Protocol: wire.Protocol, Sentinel: f.id, Version: "v0.2.0", Items: items})
	status, body, err := f.signed("POST", wire.PathBatch, b)
	if err == nil && status != http.StatusOK {
		err = fmt.Errorf("the batch = %d: %s", status, body)
	}
	return err
}

// run answers commands until the test ends.
func (f *fakeSentinel) run(t *testing.T) {
	stop := make(chan struct{})
	done := make(chan struct{})
	t.Cleanup(func() { close(stop); <-done })
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
			}
			status, body, err := f.signed("GET", wire.PathCommands+"?wait=0", nil)
			var ans wire.CommandsAnswer
			if err != nil || status != http.StatusOK || json.Unmarshal(body, &ans) != nil {
				t.Errorf("commands = %d, %v: %s", status, err, body)
				return
			}
			for _, c := range ans.Commands {
				f.mu.Lock()
				answer := f.answer
				f.seen = append(f.seen, c)
				f.mu.Unlock()
				if answer == nil {
					continue
				}
				ack, items := answer(c)
				b, _ := json.Marshal(wire.AckRequest{Acks: []wire.Ack{ack}})
				if status, body, err := f.signed("POST", wire.PathAck, b); err != nil || status >= 300 {
					t.Errorf("the ack = %d, %v: %s", status, err, body)
					return
				}
				if len(items) > 0 {
					if err := f.report(items...); err != nil {
						t.Error(err)
						return
					}
				}
			}
		}
	}()
}

func (f *fakeSentinel) answering(fn func(wire.Command) (wire.Ack, []wire.Item)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answer = fn
}

func ev(typ, iface string, body map[string]any) wire.Item {
	b, _ := json.Marshal(body)
	return wire.Item{Kind: "event", Type: typ, Iface: iface, Body: jsontext.Value(b)}
}

func probe(metric, target, iface, stance string, ms float64) wire.Item {
	return wire.Item{Kind: "observation", Metric: metric, Target: target, Iface: iface, Stance: stance, N: 1, Min: ms, Max: ms, Mean: ms, Last: ms}
}

// declareNetworks approves a declared state naming the site's networks.
func (s server) declareNetworks(owner, site string) {
	s.t.Helper()
	resp, _ := s.do("POST", site+"/declared/draft", url.Values{
		"base": {"0"}, "links": {"0"}, "networks": {"2"},
		"net0_ssid": {"HOME-MAIN"}, "net0_security": {"wpa2-psk"}, "net0_pmf": {"capable"}, "net0_ft": {"1"}, "net0_bands": {"2.4 5"},
		"net1_ssid": {"HOME-GUEST"}, "net1_security": {"open"}, "net1_pmf": {"off"},
	}, owner)
	if resp.StatusCode != http.StatusSeeOther {
		s.t.Fatalf("saving the draft = %d", resp.StatusCode)
	}
	if resp, _ := s.do("POST", site+"/declared/approve", url.Values{"authorised": {"1"}}, owner); resp.StatusCode != http.StatusSeeOther {
		s.t.Fatal("approving failed")
	}
}

type connectAnswer struct {
	Stance struct {
		ID, Stance, Until, StartedBy, EndReason string
		Accepted                                string
	}
	State    string
	Observed struct {
		Events []struct {
			Type     string
			Observed struct{ Body map[string]any }
		}
		Metrics []struct {
			Metric, Target, Stance string
		}
	}
}

// Claude connects a sentinel to a declared network, sees the join and the
// first probes in the same answer, checks and scans now, and stops its
// own stance; it can't go elsewhere, over a person, or past the site's
// setting.
func TestClaudeConnectsASentinel(t *testing.T) {
	s := newServer(t, nil)
	owner := s.owner()
	site := s.createSite(owner, "Site A")
	hall := s.enrolSealed(owner, site, "a-hall")
	hall.run(t)
	s.declareNetworks(owner, site)

	session := s.connect(s.makeKey(owner))
	connect := func(args map[string]any) (connectAnswer, string) {
		t.Helper()
		args["site"], args["sentinel"] = strings.TrimPrefix(site, "/sites/"), hall.id
		var out connectAnswer
		msg := tool(t, session, "connect_sentinel", args, &out)
		return out, msg
	}

	for name, c := range map[string]struct {
		args map[string]any
		want string
	}{
		"a network that isn't declared": {map[string]any{"network": "Free Wi-Fi", "reason": "r"}, "not one of the networks in the site's declared state"},
		"no password saved":             {map[string]any{"network": "HOME-MAIN", "reason": "r"}, "no password is saved"},
		"no reason":                     {map[string]any{"network": "HOME-GUEST"}, "reason"},
		"a band it isn't declared on":   {map[string]any{"network": "HOME-MAIN", "band": "6", "reason": "r"}, "declared on 2.4 and 5 GHz only"},
		"too long":                      {map[string]any{"network": "HOME-GUEST", "reason": "r", "minutes": 300}, "from 5 minutes to 4 hours"},
		"a path that isn't":             {map[string]any{"network": "HOME-GUEST", "reason": "r", "path": "everywhere"}, "path is test"},
	} {
		if _, msg := connect(c.args); !strings.Contains(msg, c.want) {
			t.Errorf("%s: %q; want it to say %q", name, msg, c.want)
		}
	}

	connectPage := site + "/sentinels/" + hall.id + "/connect"
	if _, body := s.do("GET", connectPage, nil, owner); !strings.Contains(body, `<option value="HOME-MAIN" disabled>HOME-MAIN (wpa2-psk, no password saved)</option>`) ||
		!strings.Contains(body, `<option value="HOME-GUEST">HOME-GUEST (open)</option>`) {
		t.Errorf("the connect page doesn't offer the declared networks:\n%s", body)
	}
	if _, body := s.do("GET", site+"/sentinels/"+hall.id, nil, owner); !strings.Contains(body, connectPage) {
		t.Errorf("the sentinel page doesn't link to the connect page:\n%s", body)
	}

	const secret = "correct horse battery"
	if resp, _ := s.do("POST", site+"/passwords", url.Values{"ssid": {"HOME-MAIN"}, "password": {secret}}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("saving the password = %d", resp.StatusCode)
	}

	// The sentinel takes the stance up, joins, and sends its first round.
	var opened string
	hall.answering(func(c wire.Command) (wire.Ack, []wire.Item) {
		switch {
		case c.Kind.Equal(wire.CommandStanceSet):
			var set wire.StanceSet
			json.Unmarshal(c.Body, &set)
			if pw, err := seal.Open(hall.sealer, set.Sealed); err == nil {
				opened = string(pw)
			}
			return wire.Ack{ID: c.ID, Outcome: wire.OutcomeAccepted}, []wire.Item{
				ev("stance.started", "", map[string]any{"id": set.ID, "stance": "connect"}),
				ev("join.attempt", "wlan1", map[string]any{"network": "HOME-MAIN", "bssid": "00:00:5e:00:53:1a", "band": "5"}),
				ev("join.phase", "wlan1", map[string]any{"phase": "auth", "ms": 12, "status": "ok"}),
				ev("join.phase", "wlan1", map[string]any{"phase": "first_traffic", "ms": 4, "status": "ok"}),
				probe("probe.dns.ms", "192.0.2.53", "wlan1", "connect", 14),
				ev("check.ran", "wlan1", map[string]any{"why": "first"}),
			}
		case c.Kind.Equal(wire.CommandCheckNow):
			return wire.Ack{ID: c.ID, Outcome: wire.OutcomeDone}, []wire.Item{
				probe("probe.gw.ms", "gateway", "eth0", "passive", 1),
				ev("check.ran", "eth0", map[string]any{"why": "asked"}),
				probe("probe.gw.ms", "gateway", "wlan1", "connect", 3),
				ev("check.ran", "wlan1", map[string]any{"why": "asked"}),
			}
		case c.Kind.Equal(wire.CommandScanNow):
			return wire.Ack{ID: c.ID, Outcome: wire.OutcomeRefused, Reason: "no radio to scan with"}, nil
		case c.Kind.Equal(wire.CommandStanceStop):
			var stop wire.StanceStop
			json.Unmarshal(c.Body, &stop)
			return wire.Ack{ID: c.ID, Outcome: wire.OutcomeDone}, []wire.Item{ev("stance.ended", "", map[string]any{"id": stop.ID, "stance": "connect", "why": "stopped"})}
		}
		return wire.Ack{ID: c.ID, Outcome: wire.OutcomeDone}, nil
	})

	out, msg := connect(map[string]any{"network": "HOME-MAIN", "band": "5", "fast_roaming": false, "minutes": 20, "reason": "does 5 GHz without fast roaming join faster?"})
	if msg != "" {
		t.Fatalf("connect_sentinel: %s", msg)
	}
	if out.State != "connected" || out.Stance.Stance != "connect" || out.Stance.Accepted == "" || !strings.HasPrefix(out.Stance.StartedBy, "Claude on behalf of ") {
		t.Errorf("the answer = %+v", out)
	}
	var types []string
	for _, e := range out.Observed.Events {
		types = append(types, e.Type)
	}
	if got := strings.Join(types, " "); got != "stance.started join.attempt join.phase join.phase check.ran" {
		t.Errorf("events = %s; want the stance's, oldest first", got)
	}
	if len(out.Observed.Metrics) != 1 || out.Observed.Metrics[0].Stance != "connect" {
		t.Errorf("metrics = %+v; want the first probe over the connection", out.Observed.Metrics)
	}
	if opened != secret {
		t.Errorf("the sentinel opened %q from the stance; want the site's password", opened)
	}

	switches, _ := s.audit.List(t.Context(), auditbus.Filter{Verb: auditbus.StanceSwitch})
	if len(switches) != 1 || switches[0].Actor.Kind != auditbus.ActorClaude || switches[0].Actor.OnBehalfOf == "" || !strings.Contains(switches[0].Reason, "fast roaming") {
		t.Errorf("stance.switch entries = %+v", switches)
	}

	// A check runs on the sentinel's own link and over the connection.
	var now struct {
		State    string
		Reason   string
		Observed struct {
			Events  []struct{ Type, Iface string }
			Metrics []struct{ Metric, Iface string }
		}
	}
	ids := map[string]any{"site": strings.TrimPrefix(site, "/sites/"), "sentinel": hall.id}
	gateways := 0
	msg = tool(t, session, "check_now", ids, &now)
	for _, m := range now.Observed.Metrics {
		if m.Metric == "probe.gw.ms" {
			gateways++
		}
	}
	if msg != "" || now.State != "done" || gateways != 2 {
		t.Errorf("check_now = %q, %+v; want both rounds", msg, now)
	}
	if msg := tool(t, session, "scan_now", ids, &now); msg != "" || now.State != "refused" || now.Reason != "no radio to scan with" {
		t.Errorf("scan_now = %q, %+v", msg, now)
	}

	// Claude stops its own stance.
	var stopped struct{ State string }
	if msg := tool(t, session, "stop_stance", map[string]any{"site": ids["site"], "sentinel": hall.id, "reason": "done"}, &stopped); msg != "" || stopped.State != "stopped" {
		t.Errorf("stop_stance = %q, %+v", msg, stopped)
	}

	// A person's stance is theirs: Claude can neither replace nor stop it.
	hall.answering(func(c wire.Command) (wire.Ack, []wire.Item) {
		return wire.Ack{ID: c.ID, Outcome: wire.OutcomeAccepted}, nil
	})
	if resp, body := s.do("POST", site+"/sentinels/"+hall.id+"/connect", url.Values{"network": {"HOME-GUEST"}, "minutes": {"60"}, "reason": {"watching the guest network"}}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("the console's connect = %d: %s", resp.StatusCode, body)
	}
	if _, msg := connect(map[string]any{"network": "HOME-MAIN", "reason": "again"}); !strings.Contains(msg, "only a person can end it") {
		t.Errorf("connecting over a person's stance: %q; want busy", msg)
	}
	if msg := tool(t, session, "stop_stance", ids, &stopped); !strings.Contains(msg, "only a person can end it") {
		t.Errorf("stopping a person's stance: %q; want busy", msg)
	}
	var sentinel struct {
		Stance *struct{ Stance, StartedBy string }
	}
	if tool(t, session, "get_sentinel", ids, &sentinel); sentinel.Stance == nil || sentinel.Stance.Stance != "connect" || strings.HasPrefix(sentinel.Stance.StartedBy, "Claude") {
		t.Errorf("get_sentinel's stance = %+v", sentinel.Stance)
	}

	// An admin turns Claude's direct actions off.
	if resp, _ := s.do("POST", site+"/claude", url.Values{"on": {"0"}}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatal("turning Claude off failed")
	}
	if msg := tool(t, session, "check_now", ids, &now); !strings.Contains(msg, "turned off Claude") {
		t.Errorf("check_now with the setting off: %q", msg)
	}
	if _, body := s.do("GET", site, nil, owner); !strings.Contains(body, "Let Claude act directly") {
		t.Errorf("the site page doesn't offer to turn it back on:\n%s", body)
	}
}

// Claude switches a sentinel at most 20 times an hour.
func TestClaudeSwitchesASentinelAtMost20TimesAnHour(t *testing.T) {
	s := newServer(t, nil)
	owner := s.owner()
	site := s.createSite(owner, "Site A")
	siteID := uuid.MustParse(strings.TrimPrefix(site, "/sites/"))
	hall := s.enrolSealed(owner, site, "a-hall")
	s.declareNetworks(owner, site)

	boot, _ := s.audit.List(t.Context(), auditbus.Filter{Verb: auditbus.OwnerBootstrap})
	person, err := s.users.PersonByID(t.Context(), uuid.MustParse(boot[0].Actor.ID))
	if err != nil {
		t.Fatal(err)
	}
	access, _ := s.sites.Access(t.Context(), person.ID)
	claude := auditbus.Actor{Kind: auditbus.ActorClaude, ID: "key", OnBehalfOf: person.ID.String(), Label: person.Label()}

	req := sentinelbus.ConnectRequest{Params: wire.ConnectParams{Network: "HOME-GUEST"}, Reason: "flapping"}
	for i := range 20 {
		if _, err := s.sentinels.Connect(t.Context(), time.Now(), claude, access, siteID, uuid.MustParse(hall.id), req); err != nil {
			t.Fatalf("switch %d: %v", i+1, err)
		}
	}
	if _, err := s.sentinels.Connect(t.Context(), time.Now(), claude, access, siteID, uuid.MustParse(hall.id), req); err == nil || !strings.Contains(err.Error(), "20 times in the last hour") {
		t.Errorf("the 21st switch: %v; want it refused", err)
	}
	// A person isn't limited.
	if _, err := s.sentinels.Connect(t.Context(), time.Now(), person.Actor(), access, siteID, uuid.MustParse(hall.id), req); err != nil {
		t.Errorf("a person's switch after Claude's 20: %v", err)
	}
}
