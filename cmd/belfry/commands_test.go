package main

import (
	"crypto/ed25519"
	"encoding/json/v2"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jroedel/belfry/business/wire"
)

// enrol adds a sentinel called name at site through the console and the
// enrolment call, and returns belfry's answer and the sentinel's key.
func (s server) enrol(owner, site, name string) (wire.EnrolAnswer, ed25519.PrivateKey) {
	s.t.Helper()

	_, page := s.do("POST", site+"/sentinels", url.Values{"name": {name}, "profile": {"pi5"}}, owner)
	code := enrolmentCode(page)

	pub, priv, _ := ed25519.GenerateKey(nil)
	req, _ := json.Marshal(wire.EnrolRequest{Code: code, SignKey: pub, SealKey: make([]byte, 32), Version: "v0.1.0", OS: "linux", Arch: "arm64"})

	resp, body := s.call("POST", wire.PathEnrol, req, false, "", nil)
	var ans wire.EnrolAnswer
	if resp.StatusCode != http.StatusCreated || json.Unmarshal(body, &ans) != nil {
		s.t.Fatalf("POST %s = %d: %s", wire.PathEnrol, resp.StatusCode, body)
	}
	return ans, priv
}

func (s server) commands(id string, key ed25519.PrivateKey, wait int) wire.CommandsAnswer {
	s.t.Helper()

	path := wire.PathCommands + "?wait=" + strconv.Itoa(wait)
	resp, body := s.call("GET", path, nil, false, id, key)
	var ans wire.CommandsAnswer
	if resp.StatusCode != http.StatusOK || json.Unmarshal(body, &ans) != nil {
		s.t.Fatalf("GET %s = %d: %s", path, resp.StatusCode, body)
	}
	return ans
}

func TestASettingsChangeReachesAWaitingSentinel(t *testing.T) {
	s := newServer(t, nil)
	owner := s.owner()
	site := s.createSite(owner, "Site A")
	enrolled, key := s.enrol(owner, site, "a-office")

	if enrolled.Settings.Version == "" || enrolled.Settings.Probes.DNSName != "belfry.example.org" {
		t.Errorf("the enrolment answer's settings = %+v", enrolled.Settings)
	}

	// Enrolled with the site's settings, it has nothing to do.
	if ans := s.commands(enrolled.Sentinel, key, 0); len(ans.Commands) != 0 {
		t.Errorf("a new sentinel's commands = %+v, want none", ans.Commands)
	}

	// A sentinel waiting for commands hears of a change at once, not when
	// its wait runs out.
	got := make(chan wire.CommandsAnswer, 1)
	start := time.Now()
	go func() { got <- s.commands(enrolled.Sentinel, key, 20) }()
	time.Sleep(200 * time.Millisecond)

	resp, _ := s.do("POST", site+"/probes", url.Values{
		"dns_name": {"example.org"}, "dns": {"192.0.2.53"}, "ntp": {"time.example.org"},
	}, owner)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("saving probe targets = %d", resp.StatusCode)
	}

	var ans wire.CommandsAnswer
	select {
	case ans = <-got:
	case <-time.After(10 * time.Second):
		t.Fatal("the waiting sentinel heard nothing for 10 s")
	}
	if waited := time.Since(start); waited > 5*time.Second {
		t.Errorf("the change took %v to reach the waiting sentinel", waited)
	}

	if len(ans.Commands) != 1 || ans.Commands[0].Kind != wire.CommandSettings {
		t.Fatalf("after a change the commands = %+v, want one settings.update", ans.Commands)
	}
	var settings wire.Settings
	if err := json.Unmarshal(ans.Commands[0].Body, &settings); err != nil || !slices.Equal(settings.Probes.NTP, []string{"time.example.org"}) || settings.Version == enrolled.Settings.Version {
		t.Errorf("the settings.update carried %+v (%v)", settings, err)
	}

	// Until it is acknowledged it is sent again; then it isn't.
	if again := s.commands(enrolled.Sentinel, key, 0); len(again.Commands) != 1 || again.Commands[0].ID != ans.Commands[0].ID {
		t.Errorf("before the ack the commands = %+v, want the same one again", again.Commands)
	}

	ack, _ := json.Marshal(wire.AckRequest{Acks: []wire.Ack{{ID: ans.Commands[0].ID, Outcome: wire.OutcomeDone}}})
	if resp, body := s.call("POST", wire.PathAck, ack, false, enrolled.Sentinel, key); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST %s = %d: %s", wire.PathAck, resp.StatusCode, body)
	}
	if after := s.commands(enrolled.Sentinel, key, 0); len(after.Commands) != 0 {
		t.Errorf("after the ack the commands = %+v, want none", after.Commands)
	}

	// Only a signed request is answered, and an ack must be one.
	if resp, _ := s.call("GET", wire.PathCommands+"?wait=0", nil, false, "", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("unsigned GET %s = %d, want 401", wire.PathCommands, resp.StatusCode)
	}
	bad := []byte(`{"acks": [{"id": "x", "outcome": "maybe"}]}`)
	if resp, _ := s.call("POST", wire.PathAck, bad, false, enrolled.Sentinel, key); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("an ack with an unknown outcome = %d, want 400", resp.StatusCode)
	}
	if resp, body := s.call("GET", wire.PathCommands+"?wait=soon", nil, false, enrolled.Sentinel, key); resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "seconds") {
		t.Errorf("wait=soon = %d: %s", resp.StatusCode, body)
	}
}

// A deploy stops belfry while sentinels wait for commands. They are answered
// at once, so the shutdown neither waits for them nor cuts them off.
func TestAStoppingBelfryAnswersAWaitingSentinel(t *testing.T) {
	s := newServer(t, nil)
	owner := s.owner()
	site := s.createSite(owner, "Site A")
	enrolled, key := s.enrol(owner, site, "a-office")

	got := make(chan wire.CommandsAnswer, 1)
	go func() { got <- s.commands(enrolled.Sentinel, key, 20) }()

	select {
	case <-got:
		t.Fatal("the request was answered before belfry was stopping")
	case <-time.After(200 * time.Millisecond):
	}

	close(s.stopping)

	select {
	case ans := <-got:
		if len(ans.Commands) != 0 {
			t.Errorf("commands = %+v, want none", ans.Commands)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the waiting sentinel was not answered when belfry was stopping")
	}
}
