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

	// Retired, it can send nothing.
	resp, _ = s.do("POST", site+"/sentinels/"+enrolled.Sentinel+"/retire", url.Values{}, owner)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("retiring = %d", resp.StatusCode)
	}
	if resp, _ := s.call("POST", wire.PathBatch, batch, true, enrolled.Sentinel, priv); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("a retired sentinel's batch = %d; want 401", resp.StatusCode)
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
