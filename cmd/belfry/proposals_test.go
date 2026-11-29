package main

import (
	"encoding/json/v2"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/seal"
)

type proposalAnswer struct {
	Proposal struct {
		ID, Kind, State, URL, Note, Result string
		NeedsPassword, Undeclared, Changed bool
		Stance                             *struct{ Stance, StartedBy string }
	}
}

// Claude proposes what it may not do itself; an admin approves one in the
// console, typing the password and stating they're authorised, declines
// another, and one overtaken or left a day expires.
func TestClaudeProposesAndAnAdminDecides(t *testing.T) {
	s := newServer(t, nil)
	owner := s.owner()
	site := s.createSite(owner, "Site A")
	siteID := strings.TrimPrefix(site, "/sites/")
	hall := s.enrolSealed(owner, site, "a-hall")
	hall.run(t)
	s.declareNetworks(owner, site)

	var (
		mu     sync.Mutex
		opened string
		sets   []wire.StanceSet
	)
	hall.answering(func(c wire.Command) (wire.Ack, []wire.Item) {
		if c.Kind.Equal(wire.CommandStanceSet) {
			var set wire.StanceSet
			json.Unmarshal(c.Body, &set)
			mu.Lock()
			sets = append(sets, set)
			if pw, err := seal.Open(hall.sealer, set.Sealed); err == nil {
				opened = string(pw)
			}
			mu.Unlock()
			return wire.Ack{ID: c.ID, Outcome: wire.OutcomeAccepted}, nil
		}
		return wire.Ack{ID: c.ID, Outcome: wire.OutcomeDone}, nil
	})

	session := s.connect(s.makeKey(owner))
	propose := func(args map[string]any) (proposalAnswer, string) {
		t.Helper()
		args["site"], args["sentinel"] = siteID, hall.id
		var out proposalAnswer
		msg := tool(t, session, "propose_stance", args, &out)
		return out, msg
	}

	if _, msg := propose(map[string]any{"stance": "connect", "connect": map[string]any{"network": "NEIGHBOUR"}, "reasoning": "r", "effect": "e"}); !strings.Contains(msg, "say its security") {
		t.Errorf("an undeclared network without its security: %q", msg)
	}
	if _, msg := propose(map[string]any{"stance": "walkabout", "reasoning": "r", "effect": "e"}); !strings.Contains(msg, "can't be proposed yet") {
		t.Errorf("a walkabout: %q", msg)
	}

	out, msg := propose(map[string]any{
		"stance": "connect", "connect": map[string]any{"network": "NEIGHBOUR", "security": "wpa2-psk"}, "minutes": 30,
		"reasoning": "a-hall's clients roam to NEIGHBOUR; joining it shows whether its access point is the one dropping them",
		"effect":    "a-hall joins NEIGHBOUR for 30 minutes",
	})
	if msg != "" || out.Proposal.State != "proposed" || !out.Proposal.Undeclared || !out.Proposal.NeedsPassword {
		t.Fatalf("propose_stance = %q, %+v", msg, out)
	}
	proposalPage := site + "/proposals/" + out.Proposal.ID
	if !strings.HasSuffix(out.Proposal.URL, proposalPage) {
		t.Errorf("url = %s", out.Proposal.URL)
	}
	if _, body := s.do("GET", site, nil, owner); !strings.Contains(body, "a-hall joins NEIGHBOUR for 30 minutes") {
		t.Errorf("the site's inbox doesn't show it:\n%s", body)
	}
	if _, body := s.do("GET", proposalPage, nil, owner); !strings.Contains(body, "authorised to test this network") || !strings.Contains(body, `type="password"`) {
		t.Errorf("the proposal page:\n%s", body)
	}

	// Approving needs the statement; with it, the stance starts as the
	// admin, for the changed duration, with the typed password.
	if resp, _ := s.do("POST", proposalPage+"/approve", url.Values{"password": {"neighbourly secret"}}, owner); resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("approving without the statement = %d", resp.StatusCode)
	}
	resp, _ := s.do("POST", proposalPage+"/approve", url.Values{"password": {"neighbourly secret"}, "authorised": {"1"}, "minutes": {"15"}, "note": {"go ahead"}}, owner)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("approving = %d", resp.StatusCode)
	}
	for range 200 {
		mu.Lock()
		n := len(sets)
		mu.Unlock()
		if n > 0 {
			break
		}
		hallWait()
	}
	mu.Lock()
	if len(sets) != 1 || opened != "neighbourly secret" || sets[0].Until.Sub(time.Now()) > 16*time.Minute {
		t.Errorf("the sentinel got %d stances, opened %q", len(sets), opened)
	}
	mu.Unlock()
	approvals, _ := s.audit.List(t.Context(), auditbus.Filter{Verb: auditbus.ProposalApprove})
	if len(approvals) != 1 || approvals[0].Actor.Kind != auditbus.ActorPerson || approvals[0].Reason != "go ahead" {
		t.Errorf("proposal.approve = %+v", approvals)
	}

	var raw struct {
		Proposals []struct {
			ID, State string
			Changed   bool
			Stance    *struct{ StartedBy string }
		}
	}
	tool(t, session, "proposals", map[string]any{"site": siteID}, &raw)
	if len(raw.Proposals) != 1 || raw.Proposals[0].State != "applied" || !raw.Proposals[0].Changed || raw.Proposals[0].Stance == nil || strings.HasPrefix(raw.Proposals[0].Stance.StartedBy, "Claude") {
		t.Errorf("proposals = %+v", raw.Proposals)
	}

	// The approved stance is a person's: Claude can't stop it, but can
	// propose to, and an admin declines.
	var stopped struct{ State string }
	if msg := tool(t, session, "stop_stance", map[string]any{"site": siteID, "sentinel": hall.id}, &stopped); !strings.Contains(msg, "only a person can end it") {
		t.Errorf("stop_stance over an approval: %q", msg)
	}
	var stop proposalAnswer
	if msg := tool(t, session, "propose_stop", map[string]any{"site": siteID, "sentinel": hall.id, "reasoning": "we have what we need"}, &stop); msg != "" || stop.Proposal.Kind != "stop" {
		t.Fatalf("propose_stop = %q, %+v", msg, stop)
	}
	if resp, _ := s.do("POST", site+"/proposals/"+stop.Proposal.ID+"/decline", url.Values{"note": {"let it run its 15 minutes"}}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("declining = %d", resp.StatusCode)
	}
	if resp, _ := s.do("POST", site+"/proposals/"+stop.Proposal.ID+"/approve", url.Values{}, owner); resp.StatusCode != http.StatusConflict {
		t.Errorf("approving a declined proposal = %d; want 409", resp.StatusCode)
	}

	// Overtaken: another stance starts before an admin decides.
	tool(t, session, "propose_stop", map[string]any{"site": siteID, "sentinel": hall.id, "reasoning": "again"}, &stop)
	if resp, body := s.do("POST", site+"/sentinels/"+hall.id+"/connect", url.Values{"network": {"HOME-GUEST"}, "minutes": {"30"}}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("the console's connect = %d: %s", resp.StatusCode, body)
	}
	if resp, _ := s.do("POST", site+"/proposals/"+stop.Proposal.ID+"/approve", url.Values{}, owner); resp.StatusCode != http.StatusConflict {
		t.Errorf("approving an overtaken stop = %d; want 409", resp.StatusCode)
	}

	// One left a day expires in the sweep.
	if _, msg := propose(map[string]any{"stance": "join_loop", "join_loop": map[string]any{"network": "HOME-GUEST", "joins": 20}, "reasoning": "r", "effect": "e"}); msg != "" {
		t.Fatalf("a join loop proposal: %s", msg)
	}
	n, err := s.proposals.Expire(t.Context(), time.Now().Add(25*time.Hour))
	if err != nil || n != 1 {
		t.Errorf("Expire = %d, %v; want the join loop's", n, err)
	}
	expired, _ := s.audit.List(t.Context(), auditbus.Filter{Verb: auditbus.ProposalExpire})
	declined, _ := s.audit.List(t.Context(), auditbus.Filter{Verb: auditbus.ProposalDecline})
	if len(expired) != 2 || len(declined) != 1 {
		t.Errorf("proposal.expire %d, proposal.decline %d; want 2 (overtaken, and a day old) and 1", len(expired), len(declined))
	}
}

// Claude proposes a new declared state and new probe targets; an admin
// approves them, and a proposal overtaken by an admin's own change can't
// be.
func TestClaudeProposesSiteChanges(t *testing.T) {
	s := newServer(t, nil)
	owner := s.owner()
	site := s.createSite(owner, "Site A")
	siteID := strings.TrimPrefix(site, "/sites/")
	s.enrolSealed(owner, site, "a-hall")
	s.declareNetworks(owner, site)
	session := s.connect(s.makeKey(owner))

	var cur struct {
		Version  int
		Declared map[string]any
	}
	if msg := tool(t, session, "declared_state", map[string]any{"site": siteID}, &cur); msg != "" || cur.Version != 1 {
		t.Fatalf("declared_state = %q, %+v", msg, cur)
	}
	edited := cur.Declared
	edited["observed"] = map[string]any{"neighbours": []string{"NEIGHBOUR"}}

	var out proposalAnswer
	if msg := tool(t, session, "propose_declared_change", map[string]any{"site": siteID, "base": 0, "declared": edited, "reasoning": "r"}, &out); !strings.Contains(msg, "not the current version") {
		t.Errorf("a stale base: %q", msg)
	}
	if msg := tool(t, session, "propose_declared_change", map[string]any{"site": siteID, "base": 1, "declared": edited,
		"reasoning": "a-hall hears NEIGHBOUR all day; it is the café's, and fine"}, &out); msg != "" || out.Proposal.Kind != "declared" {
		t.Fatalf("propose_declared_change = %q, %+v", msg, out)
	}
	page := site + "/proposals/" + out.Proposal.ID
	if _, body := s.do("GET", page, nil, owner); !strings.Contains(body, "version 2 of the declared state") || !strings.Contains(body, "NEIGHBOUR") {
		t.Errorf("the proposal page:\n%s", body)
	}
	if resp, _ := s.do("POST", page+"/approve", url.Values{"authorised": {"1"}}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("approving = %d", resp.StatusCode)
	}
	if tool(t, session, "declared_state", map[string]any{"site": siteID}, &cur); cur.Version != 2 {
		t.Errorf("after approving, the declared state is version %d", cur.Version)
	}

	// Probe targets, approved.
	probes := map[string]any{"dns_name": "example.org", "dns": []string{"192.0.2.53"}, "dot": []string{}, "http": []string{"http://example.org/204"}, "ntp": []string{"time.example.org"}}
	if msg := tool(t, session, "propose_settings", map[string]any{"site": siteID, "probe_targets": probes, "reasoning": "probe the site's own resolver", "effect": "sentinels probe 192.0.2.53"}, &out); msg != "" {
		t.Fatalf("propose_settings = %q", msg)
	}
	if resp, _ := s.do("POST", site+"/proposals/"+out.Proposal.ID+"/approve", url.Values{}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("approving the probes = %d", resp.StatusCode)
	}
	if _, body := s.do("GET", site+"/probes", nil, owner); !strings.Contains(body, "192.0.2.53") {
		t.Errorf("the probes after approving:\n%s", body)
	}

	// Overtaken: an admin changes the targets first.
	probes["dns"] = []string{"198.51.100.53"}
	tool(t, session, "propose_settings", map[string]any{"site": siteID, "probe_targets": probes, "reasoning": "r", "effect": "e"}, &out)
	if resp, _ := s.do("POST", site+"/probes", url.Values{"dns_name": {"example.org"}, "dns": {"192.0.2.54"}, "http": {"http://example.org/204"}, "ntp": {"time.example.org"}}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("the admin's own change = %d", resp.StatusCode)
	}
	if resp, _ := s.do("POST", site+"/proposals/"+out.Proposal.ID+"/approve", url.Values{}, owner); resp.StatusCode != http.StatusConflict {
		t.Errorf("approving overtaken settings = %d; want 409", resp.StatusCode)
	}
}

// An admin who asked for a site's proposals is mailed each new one once,
// with a link to it and Claude's words taken apart where they read like a
// link; without asking, nobody is.
func TestNewProposalsAreMailed(t *testing.T) {
	s := newServer(t, nil)
	owner := s.owner()
	site := s.createSite(owner, "Site A")
	siteID := strings.TrimPrefix(site, "/sites/")
	hall := s.enrolSealed(owner, site, "a-hall")
	s.declareNetworks(owner, site)
	session := s.connect(s.makeKey(owner))

	propose := func() string {
		t.Helper()
		var out proposalAnswer
		if msg := tool(t, session, "propose_stance", map[string]any{
			"site": siteID, "sentinel": hall.id, "stance": "join_loop", "join_loop": map[string]any{"network": "HOME-GUEST", "joins": 20},
			"reasoning": "the guest network's captive portal at http://portal.example.org seems slow", "effect": "a-hall joins HOME-GUEST 20 times",
		}, &out); msg != "" {
			t.Fatalf("propose_stance: %s", msg)
		}
		return out.Proposal.ID
	}

	before := s.mail.Len()
	propose()
	if n, err := s.proposals.Notify(t.Context(), time.Now()); err != nil || n != 0 || s.mail.Len() != before {
		t.Errorf("unsubscribed, Notify = %d, %v", n, err)
	}

	if _, body := s.do("GET", "/me", nil, owner); !strings.Contains(body, "/me/proposal-mail/"+siteID) {
		t.Errorf("the page doesn't offer proposal mail:\n%s", body)
	}
	if resp, _ := s.do("POST", "/me/proposal-mail/"+siteID, url.Values{"on": {"1"}}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatal("subscribing failed")
	}
	id := propose()
	if n, err := s.proposals.Notify(t.Context(), time.Now()); err != nil || n != 1 {
		t.Fatalf("Notify = %d, %v; want one message", n, err)
	}
	m, _ := s.mail.Last()
	if !strings.HasPrefix(m.Subject, "Site A · a-hall: proposed: a-hall joins HOME-GUEST") || !strings.Contains(m.Text, site+"/proposals/"+id) ||
		strings.Contains(m.Text, "http://portal") || !strings.Contains(m.Text, "http[:]//portal") {
		t.Errorf("the message = %q\n%s", m.Subject, m.Text)
	}
	if n, _ := s.proposals.Notify(t.Context(), time.Now()); n != 0 {
		t.Errorf("a second Notify sent %d; want each proposal mailed once", n)
	}
}
