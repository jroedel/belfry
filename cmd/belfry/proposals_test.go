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
