package main

import (
	"encoding/json/v2"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/sentinelbus"
	"github.com/jroedel/belfry/business/wire"
)

// An active stance shows on the site's and the sentinel's pages, reaches
// the sentinel as a command, and an admin's Stop sends stance.stop.
func TestAStanceShowsAndAnAdminStopsIt(t *testing.T) {
	s := newServer(t, nil)
	owner := s.owner()
	site := s.createSite(owner, "Site A")
	siteID := uuid.MustParse(strings.TrimPrefix(site, "/sites/"))
	hall, key := s.enrol(owner, site, "a-hall")
	hallID := uuid.MustParse(hall.Sentinel)

	// Started through the bus: the console's Switch stance page arrives
	// with the first stance a sentinel can run.
	boot, err := s.audit.List(t.Context(), auditbus.Filter{Verb: auditbus.OwnerBootstrap})
	if err != nil || len(boot) != 1 {
		t.Fatalf("the bootstrap entry: %v, %v", boot, err)
	}
	person, err := s.users.PersonByID(t.Context(), uuid.MustParse(boot[0].Actor.ID))
	if err != nil {
		t.Fatal(err)
	}
	access, err := s.sites.Access(t.Context(), person.ID)
	if err != nil {
		t.Fatal(err)
	}
	st, err := s.sentinels.StartStance(t.Context(), time.Now(), person.Actor(), access, siteID, hallID,
		sentinelbus.NewStance{Kind: wire.StanceConnect, For: 30 * time.Minute, Reason: "try Wi-Fi"})
	if err != nil {
		t.Fatal(err)
	}

	if _, body := s.do("GET", site, nil, owner); !strings.Contains(body, "<strong>connect</strong>") {
		t.Errorf("the site page doesn't show the stance:\n%s", body)
	}
	sentinelPage := site + "/sentinels/" + hall.Sentinel
	if _, body := s.do("GET", sentinelPage, nil, owner); !strings.Contains(body, "Stop the stance") || !strings.Contains(body, "try Wi-Fi") ||
		!strings.Contains(body, "waiting for the sentinel to start it") {
		t.Errorf("the sentinel page doesn't show the stance:\n%s", body)
	}

	commands := func() []wire.Command {
		t.Helper()
		resp, body := s.call("GET", wire.PathCommands+"?wait=0", nil, false, hall.Sentinel, key)
		var ans wire.CommandsAnswer
		if resp.StatusCode != http.StatusOK || json.Unmarshal(body, &ans) != nil {
			t.Fatalf("commands = %d: %s", resp.StatusCode, body)
		}
		return ans.Commands
	}
	if cmds := commands(); len(cmds) != 1 || cmds[0].ID != "stance-"+st.ID.String() {
		t.Fatalf("commands = %+v; want the stance", cmds)
	}

	if resp, _ := s.do("POST", sentinelPage+"/stop-stance", url.Values{}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("stopping = %d", resp.StatusCode)
	}
	if cmds := commands(); len(cmds) != 1 || !cmds[0].Kind.Equal(wire.CommandStanceStop) {
		t.Errorf("commands after Stop = %+v; want stance.stop", cmds)
	}
	if _, body := s.do("GET", sentinelPage, nil, owner); !strings.Contains(body, "stopping") || strings.Contains(body, "Stop the stance") {
		t.Errorf("after Stop, the sentinel page shows:\n%s", body)
	}
}
