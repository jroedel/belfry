package consoleapp

import (
	"cmp"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/jroedel/belfry/business/domain/proposalbus"
	"github.com/jroedel/belfry/business/domain/sentinelbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
)

// A proposal's page (docs/09, "Proposals"): made to fit a phone, so an
// admin reads the reasoning and the effect and approves without scrolling
// through tables. Approving a stance starts it at once; a network the
// site hasn't declared needs the approver's statement that they are
// authorised to test it, and a password the site hasn't saved is typed
// here, used once, and kept nowhere.

type proposalView struct {
	Site     sitebus.Site
	Sentinel sentinelbus.Sentinel
	P        proposalbus.Proposal
	State    proposalbus.State
	Admin    bool
	// Params is what is proposed, written out; Minutes its duration, for
	// a stance.
	Params  string
	Minutes int
	Waiting bool
	// Authorise asks the approver to state the site's admins are
	// authorised to test the networks: one that isn't declared, or every
	// one a proposed declared state declares.
	Authorise bool
}

func (a app) proposalPage(w http.ResponseWriter, r request) {
	siteID, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}
	id, ok := a.pathID(w, r, "proposal")
	if !ok {
		return
	}
	site, err := a.Sites.Site(r.ctx(), r.access, siteID)
	if !a.answer(w, r, "reading a site", err) {
		return
	}
	p, err := a.Proposals.Proposal(r.ctx(), r.access, siteID, id)
	if !a.answer(w, r, "reading a proposal", err) {
		return
	}
	var s sentinelbus.Sentinel
	if p.SentinelID != (uuid.UUID{}) {
		if s, err = a.Sentinels.Sentinel(r.ctx(), r.access, siteID, p.SentinelID); !a.answer(w, r, "reading a sentinel", err) {
			return
		}
	}

	now := a.Now()
	v := proposalView{Site: site, Sentinel: s, P: p, State: p.Now(now), Admin: r.access.CanAdmin(siteID)}
	v.Authorise = p.Undeclared || p.Kind == proposalbus.KindDeclared
	v.Waiting = v.State == proposalbus.StateProposed
	v.Params = describe(p)
	if p.Kind == proposalbus.KindStance {
		var sp proposalbus.StanceParams
		json.Unmarshal(p.Params, &sp)
		v.Minutes = sp.Minutes
	}
	a.render(w, r, http.StatusOK, "proposal", "Proposal", v)
}

// describe writes a proposal's parameters out for a person, one per line.
func describe(p proposalbus.Proposal) string {
	var lines []string
	add := func(name, v string) {
		if v != "" {
			lines = append(lines, name+": "+v)
		}
	}
	switch p.Kind {
	case proposalbus.KindDeclared:
		var dp proposalbus.DeclaredParams
		json.Unmarshal(p.Params, &dp)
		add("makes", "version "+strconv.Itoa(dp.Base+1)+" of the declared state, from version "+strconv.Itoa(dp.Base))
		for _, c := range dp.Changes {
			line := c.Part.String()
			if c.Item != "" {
				line += " " + c.Item
			}
			if c.Field != "" {
				line += " " + c.Field
			}
			add(line, strings.TrimSpace(c.From+" → "+c.To))
		}
	case proposalbus.KindSettings:
		var sp proposalbus.SettingsParams
		json.Unmarshal(p.Params, &sp)
		if sp.Probes != nil {
			b, _ := json.Marshal(sp.Probes)
			add("probe targets", string(b))
		}
		if sp.Rules != nil {
			b, _ := json.Marshal(sp.Rules)
			add("alert rules", string(b))
		}
	case proposalbus.KindPlaces:
		var pp proposalbus.PlacesParams
		json.Unmarshal(p.Params, &pp)
		add("adds places", strings.Join(pp.Names, ", "))
	case proposalbus.KindStop:
		var sp proposalbus.StopParams
		json.Unmarshal(p.Params, &sp)
		add("stop", sp.Kind.String()+" stance, started by "+sp.By)
		add("would run until", sp.Until.UTC().Format("2006-01-02 15:04")+" UTC")
	case proposalbus.KindStance:
		var sp proposalbus.StanceParams
		json.Unmarshal(p.Params, &sp)
		add("stance", sp.Stance.String())
		if c := sp.Connect; c != nil && c.Via == "vlan" {
			add("connects to", fmt.Sprintf("VLAN %d on %s, wired", c.VLAN, cmp.Or(c.Iface, "its trunk")))
			add("path", c.Path)
		} else if c != nil {
			add("network", c.Network)
			add("security", c.Security)
			add("band", c.Band)
			add("access points", strings.Join(c.BSSIDs, ", "))
			if c.FT != nil {
				add("fast roaming", map[bool]string{true: "only with it", false: "only without it"}[*c.FT])
			}
			add("PMF", c.PMF)
			add("MAC", c.MAC)
			add("path", c.Path)
		}
		if sg := sp.Segmentation; sg != nil {
			add("trunk", cmp.Or(sg.Iface, "the one the declared state has VLANs on"))
			add("tries", "each declared VLAN in turn, and what must and must not be reachable from it")
		}
		if w := sp.Walkabout; w != nil {
			add("radio", cmp.Or(w.Iface, "the one carrying its link"))
			add("you", "carry the sentinel about, tapping each place on the walkabout page that opens")
		}
		if jl := sp.JoinLoop; jl != nil {
			add("network", jl.Network)
			for _, s := range jl.Settings {
				b, _ := json.Marshal(s)
				add("setting", string(b))
			}
			add("joins a setting", strconv.Itoa(jl.Joins))
			add("seconds apart", strconv.Itoa(jl.Gap))
		}
		if sp.Minutes > 0 {
			add("for", strconv.Itoa(sp.Minutes)+" minutes")
		}
	}
	return strings.Join(lines, "\n")
}

func (a app) approveProposal(w http.ResponseWriter, r request) {
	siteID, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}
	id, ok := a.pathID(w, r, "proposal")
	if !ok {
		return
	}
	minutes := 0
	if v := strings.TrimSpace(r.PostFormValue("minutes")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			a.answer(w, r, "approving a proposal", fmt.Errorf("%w: the duration is a number of minutes", errForm))
			return
		}
		minutes = n
	}
	p, err := a.Proposals.Approve(r.ctx(), a.Now(), r.person, r.access, siteID, id, proposalbus.Approval{
		Minutes: minutes, Password: r.PostFormValue("password"), Authorised: r.PostFormValue("authorised") == "1", Note: r.PostFormValue("note"),
	})
	if !a.answer(w, r, "approving a proposal", err) {
		return
	}
	// An approved walkabout opens on its page: the approver carries the
	// sentinel, and taps from there.
	var sp proposalbus.StanceParams
	if p.Kind == proposalbus.KindStance && json.Unmarshal(p.Params, &sp) == nil && sp.Walkabout != nil {
		if runs, err := a.Sentinels.TestRuns(r.ctx(), r.access, siteID, p.SentinelID, 1); err == nil && len(runs) == 1 {
			see(w, r, "/sites/"+siteID.String()+"/runs/"+runs[0].ID.String())
			return
		}
	}
	switch p.Kind {
	case proposalbus.KindDeclared:
		see(w, r, "/sites/"+siteID.String()+"/declared")
	case proposalbus.KindSettings, proposalbus.KindPlaces:
		see(w, r, "/sites/"+siteID.String())
	default:
		see(w, r, "/sites/"+siteID.String()+"/sentinels/"+p.SentinelID.String())
	}
}

func (a app) declineProposal(w http.ResponseWriter, r request) {
	siteID, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}
	id, ok := a.pathID(w, r, "proposal")
	if !ok {
		return
	}
	err := a.Proposals.Decline(r.ctx(), a.Now(), r.person, r.access, siteID, id, r.PostFormValue("note"))
	if !a.answer(w, r, "declining a proposal", err) {
		return
	}
	see(w, r, "/sites/"+siteID.String()+"/proposals/"+id.String())
}

// waitingProposals are the site's proposals waiting for an admin, for its
// page's inbox.
func waitingProposals(list []proposalbus.Proposal, now time.Time) []proposalbus.Proposal {
	var out []proposalbus.Proposal
	for _, p := range list {
		if p.Now(now) == proposalbus.StateProposed {
			out = append(out, p)
		}
	}
	return out
}
