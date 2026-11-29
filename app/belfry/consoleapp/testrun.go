package consoleapp

import (
	"cmp"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jroedel/belfry/business/domain/sentinelbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/business/wire"
)

// Join loops and their test runs (docs/09, "Test run"): a form that starts
// one, and a page that shows a run's joins as they arrive and its summary
// once it is done.

// phases are a join's phases in the order they happen.
var phases = []string{"auth", "assoc", "handshake", "dhcp", "first_traffic"}

type testRunView struct {
	Site     sitebus.Site
	Sentinel sentinelbus.Sentinel
	Run      sentinelbus.TestRun
	Params   wire.JoinLoopParams
	Summary  []loopSummary
	Joins    []wire.JoinResult
	Phases   []string
}

// loopSummary is one setting's line of a join loop's test.finished.
type loopSummary struct {
	Name     string         `json:"name"`
	Joins    int            `json:"joins"`
	OK       int            `json:"ok"`
	FailedIn map[string]int `json:"failed_in"`
	MedianMS map[string]int `json:"median_ms"`
}

// Failures reads as "3 in handshake, 1 in dhcp".
func (s loopSummary) Failures() string {
	var out []string
	for _, p := range phases {
		if n := s.FailedIn[p]; n > 0 {
			out = append(out, fmt.Sprintf("%d in %s", n, p))
		}
	}
	return strings.Join(out, ", ")
}

func (a app) testRun(w http.ResponseWriter, r request) {
	siteID, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}
	runID, ok := a.pathID(w, r, "run")
	if !ok {
		return
	}
	site, err := a.Sites.Site(r.ctx(), r.access, siteID)
	if !a.answer(w, r, "reading a site", err) {
		return
	}
	run, samples, err := a.Sentinels.TestRun(r.ctx(), r.access, siteID, runID)
	if !a.answer(w, r, "reading a test run", err) {
		return
	}
	if run.Kind == wire.StanceSegmentation {
		a.segRun(w, r, site, run, samples)
		return
	}
	if run.Kind == wire.StanceWalkabout {
		v, ok := a.walkData(w, r, siteID, run, samples)
		if ok {
			a.render(w, r, http.StatusOK, "walkabout", "Walkabout with "+v.Sentinel.Name, v)
		}
		return
	}
	s, err := a.Sentinels.Sentinel(r.ctx(), r.access, siteID, run.SentinelID)
	if !a.answer(w, r, "reading a sentinel", err) {
		return
	}

	v := testRunView{Site: site, Sentinel: s, Run: run, Phases: phases}
	json.Unmarshal(run.Params, &v.Params)
	if len(run.Summary) > 0 {
		var sum struct{ Settings []loopSummary }
		json.Unmarshal(run.Summary, &sum, json.MatchCaseInsensitiveNames(true))
		v.Summary = sum.Settings
	}
	for _, sm := range samples {
		var j wire.JoinResult
		if sm.Type == "join" && json.Unmarshal(sm.Body, &j) == nil {
			v.Joins = append(v.Joins, j)
		}
	}
	a.render(w, r, http.StatusOK, "testrun", "Test run", v)
}

type joinLoopView struct {
	Site     sitebus.Site
	Sentinel sentinelbus.Sentinel
	Networks []networkChoice
	Radios   []string
}

func (a app) joinLoopForm(w http.ResponseWriter, r request) {
	v, ok := a.connectChoices(w, r)
	if !ok {
		return
	}
	a.render(w, r, http.StatusOK, "joinloop", "A join loop on "+v.Sentinel.Name,
		joinLoopView{Site: v.Site, Sentinel: v.Sentinel, Networks: v.Networks, Radios: v.Radios})
}

// joinLoop starts the form's join loop and shows its run.
func (a app) joinLoop(w http.ResponseWriter, r request) {
	siteID, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}
	sentinelID, ok := a.pathID(w, r, "sentinel")
	if !ok {
		return
	}
	number := func(name string) (int, error) {
		v := strings.TrimSpace(r.PostFormValue(name))
		if v == "" {
			return 0, nil
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			return 0, fmt.Errorf("%w: %s is a whole number", errForm, name)
		}
		return n, nil
	}
	joins, err := number("joins")
	if err != nil {
		a.answer(w, r, "starting a join loop", err)
		return
	}
	gap, err := number("gap_s")
	if err != nil {
		a.answer(w, r, "starting a join loop", err)
		return
	}

	req := sentinelbus.JoinLoopRequest{
		Network: r.PostFormValue("network"), Iface: r.PostFormValue("iface"),
		Joins: joins, Gap: gap, Reason: r.PostFormValue("reason"),
	}
	for i := range 2 {
		at := func(name string) string { return r.PostFormValue("s" + strconv.Itoa(i) + "_" + name) }
		if i > 0 && at("use") != "1" {
			continue
		}
		set := wire.JoinSetting{Name: at("name"), Band: at("band"), Security: at("security"), PMF: at("pmf"), MAC: at("mac")}
		switch at("fast_roaming") {
		case "on":
			set.FT = new(true)
		case "off":
			set.FT = new(false)
		}
		req.Settings = append(req.Settings, set)
	}

	_, run, err := a.Sentinels.StartJoinLoop(r.ctx(), a.Now(), r.person.Actor(), r.access, siteID, sentinelID, req)
	if !a.answer(w, r, "starting a join loop", err) {
		return
	}
	see(w, r, "/sites/"+siteID.String()+"/runs/"+run.ID.String())
}

// runRow is a test run in a sentinel's list.
type runRow struct {
	sentinelbus.TestRun
	Took time.Duration
}

func runRows(runs []sentinelbus.TestRun) []runRow {
	out := make([]runRow, 0, len(runs))
	for _, r := range runs {
		end := cmp.Or(r.FinishedAt, r.Stance.EndedAt)
		row := runRow{TestRun: r}
		if !end.IsZero() {
			row.Took = end.Sub(r.StartedAt).Round(time.Second)
		}
		out = append(out, row)
	}
	return slices.Clip(out)
}
