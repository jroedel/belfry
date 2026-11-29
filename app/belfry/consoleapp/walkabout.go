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
	"uuid"

	"github.com/jroedel/belfry/business/domain/sentinelbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/business/wire"
)

// Walkabouts (docs/09, "On a phone"): a form that starts one, and the run's
// page, which is the phone's remote while it runs (the live link, a button
// for each place, the tags with Undo, End) and its results by place
// afterwards. The live part is a fragment live.js fetches again every few
// seconds.

type walkStartView struct {
	Site     sitebus.Site
	Sentinel sentinelbus.Sentinel
	Radios   []string
	Places   []string
}

func (a app) walkaboutForm(w http.ResponseWriter, r request) {
	v, ok := a.connectChoices(w, r)
	if !ok {
		return
	}
	places, err := a.Sites.Places(r.ctx(), r.access, v.Site.ID)
	if !a.answer(w, r, "reading a site's places", err) {
		return
	}
	a.render(w, r, http.StatusOK, "walkstart", "A walkabout with "+v.Sentinel.Name,
		walkStartView{Site: v.Site, Sentinel: v.Sentinel, Radios: v.Radios, Places: places})
}

// walkabout starts the form's walkabout and opens its page.
func (a app) walkabout(w http.ResponseWriter, r request) {
	siteID, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}
	sentinelID, ok := a.pathID(w, r, "sentinel")
	if !ok {
		return
	}
	minutes := 0
	if v := strings.TrimSpace(r.PostFormValue("minutes")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			a.answer(w, r, "starting a walkabout", fmt.Errorf("%w: the duration is a number of minutes", errForm))
			return
		}
		minutes = n
	}
	_, run, err := a.Sentinels.StartWalkabout(r.ctx(), a.Now(), r.person.Actor(), r.access, siteID, sentinelID, sentinelbus.WalkaboutRequest{
		Iface: r.PostFormValue("iface"), For: time.Duration(minutes) * time.Minute, Reason: r.PostFormValue("reason"),
	})
	if !a.answer(w, r, "starting a walkabout", err) {
		return
	}
	see(w, r, "/sites/"+siteID.String()+"/runs/"+run.ID.String())
}

type walkView struct {
	Site     sitebus.Site
	Sentinel sentinelbus.Sentinel
	Run      sentinelbus.TestRun
	Params   wire.WalkaboutParams
	Admin    bool

	// Live is what the fragment shows; Places the buttons.
	Live   walkLive
	Places []string

	ByPlace []sentinelbus.PlaceSummary
	Chart   walkChart
	Scans   int
}

// walkLive is the live part: the last sample, the current place, and the
// tags, newest first.
type walkLive struct {
	Site    sitebus.Site
	Run     sentinelbus.TestRun
	Admin   bool
	Running bool
	Last    *wire.WalkSample
	LastAt  time.Time
	Samples int
	Place   string
	Tags    []walkTag
	Until   time.Time
}

type walkTag struct {
	sentinelbus.PlaceTag
	Undoable bool
}

// walkData reads a walkabout and everything its page shows.
func (a app) walkData(w http.ResponseWriter, r request, siteID uuid.UUID, run sentinelbus.TestRun, samples []sentinelbus.TestSample) (walkView, bool) {
	site, err := a.Sites.Site(r.ctx(), r.access, siteID)
	if !a.answer(w, r, "reading a site", err) {
		return walkView{}, false
	}
	s, err := a.Sentinels.Sentinel(r.ctx(), r.access, siteID, run.SentinelID)
	if !a.answer(w, r, "reading a sentinel", err) {
		return walkView{}, false
	}
	tags, err := a.Sentinels.PlaceTags(r.ctx(), r.access, siteID, run.ID)
	if !a.answer(w, r, "reading a walkabout's tags", err) {
		return walkView{}, false
	}
	places, err := a.Sites.Places(r.ctx(), r.access, siteID)
	if !a.answer(w, r, "reading a site's places", err) {
		return walkView{}, false
	}

	now := a.Now()
	admin := r.access.CanAdmin(siteID)
	v := walkView{Site: site, Sentinel: s, Run: run, Admin: admin, Places: places, ByPlace: sentinelbus.WalkByPlace(tags, samples)}
	json.Unmarshal(run.Params, &v.Params)
	v.Live = walkLive{Site: site, Run: run, Admin: admin, Running: run.State() == "running", Until: run.Stance.Until}
	for _, sample := range slices.Backward(samples) {
		switch sample.Type {
		case "scan":
			v.Scans++
		case "sample":
			v.Live.Samples++
			if v.Live.Last == nil {
				var smp wire.WalkSample
				if json.Unmarshal(sample.Body, &smp) == nil {
					v.Live.Last, v.Live.LastAt = &smp, sample.At
				}
			}
		}
	}
	for _, t := range slices.Backward(tags) {

		if v.Live.Place == "" && t.UndoneAt.IsZero() {
			v.Live.Place = t.Place
		}
		v.Live.Tags = append(v.Live.Tags, walkTag{PlaceTag: t, Undoable: v.Live.Running && admin && t.Undoable(now)})
	}
	v.Chart = chartOf(v.ByPlace)
	return v, true
}

// walkRun reads the run in the path, for the walkabout's handlers.
func (a app) walkRun(w http.ResponseWriter, r request) (uuid.UUID, sentinelbus.TestRun, []sentinelbus.TestSample, bool) {
	siteID, ok := a.pathID(w, r, "site")
	if !ok {
		return uuid.UUID{}, sentinelbus.TestRun{}, nil, false
	}
	runID, ok := a.pathID(w, r, "run")
	if !ok {
		return uuid.UUID{}, sentinelbus.TestRun{}, nil, false
	}
	run, samples, err := a.Sentinels.TestRun(r.ctx(), r.access, siteID, runID)
	if !a.answer(w, r, "reading a test run", err) {
		return uuid.UUID{}, sentinelbus.TestRun{}, nil, false
	}
	return siteID, run, samples, true
}

// walkLivePart is the walkabout page's live fragment.
func (a app) walkLivePart(w http.ResponseWriter, r request) {
	siteID, run, samples, ok := a.walkRun(w, r)
	if !ok {
		return
	}
	if run.Kind != wire.StanceWalkabout {
		a.answer(w, r, "reading a walkabout", sitebus.ErrNotFound)
		return
	}
	v, ok := a.walkData(w, r, siteID, run, samples)
	if !ok {
		return
	}
	a.Pages.Fragment(w, r.Request, "walkabout", "live", v.Live)
}

func (a app) tagPlace(w http.ResponseWriter, r request) {
	siteID, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}
	runID, ok := a.pathID(w, r, "run")
	if !ok {
		return
	}
	place := r.PostFormValue("place")
	// A place typed on the spot is added to the site's places first, so
	// it has a button from then on.
	if r.PostFormValue("add") == "1" {
		if _, err := a.Sites.AddPlaces(r.ctx(), r.person.Actor(), r.access, siteID, []string{place}, nil); !a.answer(w, r, "adding a place", err) {
			return
		}
	}
	_, err := a.Sentinels.Tag(r.ctx(), a.Now(), r.person.Actor(), r.access, siteID, runID, place)
	if !a.answer(w, r, "tagging a place", err) {
		return
	}
	see(w, r, "/sites/"+siteID.String()+"/runs/"+runID.String())
}

func (a app) untagPlace(w http.ResponseWriter, r request) {
	siteID, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}
	runID, ok := a.pathID(w, r, "run")
	if !ok {
		return
	}
	tagID, ok := a.pathID(w, r, "tag")
	if !ok {
		return
	}
	if !a.answer(w, r, "undoing a tag", a.Sentinels.Untag(r.ctx(), a.Now(), r.access, siteID, runID, tagID)) {
		return
	}
	see(w, r, "/sites/"+siteID.String()+"/runs/"+runID.String())
}

// addPlace and removePlace change the site's places from its page.
func (a app) addPlace(w http.ResponseWriter, r request) {
	siteID, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}
	_, err := a.Sites.AddPlaces(r.ctx(), r.person.Actor(), r.access, siteID, strings.Split(r.PostFormValue("names"), ","), nil)
	if !a.answer(w, r, "adding places", err) {
		return
	}
	see(w, r, "/sites/"+siteID.String()+"#places")
}

func (a app) removePlace(w http.ResponseWriter, r request) {
	siteID, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}
	if !a.answer(w, r, "removing a place", a.Sites.RemovePlace(r.ctx(), r.person.Actor(), r.access, siteID, r.PostFormValue("name"))) {
		return
	}
	see(w, r, "/sites/"+siteID.String()+"#places")
}

// walkChart is the signal by place, drawn on the server as SVG: for each
// place a line from its weakest to its strongest sample and a dot at its
// median, on one dBm axis from -90 to -30.
type walkChart struct {
	Width, Height int
	Rows          []chartRow
	Ticks         []chartTick
	Left, Right   int
}

type chartRow struct {
	Label            string
	Y                int
	X1, X2, XMed     int
	Min, Median, Max int
	Samples          int
	Empty            bool
}

type chartTick struct {
	X     int
	Label string
}

const (
	chartLow, chartHigh  = -90, -30
	chartRow0, chartRowH = 28, 30
)

func chartOf(places []sentinelbus.PlaceSummary) walkChart {
	c := walkChart{Width: 640, Left: 150, Right: 620}
	x := func(dbm int) int {
		dbm = min(max(dbm, chartLow), chartHigh)
		return c.Left + (dbm-chartLow)*(c.Right-c.Left)/(chartHigh-chartLow)
	}
	for dbm := chartLow; dbm <= chartHigh; dbm += 10 {
		c.Ticks = append(c.Ticks, chartTick{X: x(dbm), Label: strconv.Itoa(dbm)})
	}
	for i, p := range places {
		row := chartRow{
			Label: cmp.Or(p.Place, "before the first tag"), Y: chartRow0 + i*chartRowH,
			Min: p.MinDBm, Median: p.MedianDBm, Max: p.MaxDBm, Samples: p.Samples, Empty: p.Associated == 0,
		}
		if !row.Empty {
			row.X1, row.X2, row.XMed = x(p.MinDBm), x(p.MaxDBm), x(p.MedianDBm)
		}
		c.Rows = append(c.Rows, row)
	}
	c.Height = chartRow0 + len(places)*chartRowH + 10
	return c
}
