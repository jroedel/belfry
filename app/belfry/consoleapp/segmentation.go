package consoleapp

import (
	"encoding/json/v2"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jroedel/belfry/business/domain/declaredbus"
	"github.com/jroedel/belfry/business/domain/sentinelbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/business/wire"
)

// Segmentation (docs/09, "Test run"): a form that starts a run on one of
// a sentinel's trunks, with the VLANs it will try, and the run's page,
// each VLAN with what it got and each try with what came of it.

type segStartView struct {
	Site     sitebus.Site
	Sentinel sentinelbus.Sentinel
	VLANs    []declaredbus.VLAN
	Trunks   []string
}

func (a app) segmentationForm(w http.ResponseWriter, r request) {
	v, ok := a.connectChoices(w, r)
	if !ok {
		return
	}
	cur, err := a.Declared.Current(r.ctx(), r.access, v.Site.ID)
	if !a.answer(w, r, "reading the declared state", err) {
		return
	}
	sv := segStartView{Site: v.Site, Sentinel: v.Sentinel}
	for _, vl := range cur.Doc.VLANs {
		if vl.Sentinel != v.Sentinel.ID {
			continue
		}
		sv.VLANs = append(sv.VLANs, vl)
		if len(sv.Trunks) == 0 || sv.Trunks[len(sv.Trunks)-1] != vl.Iface {
			sv.Trunks = append(sv.Trunks, vl.Iface)
		}
	}
	a.render(w, r, http.StatusOK, "segstart", "Test segmentation on "+v.Sentinel.Name, sv)
}

// segmentation starts the form's run and opens its page.
func (a app) segmentation(w http.ResponseWriter, r request) {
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
			a.answer(w, r, "starting a segmentation run", fmt.Errorf("%w: the duration is a number of minutes", errForm))
			return
		}
		minutes = n
	}
	_, run, err := a.Sentinels.StartSegmentation(r.ctx(), a.Now(), r.person.Actor(), r.access, siteID, sentinelID, sentinelbus.SegmentationRequest{
		Iface: r.PostFormValue("iface"), For: time.Duration(minutes) * time.Minute, Reason: r.PostFormValue("reason"),
	})
	if !a.answer(w, r, "starting a segmentation run", err) {
		return
	}
	see(w, r, "/sites/"+siteID.String()+"/runs/"+run.ID.String())
}

type segRunView struct {
	Site     sitebus.Site
	Sentinel sentinelbus.Sentinel
	Run      sentinelbus.TestRun
	Params   wire.SegmentationParams
	Results  []wire.SegVLANResult
	Summary  map[string]any
}

// segRun is a segmentation run's page.
func (a app) segRun(w http.ResponseWriter, r request, site sitebus.Site, run sentinelbus.TestRun, samples []sentinelbus.TestSample) {
	s, err := a.Sentinels.Sentinel(r.ctx(), r.access, site.ID, run.SentinelID)
	if !a.answer(w, r, "reading a sentinel", err) {
		return
	}
	v := segRunView{Site: site, Sentinel: s, Run: run}
	json.Unmarshal(run.Params, &v.Params)
	json.Unmarshal(run.Summary, &v.Summary)
	for _, smp := range samples {
		var res wire.SegVLANResult
		if smp.Type == "vlan" && json.Unmarshal(smp.Body, &res) == nil {
			v.Results = append(v.Results, res)
		}
	}
	a.render(w, r, http.StatusOK, "segrun", "Segmentation on "+s.Name, v)
}
