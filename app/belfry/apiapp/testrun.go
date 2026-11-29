package apiapp

import (
	"context"
	"uuid"

	"github.com/jroedel/belfry/business/domain/sentinelbus"
	"github.com/jroedel/belfry/business/wire"
)

// Join loops and test runs (docs/08): join_loop starts one and answers at
// once, with its run; the joins arrive as they happen, and get_test_run
// reads them.

type joinSettingInput struct {
	Name     string `json:"name,omitempty" jsonschema:"a label for this setting's results, such as ft on; setting 1 and 2 unless given"`
	Band     string `json:"band,omitempty" jsonschema:"2.4, 5 or 6 to join on that band only"`
	Security string `json:"security,omitempty" jsonschema:"open, owe, wpa2-psk, wpa3-sae or wpa3-transition; empty joins as the network offers"`
	FT       *bool  `json:"fast_roaming,omitempty" jsonschema:"true to join only with fast roaming, false only without; empty as the network offers"`
	PMF      string `json:"pmf,omitempty" jsonschema:"required, capable or off"`
	MAC      string `json:"mac,omitempty" jsonschema:"own or random"`
}

type joinLoopInput struct {
	Site     string             `json:"site" jsonschema:"the site's id"`
	Sentinel string             `json:"sentinel" jsonschema:"the sentinel's id"`
	Network  string             `json:"network" jsonschema:"a network name from the site's declared state"`
	Iface    string             `json:"iface,omitempty" jsonschema:"the Wi-Fi interface to use; empty picks one to spare"`
	BSSIDs   []string           `json:"bssids,omitempty" jsonschema:"join only these access points"`
	Settings []joinSettingInput `json:"settings,omitempty" jsonschema:"one or two ways to join, compared side by side, such as fast roaming on, then off; one, as the network offers, unless given"`
	Joins    int                `json:"joins,omitempty" jsonschema:"joins with each setting: 1 to 20, 10 unless given"`
	Gap      int                `json:"gap_s,omitempty" jsonschema:"seconds between joins: 5 to 300, 10 unless given"`
	Reason   string             `json:"reason" jsonschema:"why, in a sentence; the site's admins read it in the audit"`
}

type testRunsInput struct {
	Site     string `json:"site" jsonschema:"the site's id"`
	Sentinel string `json:"sentinel,omitempty" jsonschema:"one sentinel's id; every sentinel at the site unless given"`
	Limit    int    `json:"limit,omitempty" jsonschema:"at most this many, newest first: 50 unless given, at most 200"`
}

type testRunInput struct {
	Site string `json:"site" jsonschema:"the site's id"`
	Run  string `json:"run" jsonschema:"the test run's id, from join_loop or test_runs"`
	// A walkabout's samples are many, and by_place sums them up.
	Samples bool `json:"samples,omitempty" jsonschema:"for a walkabout, also every sample (one a second) and scan; by_place and tags sum them up without"`
}

// TestRunView is a test run: what it tests, where it is up to, and its
// summary once the sentinel has sent it.
type TestRunView struct {
	ID         string          `json:"id"`
	Sentinel   string          `json:"sentinel"`
	Kind       string          `json:"kind"`
	State      string          `json:"state" jsonschema:"running; finished, with its summary; or ended, when its stance ended before the sentinel could sum it up"`
	StartedAt  string          `json:"started_at"`
	FinishedAt string          `json:"finished_at,omitempty"`
	Stance     StanceView      `json:"stance"`
	URL        string          `json:"url"`
	Observed   TestRunObserved `json:"observed"`
}

// TestRunObserved is what the run tests, which names a network, and what
// the sentinel measured.
type TestRunObserved struct {
	Params  any `json:"params"`
	Summary any `json:"summary,omitempty" jsonschema:"per setting: joins, how many got through, the phases the others failed in, and the median of each phase over those that got through"`
}

func (a app) testRun(r sentinelbus.TestRun) TestRunView {
	return TestRunView{
		ID: r.ID.String(), Sentinel: r.SentinelID.String(), Kind: r.Kind.String(), State: r.State(),
		StartedAt: stamp(r.StartedAt), FinishedAt: stamp(r.FinishedAt), Stance: stanceView(r.Stance),
		URL:      a.base.JoinPath("sites", r.SiteID.String(), "runs", r.ID.String()).String(),
		Observed: TestRunObserved{Params: decoded(r.Params), Summary: decoded(r.Summary)},
	}
}

// Sample is one of a run's samples: one join of a join loop, or a
// walkabout's sample or scan.
type Sample struct {
	At       string         `json:"at"`
	Iface    string         `json:"iface,omitempty"`
	Type     string         `json:"type"`
	Observed SampleObserved `json:"observed"`
}

type SampleObserved struct {
	Body any `json:"body" jsonschema:"for a join: its setting, number, access point, band, each phase's milliseconds, the total, and the phase it failed in, with why; for a walkabout's sample: its tag, whether attached, network, access point, band, channel, signal, rates and retries; for its scan: its tag and the access points heard"`
}

type joinLoopOutput struct {
	Run  TestRunView `json:"run"`
	Next string      `json:"next"`
}

var joinLoop = tool[joinLoopInput, joinLoopOutput]{
	name: "join_loop",
	description: "Has a sentinel join one of its site's declared networks over and over, with one or two settings (such as fast roaming on, then off), and records every join's phases and timings, as a test run. " +
		"Up to 20 joins a setting, at least 5 seconds apart, at most 30 minutes; at most 3 join loops a sentinel an hour, each counting as a switch. " +
		"Answers at once with the run; read its joins with get_test_run as they arrive. Only the site's admins' keys may, while the site allows it. Requires a reason.",
	call: func(ctx context.Context, a app, c caller, in joinLoopInput) (joinLoopOutput, error) {
		siteID, sentinelID, err := ids(in.Site, in.Sentinel)
		if err != nil {
			return joinLoopOutput{}, err
		}
		req := sentinelbus.JoinLoopRequest{Network: in.Network, Iface: in.Iface, BSSIDs: in.BSSIDs, Joins: in.Joins, Gap: in.Gap, Reason: in.Reason}
		for _, s := range in.Settings {
			req.Settings = append(req.Settings, wire.JoinSetting{Name: s.Name, Band: s.Band, Security: s.Security, FT: s.FT, PMF: s.PMF, MAC: s.MAC})
		}
		_, run, err := a.Sentinels.StartJoinLoop(ctx, a.Now(), c.actor, c.access, siteID, sentinelID, req)
		if err != nil {
			return joinLoopOutput{}, err
		}
		return joinLoopOutput{
			Run:  a.testRun(run),
			Next: "The joins arrive as they happen: get_test_run with this run's id. The sentinel goes back to passive when they are done.",
		}, nil
	},
}

type testRunsOutput struct {
	Runs []TestRunView `json:"runs"`
}

var testRuns = tool[testRunsInput, testRunsOutput]{
	name:        "test_runs",
	description: "A site's test runs (join loops so far), newest first, or one sentinel's: what each tested, where it is up to, and its summary once finished.",
	call: func(ctx context.Context, a app, c caller, in testRunsInput) (testRunsOutput, error) {
		siteID, err := parseID("site", in.Site)
		if err != nil {
			return testRunsOutput{}, err
		}
		var sentinelID uuid.UUID
		if in.Sentinel != "" {
			if sentinelID, err = parseID("sentinel", in.Sentinel); err != nil {
				return testRunsOutput{}, err
			}
		}
		runs, err := a.Sentinels.TestRuns(ctx, c.access, siteID, sentinelID, in.Limit)
		if err != nil {
			return testRunsOutput{}, err
		}
		out := testRunsOutput{Runs: make([]TestRunView, 0, len(runs))}
		for _, r := range runs {
			out.Runs = append(out.Runs, a.testRun(r))
		}
		return out, nil
	},
}

type testRunOutput struct {
	Run     TestRunView `json:"run"`
	Samples []Sample    `json:"samples" jsonschema:"oldest first; a walkabout's only when asked for"`

	// A walkabout's places and tags.
	ByPlace []PlaceView `json:"by_place,omitempty" jsonschema:"a walkabout's samples by the place a person tagged, in the order visited"`
	Tags    []TagView   `json:"tags,omitempty" jsonschema:"a walkabout's place tags, oldest first; an undone one counts for the place before it"`
}

// PlaceView is a walkabout's samples in one place. The place's name is the
// one an admin tapped; what the sentinel measured there is observed.
type PlaceView struct {
	Place    string        `json:"place" jsonschema:"empty for the samples before the first tag"`
	From     string        `json:"from"`
	To       string        `json:"to"`
	Observed PlaceObserved `json:"observed"`
}

type PlaceObserved struct {
	Samples      int      `json:"samples"`
	Associated   int      `json:"associated" jsonschema:"samples attached to a network; the rest found nothing"`
	MinDBm       int      `json:"min_dbm,omitzero"`
	MedianDBm    int      `json:"median_dbm,omitzero"`
	MaxDBm       int      `json:"max_dbm,omitzero"`
	MedianTxMbps float64  `json:"median_tx_mbps,omitzero"`
	Retries      int      `json:"retries"`
	BSSIDs       []string `json:"bssids,omitempty"`
	Bands        []string `json:"bands,omitempty"`
}

type TagView struct {
	Place  string `json:"place"`
	At     string `json:"at"`
	By     string `json:"by"`
	Undone string `json:"undone_at,omitempty"`
}

var getTestRun = tool[testRunInput, testRunOutput]{
	name:        "get_test_run",
	description: "One test run and its samples, oldest first: for a join loop, every join with its setting, access point, band, each phase's milliseconds, and where it failed; for a walkabout, its signal, access points and bands by the place a person tagged, and the samples themselves only when asked for.",
	call: func(ctx context.Context, a app, c caller, in testRunInput) (testRunOutput, error) {
		siteID, err := parseID("site", in.Site)
		if err != nil {
			return testRunOutput{}, err
		}
		runID, err := parseID("run", in.Run)
		if err != nil {
			return testRunOutput{}, err
		}
		r, samples, err := a.Sentinels.TestRun(ctx, c.access, siteID, runID)
		if err != nil {
			return testRunOutput{}, err
		}
		out := testRunOutput{Run: a.testRun(r), Samples: make([]Sample, 0, len(samples))}
		if r.Kind == wire.StanceWalkabout {
			tags, err := a.Sentinels.PlaceTags(ctx, c.access, siteID, r.ID)
			if err != nil {
				return testRunOutput{}, err
			}
			for _, p := range sentinelbus.WalkByPlace(tags, samples) {
				out.ByPlace = append(out.ByPlace, PlaceView{Place: p.Place, From: stamp(p.First), To: stamp(p.Last), Observed: PlaceObserved{
					Samples: p.Samples, Associated: p.Associated, MinDBm: p.MinDBm, MedianDBm: p.MedianDBm, MaxDBm: p.MaxDBm,
					MedianTxMbps: p.MedianTxMbps, Retries: p.Retries, BSSIDs: p.BSSIDs, Bands: p.Bands,
				}})
			}
			for _, t := range tags {
				out.Tags = append(out.Tags, TagView{Place: t.Place, At: stamp(t.At), By: t.By.Label, Undone: stamp(t.UndoneAt)})
			}
			if !in.Samples {
				return out, nil
			}
		}
		for _, s := range samples {
			out.Samples = append(out.Samples, Sample{At: stamp(s.At), Iface: s.Iface, Type: s.Type, Observed: SampleObserved{Body: decoded(s.Body)}})
		}
		return out, nil
	},
}
