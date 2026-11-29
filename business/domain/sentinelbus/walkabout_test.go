package sentinelbus

import (
	"encoding/json/v2"
	"testing"
	"time"
	"uuid"

	"github.com/jroedel/belfry/business/wire"
)

// Samples are summed up by the place their tag names, and one stamped with
// an undone tag counts for the tag before it, even past a run of undone
// ones.
func TestWalkByPlace(t *testing.T) {
	t0 := time.Date(2026, 11, 29, 9, 0, 0, 0, time.UTC)
	tag := func(place string, at int, undone bool) PlaceTag {
		tg := PlaceTag{ID: uuid.NewV7(), Place: place, At: t0.Add(time.Duration(at) * time.Second)}
		if undone {
			tg.UndoneAt = tg.At.Add(10 * time.Second)
		}
		return tg
	}
	kitchen, attic, loft, cellar := tag("kitchen", 10, false), tag("attic", 20, true), tag("loft", 25, true), tag("cellar", 30, false)
	tags := []PlaceTag{kitchen, attic, loft, cellar}

	var samples []TestSample
	at := 0
	add := func(tg PlaceTag, s wire.WalkSample) {
		if tg.ID != (uuid.UUID{}) {
			s.Tag = tg.ID.String()
		}
		b, _ := json.Marshal(s)
		samples = append(samples, TestSample{At: t0.Add(time.Duration(at) * time.Second), Type: "sample", Body: b})
		at++
	}
	link := func(dbm int, bssid, band string) wire.WalkSample {
		return wire.WalkSample{Associated: true, SignalDBm: dbm, BSSID: bssid, Band: band, TxMbps: float64(200 + dbm), Retries: 1}
	}
	add(PlaceTag{}, link(-45, "02:00:00:00:00:01", "5"))
	add(kitchen, link(-50, "02:00:00:00:00:01", "5"))
	add(kitchen, link(-60, "02:00:00:00:00:01", "5"))
	add(attic, link(-70, "02:00:00:00:00:02", "2.4"))
	add(loft, wire.WalkSample{})
	add(cellar, link(-80, "02:00:00:00:00:03", "2.4"))
	samples = append(samples, TestSample{Type: "scan", Body: []byte(`{"aps":[]}`)})

	got := WalkByPlace(tags, samples)
	if len(got) != 3 || got[0].Place != "" || got[1].Place != "kitchen" || got[2].Place != "cellar" {
		t.Fatalf("places = %+v", got)
	}
	k := got[1]
	if k.Samples != 4 || k.Associated != 3 || k.MinDBm != -70 || k.MedianDBm != -60 || k.MaxDBm != -50 || k.Retries != 3 {
		t.Errorf("the kitchen, with the undone attic and loft = %+v", k)
	}
	if len(k.BSSIDs) != 2 || len(k.Bands) != 2 || k.Bands[0] != "2.4" || k.MedianTxMbps != 140 {
		t.Errorf("the kitchen's access points and bands = %+v", k)
	}
	if c := got[2]; c.Samples != 1 || c.MedianDBm != -80 || !c.First.Equal(t0.Add(5*time.Second)) {
		t.Errorf("the cellar = %+v", c)
	}

	if cur, ok := current(tags); !ok || cur.ID != cellar.ID {
		t.Errorf("current = %+v", cur)
	}
	if _, ok := current([]PlaceTag{attic}); ok {
		t.Error("a run whose only tag was undone has a current tag")
	}
	if !kitchen.Undoable(kitchen.At.Add(59*time.Second)) || kitchen.Undoable(kitchen.At.Add(time.Minute)) || attic.Undoable(attic.At) {
		t.Error("a tag is undoable for its first minute, once")
	}
}
