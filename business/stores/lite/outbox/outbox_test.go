package outbox_test

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/jroedel/belfry/business/stores/lite/outbox"
	"github.com/jroedel/belfry/business/wire"
)

func open(t *testing.T, path string) *outbox.Outbox {
	t.Helper()

	o, err := outbox.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { o.Close() })
	return o
}

var at = time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)

func TestAddPendingAck(t *testing.T) {
	ctx := t.Context()
	o := open(t, filepath.Join(t.TempDir(), "outbox.db"))

	for i := range 3 {
		if seq, err := o.Add(ctx, wire.Item{Kind: "log", At: at, Line: "line", Seq: 99}); err != nil || seq != int64(i+1) {
			t.Fatalf("Add = %d, %v; want %d", seq, err, i+1)
		}
	}

	items, err := o.Pending(ctx, 2, 1<<20)
	if err != nil || len(items) != 2 || items[0].Seq != 1 || items[1].Seq != 2 || items[0].Line != "line" || !items[0].At.Equal(at) {
		t.Fatalf("Pending = %+v, %v", items, err)
	}

	if err := o.Ack(ctx, 2); err != nil {
		t.Fatal(err)
	}
	if items, _ := o.Pending(ctx, 10, 1<<20); len(items) != 1 || items[0].Seq != 3 {
		t.Errorf("after acknowledging 2: %+v", items)
	}

	// Numbers are never reused, even when the newest is gone.
	o.Ack(ctx, 3)
	if seq, _ := o.Add(ctx, wire.Item{Kind: "log", At: at, Line: "x"}); seq != 4 {
		t.Errorf("the next number after emptying = %d; want 4", seq)
	}
}

// A sentinel whose database was lost goes on after the number belfry
// remembers, or belfry would take every new item for a repeat.
func TestNumberingFollowsBelfry(t *testing.T) {
	ctx := t.Context()
	o := open(t, filepath.Join(t.TempDir(), "outbox.db"))

	if err := o.Ack(ctx, 500); err != nil {
		t.Fatal(err)
	}
	if seq, _ := o.Add(ctx, wire.Item{Kind: "log", At: at, Line: "x"}); seq != 501 {
		t.Errorf("after belfry says 500 = %d; want 501", seq)
	}
}

func TestItSurvivesARestart(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "outbox.db")

	o, err := outbox.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	o.Add(ctx, wire.Item{Kind: "log", At: at, Line: "before"})
	o.Close()

	o = open(t, path)
	if items, _ := o.Pending(ctx, 10, 1<<20); len(items) != 1 || items[0].Line != "before" {
		t.Errorf("after a restart: %+v", items)
	}
}

func TestPruneDropsOldThenObservationsFirst(t *testing.T) {
	ctx := t.Context()
	o := open(t, filepath.Join(t.TempDir(), "outbox.db"))

	o.Add(ctx, wire.Item{Kind: "log", At: at.Add(-8 * 24 * time.Hour), Line: "too old"})
	o.Add(ctx, wire.Item{Kind: "event", At: at, Type: "join.ok"})
	o.Add(ctx, wire.Item{Kind: "observation", At: at, Metric: "wifi.rssi_dbm", N: 1})
	o.Add(ctx, wire.Item{Kind: "observation", At: at, Metric: "wifi.rssi_dbm", N: 1})

	// Age first: the week-old line goes, and the rest fit.
	if dropped, err := o.Prune(ctx, at, 7*24*time.Hour, 1<<30); err != nil || dropped != 1 {
		t.Fatalf("pruning by age dropped %d, %v; want the old line", dropped, err)
	}

	// Then size: one byte over, and the oldest observation goes, not the
	// older event.
	_, total, _ := o.Len(ctx)
	if dropped, err := o.Prune(ctx, at, 7*24*time.Hour, total-1); err != nil || dropped != 1 {
		t.Fatalf("pruning by size dropped %d, %v; want one observation", dropped, err)
	}

	items, _ := o.Pending(ctx, 10, 1<<20)
	if len(items) != 2 || items[0].Kind != "event" || items[1].Seq != 4 {
		t.Errorf("after pruning: %+v; want the event and the newer observation", items)
	}
}

func TestPendingStopsAtMaxBytes(t *testing.T) {
	ctx := t.Context()
	o := open(t, filepath.Join(t.TempDir(), "outbox.db"))

	for range 5 {
		o.Add(ctx, wire.Item{Kind: "log", At: at, Line: "0123456789"})
	}
	if items, _ := o.Pending(ctx, 10, 100); len(items) == 0 || len(items) == 5 {
		t.Errorf("Pending with a 100-byte cap returned %d items", len(items))
	}
}
