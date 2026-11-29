package sentineldb_test

import (
	"encoding/json/v2"
	"errors"
	"testing"
	"time"
	"uuid"

	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/sentinelbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/business/wire"
)

// commandIDs is what belfry would send s now, by id.
func (f fixture) commandIDs(t *testing.T, s sentinelbus.Sentinel) map[string]wire.Command {
	t.Helper()
	cur, err := f.sentinels.Sentinel(t.Context(), f.access, f.site.ID, s.ID)
	if err != nil {
		t.Fatal(err)
	}
	cmds, err := f.sentinels.Commands(t.Context(), cur)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]wire.Command{}
	for _, c := range cmds {
		out[c.ID] = c
	}
	return out
}

// report has s send a batch of events at at, reporting stance.
func (f fixture) reportStance(t *testing.T, s sentinelbus.Sentinel, at time.Time, stance *wire.CurrentStance, events ...wire.Item) {
	t.Helper()
	cur, err := f.sentinels.Sentinel(t.Context(), f.access, f.site.ID, s.ID)
	if err != nil {
		t.Fatal(err)
	}
	for i := range events {
		events[i].Seq, events[i].Kind, events[i].At = cur.LastSeq+int64(i)+1, "event", at
	}
	b := batch(cur, events...)
	b.Stance = stance
	if _, err := f.sentinels.Ingest(t.Context(), at, cur, b); err != nil {
		t.Fatal(err)
	}
}

func stanceEvent(typ, id, why string) wire.Item {
	body, _ := json.Marshal(map[string]string{"id": id, "stance": "connect", "why": why})
	return wire.Item{Type: typ, Body: body}
}

// An admin's stance is sent until the sentinel answers, stopped when asked,
// and audited throughout; one the sentinel ends by itself is audited as
// its own revert.
func TestAStanceIsSentStoppedAndEnded(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	b := f.enrol(t, "a-hall")
	actor := f.owner.Actor()

	viewer := sitebus.Access{Roles: map[uuid.UUID]sitebus.Role{f.site.ID: sitebus.RoleViewer}}
	if _, err := f.sentinels.StartStance(ctx, f.now, actor, viewer, f.site.ID, b.sentinel.ID, sentinelbus.NewStance{Kind: wire.StanceConnect, For: time.Hour}); !errors.Is(err, sitebus.ErrForbidden) {
		t.Errorf("a viewer starting a stance = %v", err)
	}
	for name, bad := range map[string]sentinelbus.NewStance{
		"passive":         {Kind: wire.StancePassive, For: time.Hour},
		"too long":        {Kind: wire.StanceConnect, For: 5 * time.Hour},
		"too short":       {Kind: wire.StanceConnect, For: time.Second},
		"params not JSON": {Kind: wire.StanceConnect, For: time.Hour, Params: []byte("{")},
	} {
		if _, err := f.sentinels.StartStance(ctx, f.now, actor, f.access, f.site.ID, b.sentinel.ID, bad); !errors.Is(err, sentinelbus.ErrInvalid) {
			t.Errorf("%s = %v; want ErrInvalid", name, err)
		}
	}

	st, err := f.sentinels.StartStance(ctx, f.now, actor, f.access, f.site.ID, b.sentinel.ID, sentinelbus.NewStance{
		Kind: wire.StanceConnect, For: 30 * time.Minute, Params: []byte(`{"via":"wifi"}`), Sealed: []byte("sealed"), Reason: "try Wi-Fi",
	})
	if err != nil {
		t.Fatal(err)
	}
	cmd, ok := f.commandIDs(t, b.sentinel)["stance-"+st.ID.String()]
	var set wire.StanceSet
	if !ok || !cmd.Kind.Equal(wire.CommandStanceSet) || json.Unmarshal(cmd.Body, &set) != nil ||
		set.ID != st.ID.String() || set.Stance != wire.StanceConnect || !set.Until.Equal(f.now.Add(30*time.Minute)) ||
		string(set.Sealed) != "sealed" || set.Audit == "" || string(set.Params) != `{"via":"wifi"}` {
		t.Fatalf("the stance command = %+v, %+v", cmd, set)
	}
	if entries, _ := f.audit.List(ctx, auditbus.Filter{Verb: auditbus.StanceSwitch}); len(entries) != 1 ||
		entries[0].ID.String() != set.Audit || entries[0].Reason != "try Wi-Fi" {
		t.Errorf("stance.switch entries = %+v", entries)
	}

	// Accepted: no longer sent, and belfry forgets the sealed password.
	if err := f.sentinels.Ack(ctx, f.now, b.sentinel, []wire.Ack{{ID: cmd.ID, Outcome: wire.OutcomeAccepted}}); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.commandIDs(t, b.sentinel)[cmd.ID]; ok {
		t.Error("the stance is still sent after it was accepted")
	}
	var sealed []byte
	f.pool.QueryRow(ctx, "SELECT sealed FROM stance WHERE id = $1", st.ID).Scan(&sealed)
	if sealed != nil {
		t.Error("the sealed password is kept after the stance was accepted")
	}

	// Its batches report it.
	f.reportStance(t, b.sentinel, f.now.Add(time.Minute), &wire.CurrentStance{ID: st.ID.String(), Stance: wire.StanceConnect, Until: set.Until})
	if cur, _ := f.sentinels.Sentinel(ctx, f.access, f.site.ID, b.sentinel.ID); cur.ReportedStance == nil || cur.ReportedStance.ID != st.ID.String() {
		t.Errorf("the reported stance = %+v", cur.ReportedStance)
	}

	// Stopped: a stance.stop until it is answered, which ends it.
	if err := f.sentinels.StopStance(ctx, f.now, actor, f.access, f.site.ID, b.sentinel.ID, ""); err != nil {
		t.Fatal(err)
	}
	stop := "stop-" + st.ID.String()
	if _, ok := f.commandIDs(t, b.sentinel)[stop]; !ok {
		t.Fatal("no stance.stop was sent")
	}
	if err := f.sentinels.Ack(ctx, f.now, b.sentinel, []wire.Ack{{ID: stop, Outcome: wire.OutcomeDone}}); err != nil {
		t.Fatal(err)
	}
	if _, live, _ := f.sentinels.LiveStance(ctx, f.access, f.site.ID, b.sentinel.ID); live {
		t.Error("the stance is live after its stop was answered")
	}
	if err := f.sentinels.StopStance(ctx, f.now, actor, f.access, f.site.ID, b.sentinel.ID, ""); !errors.Is(err, sentinelbus.ErrInvalid) {
		t.Errorf("stopping a passive sentinel = %v", err)
	}

	// One that the sentinel ends at its time: a stance.revert by it.
	st2, err := f.sentinels.StartStance(ctx, f.now, actor, f.access, f.site.ID, b.sentinel.ID, sentinelbus.NewStance{Kind: wire.StanceConnect, For: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	f.reportStance(t, b.sentinel, f.now.Add(2*time.Minute), nil, stanceEvent("stance.reverted", st2.ID.String(), "timer"))
	stances, _ := f.sentinels.LiveStances(ctx, f.access, f.site.ID)
	if len(stances) != 0 {
		t.Errorf("live stances after the revert = %+v", stances)
	}
	reverts, _ := f.audit.List(ctx, auditbus.Filter{Verb: auditbus.StanceRevert})
	if len(reverts) != 1 || reverts[0].Actor.Kind != auditbus.ActorSentinel || reverts[0].Reason != "timer" {
		t.Errorf("stance.revert entries = %+v", reverts)
	}
	if stops, _ := f.audit.List(ctx, auditbus.Filter{Verb: auditbus.StanceStop}); len(stops) != 1 {
		t.Errorf("%d stance.stop entries; want 1", len(stops))
	}
	if cur, _ := f.sentinels.Sentinel(ctx, f.access, f.site.ID, b.sentinel.ID); cur.ReportedStance != nil {
		t.Errorf("a batch reporting no stance left %+v", cur.ReportedStance)
	}
}

// A new stance replaces the live one; a refused one ends.
func TestAStanceReplacesAndCanBeRefused(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	b := f.enrol(t, "a-hall")
	actor := f.owner.Actor()

	first, err := f.sentinels.StartStance(ctx, f.now, actor, f.access, f.site.ID, b.sentinel.ID, sentinelbus.NewStance{Kind: wire.StanceConnect, For: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	second, err := f.sentinels.StartStance(ctx, f.now, actor, f.access, f.site.ID, b.sentinel.ID, sentinelbus.NewStance{Kind: wire.StanceJoinLoop, For: 10 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	cmds := f.commandIDs(t, b.sentinel)
	if _, ok := cmds["stance-"+first.ID.String()]; ok || len(cmds) != 1 {
		t.Errorf("after replacing, the commands are %v", cmds)
	}

	if err := f.sentinels.Ack(ctx, f.now, b.sentinel, []wire.Ack{{ID: "stance-" + second.ID.String(), Outcome: wire.OutcomeRefused, Reason: "no Wi-Fi here"}}); err != nil {
		t.Fatal(err)
	}
	var reasons []string
	rows, _ := f.pool.Query(ctx, "SELECT end_reason FROM stance ORDER BY created_at")
	for rows.Next() {
		var r string
		rows.Scan(&r)
		reasons = append(reasons, r)
	}
	if len(reasons) != 2 || reasons[0] != "replaced" || reasons[1] != "refused: no Wi-Fi here" {
		t.Errorf("end reasons = %q", reasons)
	}
}
