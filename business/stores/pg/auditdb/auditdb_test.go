package auditdb_test

import (
	"errors"
	"testing"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/stores/pg/auditdb"
	"github.com/jroedel/belfry/business/stores/pg/dbtest"
	"github.com/jroedel/belfry/foundation/pgdb"
)

func person(id string) auditbus.Actor {
	return auditbus.Actor{Kind: auditbus.ActorPerson, ID: id, Label: id + "@example.org"}
}

// The rule the audit log exists for: an entry commits with its change, or
// neither does.
func TestAnEntryCommitsWithItsTransaction(t *testing.T) {
	pool := dbtest.Pool(t)
	ctx := t.Context()
	audit := auditbus.New(auditdb.New(pool))
	site := uuid.NewV7()

	errChange := errors.New("the change failed")
	err := pgdb.InTx(ctx, pool, func(tx pgx.Tx) error {
		if err := audit.NewWithTx(tx).Record(ctx, auditbus.Entry{Actor: person("a"), Verb: auditbus.SiteCreate, SiteID: site}); err != nil {
			return err
		}
		return errChange
	})
	if !errors.Is(err, errChange) {
		t.Fatal(err)
	}

	if got, _ := audit.List(ctx, auditbus.Filter{}); len(got) != 0 {
		t.Fatalf("a rolled-back change left %d entries", len(got))
	}

	err = pgdb.InTx(ctx, pool, func(tx pgx.Tx) error {
		return audit.NewWithTx(tx).Record(ctx, auditbus.Entry{
			Actor: person("a"), Verb: auditbus.SiteCreate, SiteID: site,
			ObjectType: "site", ObjectID: site.String(),
			After:  auditbus.JSON(map[string]string{"name": "site A"}),
			Reason: "first site",
		})
	})
	if err != nil {
		t.Fatal(err)
	}

	got, err := audit.List(ctx, auditbus.Filter{SiteID: site})
	if err != nil || len(got) != 1 {
		t.Fatalf("List = %v, %v; want one entry", got, err)
	}

	e := got[0]
	if e.Verb != auditbus.SiteCreate || e.Actor.Kind != auditbus.ActorPerson || e.Actor.Label != "a@example.org" ||
		e.SiteID != site || e.Reason != "first site" || len(e.Before) != 0 || string(e.After) != `{"name": "site A"}` {
		t.Errorf("entry = %+v", e)
	}
}

func TestListFiltersAndOrders(t *testing.T) {
	pool := dbtest.Pool(t)
	ctx := t.Context()
	audit := auditbus.New(auditdb.New(pool))
	siteA, siteB := uuid.NewV7(), uuid.NewV7()

	record := func(e auditbus.Entry) {
		t.Helper()
		if err := audit.Record(ctx, e); err != nil {
			t.Fatal(err)
		}
	}

	record(auditbus.Entry{Actor: person("a"), Verb: auditbus.SiteCreate, SiteID: siteA})
	record(auditbus.Entry{Actor: person("b"), Verb: auditbus.MembershipGrant, SiteID: siteA, ObjectID: "c"})
	record(auditbus.Entry{Actor: auditbus.Actor{Kind: auditbus.ActorClaude, ID: "key1", OnBehalfOf: "a"}, Verb: auditbus.StanceSwitch, SiteID: siteB})
	record(auditbus.Entry{Actor: auditbus.Actor{Kind: auditbus.ActorBelfry}, Verb: auditbus.SessionRevoke})

	for name, tc := range map[string]struct {
		f    auditbus.Filter
		want []auditbus.Verb
	}{
		"everything, newest first":      {auditbus.Filter{}, []auditbus.Verb{auditbus.SessionRevoke, auditbus.StanceSwitch, auditbus.MembershipGrant, auditbus.SiteCreate}},
		"one site":                      {auditbus.Filter{SiteID: siteA}, []auditbus.Verb{auditbus.MembershipGrant, auditbus.SiteCreate}},
		"a person's sites":              {auditbus.Filter{Sites: []uuid.UUID{siteB}}, []auditbus.Verb{auditbus.StanceSwitch}},
		"a person, and Claude for them": {auditbus.Filter{Person: "a"}, []auditbus.Verb{auditbus.StanceSwitch, auditbus.SiteCreate}},
		"a verb":                        {auditbus.Filter{Verb: auditbus.MembershipGrant}, []auditbus.Verb{auditbus.MembershipGrant}},
		"an object":                     {auditbus.Filter{ObjectID: "c"}, []auditbus.Verb{auditbus.MembershipGrant}},
		"a limit":                       {auditbus.Filter{Limit: 1}, []auditbus.Verb{auditbus.SessionRevoke}},
	} {
		got, err := audit.List(ctx, tc.f)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var verbs []auditbus.Verb
		for _, e := range got {
			verbs = append(verbs, e.Verb)
		}
		if len(verbs) != len(tc.want) {
			t.Errorf("%s: got %v, want %v", name, verbs, tc.want)
			continue
		}
		for i := range verbs {
			if verbs[i] != tc.want[i] {
				t.Errorf("%s: got %v, want %v", name, verbs, tc.want)
				break
			}
		}
	}
}

func TestRecordRefusesAnIncompleteEntry(t *testing.T) {
	audit := auditbus.New(auditdb.New(dbtest.Pool(t)))

	for name, e := range map[string]auditbus.Entry{
		"no verb":                      {Actor: person("a")},
		"no actor":                     {Verb: auditbus.SiteCreate},
		"a person with no id":          {Actor: auditbus.Actor{Kind: auditbus.ActorPerson}, Verb: auditbus.SiteCreate},
		"Claude on nobody's behalf":    {Actor: auditbus.Actor{Kind: auditbus.ActorClaude, ID: "key1"}, Verb: auditbus.StanceSwitch},
		"a person on someone's behalf": {Actor: auditbus.Actor{Kind: auditbus.ActorPerson, ID: "a", OnBehalfOf: "b"}, Verb: auditbus.SiteCreate},
	} {
		if err := audit.Record(t.Context(), e); !errors.Is(err, auditbus.ErrInvalid) {
			t.Errorf("%s: Record = %v; want ErrInvalid", name, err)
		}
	}
}

func TestSecurityLog(t *testing.T) {
	audit := auditbus.New(auditdb.New(dbtest.Pool(t)))
	ctx := t.Context()

	for _, e := range []auditbus.SecurityEvent{
		{Kind: auditbus.SignInRequested, Address: "A@example.org", Source: "192.0.2.10"},
		{Kind: auditbus.SignInFailed, Address: "a@example.org", Source: "192.0.2.10", Detail: "wrong code"},
		{Kind: auditbus.SignInOK, PersonID: "p1", Address: "a@example.org", Source: "192.0.2.10"},
		{Kind: auditbus.SignInRequested, Address: "b@example.org", Source: "198.51.100.7"},
	} {
		if err := audit.RecordSecurity(ctx, e); err != nil {
			t.Fatal(err)
		}
	}

	got, err := audit.ListSecurity(ctx, auditbus.SecurityFilter{Address: "a@EXAMPLE.org"})
	if err != nil || len(got) != 3 || got[0].Kind != auditbus.SignInOK || got[2].Kind != auditbus.SignInRequested {
		t.Fatalf("ListSecurity = %+v, %v; want a@'s three events, newest first", got, err)
	}

	if err := audit.RecordSecurity(ctx, auditbus.SecurityEvent{Address: "x"}); !errors.Is(err, auditbus.ErrInvalid) {
		t.Errorf("RecordSecurity with no kind = %v", err)
	}
}

// Every verb parses back from its name, so one added without registering
// fails here.
func TestVerbsRoundTrip(t *testing.T) {
	for _, v := range auditbus.Verbs() {
		if got, err := auditbus.ParseVerb(v.String()); err != nil || got != v {
			t.Errorf("ParseVerb(%q) = %v, %v", v, got, err)
		}
	}
	if _, err := auditbus.ParseVerb("site.explode"); err == nil {
		t.Error("ParseVerb accepted an unknown verb")
	}
}
