package control_test

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"

	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/ledger"
)

func pointRec(t *testing.T, seq int, action, outcome string, p control.EnrollPoint) ledger.Record {
	t.Helper()
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return ledger.Record{Raw: []byte(fmt.Sprintf(
		`{"v":"control/1","seq":%d,"time":"2026-12-24T10:00:00Z","action":%q,"outcome":%q,`+
			`"invoker":{"subject":"dana@example.com","issuer":"local","method":"asserted"},`+
			`"witness":{"os_user":"dana","hostname":"host"},"point":%s,"prev":""}`, seq, action, outcome, b))}
}

func pt(name, sub string) control.EnrollPoint {
	return control.EnrollPoint{Name: name, Issuer: "https://idp.example.com", Subject: sub, Class: "org-operated"}
}

func TestEnrolledPointsFold(t *testing.T) {
	a, b := pt("a", "client-a"), pt("b", "client-b")
	a2 := pt("a", "client-a2")
	rows := []struct {
		name string
		recs func(t *testing.T) []ledger.Record
		want []control.EnrollPoint
	}{
		{"enroll", func(t *testing.T) []ledger.Record {
			return []ledger.Record{pointRec(t, 1, "point-enroll", "success", a)}
		}, []control.EnrollPoint{a}},
		{"enroll then revoke", func(t *testing.T) []ledger.Record {
			return []ledger.Record{pointRec(t, 1, "point-enroll", "success", a), pointRec(t, 2, "point-revoke", "success", control.EnrollPoint{Name: "a"})}
		}, nil},
		{"revoke never enrolled", func(t *testing.T) []ledger.Record {
			return []ledger.Record{pointRec(t, 1, "point-revoke", "success", control.EnrollPoint{Name: "a"})}
		}, nil},
		{"re-enroll after revoke has latest fields", func(t *testing.T) []ledger.Record {
			return []ledger.Record{
				pointRec(t, 1, "point-enroll", "success", a),
				pointRec(t, 2, "point-revoke", "success", control.EnrollPoint{Name: "a"}),
				pointRec(t, 3, "point-enroll", "success", a2),
			}
		}, []control.EnrollPoint{a2}},
		{"two points in enroll order", func(t *testing.T) []ledger.Record {
			return []ledger.Record{pointRec(t, 1, "point-enroll", "success", b), pointRec(t, 2, "point-enroll", "success", a)}
		}, []control.EnrollPoint{b, a}},
		{"replace keeps position", func(t *testing.T) []ledger.Record {
			return []ledger.Record{pointRec(t, 1, "point-enroll", "success", a), pointRec(t, 2, "point-enroll", "success", b), pointRec(t, 3, "point-enroll", "success", a2)}
		}, []control.EnrollPoint{a2, b}},
		{"refused enroll ignored", func(t *testing.T) []ledger.Record {
			return []ledger.Record{pointRec(t, 1, "point-enroll", "refused", a)}
		}, nil},
		{"refused revoke ignored", func(t *testing.T) []ledger.Record {
			return []ledger.Record{pointRec(t, 1, "point-enroll", "success", a), pointRec(t, 2, "point-revoke", "error", control.EnrollPoint{Name: "a"})}
		}, []control.EnrollPoint{a}},
		{"undecodable skipped", func(t *testing.T) []ledger.Record {
			return []ledger.Record{{Raw: []byte("not json")}, pointRec(t, 2, "point-enroll", "success", a)}
		}, []control.EnrollPoint{a}},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			got := control.EnrolledPoints(r.recs(t))
			if !reflect.DeepEqual(got, r.want) && (len(got) != 0 || len(r.want) != 0) {
				t.Fatalf("got %+v, want %+v", got, r.want)
			}
		})
	}
}

func TestLookupPointByClient(t *testing.T) {
	a, b := pt("a", "client-a"), pt("b", "client-b")
	recs := []ledger.Record{
		pointRec(t, 1, "point-enroll", "success", a),
		pointRec(t, 2, "point-enroll", "success", b),
		pointRec(t, 3, "point-revoke", "success", control.EnrollPoint{Name: "b"}),
	}
	if got, ok := control.LookupPointByClient(recs, a.Issuer, a.Subject); !ok || got != a {
		t.Fatalf("a: got %+v %v", got, ok)
	}
	if _, ok := control.LookupPointByClient(recs, b.Issuer, b.Subject); ok {
		t.Fatal("revoked point found")
	}
	if _, ok := control.LookupPointByClient(recs, a.Issuer, "nobody"); ok {
		t.Fatal("unknown subject found")
	}
	if _, ok := control.LookupPointByClient(recs, "https://other.example.com", a.Subject); ok {
		t.Fatal("unknown issuer found")
	}
}

func TestIsEnrolledPointClient(t *testing.T) {
	a := pt("a", "client-a")
	enrolled := []ledger.Record{pointRec(t, 1, "point-enroll", "success", a)}
	revoked := append(append([]ledger.Record{}, enrolled...), pointRec(t, 2, "point-revoke", "success", control.EnrollPoint{Name: "a"}))
	for _, c := range []struct {
		name     string
		recs     []ledger.Record
		iss, sub string
		want     bool
	}{
		{"enrolled client", enrolled, a.Issuer, a.Subject, true},
		{"same subject other issuer", enrolled, "https://other.example.com", a.Subject, false},
		{"same issuer other subject", enrolled, a.Issuer, "someone", false},
		{"revoked client is no longer one", revoked, a.Issuer, a.Subject, false},
		{"empty ledger", nil, a.Issuer, a.Subject, false},
	} {
		if got := control.IsEnrolledPointClient(c.recs, c.iss, c.sub); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

func TestLookupPointByClientAnyStatus(t *testing.T) {
	p := pt("P", "c1")
	revoke := func(seq int) ledger.Record {
		return pointRec(t, seq, "point-revoke", "success", control.EnrollPoint{Name: "P"})
	}
	enroll := pointRec(t, 1, "point-enroll", "success", p)
	rows := []struct {
		name        string
		recs        []ledger.Record
		subject     string
		wantOK      bool
		wantRevoked bool
	}{
		{"enrolled", []ledger.Record{enroll}, "c1", true, false},
		{"revoked", []ledger.Record{enroll, revoke(2)}, "c1", true, true},
		{"re-enrolled after revoke", []ledger.Record{enroll, revoke(2), pointRec(t, 3, "point-enroll", "success", p)}, "c1", true, false},
		{"never enrolled", []ledger.Record{enroll, revoke(2)}, "c2", false, false},
		{"refused enroll not resolved", []ledger.Record{pointRec(t, 1, "point-enroll", "refused", p)}, "c1", false, false},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			got, revoked, ok := control.LookupPointByClientAnyStatus(r.recs, p.Issuer, r.subject)
			if ok != r.wantOK || revoked != r.wantRevoked {
				t.Fatalf("ok=%v revoked=%v, want ok=%v revoked=%v", ok, revoked, r.wantOK, r.wantRevoked)
			}
			if ok && got != p {
				t.Fatalf("got %+v, want %+v", got, p)
			}
		})
	}
}

// A re-enroll with a changed payload replaces the entry: the lookup returns
// the new payload, not the first.
func TestLookupPointByClientAnyStatusReenrollReplacesPayload(t *testing.T) {
	p := pt("P", "c1")
	changed := p
	changed.Class = "user-operated"
	changed.InvokerSubject = "dana@example.com"
	recs := []ledger.Record{
		pointRec(t, 1, "point-enroll", "success", p),
		pointRec(t, 2, "point-revoke", "success", control.EnrollPoint{Name: "P"}),
		pointRec(t, 3, "point-enroll", "success", changed),
	}
	got, revoked, ok := control.LookupPointByClientAnyStatus(recs, p.Issuer, "c1")
	if !ok || revoked || got != changed {
		t.Fatalf("got %+v revoked=%v ok=%v, want %+v", got, revoked, ok, changed)
	}
}

func TestPointsForClient(t *testing.T) {
	org := pt("p-org", "c1")
	renamed := pt("p-new", "c1")
	revokeOf := func(seq int, name string) ledger.Record {
		return pointRec(t, seq, "point-revoke", "success", control.EnrollPoint{Name: name})
	}
	rows := []struct {
		name string
		recs []ledger.Record
		sub  string
		want []control.PointRef
	}{
		{"rename lists both, enrolled first", []ledger.Record{
			pointRec(t, 1, "point-enroll", "success", org), revokeOf(2, "p-org"), pointRec(t, 3, "point-enroll", "success", renamed),
		}, "c1", []control.PointRef{{Name: "p-new"}, {Name: "p-org", Revoked: true}}},
		{"name re-owned by another client is absent", []ledger.Record{
			pointRec(t, 1, "point-enroll", "success", org), revokeOf(2, "p-org"), pointRec(t, 3, "point-enroll", "success", pt("p-org", "c2")),
		}, "c1", nil},
		{"the other client holds it", []ledger.Record{
			pointRec(t, 1, "point-enroll", "success", org), revokeOf(2, "p-org"), pointRec(t, 3, "point-enroll", "success", pt("p-org", "c2")),
		}, "c2", []control.PointRef{{Name: "p-org"}}},
		{"never enrolled", []ledger.Record{pointRec(t, 1, "point-enroll", "success", org)}, "c9", nil},
		{"refused enroll ignored", []ledger.Record{pointRec(t, 1, "point-enroll", "refused", org)}, "c1", nil},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			got := control.PointsForClient(r.recs, org.Issuer, r.sub)
			if !reflect.DeepEqual(got, r.want) {
				t.Fatalf("got %+v, want %+v", got, r.want)
			}
		})
	}
}
