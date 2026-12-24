package control_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/identity"
)

func pointEvent(action string, p *control.EnrollPoint) control.Event {
	return control.Event{Action: action, Outcome: "success", Point: p,
		Invoker: identity.Static("dana@example.com"), Witness: control.CaptureWitness()}
}

func orgPoint() *control.EnrollPoint {
	return &control.EnrollPoint{Name: "ci-runner", Issuer: "https://idp.example.com", Subject: "svc-1", Class: "org-operated"}
}

func userPoint() *control.EnrollPoint {
	return &control.EnrollPoint{Name: "dana-laptop", Issuer: "https://idp.example.com", Subject: "pt-2", Class: "user-operated",
		InvokerIssuer: "https://idp.example.com", InvokerSubject: "dana@example.com"}
}

func TestPointEnrollRoundTripAndRender(t *testing.T) {
	p := filepath.Join(t.TempDir(), "control.jsonl")
	if _, err := control.Append(p, pointEvent("point-enroll", userPoint())); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p)
	d, err := control.Decode([]byte(strings.TrimSpace(string(raw))))
	if err != nil {
		t.Fatal(err)
	}
	if d.Point == nil || *d.Point != *userPoint() {
		t.Fatalf("point did not round-trip: %+v", d.Point)
	}
}

func TestPointShapeRejects(t *testing.T) {
	two := userPoint()
	two.InvokerSubject = ""
	cases := map[string]func(*control.Event){
		"config_hash":        func(e *control.Event) { e.ConfigHash = enrollDigest },
		"no payload on win":  func(e *control.Event) { e.Point = nil },
		"wrong action":       func(e *control.Event) { e.Action = "enable" },
		"bad class":          func(e *control.Event) { e.Point.Class = "other" },
		"bad name":           func(e *control.Event) { e.Point.Name = "-x" },
		"long name":          func(e *control.Event) { e.Point.Name = strings.Repeat("a", control.MaxPointName+1) },
		"user zero invokers": func(e *control.Event) { e.Point = userPoint(); e.Point.InvokerIssuer, e.Point.InvokerSubject = "", "" },
		"user half invoker":  func(e *control.Event) { e.Point = two },
		"org with invoker":   func(e *control.Event) { e.Point.InvokerIssuer, e.Point.InvokerSubject = "i", "s" },
		"empty issuer":       func(e *control.Event) { e.Point.Issuer = "" },
		"long subject":       func(e *control.Event) { e.Point.Subject = strings.Repeat("s", control.MaxPointFieldLen+1) },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			e := pointEvent("point-enroll", orgPoint())
			mut(&e)
			if _, err := control.Append(filepath.Join(t.TempDir(), "control.jsonl"), e); err == nil {
				t.Fatal("must be rejected")
			}
		})
	}
	// A revoke names the point and carries no invoker, whatever its class.
	rv := userPoint()
	rv.InvokerIssuer, rv.InvokerSubject = "", ""
	if _, err := control.Append(filepath.Join(t.TempDir(), "control.jsonl"), pointEvent("point-revoke", rv)); err != nil {
		t.Fatalf("revoke of a user-operated point: %v", err)
	}
	if _, err := control.Append(filepath.Join(t.TempDir(), "control.jsonl"), pointEvent("point-revoke", userPoint())); err == nil {
		t.Fatal("a revoke carrying an invoker must be rejected")
	}
	// A Point on a non-point action is rejected with the payload message.
	e := pointEvent("point-enroll", orgPoint())
	e.Action = "enable"
	_, err := control.Append(filepath.Join(t.TempDir(), "control.jsonl"), e)
	if err == nil || !strings.Contains(err.Error(), "point payload on") {
		t.Fatalf("want wrong-action payload error, got %v", err)
	}
	e = pointEvent("point-revoke", rv)
	e.ConfigHash = enrollDigest
	_, err = control.Append(filepath.Join(t.TempDir(), "control.jsonl"), e)
	if err == nil || !strings.Contains(err.Error(), "carries no config_hash") {
		t.Fatalf("want config_hash error, got %v", err)
	}
}

func TestPointRefusalMayOmitPayload(t *testing.T) {
	p := filepath.Join(t.TempDir(), "control.jsonl")
	e := pointEvent("point-enroll", nil)
	e.Outcome = "refused"
	e.Reason = &control.Reason{Code: control.CodeNotAuthorized}
	if _, err := control.Append(p, e); err != nil {
		t.Fatal(err)
	}
}

func TestPointRenderLabels(t *testing.T) {
	rv := orgPoint()
	render := func(action, outcome string, pt *control.EnrollPoint) string {
		p := filepath.Join(t.TempDir(), "control.jsonl")
		e := pointEvent(action, pt)
		if outcome != "success" {
			e.Outcome = outcome
			e.Reason = &control.Reason{Code: control.CodeNotAuthorized}
		}
		if _, err := control.Append(p, e); err != nil {
			t.Fatal(err)
		}
		return renderOne(t, p)
	}
	enrolled := render("point-enroll", "success", orgPoint())
	revoked := render("point-revoke", "success", rv)
	refused := render("point-enroll", "refused", nil)
	if !strings.Contains(enrolled, "execution point ci-runner enrolled") {
		t.Fatalf("enroll label: %s", enrolled)
	}
	if !strings.Contains(enrolled, "(declared org-operated; client https://idp.example.com svc-1)") {
		t.Fatalf("enroll label lacks the declared class and client: %s", enrolled)
	}
	if !strings.Contains(revoked, "execution point ci-runner revoked") {
		t.Fatalf("revoke label: %s", revoked)
	}
	if !strings.Contains(refused, "execution point enrollment refused") || strings.Contains(refused, "enrolled") {
		t.Fatalf("refused label: %s", refused)
	}
}
