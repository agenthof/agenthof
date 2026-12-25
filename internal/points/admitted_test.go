package points

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/ledger"
)

// issuedWitness writes an admitted witness for runID under point, bound to an
// invoker with the given subject and issuer, and returns the open log.
func issuedWitness(t *testing.T, root, point, runID, subject, issuer string) *WitnessLog {
	t.Helper()
	b := engine.Binding{
		Invoker: identity.Invoker{Subject: subject, Issuer: issuer, Email: "dana@example.com"},
		Role:    "analyst", Workflow: "report", RunID: runID,
	}
	w, err := OpenWitness(root, point, b)
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	if err := w.AppendAdmitted("cfg1", "standard", "inst1", exp, exp.Add(time.Minute), false); err != nil {
		t.Fatal(err)
	}
	return w
}

func noInvoker(t *testing.T, inv identity.Invoker, found bool) {
	t.Helper()
	if found || inv.Subject != "" || inv.Issuer != "" {
		t.Fatalf("returned an invoker: %+v found=%v", inv, found)
	}
}

func TestAdmittedInvokerFindsWitnessedRun(t *testing.T) {
	root := t.TempDir()
	w := issuedWitness(t, root, "p1", "run-0001", "sub-1", "https://idp.example.com")
	_ = w.Close()
	// A second, unrelated point must not disturb the scan.
	w2 := issuedWitness(t, root, "p2", "run-0002", "sub-2", "https://idp.example.com")
	_ = w2.Close()

	inv, point, found, err := AdmittedInvoker(root, "run-0001")
	if err != nil || !found || point != "p1" {
		t.Fatalf("inv=%+v point=%q found=%v err=%v", inv, point, found, err)
	}
	if inv.Subject != "sub-1" || inv.Issuer != "https://idp.example.com" {
		t.Errorf("invoker = %+v", inv)
	}
}

func TestAdmittedInvokerUnknownRunAndNoPoints(t *testing.T) {
	root := t.TempDir()
	if _, _, found, err := AdmittedInvoker(root, "run-0001"); found || err != nil {
		t.Fatalf("no points dir: found=%v err=%v", found, err)
	}
	_ = issuedWitness(t, root, "p1", "run-0001", "s", "i").Close()
	if _, _, found, err := AdmittedInvoker(root, "run-9999"); found || err != nil {
		t.Fatalf("unknown id: found=%v err=%v", found, err)
	}
}

func TestAdmittedInvokerRejectsEscapingRunID(t *testing.T) {
	root := t.TempDir()
	_ = issuedWitness(t, root, "p1", "run-0001", "s", "i").Close()
	for _, id := range []string{"../p1/witness/run-0001", "..", "a/b", "", `a\b`, "run-0001/../run-0001"} {
		inv, _, found, err := AdmittedInvoker(root, id)
		if !errors.Is(err, ErrBadName) {
			t.Errorf("id %q: err=%v; want ErrBadName", id, err)
		}
		noInvoker(t, inv, found)
	}
}

func TestAdmittedInvokerSkipsNonPointEntries(t *testing.T) {
	root := t.TempDir()
	_ = issuedWitness(t, root, "p1", "run-0001", "s", "i").Close()
	if err := os.WriteFile(filepath.Join(root, "points", "stray"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "points", "bad name", "witness"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, point, found, err := AdmittedInvoker(root, "run-0001"); err != nil || !found || point != "p1" {
		t.Fatalf("point=%q found=%v err=%v", point, found, err)
	}
}

func TestAdmittedInvokerNonAdmissionFirstRecord(t *testing.T) {
	root := t.TempDir()
	w, err := OpenWitness(root, "p1", engine.Binding{
		Invoker: identity.Invoker{Subject: "s", Issuer: "i"}, RunID: "run-0001"})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.AppendReportRefused(ReasonReportMalformed); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	inv, _, found, err := AdmittedInvoker(root, "run-0001")
	if err != nil {
		t.Fatalf("err=%v", err)
	}
	noInvoker(t, inv, found)
}

func TestAdmittedInvokerTornTailKeepsAdmission(t *testing.T) {
	root := t.TempDir()
	_ = issuedWitness(t, root, "p1", "run-0001", "sub-1", "iss").Close()
	f, err := os.OpenFile(WitnessPath(root, "p1", "run-0001"), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"prev":"x","kind":"run_cl`)
	_ = f.Close()
	inv, point, found, err := AdmittedInvoker(root, "run-0001")
	if err != nil || !found || point != "p1" || inv.Subject != "sub-1" || inv.Issuer != "iss" {
		t.Fatalf("inv=%+v point=%q found=%v err=%v", inv, point, found, err)
	}
}

func TestAdmittedInvokerTornFirstLineIsBusy(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "points", "p1", "witness")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "run-0001.jsonl"), []byte(`{"prev":"","kind":"run_adm`), 0o600); err != nil {
		t.Fatal(err)
	}
	inv, _, found, err := AdmittedInvoker(root, "run-0001")
	if !errors.Is(err, ErrWitnessBusy) {
		t.Fatalf("err=%v; want ErrWitnessBusy", err)
	}
	noInvoker(t, inv, found)
}

func TestAdmittedInvokerZeroLengthWitnessIsBusy(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "points", "p1", "witness")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "run-0001.jsonl"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	inv, _, found, err := AdmittedInvoker(root, "run-0001")
	if !errors.Is(err, ErrWitnessBusy) {
		t.Fatalf("err=%v; want ErrWitnessBusy", err)
	}
	noInvoker(t, inv, found)
}

func TestAdmittedInvokerBrokenFirstRecordIsAnError(t *testing.T) {
	root := t.TempDir()
	w := issuedWitness(t, root, "p1", "run-0001", "sub-1", "iss")
	if err := w.AppendReportReceived(1, "h1", time.Now(), false, false); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	path := WitnessPath(root, "p1", "run-0001")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Change a value (independent of JSON field order) in the first record.
	if !bytes.Contains(data, []byte("sub-1")) {
		t.Fatal("subject not found in witness")
	}
	if err := os.WriteFile(path, bytes.Replace(data, []byte("sub-1"), []byte("sub-9"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	inv, _, found, err := AdmittedInvoker(root, "run-0001")
	var be *ledger.ChainBrokenError
	if !errors.As(err, &be) || errors.Is(err, ErrWitnessBusy) {
		t.Fatalf("err=%v; want *ChainBrokenError", err)
	}
	noInvoker(t, inv, found)
}

func TestAdmittedInvokerRejectsAdmissionBoundToAnotherRun(t *testing.T) {
	root := t.TempDir()
	_ = issuedWitness(t, root, "p1", "run-000Y", "sub-y", "iss").Close()
	// File named for X holds the admission of Y.
	data, err := os.ReadFile(WitnessPath(root, "p1", "run-000Y"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(WitnessPath(root, "p1", "run-000X"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	inv, _, found, err := AdmittedInvoker(root, "run-000X")
	if err != nil {
		t.Fatalf("err=%v", err)
	}
	noInvoker(t, inv, found)
}

func TestAdmittedInvokerNeverReturnsBlankIdentity(t *testing.T) {
	for _, c := range []struct{ name, sub, iss string }{
		{"blank subject", "", "iss"}, {"blank issuer", "sub", ""}, {"both blank", "", ""},
	} {
		root := t.TempDir()
		_ = issuedWitness(t, root, "p1", "run-0001", c.sub, c.iss).Close()
		inv, _, found, err := AdmittedInvoker(root, "run-0001")
		if err != nil {
			t.Fatalf("%s: err=%v", c.name, err)
		}
		if found || inv.Subject != "" || inv.Issuer != "" {
			t.Errorf("%s: inv=%+v found=%v", c.name, inv, found)
		}
	}
}

func TestAdmittedInvokerSameRunUnderTwoPointsIsAnError(t *testing.T) {
	root := t.TempDir()
	_ = issuedWitness(t, root, "p1", "run-0001", "sub-1", "iss").Close()
	_ = issuedWitness(t, root, "p2", "run-0001", "sub-2", "iss").Close()
	inv, _, found, err := AdmittedInvoker(root, "run-0001")
	if err == nil {
		t.Fatal("no error for a run witnessed under two points")
	}
	noInvoker(t, inv, found)
}

func TestAdmittedInvokerErrorsCarryNoHostPath(t *testing.T) {
	root := t.TempDir()
	// points exists as a file, so listing it fails with a path-bearing error.
	if err := os.WriteFile(filepath.Join(root, "points"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, _, err := AdmittedInvoker(root, "run-0001")
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), root) || strings.Contains(err.Error(), "/") {
		t.Errorf("error leaks a host path: %v", err)
	}
}

func TestAdmittedInvokerChainBrokenAfterFirstRecordStillNamesInvoker(t *testing.T) {
	root := t.TempDir()
	w := issuedWitness(t, root, "p1", "run-0001", "sub-1", "iss")
	for i, h := range []string{"h-second", "h-third"} {
		if err := w.AppendReportReceived(i+1, h, time.Now(), false, false); err != nil {
			t.Fatal(err)
		}
	}
	_ = w.Close()
	path := WitnessPath(root, "p1", "run-0001")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, bytes.Replace(data, []byte("h-second"), []byte("h-forged"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, rerr := ReadWitness(root, "p1", "run-0001"); rerr == nil {
		t.Fatal("fixture chain is not broken")
	}
	inv, point, found, err := AdmittedInvoker(root, "run-0001")
	if err != nil || !found || point != "p1" || inv.Subject != "sub-1" || inv.Issuer != "iss" {
		t.Fatalf("inv=%+v point=%q found=%v err=%v", inv, point, found, err)
	}
}
