package points

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/ledger"
)

func TestAdmittedInvokerFindsWitnessedRun(t *testing.T) {
	root := t.TempDir()
	b := testBinding()
	b.Invoker = identity.Invoker{Subject: "sub-1", Issuer: "https://idp.example.com", Email: "dana@example.com"}
	w, err := OpenWitness(root, "p1", b)
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	if err := w.AppendAdmitted("cfg1", "standard", "inst1", exp, exp.Add(time.Minute), false); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	// A second, unrelated point must not disturb the scan.
	if _, err := OpenWitness(root, "p2", engine.Binding{Invoker: identity.Invoker{Subject: "x"}, RunID: "run-0002"}); err != nil {
		t.Fatal(err)
	}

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
	admittedWitness(t, root).Close()
	if _, _, found, err := AdmittedInvoker(root, "run-9999"); found || err != nil {
		t.Fatalf("unknown id: found=%v err=%v", found, err)
	}
}

func TestAdmittedInvokerRejectsEscapingRunID(t *testing.T) {
	root := t.TempDir()
	admittedWitness(t, root).Close()
	// A decoy that a traversal would reach.
	if err := os.MkdirAll(filepath.Join(root, "points", "p1", "witness"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"../p1/witness/run-0001", "..", "a/b", "", `a\b`, "run-0001/../run-0001"} {
		inv, _, found, err := AdmittedInvoker(root, id)
		if !errors.Is(err, ErrBadName) || found || inv.Subject != "" {
			t.Errorf("id %q: inv=%+v found=%v err=%v; want ErrBadName", id, inv, found, err)
		}
	}
}

func TestAdmittedInvokerSkipsNonPointEntries(t *testing.T) {
	root := t.TempDir()
	admittedWitness(t, root).Close()
	// A stray file and an oddly named directory under points/ are ignored.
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

func TestAdmittedInvokerNeverYieldsInvokerFromNonAdmission(t *testing.T) {
	root := t.TempDir()
	w, err := OpenWitness(root, "p1", testBinding())
	if err != nil {
		t.Fatal(err)
	}
	if err := w.AppendReportRefused(ReasonReportMalformed); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	inv, _, found, _ := AdmittedInvoker(root, "run-0001")
	if found || inv.Subject != "" {
		t.Fatalf("non-admission first record produced inv=%+v found=%v", inv, found)
	}
}

func TestAdmittedInvokerTornTailIsRetryable(t *testing.T) {
	root := t.TempDir()
	admittedWitness(t, root).Close()
	f, err := os.OpenFile(WitnessPath(root, "p1", "run-0001"), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"prev":"x","kind":"run_cl`)
	_ = f.Close()
	inv, _, found, err := AdmittedInvoker(root, "run-0001")
	if !errors.Is(err, ErrWitnessBusy) || found || inv.Subject != "" {
		t.Fatalf("inv=%+v found=%v err=%v; want ErrWitnessBusy", inv, found, err)
	}
}

func TestAdmittedInvokerBrokenChainIsAnError(t *testing.T) {
	root := t.TempDir()
	w := admittedWitness(t, root)
	if err := w.AppendReportReceived(1, "h1", time.Now(), false, false); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	path := WitnessPath(root, "p1", "run-0001")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Corrupt the first record's content, keeping line structure.
	for i := range data {
		if data[i] == 'c' { // inside "cfg1"/"config" text of record 1
			data[i] = 'd'
			break
		}
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	inv, _, found, err := AdmittedInvoker(root, "run-0001")
	var be *ledger.ChainBrokenError
	if !errors.As(err, &be) || errors.Is(err, ErrWitnessBusy) || found || inv.Subject != "" {
		t.Fatalf("inv=%+v found=%v err=%v; want *ChainBrokenError", inv, found, err)
	}
}
