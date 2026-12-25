package points

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/ledger"
)

func testBinding() engine.Binding {
	return engine.Binding{
		Invoker: identity.Invoker{Subject: "dana@example.com"},
		Role:    "analyst", Workflow: "report", RunID: "run-0001",
	}
}

func TestPathHelpers(t *testing.T) {
	root := "/ctl"
	want := map[string]string{
		PointLedgerPath(root, "p1"):    "/ctl/points/p1/point.ledger",
		WitnessPath(root, "p1", "r1"):  "/ctl/points/p1/witness/r1.jsonl",
		ReportedPath(root, "p1", "r1"): "/ctl/points/p1/reported/r1.jsonl",
		AnchorPath(root, "p1", "r1"):   "/ctl/points/p1/r1.anchor",
	}
	for got, w := range want {
		if got != w {
			t.Errorf("got %q want %q", got, w)
		}
	}
}

func TestWitnessRoundTrip(t *testing.T) {
	root := t.TempDir()
	w, err := OpenWitness(root, "p1", testBinding())
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	if err := w.AppendAdmitted("cfg1", "standard", "inst1", exp, exp.Add(time.Minute), true); err != nil {
		t.Fatal(err)
	}
	if err := w.AppendReportReceived(7, "h7", exp.Add(time.Second), true, false); err != nil {
		t.Fatal(err)
	}
	if _, err := w.AppendChildRefused(strings.Repeat("r", 5000), "wf\x00", ReasonChildAgentDisabled, "inst2", "ghost"); err != nil {
		t.Fatal(err)
	}
	if err := w.AppendReportRefused(ReasonReportMalformed); err != nil {
		t.Fatal(err)
	}
	if err := w.AppendClosed(9, "h9", "done"); err != nil {
		t.Fatal(err)
	}
	wantHead := w.Head()
	_ = w.Close()

	evs, head, err := ReadWitness(root, "p1", "run-0001")
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 5 || head.Count != 5 || head.Hash != wantHead {
		t.Fatalf("evs=%d head=%+v", len(evs), head)
	}
	a := evs[0]
	if a.Kind != KindRunAdmitted || !reflect.DeepEqual(a.Binding, testBinding()) || a.ConfigHash != "cfg1" || a.Point != "p1" ||
		a.Class != "standard" || !a.ExpiresAt.Equal(exp) || !a.IsAsk || a.InstallHash != "inst1" || !a.ChildDeadline.Equal(exp.Add(time.Minute)) {
		t.Errorf("admitted: %+v", a)
	}
	r := evs[1]
	if r.Kind != KindReportReceived || r.ThroughIndex != 7 || r.HeadAfter != "h7" || !r.Late || r.AfterRevocation {
		t.Errorf("received: %+v", r)
	}
	c := evs[2]
	if c.Kind != KindChildRefused || len([]rune(c.AskedRole)) >= 5000 || c.AskedWorkflow != "wf" || c.Agent != "ghost" || c.Reason != ReasonChildAgentDisabled || c.Point != "p1" {
		t.Errorf("child_refused: role len %d wf %q %+v", len(c.AskedRole), c.AskedWorkflow, c)
	}
	if evs[4].Kind != KindRunClosed || evs[4].FinalIndex != 9 || evs[4].FinalHead != "h9" || evs[4].TerminalStatus != "done" {
		t.Errorf("closed: %+v", evs[4])
	}
	if !reflect.DeepEqual(evs[3].Binding, testBinding()) {
		t.Error("binding missing on later event")
	}
}

func TestWitnessCreateExclusiveAndBadNames(t *testing.T) {
	root := t.TempDir()
	w, err := OpenWitness(root, "p1", testBinding())
	if err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	if _, err := OpenWitness(root, "p1", testBinding()); !errors.Is(err, ErrWitnessExists) {
		t.Errorf("want ErrWitnessExists, got %v", err)
	}
	if _, err := OpenWitness(root, "../x", testBinding()); !errors.Is(err, ErrBadName) {
		t.Errorf("want ErrBadName, got %v", err)
	}
	if _, _, err := ReadWitness(root, "p1", "../run"); !errors.Is(err, ErrBadName) {
		t.Errorf("want ErrBadName, got %v", err)
	}
}

func TestWitnessTamperFailsVerify(t *testing.T) {
	root := t.TempDir()
	w, _ := OpenWitness(root, "p1", testBinding())
	_ = w.AppendAdmitted("cfg1", "standard", "cfg1", time.Now(), time.Now(), false)
	_ = w.AppendReportReceived(1, "h1", time.Now(), false, false)
	_ = w.AppendClosed(1, "h1", "done")
	_ = w.Close()
	path := WitnessPath(root, "p1", "run-0001")
	b, _ := os.ReadFile(path)
	b = []byte(strings.Replace(string(b), "cfg1", "cfg2", 1))
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	evs, _, err := ReadWitness(root, "p1", "run-0001")
	var be *ledger.ChainBrokenError
	if !errors.As(err, &be) {
		t.Fatalf("want ChainBrokenError, got %v", err)
	}
	// Record 1's own bytes are only pinned by record 2's prev, so the
	// break is detected at record 2 and record 1 alone is the valid prefix.
	if len(evs) != 1 || be.Line != 2 {
		t.Errorf("tampered record 1: %d verified events, break at line %d; want 1 and 2", len(evs), be.Line)
	}
}

func TestWitnessTornTailKeepsPrefix(t *testing.T) {
	root := t.TempDir()
	w, _ := OpenWitness(root, "p1", testBinding())
	_ = w.AppendAdmitted("cfg1", "standard", "cfg1", time.Now(), time.Now(), false)
	_ = w.AppendReportReceived(1, "h1", time.Now(), false, false)
	_ = w.Close()
	f, _ := os.OpenFile(WitnessPath(root, "p1", "run-0001"), os.O_APPEND|os.O_WRONLY, 0)
	_, _ = f.WriteString(`{"prev":"x","kind":"run_cl`)
	_ = f.Close()
	evs, _, err := ReadWitness(root, "p1", "run-0001")
	var te *ledger.TornError
	if !errors.As(err, &te) || len(evs) != 2 {
		t.Fatalf("evs=%d err=%v", len(evs), err)
	}
}

func TestReportRefusalBounded(t *testing.T) {
	root := t.TempDir()
	w, _ := OpenWitness(root, "p1", testBinding())
	for i := 0; i < MaxReportRefusalsPerRun+10; i++ {
		if err := w.AppendReportRefused(ReasonReportMalformed); err != nil {
			t.Fatal(err)
		}
	}
	if got := w.SuppressedReports(); got != 10 {
		t.Errorf("suppressed %d", got)
	}
	_ = w.Close()
	evs, _, err := ReadWitness(root, "p1", "run-0001")
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != MaxReportRefusalsPerRun+1 || evs[len(evs)-1].Reason != ReasonReportSuppressed {
		t.Fatalf("len=%d last=%+v", len(evs), evs[len(evs)-1])
	}
}

func TestPointLedgerBindingLessAndBounded(t *testing.T) {
	root := t.TempDir()
	t0 := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	if err := AppendPointRefusal(root, "p1", ReasonPointRefused, t0); err != nil {
		t.Fatal(err)
	}
	if err := AppendPointRefusal(root, "p1", ReasonPointRefused, t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(PointLedgerPath(root, "p1"))
	if strings.Contains(string(raw), "binding") {
		t.Error("per-point record carries a binding")
	}
	evs, head, err := ReadPointLedger(root, "p1")
	if err != nil || len(evs) != 2 || head.Count != 2 || evs[0].Point != "p1" || evs[0].Reason != ReasonPointRefused {
		t.Fatalf("evs=%+v head=%+v err=%v", evs, head, err)
	}
	for i := 0; i < MaxPointRefusalsPerWindow+5; i++ {
		if err := AppendPointRefusal(root, "p1", ReasonPointRefused, t0.Add(2*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	evs, _, _ = ReadPointLedger(root, "p1")
	if len(evs) != MaxPointRefusalsPerWindow+1 || evs[len(evs)-1].Reason != ReasonPointSuppressed {
		t.Fatalf("len=%d last=%+v", len(evs), evs[len(evs)-1])
	}
	// a new window records again.
	if err := AppendPointRefusal(root, "p1", ReasonPointRefused, t0.Add(2*PointRefusalWindow)); err != nil {
		t.Fatal(err)
	}
	evs, _, _ = ReadPointLedger(root, "p1")
	if evs[len(evs)-1].Reason != ReasonPointRefused {
		t.Error("new window not recorded")
	}
}

func TestPointLedgerConcurrentAppendsChain(t *testing.T) {
	root := t.TempDir()
	done := make(chan error, 8)
	for i := 0; i < 8; i++ {
		go func() { done <- AppendPointRefusal(root, "pc", ReasonPointRefused, time.Now()) }()
	}
	for i := 0; i < 8; i++ {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if evs, _, err := ReadPointLedger(root, "pc"); err != nil || len(evs) != 8 {
		t.Fatalf("len=%d err=%v", len(evs), err)
	}
}

func TestWitnessOversizeRecordRefused(t *testing.T) {
	root := t.TempDir()
	w, err := OpenWitness(root, "p1", testBinding())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()
	if err := w.AppendReportRefused(ReasonReportMalformed); err != nil {
		t.Fatalf("small record refused: %v", err)
	}
	head := w.Head()
	err = w.Append(WitnessEvent{Kind: KindReportRefused, Reason: strings.Repeat("x", maxLedgerLineBytes+1)})
	if !errors.Is(err, ErrRecordTooLarge) {
		t.Fatalf("want ErrRecordTooLarge, got %v", err)
	}
	if w.Head() != head {
		t.Error("oversize record advanced the chain")
	}
	evs, _, rerr := ReadWitness(root, "p1", "run-0001")
	if rerr != nil || len(evs) != 1 {
		t.Fatalf("ledger changed: evs=%d err=%v", len(evs), rerr)
	}
}

func TestPointRefusalOversizeRecordRefused(t *testing.T) {
	root := t.TempDir()
	t0 := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	if err := AppendPointRefusal(root, "p1", ReasonPointRefused, t0); err != nil {
		t.Fatalf("small record refused: %v", err)
	}
	err := AppendPointRefusal(root, "p1", strings.Repeat("x", maxLedgerLineBytes+1), t0.Add(time.Second))
	if !errors.Is(err, ErrRecordTooLarge) {
		t.Fatalf("want ErrRecordTooLarge, got %v", err)
	}
	evs, _, rerr := ReadPointLedger(root, "p1")
	if rerr != nil || len(evs) != 1 {
		t.Fatalf("ledger changed: evs=%d err=%v", len(evs), rerr)
	}
}

func admittedWitness(t *testing.T, root string) *WitnessLog {
	t.Helper()
	w, err := OpenWitness(root, "p1", testBinding())
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	if err := w.AppendAdmitted("cfg1", "standard", "inst1", exp, exp.Add(time.Minute), false); err != nil {
		t.Fatal(err)
	}
	return w
}

func TestOpenWitnessExistingRebuildsRefusalCounter(t *testing.T) {
	root := t.TempDir()
	w := admittedWitness(t, root)
	const before = MaxReportRefusalsPerRun - 3
	for i := 0; i < before; i++ {
		if err := w.AppendReportRefused(ReasonReportMalformed); err != nil {
			t.Fatal(err)
		}
	}
	_ = w.Close()

	w2, err := OpenWitnessExisting(root, "p1", "run-0001")
	if err != nil {
		t.Fatal(err)
	}
	// 10 more: crosses the total bound (13 + 10 > 16) only if the prior 13 count.
	for i := 0; i < 10; i++ {
		if err := w2.AppendReportRefused(ReasonReportMalformed); err != nil {
			t.Fatal(err)
		}
	}
	_ = w2.Close()

	evs, _, err := ReadWitness(root, "p1", "run-0001")
	if err != nil {
		t.Fatal(err)
	}
	// admitted + MaxReportRefusalsPerRun refusals + one suppression record.
	if len(evs) != 1+MaxReportRefusalsPerRun+1 {
		t.Fatalf("len=%d, want %d", len(evs), 1+MaxReportRefusalsPerRun+1)
	}
	if last := evs[len(evs)-1]; last.Reason != ReasonReportSuppressed {
		t.Fatalf("last=%+v", last)
	}
}

func TestOpenWitnessExistingChildRefusedBoundToParent(t *testing.T) {
	root := t.TempDir()
	w := admittedWitness(t, root)
	_ = w.Close()

	w2, err := OpenWitnessExisting(root, "p1", "run-0001")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w2.AppendChildRefused("auditor", "deep-review", ReasonChildAgentDisabled, "inst1", "ghost"); err != nil {
		t.Fatal(err)
	}
	_ = w2.Close()

	evs, head, err := ReadWitness(root, "p1", "run-0001")
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 2 || head.Count != 2 || evs[0].Kind != KindRunAdmitted || evs[1].Kind != KindChildRefused {
		t.Fatalf("evs=%+v", evs)
	}
	if !reflect.DeepEqual(evs[1].Binding, testBinding()) || evs[1].AskedRole != "auditor" || evs[1].AskedWorkflow != "deep-review" || evs[1].Point != "p1" {
		t.Errorf("child_refused: %+v", evs[1])
	}
}

func TestOpenWitnessExistingMissing(t *testing.T) {
	root := t.TempDir()
	if _, err := OpenWitnessExisting(root, "p1", "run-0001"); !errors.Is(err, ErrWitnessMissing) {
		t.Fatalf("err=%v", err)
	}
	if _, err := os.Stat(WitnessPath(root, "p1", "run-0001")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing witness was created: %v", err)
	}
	if _, err := OpenWitnessExisting(root, "../x", "run-0001"); !errors.Is(err, ErrBadName) {
		t.Fatalf("err=%v", err)
	}
}

func TestOpenWitnessExistingConcurrentReopens(t *testing.T) {
	root := t.TempDir()
	w := admittedWitness(t, root)
	_ = w.Close()

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w, err := OpenWitnessExisting(root, "p1", "run-0001")
			if err != nil {
				errs <- err
				return
			}
			_, err = w.AppendChildRefused("auditor", "deep-review", ReasonChildAgentDisabled, "inst1", "ghost")
			if cerr := w.Close(); err == nil {
				err = cerr
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	evs, head, err := ReadWitness(root, "p1", "run-0001")
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 3 || head.Count != 3 {
		t.Fatalf("len=%d head=%+v", len(evs), head)
	}
}

func TestOpenWitnessExistingRejectsFirstRecordNotAdmitted(t *testing.T) {
	root := t.TempDir()
	w, err := OpenWitness(root, "p1", testBinding())
	if err != nil {
		t.Fatal(err)
	}
	if err := w.AppendReportRefused(ReasonReportMalformed); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	if w2, err := OpenWitnessExisting(root, "p1", "run-0001"); err == nil {
		_ = w2.Close()
		t.Fatal("reopened a witness whose first record is not run_admitted")
	}
}

func TestOpenWitnessExistingRejectsForeignBinding(t *testing.T) {
	root := t.TempDir()
	b := testBinding()
	b.RunID = "run-0002"
	w, err := OpenWitness(root, "p1", b)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.AppendAdmitted("cfg1", "standard", "inst1", time.Time{}, time.Time{}, false); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	// Misplace run-0002's witness under run-0001's path.
	data, err := os.ReadFile(WitnessPath(root, "p1", "run-0002"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(WitnessPath(root, "p1", "run-0001"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if w2, err := OpenWitnessExisting(root, "p1", "run-0001"); err == nil {
		_ = w2.Close()
		t.Fatal("reopened a witness bound to a different run id")
	}
}

func TestAppendChildRefusedIsBoundedPerRun(t *testing.T) {
	root := t.TempDir()
	w := admittedWitness(t, root)
	defer func() { _ = w.Close() }()
	for i := 0; i < MaxChildRefusalsPerRun+10; i++ {
		written, err := w.AppendChildRefused("kid", "kid-wf", ReasonChildNotAllowed, "inst1", "")
		if err != nil {
			t.Fatalf("refusal %d: %v", i, err)
		}
		// Written for the bounded records and the one suppression record;
		// dropped after that.
		if want := i <= MaxChildRefusalsPerRun; written != want {
			t.Fatalf("refusal %d: written=%v, want %v", i, written, want)
		}
	}
	evs, _, err := ReadWitness(root, "p1", "run-0001")
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 1+MaxChildRefusalsPerRun+1 {
		t.Fatalf("len=%d, want %d", len(evs), 1+MaxChildRefusalsPerRun+1)
	}
	if last := evs[len(evs)-1]; last.Kind != KindChildRefused || last.Reason != ReasonChildRefusalsSuppressed {
		t.Fatalf("last=%+v", last)
	}
	if got := w.SuppressedChildRefusals(); got != 10 {
		t.Fatalf("withheld = %d, want 10", got)
	}
}

func TestOpenWitnessExistingRebuildsChildRefusalCounter(t *testing.T) {
	root := t.TempDir()
	w := admittedWitness(t, root)
	const before = MaxChildRefusalsPerRun - 3
	for i := 0; i < before; i++ {
		if _, err := w.AppendChildRefused("kid", "kid-wf", ReasonChildNotAllowed, "inst1", ""); err != nil {
			t.Fatal(err)
		}
	}
	_ = w.Close()

	w2, err := OpenWitnessExisting(root, "p1", "run-0001")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ { // crosses the bound only if the prior ones count
		if _, err := w2.AppendChildRefused("kid", "kid-wf", ReasonChildNotAllowed, "inst1", ""); err != nil {
			t.Fatal(err)
		}
	}
	_ = w2.Close()

	// A further reopen after the suppression record must not write again.
	w3, err := OpenWitnessExisting(root, "p1", "run-0001")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w3.AppendChildRefused("kid", "kid-wf", ReasonChildNotAllowed, "inst1", ""); err != nil {
		t.Fatal(err)
	}
	_ = w3.Close()

	evs, _, err := ReadWitness(root, "p1", "run-0001")
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 1+MaxChildRefusalsPerRun+1 {
		t.Fatalf("len=%d, want %d", len(evs), 1+MaxChildRefusalsPerRun+1)
	}
	if last := evs[len(evs)-1]; last.Reason != ReasonChildRefusalsSuppressed {
		t.Fatalf("last=%+v", last)
	}
}

func TestAdmissionLinksReadsTheParentAndFlagsUnreadableWitnesses(t *testing.T) {
	root := t.TempDir()
	exp := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	mk := func(id, parent string) {
		b := testBinding()
		b.RunID, b.ParentRunID = id, parent
		w, err := OpenWitness(root, "p1", b)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.AppendAdmitted("cfg1", "standard", "inst1", exp, exp, false); err != nil {
			t.Fatal(err)
		}
		_ = w.Close()
	}
	mk("r-root", "")
	mk("r-kid", "r-root")
	// A zero-length witness is not an admission; a torn one, and one whose
	// first record is another run's, are returned unknown.
	if err := os.WriteFile(WitnessPath(root, "p1", "r-empty"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(WitnessPath(root, "p1", "r-torn"), []byte(`{"kind":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(WitnessPath(root, "p1", "r-other"), []byte(`{"kind":"run_admitted","binding":{"run_id":"r-else"}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := map[string]AdmissionLink{}
	links, err := AdmissionLinks(root, "p1")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range links {
		got[l.RunID] = l
	}
	want := map[string]AdmissionLink{
		"r-root":  {RunID: "r-root", Known: true},
		"r-kid":   {RunID: "r-kid", ParentRunID: "r-root", Known: true},
		"r-torn":  {RunID: "r-torn"},
		"r-other": {RunID: "r-other"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("links = %+v", got)
	}
	if links, err := AdmissionLinks(root, "nobody"); err != nil || len(links) != 0 {
		t.Fatalf("absent point: %v %v", links, err)
	}
	if _, err := AdmissionLinks(root, "../x"); !errors.Is(err, ErrBadName) {
		t.Fatalf("bad name: %v", err)
	}
}
