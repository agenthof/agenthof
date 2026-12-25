package points

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/engine"
)

var ingNow = time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)

// ingAdmit writes a witness ledger whose admission expires an hour after ingNow.
func ingAdmit(t *testing.T, root string) engine.Binding {
	t.Helper()
	b := testBinding()
	w, err := OpenWitness(root, vPoint, b)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.AppendAdmitted(vCfg, "standard", vCfg, ingNow.Add(time.Hour), time.Time{}, false); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	return b
}

// chainLines builds raw chain-linked lines for evs starting after head.
func chainLines(t *testing.T, b engine.Binding, head string, evs ...engine.Event) ([][]byte, string) {
	t.Helper()
	var out [][]byte
	for _, e := range evs {
		if e.Binding.RunID == "" {
			e.Binding = b
		}
		e.Time = ingNow
		e.Prev = head
		raw, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		head = hex.EncodeToString(sum[:])
		out = append(out, raw)
	}
	return out, head
}

func ingest(t *testing.T, root string, revoked bool, from int, lines [][]byte, now time.Time) IngestResult {
	t.Helper()
	r, err := Ingest(root, vPoint, revoked, vRun, from, lines, now)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func witnessKinds(t *testing.T, root string) []WitnessEvent {
	t.Helper()
	evs, _, err := ReadWitness(root, vPoint, vRun)
	if err != nil {
		t.Fatal(err)
	}
	return evs
}

func countKind(evs []WitnessEvent, kind string) int {
	n := 0
	for _, e := range evs {
		if e.Kind == kind {
			n++
		}
	}
	return n
}

func assertVerifies(t *testing.T, root string) Result {
	t.Helper()
	r := verify(t, root)
	if r.Reported.Integrity != IntegrityIntact || r.Reported.State == StateRefused || r.Reported.State == StateFork || r.Reported.State == StateBroken {
		t.Fatalf("VerifyReport disagrees: %+v", r.Reported)
	}
	return r
}

func TestIngestFromGenesisAcceptsAndReceipts(t *testing.T) {
	root := t.TempDir()
	b := ingAdmit(t, root)
	lines, head := chainLines(t, b, "", started(), stepped())
	r := ingest(t, root, false, 1, lines, ingNow)
	if r.Accepted != 2 || r.Refused || r.Receipt.ThroughIndex != 2 || r.Receipt.HeadAfter != head || r.Receipt.Late {
		t.Fatalf("%+v", r)
	}
	raw, err := os.ReadFile(ReportedPath(root, vPoint, vRun))
	if err != nil {
		t.Fatal(err)
	}
	want := append(bytes.Join(lines, []byte("\n")), '\n')
	if !bytes.Equal(raw, want) {
		t.Fatal("reported bytes are not stored exactly as received")
	}
	if n := countKind(witnessKinds(t, root), KindReportReceived); n != 1 {
		t.Fatalf("receipts = %d", n)
	}
	if v := assertVerifies(t, root); v.Reported.State != StateIncomplete {
		t.Fatalf("%+v", v.Reported)
	}
}

func TestIngestMatchesVerifyReport(t *testing.T) {
	root := t.TempDir()
	b := ingAdmit(t, root)
	l1, h1 := chainLines(t, b, "", started())
	ingest(t, root, false, 1, l1, ingNow)
	assertVerifies(t, root)
	l2, h2 := chainLines(t, b, h1, stepped(), stepped())
	ingest(t, root, false, 2, l2, ingNow) // forward resume path
	assertVerifies(t, root)
	l3, _ := chainLines(t, b, h2, finished())
	ingest(t, root, false, 4, l3, ingNow)
	if v := assertVerifies(t, root); v.Reported.State != StateFinished || v.Reported.HeldLines != 4 {
		t.Fatalf("%+v", v.Reported)
	}
	// replay everything from genesis
	all := append(append(append([][]byte{}, l1...), l2...), l3...)
	r := ingest(t, root, false, 1, all, ingNow)
	if r.AlreadyHeld != 4 || r.Accepted != 0 {
		t.Fatalf("%+v", r)
	}
	assertVerifies(t, root)
}

func TestIngestRefusesBindingMismatch(t *testing.T) {
	root := t.TempDir()
	b := ingAdmit(t, root)
	other := b
	other.Role = "intruder"
	lines, _ := chainLines(t, other, "", engine.Event{Type: "workflow_started", ConfigHash: vCfg, Binding: other})
	r := ingest(t, root, false, 1, lines, ingNow)
	if !r.Refused || r.Reason != WhyBinding || r.Accepted != 0 || r.Receipt != (Receipt{}) {
		t.Fatalf("%+v", r)
	}
	if _, err := os.Stat(ReportedPath(root, vPoint, vRun)); err == nil {
		if n, _ := countLines(ReportedPath(root, vPoint, vRun)); n != 0 {
			t.Fatalf("reported has %d lines", n)
		}
	}
	evs := witnessKinds(t, root)
	if countKind(evs, KindReportRefused) != 1 || countKind(evs, KindReportReceived) != 0 {
		t.Fatalf("%+v", evs)
	}
}

func TestIngestRefusesNonCanonicalNestedKey(t *testing.T) {
	root := t.TempDir()
	b := ingAdmit(t, root)
	l1, h1 := chainLines(t, b, "", started())
	ingest(t, root, false, 1, l1, ingNow)
	bad := []byte(`{"prev":"` + h1 + `","time":"2026-12-25T10:00:00Z","type":"step_started","binding":{"invoker":{"Subject":"dana@example.com"},"role":"analyst","workflow":"report","run_id":"run-0001"}}`)
	r := ingest(t, root, false, 2, [][]byte{bad}, ingNow)
	if !r.Refused || r.Reason != ReasonReportMalformed || r.Accepted != 0 {
		t.Fatalf("%+v", r)
	}
	assertVerifies(t, root)
}

func TestIngestAcceptsHyphenatedChildArtifactKey(t *testing.T) {
	root := t.TempDir()
	b := ingAdmit(t, root)
	spawn := engine.Event{Type: "spawn", ChildArtifact: map[string]engine.ChildArtifactRef{"some-agent": {}}}
	lines, _ := chainLines(t, b, "", started(), spawn)
	r := ingest(t, root, false, 1, lines, ingNow)
	if r.Refused || r.Accepted != 2 {
		t.Fatalf("%+v", r)
	}
	assertVerifies(t, root)
}

func TestIngestRefusesAfterTerminal(t *testing.T) {
	for name, first := range map[string]engine.Event{
		"finished": finished(), "run_refused": {Type: "run_refused"},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			b := ingAdmit(t, root)
			evs := []engine.Event{first}
			if name == "finished" {
				evs = []engine.Event{started(), first}
			}
			l1, h1 := chainLines(t, b, "", evs...)
			ingest(t, root, false, 1, l1, ingNow)
			l2, _ := chainLines(t, b, h1, stepped())
			r := ingest(t, root, false, len(l1)+1, l2, ingNow)
			if !r.Refused || r.Reason != WhyAfterTerminal || r.Accepted != 0 {
				t.Fatalf("%+v", r)
			}
			if countKind(witnessKinds(t, root), KindReportRefused) != 1 {
				t.Fatal("refusal not recorded")
			}
			assertVerifies(t, root)
		})
	}
}

func TestIngestForkRefusedHeldUnchanged(t *testing.T) {
	root := t.TempDir()
	b := ingAdmit(t, root)
	lines, _ := chainLines(t, b, "", started(), stepped())
	ingest(t, root, false, 1, lines, ingNow)
	before, _ := os.ReadFile(ReportedPath(root, vPoint, vRun))
	fork, _ := chainLines(t, b, "", started(), engine.Event{Type: "step_started", Step: "other"})
	r := ingest(t, root, false, 1, fork, ingNow)
	if !r.Refused || r.Reason != ReasonReportChain || r.Accepted != 0 || r.Receipt != (Receipt{}) {
		t.Fatalf("%+v", r)
	}
	after, _ := os.ReadFile(ReportedPath(root, vPoint, vRun))
	if !bytes.Equal(before, after) {
		t.Fatal("held bytes changed")
	}
	if n := countKind(witnessKinds(t, root), KindReportReceived); n != 1 {
		t.Fatalf("receipts = %d", n)
	}
	assertVerifies(t, root)
}

func TestIngestReplayIsIdempotent(t *testing.T) {
	root := t.TempDir()
	b := ingAdmit(t, root)
	lines, _ := chainLines(t, b, "", started(), stepped())
	ingest(t, root, false, 1, lines, ingNow)
	r := ingest(t, root, false, 1, lines, ingNow.Add(time.Minute))
	if r.AlreadyHeld != 2 || r.Accepted != 0 || r.Refused || r.Receipt != (Receipt{}) {
		t.Fatalf("%+v", r)
	}
	if n := countKind(witnessKinds(t, root), KindReportReceived); n != 1 {
		t.Fatalf("receipts = %d", n)
	}
}

func TestIngestMarksLateAfterExpiry(t *testing.T) {
	root := t.TempDir()
	b := ingAdmit(t, root)
	lines, _ := chainLines(t, b, "", started())
	r := ingest(t, root, false, 1, lines, ingNow.Add(2*time.Hour))
	if !r.Receipt.Late {
		t.Fatalf("%+v", r)
	}
	if rc := verify(t, root).Witnessed.Receipts; len(rc) != 1 || !rc[0].Late {
		t.Fatalf("%+v", rc)
	}
}

func TestIngestMarksAfterRevocation(t *testing.T) {
	root := t.TempDir()
	b := ingAdmit(t, root)
	lines, _ := chainLines(t, b, "", started())
	r := ingest(t, root, true, 1, lines, ingNow)
	if !r.Receipt.AfterRevocation || r.Receipt.Late {
		t.Fatalf("%+v", r)
	}
	if rc := verify(t, root).Witnessed.Receipts; len(rc) != 1 || !rc[0].AfterRevocation {
		t.Fatalf("%+v", rc)
	}
}

func TestIngestNoWitnessReportsPerPoint(t *testing.T) {
	root := t.TempDir()
	lines, _ := chainLines(t, testBinding(), "", started())
	r, err := Ingest(root, vPoint, false, "run-unknown", 1, lines, ingNow)
	if err != nil {
		t.Fatal(err)
	}
	if !r.NoWitness || r.Accepted != 0 {
		t.Fatalf("%+v", r)
	}
	evs, _, err := ReadPointLedger(root, vPoint)
	if err != nil || len(evs) != 1 || evs[0].Reason != ReasonPointRefused {
		t.Fatalf("%+v %v", evs, err)
	}
	if _, err := os.Stat(ReportedPath(root, vPoint, "run-unknown")); err == nil {
		t.Fatal("reported ledger created for an unadmitted run")
	}
}

func TestIngestClosesOnReportedTerminal(t *testing.T) {
	root := t.TempDir()
	b := ingAdmit(t, root)
	lines, head := chainLines(t, b, "", started(), finished())
	r := ingest(t, root, false, 1, lines, ingNow)
	if !r.Closed {
		t.Fatalf("%+v", r)
	}
	v := verify(t, root)
	if !v.Witnessed.Closed || v.Witnessed.FinalIndex != 2 || v.Witnessed.FinalHead != head || v.Witnessed.TerminalStatus != "succeeded" {
		t.Fatalf("%+v", v.Witnessed)
	}
	// a replay does not close twice
	r = ingest(t, root, false, 1, lines, ingNow)
	if r.Closed || countKind(witnessKinds(t, root), KindRunClosed) != 1 {
		t.Fatalf("%+v", r)
	}
}

func TestIngestResumeOverHeldUnreceiptedTail(t *testing.T) {
	root := t.TempDir()
	b := ingAdmit(t, root)
	l1, h1 := chainLines(t, b, "", started())
	ingest(t, root, false, 1, l1, ingNow)
	// Crash window: two lines held past the receipt, never receipted.
	tail, h3 := chainLines(t, b, h1, stepped(), engine.Event{Type: "step_started", Step: "s2"})
	f, err := os.OpenFile(ReportedPath(root, vPoint, vRun), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range tail {
		_, _ = f.Write(append(append([]byte{}, l...), '\n'))
	}
	_ = f.Close()

	// A divergent line at a held index is a fork.
	div, _ := chainLines(t, b, h1, engine.Event{Type: "step_started", Step: "diverge"})
	if r := ingest(t, root, false, 2, div, ingNow); !r.Refused || r.Reason != ReasonReportChain || r.Accepted != 0 {
		t.Fatalf("fork: %+v", r)
	}
	// A pure forward append steps over the tail and continues from its head.
	next, _ := chainLines(t, b, h3, finished())
	r := ingest(t, root, false, 4, next, ingNow)
	if r.Accepted != 1 || r.Refused || !r.Closed || r.Receipt.ThroughIndex != 4 {
		t.Fatalf("forward: %+v", r)
	}
	assertVerifies(t, root)

	// The tail duplicates are acknowledged, not re-appended.
	root2 := t.TempDir()
	b2 := ingAdmit(t, root2)
	ingest(t, root2, false, 1, l1, ingNow)
	f, _ = os.OpenFile(ReportedPath(root2, vPoint, vRun), os.O_APPEND|os.O_WRONLY, 0)
	for _, l := range tail {
		_, _ = f.Write(append(append([]byte{}, l...), '\n'))
	}
	_ = f.Close()
	_ = b2
	r = ingest(t, root2, false, 2, tail, ingNow)
	if r.AlreadyHeld != 2 || r.Accepted != 0 || r.Refused || r.Receipt.ThroughIndex != 3 || r.Receipt.HeadAfter != h3 {
		t.Fatalf("dup: %+v", r)
	}
	assertVerifies(t, root2)
}

func TestIngestAllOrNothing(t *testing.T) {
	root := t.TempDir()
	b := ingAdmit(t, root)
	good, h2 := chainLines(t, b, "", started(), stepped())
	bad := []byte(`{"prev":"` + h2 + `","type":"step_started","binding":{"role":"x"}}`)
	after, _ := chainLines(t, b, h2, stepped())
	r := ingest(t, root, false, 1, append(append([][]byte{}, good...), bad, after[0]), ingNow)
	if r.Accepted != 2 || !r.Refused || r.Receipt.ThroughIndex != 2 || r.Receipt.HeadAfter != h2 {
		t.Fatalf("%+v", r)
	}
	if n, _ := countLines(ReportedPath(root, vPoint, vRun)); n != 2 {
		t.Fatalf("held = %d", n)
	}
	evs := witnessKinds(t, root)
	if countKind(evs, KindReportReceived) != 1 || countKind(evs, KindReportRefused) != 1 {
		t.Fatalf("%+v", evs)
	}
	assertVerifies(t, root)
}

func TestCursorReportsHeldTail(t *testing.T) {
	root := t.TempDir()
	if n, h, err := Cursor(root, vPoint, vRun); err != nil || n != 0 || h != "" {
		t.Fatalf("%d %q %v", n, h, err)
	}
	b := ingAdmit(t, root)
	lines, head := chainLines(t, b, "", started(), stepped())
	ingest(t, root, false, 1, lines, ingNow)
	if n, h, err := Cursor(root, vPoint, vRun); err != nil || n != 2 || h != head {
		t.Fatalf("%d %q %v", n, h, err)
	}
}

func TestIngestReportRefusalsBounded(t *testing.T) {
	root := t.TempDir()
	b := ingAdmit(t, root)
	bad, _ := chainLines(t, b, "", stepped()) // first event is not workflow_started
	for range MaxReportRefusalsPerRun + 5 {
		if r := ingest(t, root, false, 1, bad, ingNow); !r.Refused {
			t.Fatalf("%+v", r)
		}
	}
	evs := witnessKinds(t, root)
	if got := countKind(evs, KindReportRefused); got != MaxReportRefusalsPerRun+1 {
		t.Fatalf("report_refused records = %d", got)
	}
	if !verify(t, root).Witnessed.SuppressionRecorded {
		t.Fatal("suppression not recorded")
	}
}
