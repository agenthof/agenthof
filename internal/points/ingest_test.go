package points

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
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
	ingAdmit(t, root2)
	ingest(t, root2, false, 1, l1, ingNow)
	f, _ = os.OpenFile(ReportedPath(root2, vPoint, vRun), os.O_APPEND|os.O_WRONLY, 0)
	for _, l := range tail {
		_, _ = f.Write(append(append([]byte{}, l...), '\n'))
	}
	_ = f.Close()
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
	if r.Accepted != 2 || !r.Refused || r.Reason != WhyBinding || r.Receipt.ThroughIndex != 2 || r.Receipt.HeadAfter != h2 {
		t.Fatalf("%+v", r)
	}
	if n, _ := countLines(ReportedPath(root, vPoint, vRun)); n != 2 {
		t.Fatalf("held = %d", n)
	}
	evs := witnessKinds(t, root)
	if countKind(evs, KindReportReceived) != 1 || countKind(evs, KindReportRefused) != 1 {
		t.Fatalf("%+v", evs)
	}
	if n := len(evs); evs[n-2].Kind != KindReportReceived || evs[n-1].Kind != KindReportRefused {
		t.Fatalf("receipt must precede refusal: %+v", evs)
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

func appendHeld(t *testing.T, root string, lines [][]byte) {
	t.Helper()
	f, err := os.OpenFile(ReportedPath(root, vPoint, vRun), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range lines {
		_, _ = f.Write(append(append([]byte{}, l...), '\n'))
	}
	_ = f.Close()
}

func TestIngestRefusesEmbeddedNewline(t *testing.T) {
	root := t.TempDir()
	b := ingAdmit(t, root)
	l1, h1 := chainLines(t, b, "", started())
	ingest(t, root, false, 1, l1, ingNow)
	before, _ := os.ReadFile(ReportedPath(root, vPoint, vRun))
	l2, _ := chainLines(t, b, h1, stepped())
	nl := bytes.Replace(l2[0], []byte(","), []byte(",\n"), 1)
	r := ingest(t, root, false, 2, [][]byte{nl}, ingNow)
	if !r.Refused || r.Reason != ReasonReportMalformed || r.Accepted != 0 {
		t.Fatalf("%+v", r)
	}
	after, _ := os.ReadFile(ReportedPath(root, vPoint, vRun))
	if !bytes.Equal(before, after) {
		t.Fatal("held bytes changed")
	}
	assertVerifies(t, root)
	if n, _, err := Cursor(root, vPoint, vRun); err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
}

func TestIngestHealsUnreceiptedTerminalTail(t *testing.T) {
	root := t.TempDir()
	b := ingAdmit(t, root)
	l1, h1 := chainLines(t, b, "", started())
	ingest(t, root, false, 1, l1, ingNow)
	tail, h3 := chainLines(t, b, h1, stepped(), finished())
	appendHeld(t, root, tail)
	held, head, err := Cursor(root, vPoint, vRun)
	if err != nil || held != 3 || head != h3 {
		t.Fatalf("%d %q %v", held, head, err)
	}
	r := ingest(t, root, false, held+1, nil, ingNow)
	if r.Refused || r.Receipt.ThroughIndex != 3 || r.Receipt.HeadAfter != h3 || !r.Closed {
		t.Fatalf("%+v", r)
	}
	w := verify(t, root).Witnessed
	if !w.Closed || w.FinalIndex != 3 || w.FinalHead != h3 {
		t.Fatalf("%+v", w)
	}
	assertVerifies(t, root)
}

func TestIngestRefusesHeldChainContradictingReceipt(t *testing.T) {
	root := t.TempDir()
	b := ingAdmit(t, root)
	lines, _ := chainLines(t, b, "", started(), stepped())
	ingest(t, root, false, 1, lines, ingNow)
	other, _ := chainLines(t, b, "", started(), engine.Event{Type: "step_started", Step: "other"})
	if err := os.WriteFile(ReportedPath(root, vPoint, vRun), append(bytes.Join(other, []byte("\n")), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, from := range []int{1, 3} {
		if _, err := Ingest(root, vPoint, false, vRun, from, nil, ingNow); err == nil {
			t.Fatalf("from %d: contradicting held ledger accepted", from)
		}
	}
	if n := countKind(witnessKinds(t, root), KindReportReceived); n != 1 {
		t.Fatalf("receipts = %d", n)
	}
}

func TestIngestRefusesHeldShorterThanReceipt(t *testing.T) {
	root := t.TempDir()
	b := ingAdmit(t, root)
	lines, _ := chainLines(t, b, "", started(), stepped(), engine.Event{Type: "step_started", Step: "t"})
	ingest(t, root, false, 1, lines, ingNow)
	// The held ledger loses its last two lines, fewer than the witness receipted.
	short := append(append([]byte{}, lines[0]...), '\n')
	if err := os.WriteFile(ReportedPath(root, vPoint, vRun), short, 0o600); err != nil {
		t.Fatal(err)
	}
	witnessBefore := len(witnessKinds(t, root))
	for _, from := range []int{1, 2, 4} {
		if _, err := Ingest(root, vPoint, false, vRun, from, lines[from-1:], ingNow); err == nil {
			t.Fatalf("from %d: a held ledger shorter than its receipt was accepted", from)
		}
	}
	got, err := os.ReadFile(ReportedPath(root, vPoint, vRun))
	if err != nil || !bytes.Equal(got, short) {
		t.Fatalf("held bytes changed: %q %v", got, err)
	}
	if n := len(witnessKinds(t, root)); n != witnessBefore {
		t.Fatalf("witness grew from %d to %d records", witnessBefore, n)
	}
}

func TestIngestRefusedFirstRequestLeavesSilent(t *testing.T) {
	root := t.TempDir()
	b := ingAdmit(t, root)
	bad, _ := chainLines(t, b, "", stepped())
	if r := ingest(t, root, false, 1, bad, ingNow); !r.Refused {
		t.Fatalf("%+v", r)
	}
	gap, _ := chainLines(t, b, "", started())
	if r := ingest(t, root, false, 5, gap, ingNow); !r.Refused {
		t.Fatalf("%+v", r)
	}
	if _, err := os.Stat(ReportedPath(root, vPoint, vRun)); err == nil {
		t.Fatal("reported file created though nothing was accepted")
	}
	if st := verify(t, root).Reported.State; st != StateSilent {
		t.Fatalf("state %q", st)
	}
}

func TestIngestStoresBytesExactly(t *testing.T) {
	root := t.TempDir()
	ingAdmit(t, root)
	line := []byte(`{ "type" : "workflow_started",  "unknown_field": [1,  2],"config_hash":"cfg-abc",` +
		`"binding":{"run_id":"run-0001","workflow":"report","role":"analyst","invoker":{"subject":"dana@example.com"}},` +
		`"time":"2026-12-25T10:00:00Z", "prev":"" }`)
	r := ingest(t, root, false, 1, [][]byte{line}, ingNow)
	if r.Refused || r.Accepted != 1 {
		t.Fatalf("%+v", r)
	}
	got, _ := os.ReadFile(ReportedPath(root, vPoint, vRun))
	if !bytes.Equal(got, append(append([]byte{}, line...), '\n')) {
		t.Fatalf("stored %q", got)
	}
	sum := sha256.Sum256(line)
	if r.Receipt.HeadAfter != hex.EncodeToString(sum[:]) {
		t.Fatal("receipt head is not sha256 of the input bytes")
	}
	assertVerifies(t, root)
}

func TestIngestGapIsRefused(t *testing.T) {
	root := t.TempDir()
	b := ingAdmit(t, root)
	l1, h1 := chainLines(t, b, "", started())
	ingest(t, root, false, 1, l1, ingNow)
	l2, _ := chainLines(t, b, h1, stepped())
	r := ingest(t, root, false, 3, l2, ingNow)
	if !r.Refused || r.Reason != ReasonReportChain || r.Accepted != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestIngestLoneRunRefusedCloses(t *testing.T) {
	root := t.TempDir()
	b := ingAdmit(t, root)
	lines, head := chainLines(t, b, "", engine.Event{Type: "run_refused"})
	r := ingest(t, root, false, 1, lines, ingNow)
	if !r.Closed || r.Refused {
		t.Fatalf("%+v", r)
	}
	w := verify(t, root).Witnessed
	if !w.Closed || w.FinalIndex != 1 || w.FinalHead != head {
		t.Fatalf("%+v", w)
	}
}

func TestIngestRefusesOversizeLine(t *testing.T) {
	root := t.TempDir()
	b := ingAdmit(t, root)
	lines, _ := chainLines(t, b, "", engine.Event{Type: "workflow_started", ConfigHash: vCfg, Reason: string(bytes.Repeat([]byte("x"), maxLedgerLineBytes))})
	r := ingest(t, root, false, 1, lines, ingNow)
	if !r.Refused || r.Reason != ReasonReportMalformed || r.Accepted != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestIngestRefusesSeqLine(t *testing.T) {
	root := t.TempDir()
	b := ingAdmit(t, root)
	lines, _ := chainLines(t, b, "", started())
	seq := append([]byte(`{"seq":1,`), lines[0][1:]...)
	r := ingest(t, root, false, 1, [][]byte{seq}, ingNow)
	if !r.Refused || r.Accepted != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestIngestRefusesDuplicateAndCaseVariantKeys(t *testing.T) {
	root := t.TempDir()
	b := ingAdmit(t, root)
	l1, h1 := chainLines(t, b, "", started())
	ingest(t, root, false, 1, l1, ingNow)
	const bind = `"binding":{"invoker":{"subject":"dana@example.com"},"role":"analyst","workflow":"report","run_id":"run-0001"`
	for name, line := range map[string]string{
		"dup nested":   `{"prev":"` + h1 + `","time":"2026-12-25T10:00:00Z","type":"step_started",` + bind + `,"role":"analyst"}}`,
		"case top key": `{"prev":"` + h1 + `","time":"2026-12-25T10:00:00Z","Type":"step_started",` + bind + `}}`,
	} {
		r := ingest(t, root, false, 2, [][]byte{[]byte(line)}, ingNow)
		if !r.Refused || r.Accepted != 0 {
			t.Fatalf("%s: %+v", name, r)
		}
	}
	assertVerifies(t, root)
}

func TestIngestRefusesNonCanonicalTopLevelKeyWithoutCreatingFile(t *testing.T) {
	root := t.TempDir()
	b := ingAdmit(t, root)
	lines, _ := chainLines(t, b, "", started())
	bad := append([]byte(`{"Extra":1,`), lines[0][1:]...)
	r := ingest(t, root, false, 1, [][]byte{bad}, ingNow)
	if !r.Refused || r.Reason != ReasonReportMalformed || r.Accepted != 0 {
		t.Fatalf("%+v", r)
	}
	if _, err := os.Stat(ReportedPath(root, vPoint, vRun)); err == nil {
		t.Fatal("reported file created by a refused line")
	}
	if st := verify(t, root).Reported.State; st != StateSilent {
		t.Fatalf("state %q", st)
	}
	// a genuine first append still creates the file and chains
	if r := ingest(t, root, false, 1, lines, ingNow); r.Accepted != 1 || r.Refused {
		t.Fatalf("%+v", r)
	}
	assertVerifies(t, root)
}

func appendTorn(t *testing.T, root string, b []byte) {
	t.Helper()
	f, err := os.OpenFile(ReportedPath(root, vPoint, vRun), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(b); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
}

func TestIngestHealsATornReportedTail(t *testing.T) {
	for _, tc := range []struct {
		name string
		from int
	}{{"forward append", 3}, {"empty request", 3}} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			b := ingAdmit(t, root)
			lines, head := chainLines(t, b, "", started(), stepped())
			ingest(t, root, false, 1, lines, ingNow)
			path := ReportedPath(root, vPoint, vRun)
			clean, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			// A crash left half of the next record behind, never receipted.
			appendTorn(t, root, []byte(`{"prev":"`+head[:10]))
			more, _ := chainLines(t, b, head, engine.Event{Type: "step_started", Step: "t"})
			var send [][]byte
			if tc.name == "forward append" {
				send = more
			}
			r := ingest(t, root, false, tc.from, send, ingNow)
			if r.Refused {
				t.Fatalf("refused: %s", r.Reason)
			}
			want := append([]byte{}, clean...)
			if send != nil {
				want = append(want, append(append([]byte{}, more[0]...), '\n')...)
			}
			got, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("held bytes = %q, want %q (%v)", got, want, err)
			}
			assertVerifies(t, root)
		})
	}
}

func TestIngestRefusesWhenTruncatedTailMissesTheReceipt(t *testing.T) {
	root := t.TempDir()
	b := ingAdmit(t, root)
	lines, _ := chainLines(t, b, "", started(), stepped())
	ingest(t, root, false, 1, lines, ingNow)
	// Same length and chain-consistent, but not the bytes the witness receipted,
	// then a torn fragment.
	other, _ := chainLines(t, b, "", started(), engine.Event{Type: "step_started", Step: "other"})
	path := ReportedPath(root, vPoint, vRun)
	held := append(bytes.Join(other, []byte("\n")), '\n')
	held = append(held, []byte(`{"prev":"x`)...)
	if err := os.WriteFile(path, held, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Ingest(root, vPoint, false, vRun, 3, nil, ingNow); err == nil {
		t.Fatal("a torn tail whose prefix misses the receipt was healed")
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, held) {
		t.Fatalf("file changed on a refused heal: %q", got)
	}
}

func TestIngestTornTailWithoutReceiptStaysFailClosed(t *testing.T) {
	root := t.TempDir()
	b := ingAdmit(t, root)
	lines, _ := chainLines(t, b, "", started())
	path := ReportedPath(root, vPoint, vRun)
	held := append(append([]byte{}, lines[0]...), []byte("\n{\"prev\":\"x")...)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, held, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Ingest(root, vPoint, false, vRun, 1, lines, ingNow); err == nil {
		t.Fatal("torn tail with no receipt was healed")
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, held) {
		t.Fatalf("file changed: %q", got)
	}
}

func TestIngestHeldShorterThanReceiptStillFailsClosed(t *testing.T) {
	root := t.TempDir()
	b := ingAdmit(t, root)
	lines, _ := chainLines(t, b, "", started(), stepped(), engine.Event{Type: "step_started", Step: "t"})
	ingest(t, root, false, 1, lines, ingNow)
	// Shorter than the receipt AND torn: the heal must not paper over it.
	held := append(append([]byte{}, lines[0]...), []byte("\n{\"prev\":\"x")...)
	path := ReportedPath(root, vPoint, vRun)
	if err := os.WriteFile(path, held, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Ingest(root, vPoint, false, vRun, 4, nil, ingNow); err == nil {
		t.Fatal("held shorter than receipt accepted")
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, held) {
		t.Fatalf("file changed: %q", got)
	}
}

func kindSet(t *testing.T, root string) map[string]bool {
	t.Helper()
	m := map[string]bool{}
	for _, e := range witnessKinds(t, root) {
		m[e.Kind] = true
	}
	return m
}

func TestIngestHealKeepsAWholeUnreceiptedLineAndReportsTheCut(t *testing.T) {
	root := t.TempDir()
	b := ingAdmit(t, root)
	lines, head := chainLines(t, b, "", started(), stepped())
	ingest(t, root, false, 1, lines, ingNow)
	// A whole line a crash left before its receipt, then a half-written one.
	more, _ := chainLines(t, b, head, engine.Event{Type: "step_started", Step: "t"})
	appendHeld(t, root, more)
	frag := []byte(`{"prev":"abc`)
	appendTorn(t, root, frag)
	kinds := kindSet(t, root)
	r := ingest(t, root, false, 4, nil, ingNow)
	if r.Refused || r.Receipt.ThroughIndex != 3 {
		t.Fatalf("whole line not receipted: %+v", r)
	}
	sum := sha256.Sum256(frag)
	if r.TornCutBytes != int64(len(frag)) || r.TornCutSHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("cut report = %d %s", r.TornCutBytes, r.TornCutSHA256)
	}
	want := append(append([]byte{}, bytes.Join(append(append([][]byte{}, lines...), more...), []byte("\n"))...), '\n')
	if got, _ := os.ReadFile(ReportedPath(root, vPoint, vRun)); !bytes.Equal(got, want) {
		t.Fatalf("held bytes = %q", got)
	}
	for k := range kindSet(t, root) {
		if !kinds[k] {
			t.Fatalf("heal introduced witness kind %q", k)
		}
	}
}

func TestIngestLeavesACompleteBadFinalLineAlone(t *testing.T) {
	root := t.TempDir()
	b := ingAdmit(t, root)
	lines, _ := chainLines(t, b, "", started(), stepped())
	ingest(t, root, false, 1, lines, ingNow)
	appendTorn(t, root, []byte("{oops\n"))
	path := ReportedPath(root, vPoint, vRun)
	before, _ := os.ReadFile(path)
	r, err := Ingest(root, vPoint, false, vRun, 3, nil, ingNow)
	if err == nil || r.TornCutBytes != 0 {
		t.Fatalf("complete bad line was healed: %+v %v", r, err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, before) {
		t.Fatalf("file changed: %q", got)
	}
}

func TestIngestLeavesAMidChainBreakAlone(t *testing.T) {
	root := t.TempDir()
	b := ingAdmit(t, root)
	lines, _ := chainLines(t, b, "", started(), stepped())
	ingest(t, root, false, 1, lines, ingNow)
	held := append(append([]byte{}, lines[0]...), []byte("\n{oops\n")...)
	held = append(append(held, lines[1]...), []byte("\n{\"prev\":\"x")...)
	path := ReportedPath(root, vPoint, vRun)
	if err := os.WriteFile(path, held, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Ingest(root, vPoint, false, vRun, 3, nil, ingNow); err == nil {
		t.Fatal("mid-chain break accepted")
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, held) {
		t.Fatalf("file changed: %q", got)
	}
}

func TestIngestHealsATornTailWithNUL(t *testing.T) {
	root := t.TempDir()
	b := ingAdmit(t, root)
	lines, head := chainLines(t, b, "", started(), stepped())
	ingest(t, root, false, 1, lines, ingNow)
	appendTorn(t, root, []byte("\x00\x00\n"))
	more, _ := chainLines(t, b, head, engine.Event{Type: "step_started", Step: "t"})
	if r := ingest(t, root, false, 3, more, ingNow); r.Refused || r.TornCutBytes != 3 {
		t.Fatalf("%+v", r)
	}
	assertVerifies(t, root)
}

func TestRunClosedReportsTheClose(t *testing.T) {
	root := t.TempDir()
	b := ingAdmit(t, root)
	if closed, err := RunClosed(root, vPoint, vRun); err != nil || closed {
		t.Fatalf("fresh run: %v %v", closed, err)
	}
	l1, h1 := chainLines(t, b, "", started())
	ingest(t, root, false, 1, l1, ingNow)
	if closed, err := RunClosed(root, vPoint, vRun); err != nil || closed {
		t.Fatalf("after a non-terminal receipt: %v %v", closed, err)
	}
	// Lines held past the last receipt with a terminal tail: not closed.
	tail, _ := chainLines(t, b, h1, stepped(), finished())
	appendHeld(t, root, tail)
	if closed, err := RunClosed(root, vPoint, vRun); err != nil || closed {
		t.Fatalf("unreceipted tail: %v %v", closed, err)
	}
	ingest(t, root, false, 4, nil, ingNow)
	if closed, err := RunClosed(root, vPoint, vRun); err != nil || !closed {
		t.Fatalf("after the empty request: %v %v", closed, err)
	}
}

// closedRun ingests a finished run so the witness is closed.
func closedRun(t *testing.T, root string) (head string) {
	t.Helper()
	b := ingAdmit(t, root)
	lines, h := chainLines(t, b, "", started(), finished())
	if r := ingest(t, root, false, 1, lines, ingNow); !r.Closed {
		t.Fatalf("not closed: %+v", r)
	}
	return h
}

func TestAnchorCandidatesSkipsOpenAndAnchored(t *testing.T) {
	root := t.TempDir()
	if refs, err := AnchorCandidates(root); err != nil || refs != nil {
		t.Fatalf("absent points: %v %v", refs, err)
	}
	closedRun(t, root)
	refs, err := AnchorCandidates(root)
	want := []RunRef{{vPoint, vRun}}
	if err != nil || len(refs) != 1 || refs[0] != want[0] {
		t.Fatalf("closed run: %v %v", refs, err)
	}
	// an open run (admitted, one line held, not closed) is not a candidate
	b := testBinding()
	b.RunID = "run-0002"
	w, err := OpenWitness(root, vPoint, b)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.AppendAdmitted(vCfg, "standard", vCfg, ingNow.Add(time.Hour), time.Time{}, false); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	l, _ := chainLines(t, b, "", started())
	if _, err := Ingest(root, vPoint, false, "run-0002", 1, l, ingNow); err != nil {
		t.Fatal(err)
	}
	if refs, _ = AnchorCandidates(root); len(refs) != 1 {
		t.Fatalf("open run listed: %v", refs)
	}
	// an anchored run is not a candidate
	if err := os.WriteFile(AnchorPath(root, vPoint, vRun), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if refs, _ = AnchorCandidates(root); len(refs) != 0 {
		t.Fatalf("anchored run listed: %v", refs)
	}
}

func TestAnchorableRequiresWitnessClosedHeadMatch(t *testing.T) {
	root := t.TempDir()
	closedRun(t, root)
	lp, pp, ok, why := Anchorable(root, vPoint, vRun)
	if !ok || lp != ReportedPath(root, vPoint, vRun) || pp != AnchorPath(root, vPoint, vRun) {
		t.Fatalf("closed+matching: %v %q %q %q", ok, lp, pp, why)
	}

	// witness not closed
	open := t.TempDir()
	b := ingAdmit(t, open)
	l, _ := chainLines(t, b, "", started(), finished())
	if err := os.MkdirAll(filepath.Dir(ReportedPath(open, vPoint, vRun)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ReportedPath(open, vPoint, vRun), append(bytes.Join(l, []byte("\n")), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, _ := Anchorable(open, vPoint, vRun); ok {
		t.Fatal("anchorable with the witness not closed")
	}

	// FinalHead mismatch: close the witness against a different head
	mm := t.TempDir()
	b = ingAdmit(t, mm)
	l, _ = chainLines(t, b, "", started(), finished())
	if err := os.MkdirAll(filepath.Dir(ReportedPath(mm, vPoint, vRun)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ReportedPath(mm, vPoint, vRun), append(bytes.Join(l, []byte("\n")), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	w, err := OpenWitnessExisting(mm, vPoint, vRun)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.AppendClosed(2, strings.Repeat("0", 64), "workflow_finished"); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	if _, _, ok, _ := Anchorable(mm, vPoint, vRun); ok {
		t.Fatal("anchorable with a mismatched FinalHead")
	}

	// torn reported tail
	f, err := os.OpenFile(ReportedPath(root, vPoint, vRun), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"torn":`)
	_ = f.Close()
	if _, _, ok, _ := Anchorable(root, vPoint, vRun); ok {
		t.Fatal("anchorable with a torn reported ledger")
	}
}

// ingAdmitAs witnesses an admission under b (rather than the default root
// binding) and returns it.
func ingAdmitAs(t *testing.T, root string, b engine.Binding, isAsk bool) engine.Binding {
	t.Helper()
	w, err := OpenWitness(root, vPoint, b)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.AppendAdmitted(vCfg, "standard", vCfg, ingNow.Add(time.Hour), time.Time{}, isAsk); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	return b
}

func TestIngestAcceptsChildAdmittedBinding(t *testing.T) {
	root := t.TempDir()
	b := testBinding()
	b.ParentRunID, b.Depth = "run-parent", 1
	ingAdmitAs(t, root, b, false)
	lines, head := chainLines(t, b, "", started(), finished())
	r := ingest(t, root, false, 1, lines, ingNow)
	if r.Refused || r.Accepted != 2 || !r.Closed || r.Receipt.ThroughIndex != 2 || r.Receipt.HeadAfter != head {
		t.Fatalf("%+v", r)
	}
	if n := countKind(witnessKinds(t, root), KindReportReceived); n != 1 {
		t.Fatalf("receipts = %d", n)
	}
	if w := verify(t, root).Witnessed; !w.Closed || w.FinalHead != head {
		t.Fatalf("%+v", w)
	}
	assertVerifies(t, root)
}

func TestIngestAcceptsAskOrchestratorBinding(t *testing.T) {
	root := t.TempDir()
	b := testBinding()
	b.Role, b.Workflow = "orchestrator", "ask"
	ingAdmitAs(t, root, b, true)
	lines, head := chainLines(t, b, "", started(), finished())
	r := ingest(t, root, false, 1, lines, ingNow)
	if r.Refused || r.Accepted != 2 || !r.Closed || r.Receipt.HeadAfter != head {
		t.Fatalf("%+v", r)
	}
	if w := verify(t, root).Witnessed; !w.Closed || w.FinalHead != head {
		t.Fatalf("%+v", w)
	}
	assertVerifies(t, root)
}

func TestIngestAcceptsLoneRunRefusedChild(t *testing.T) {
	root := t.TempDir()
	b := testBinding()
	b.ParentRunID, b.Depth = "run-parent", 1
	ingAdmitAs(t, root, b, false)
	lines, head := chainLines(t, b, "", engine.Event{Type: "run_refused"})
	r := ingest(t, root, false, 1, lines, ingNow)
	if r.Refused || r.Accepted != 1 || !r.Closed {
		t.Fatalf("%+v", r)
	}
	if w := verify(t, root).Witnessed; !w.Closed || w.FinalIndex != 1 || w.FinalHead != head {
		t.Fatalf("%+v", w)
	}
}
