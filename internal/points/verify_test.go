package points

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/ledger"
)

const vPoint, vRun, vCfg = "p1", "run-0001", "cfg-abc"

// admit writes a witness ledger with the admission (and optional extras).
func admit(t *testing.T, root string, b engine.Binding, extra func(*WitnessLog)) {
	t.Helper()
	w, err := OpenWitness(root, vPoint, b)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.AppendAdmitted(vCfg, "standard", vCfg, time.Time{}, time.Time{}, false); err != nil {
		t.Fatal(err)
	}
	if extra != nil {
		extra(w)
	}
	_ = w.Close()
}

// report writes the reported ledger: each event gets b unless it carries one.
func report(t *testing.T, root string, b engine.Binding, evs ...engine.Event) []string {
	t.Helper()
	dir := filepath.Dir(ReportedPath(root, vPoint, vRun))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	l, err := engine.OpenLog(dir, vRun)
	if err != nil {
		t.Fatal(err)
	}
	var heads []string
	for _, e := range evs {
		if e.Binding.RunID == "" {
			e.Binding = b
		}
		if err := l.Append(e); err != nil {
			t.Fatal(err)
		}
		heads = append(heads, l.Head())
	}
	_ = l.Close()
	return heads
}

func started() engine.Event  { return engine.Event{Type: "workflow_started", ConfigHash: vCfg} }
func stepped() engine.Event  { return engine.Event{Type: "step_started", Step: "s1"} }
func finished() engine.Event { return engine.Event{Type: "workflow_finished", Status: "succeeded"} }

func verify(t *testing.T, root string) Result {
	t.Helper()
	r, err := VerifyReport(root, vPoint, vRun)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestVerifyReportHappyPathTwoClasses(t *testing.T) {
	root := t.TempDir()
	b := testBinding()
	heads := report(t, root, b, started(), stepped(), finished())
	admit(t, root, b, func(w *WitnessLog) {
		_ = w.AppendReportReceived(3, heads[2], time.Now(), false, false)
		_ = w.AppendClosed(3, heads[2], "succeeded")
	})
	r := verify(t, root)
	if r.Reported.State != StateFinished || len(r.Reported.Events) != 3 || r.Failed() {
		t.Fatalf("%+v", r.Reported)
	}
	if len(r.Witnessed.Receipts) != 1 || r.Witnessed.Receipts[0].ThroughIndex != 3 {
		t.Fatalf("%+v", r.Witnessed)
	}
	var buf bytes.Buffer
	r.Render(&buf)
	out := buf.String()
	for _, want := range []string{"witnessed (", "reported (", "dana@example.com", "through line 3", "finished (reported)"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	for _, ln := range strings.Split(out, "\n") {
		if s := strings.ToLower(strings.TrimSpace(ln)); s == "ok" || s == "verified" || s == "verified: ok" {
			t.Errorf("collapsed verdict line %q", ln)
		}
	}
	if strings.Index(out, "witnessed (") > strings.Index(out, "reported (") {
		t.Error("classes out of order")
	}
}

func TestVerifyReportBindingDiffers(t *testing.T) {
	root := t.TempDir()
	b := testBinding()
	bad := b
	bad.Role = "other"
	report(t, root, b, started(), engine.Event{Type: "step_started", Binding: bad})
	admit(t, root, b, nil)
	r := verify(t, root)
	if r.Reported.State != StateRefused || r.Reported.Line != 2 || r.Reported.Reason != WhyBinding || len(r.Reported.Events) != 1 {
		t.Fatalf("%+v", r.Reported)
	}
	if !r.Failed() {
		t.Error("should fail")
	}
}

func TestVerifyReportChildMissingParentLinkRefused(t *testing.T) {
	root := t.TempDir()
	child := testBinding()
	child.ParentRunID, child.Depth = "run-0000", 1
	admit(t, root, child, nil)
	root2 := testBinding() // reported without parent_run_id/depth
	report(t, root, root2, started())
	r := verify(t, root)
	if r.Reported.State != StateRefused || r.Reported.Reason != WhyBinding {
		t.Fatalf("%+v", r.Reported)
	}
	// And a faithful child ledger is accepted.
	root = t.TempDir()
	admit(t, root, child, nil)
	report(t, root, child, started(), finished())
	if r := verify(t, root); r.Reported.State != StateFinished {
		t.Fatalf("%+v", r.Reported)
	}
}

func TestVerifyReportFirstEventRules(t *testing.T) {
	root := t.TempDir()
	b := testBinding()
	report(t, root, b, stepped())
	admit(t, root, b, nil)
	if r := verify(t, root); r.Reported.State != StateRefused || r.Reported.Reason != WhyFirstEvent || r.Reported.Line != 1 {
		t.Fatalf("%+v", r.Reported)
	}
	root = t.TempDir()
	report(t, root, b, engine.Event{Type: "workflow_started", ConfigHash: "other"})
	admit(t, root, b, nil)
	if r := verify(t, root); r.Reported.Reason != WhyConfigHash {
		t.Fatalf("%+v", r.Reported)
	}
}

func TestVerifyReportLoneRunRefusedAccepted(t *testing.T) {
	root := t.TempDir()
	b := testBinding()
	report(t, root, b, engine.Event{Type: "run_refused", Reason: "no"})
	admit(t, root, b, nil)
	r := verify(t, root)
	if r.Reported.State != StateRefusedRun || r.Failed() {
		t.Fatalf("%+v", r.Reported)
	}
	var buf bytes.Buffer
	r.Render(&buf)
	if !strings.Contains(buf.String(), "exactly one run_refused") {
		t.Error(buf.String())
	}
	// A line after the lone run_refused is refused.
	root = t.TempDir()
	report(t, root, b, engine.Event{Type: "run_refused"}, stepped())
	admit(t, root, b, nil)
	if r := verify(t, root); r.Reported.State != StateRefused || r.Reported.Reason != WhyAfterTerminal {
		t.Fatalf("%+v", r.Reported)
	}
}

func TestVerifyReportLineAfterFinishedRefused(t *testing.T) {
	root := t.TempDir()
	b := testBinding()
	report(t, root, b, started(), finished(), stepped())
	admit(t, root, b, nil)
	r := verify(t, root)
	if r.Reported.State != StateRefused || r.Reported.Reason != WhyAfterTerminal || r.Reported.Line != 3 || len(r.Reported.Events) != 2 {
		t.Fatalf("%+v", r.Reported)
	}
}

func TestVerifyReportNonCanonicalNestedKeyRefused(t *testing.T) {
	root := t.TempDir()
	b := testBinding()
	report(t, root, b, started())
	admit(t, root, b, nil)
	// Append, by hand, a chain-valid line whose binding.invoker has a
	// non-canonical key.
	p := ReportedPath(root, vPoint, vRun)
	l := mustOpenRaw(t, p)
	line := `{"prev":"` + l + `","time":"2026-12-24T10:00:00Z","type":"step_started","binding":{"invoker":{"Subject":"dana@example.com"},"role":"analyst","workflow":"report","run_id":"run-0001"}}`
	appendRaw(t, p, line)
	r := verify(t, root)
	if r.Reported.State != StateRefused || r.Reported.Reason != WhyMalformed || r.Reported.Line != 2 {
		t.Fatalf("%+v", r.Reported)
	}
	if len(r.Reported.Events) != 1 {
		t.Fatalf("untrusted line kept: %+v", r.Reported.Events)
	}
}

func TestVerifyReportTamperedByteIsBroken(t *testing.T) {
	root := t.TempDir()
	b := testBinding()
	report(t, root, b, started(), stepped(), finished())
	admit(t, root, b, nil)
	p := ReportedPath(root, vPoint, vRun)
	data, _ := os.ReadFile(p)
	data = bytes.Replace(data, []byte("s1"), []byte("s2"), 1)
	_ = os.WriteFile(p, data, 0o644)
	r := verify(t, root)
	if r.Reported.State != StateBroken || !r.Failed() {
		t.Fatalf("%+v", r.Reported)
	}
}

func TestVerifyReportForkAgainstReceipt(t *testing.T) {
	root := t.TempDir()
	b := testBinding()
	report(t, root, b, started(), stepped())
	admit(t, root, b, func(w *WitnessLog) {
		// The control plane received a different history through line 2.
		_ = w.AppendReportReceived(2, strings.Repeat("a", 64), time.Now(), false, false)
	})
	r := verify(t, root)
	if r.Reported.State != StateFork || !r.Failed() {
		t.Fatalf("%+v", r.Reported)
	}
	// Mid-ledger receipt also checks.
	root = t.TempDir()
	report(t, root, b, started(), stepped())
	admit(t, root, b, func(w *WitnessLog) {
		_ = w.AppendReportReceived(1, strings.Repeat("a", 64), time.Now(), false, false)
	})
	if r := verify(t, root); r.Reported.State != StateFork {
		t.Fatalf("%+v", r.Reported)
	}
}

func TestVerifyReportTruncatedIsIncompleteNotTampered(t *testing.T) {
	root := t.TempDir()
	b := testBinding()
	heads := report(t, root, b, started(), stepped())
	admit(t, root, b, func(w *WitnessLog) {
		_ = w.AppendReportReceived(1, heads[0], time.Now(), false, false)
	})
	// Cut the last line off cleanly, then mid-line.
	p := ReportedPath(root, vPoint, vRun)
	data, _ := os.ReadFile(p)
	cut := bytes.LastIndexByte(data[:len(data)-1], '\n') + 1
	for _, d := range [][]byte{data[:cut], data[:len(data)-7]} {
		_ = os.WriteFile(p, d, 0o644)
		r := verify(t, root)
		if r.Reported.State != StateIncomplete || r.Failed() {
			t.Fatalf("%+v", r.Reported)
		}
		var buf bytes.Buffer
		r.Render(&buf)
		if !strings.Contains(buf.String(), "incomplete (reported)") || strings.Contains(buf.String(), "tamper") {
			t.Error(buf.String())
		}
	}
}

func TestVerifyReportSilent(t *testing.T) {
	root := t.TempDir()
	admit(t, root, testBinding(), nil)
	r := verify(t, root)
	if r.Reported.State != StateSilent || r.Failed() {
		t.Fatalf("%+v", r.Reported)
	}
	var buf bytes.Buffer
	r.Render(&buf)
	if !strings.Contains(buf.String(), "silent") || strings.Contains(buf.String(), "tamper") {
		t.Error(buf.String())
	}
}

func TestVerifyReportNoWitnessIsError(t *testing.T) {
	_, err := VerifyReport(t.TempDir(), vPoint, vRun)
	if !errors.Is(err, ErrNotVerifiable) {
		t.Fatalf("err=%v", err)
	}
}

func TestVerifyReportRefusalsCountedFromRecords(t *testing.T) {
	root := t.TempDir()
	admit(t, root, testBinding(), func(w *WitnessLog) {
		for i := 0; i < MaxReportRefusalsPerRun+5; i++ {
			_ = w.AppendReportRefused(ReasonReportMalformed)
		}
	})
	r := verify(t, root)
	if r.Witnessed.Refusals != MaxReportRefusalsPerRun || !r.Witnessed.SuppressionRecorded {
		t.Fatalf("%+v", r.Witnessed)
	}
	root = t.TempDir()
	admit(t, root, testBinding(), func(w *WitnessLog) {
		_ = w.AppendReportRefused(ReasonReportMalformed)
		_ = w.AppendReportRefused(ReasonReportChain)
		_ = w.AppendReportRefused(ReasonReportMalformed)
	})
	if r := verify(t, root); r.Witnessed.Refusals != 3 || r.Witnessed.SuppressionRecorded {
		t.Fatalf("%+v", r.Witnessed)
	}
}

// mustOpenRaw returns the prev-hash (head) of the ledger at p.
func mustOpenRaw(t *testing.T, p string) string {
	t.Helper()
	_, head, err := ledgerRead(p)
	if err != nil {
		t.Fatal(err)
	}
	return head
}

func appendRaw(t *testing.T, p, line string) {
	t.Helper()
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err := f.WriteString(line + "\n"); err != nil {
		t.Fatal(err)
	}
}

func ledgerRead(p string) (int, string, error) {
	recs, head, err := ledger.ReadVerify(p, ledger.Unlocked)
	return len(recs), head.Hash, err
}

func TestVerifyReportChildUsesRootConfigHash(t *testing.T) {
	child := testBinding()
	child.ParentRunID, child.Depth = "run-0000", 1
	admitChild := func(root string) {
		w, err := OpenWitness(root, vPoint, child)
		if err != nil {
			t.Fatal(err)
		}
		// A child's admission carries the ROOT's config hash; the install
		// that supplied the enabled-state is a different hash.
		if err := w.AppendAdmitted(vCfg, "standard", "install-xyz", time.Time{}, time.Time{}, false); err != nil {
			t.Fatal(err)
		}
		_ = w.Close()
	}
	root := t.TempDir()
	admitChild(root)
	report(t, root, child, started())
	if r := verify(t, root); r.Reported.State != StateIncomplete {
		t.Fatalf("root hash refused: %+v", r.Reported)
	}
	root = t.TempDir()
	admitChild(root)
	report(t, root, child, engine.Event{Type: "workflow_started", ConfigHash: "install-xyz"})
	if r := verify(t, root); r.Reported.State != StateRefused || r.Reported.Reason != WhyConfigHash {
		t.Fatalf("install hash accepted: %+v", r.Reported)
	}
}

func TestVerifyReportTornTailAfterTerminalShown(t *testing.T) {
	root := t.TempDir()
	b := testBinding()
	report(t, root, b, started(), finished())
	admit(t, root, b, nil)
	p := ReportedPath(root, vPoint, vRun)
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"prev":"abc","type":"step_sta`)
	_ = f.Close()
	r := verify(t, root)
	if r.Reported.State != StateFinished || r.Reported.Integrity != IntegrityTorn {
		t.Fatalf("%+v", r.Reported)
	}
	var buf bytes.Buffer
	r.Render(&buf)
	if !strings.Contains(buf.String(), "finished (reported)") || !strings.Contains(buf.String(), "torn:") {
		t.Error(buf.String())
	}
}

func renderOf(r Result) string {
	var buf bytes.Buffer
	r.Render(&buf)
	return buf.String()
}

func TestVerifyReportMissingFileAfterReceiptIsNotSilent(t *testing.T) {
	b := testBinding()
	for name, extra := range map[string]func(*WitnessLog){
		"receipt": func(w *WitnessLog) {
			_ = w.AppendReportReceived(2, strings.Repeat("a", 64), time.Now(), false, false)
		},
		"closed": func(w *WitnessLog) { _ = w.AppendClosed(2, strings.Repeat("a", 64), "succeeded") },
	} {
		root := t.TempDir()
		admit(t, root, b, extra)
		r := verify(t, root)
		if r.Reported.State != StateMissing || !r.Failed() {
			t.Fatalf("%s: %+v", name, r.Reported)
		}
		out := renderOf(r)
		if strings.Contains(out, "silent") || !strings.Contains(out, "recorded receiving through line 2 but holds no reported ledger") {
			t.Errorf("%s: %s", name, out)
		}
	}
}

func TestVerifyReportHeldShorterThanReceiptIsHonest(t *testing.T) {
	root := t.TempDir()
	b := testBinding()
	report(t, root, b, started(), stepped())
	admit(t, root, b, func(w *WitnessLog) {
		_ = w.AppendReportReceived(3, strings.Repeat("a", 64), time.Now(), false, false)
	})
	r := verify(t, root)
	if r.Reported.State != StateIncomplete || r.Failed() {
		t.Fatalf("%+v", r.Reported)
	}
	out := renderOf(r)
	if strings.Contains(out, "no terminal event yet") || !strings.Contains(out, "recorded receiving through line 3 but the held ledger has only 2") {
		t.Error(out)
	}
}

func TestVerifyReportHeldBeyondReceiptIsNoted(t *testing.T) {
	b := testBinding()
	root := t.TempDir()
	heads := report(t, root, b, started(), stepped(), finished())
	admit(t, root, b, func(w *WitnessLog) {
		_ = w.AppendReportReceived(1, heads[0], time.Now(), false, false)
	})
	r := verify(t, root)
	if r.Failed() || !strings.Contains(renderOf(r), "lines 2..3 are held but no receipt covers them") {
		t.Errorf("%s", renderOf(r))
	}
	root = t.TempDir()
	report(t, root, b, started(), stepped())
	admit(t, root, b, nil)
	r = verify(t, root)
	if r.Failed() || !strings.Contains(renderOf(r), "lines 1..2 are held but no receipt covers them") {
		t.Errorf("%s", renderOf(r))
	}
}

func TestVerifyReportUnreadableReportedFileIsAnError(t *testing.T) {
	root := t.TempDir()
	admit(t, root, testBinding(), nil)
	if err := os.MkdirAll(ReportedPath(root, vPoint, vRun), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyReport(root, vPoint, vRun); err == nil {
		t.Fatal("unreadable reported file must be an error, not a verdict")
	}
}

func TestRenderBrokenWitnessSaysReportedNotJudged(t *testing.T) {
	root := t.TempDir()
	b := testBinding()
	report(t, root, b, started())
	admit(t, root, b, func(w *WitnessLog) {
		_ = w.AppendReportReceived(1, strings.Repeat("a", 64), time.Now(), false, false)
	})
	p := WitnessPath(root, vPoint, vRun)
	data, _ := os.ReadFile(p)
	data = bytes.Replace(data, []byte(vCfg), []byte("cfg-xyz"), 1)
	_ = os.WriteFile(p, data, 0o644)
	r := verify(t, root)
	if !r.Failed() || !strings.Contains(renderOf(r), "not judged: the witness ledger did not verify") {
		t.Errorf("%s", renderOf(r))
	}
}

func TestResultJSONKeysAreSnakeCase(t *testing.T) {
	root := t.TempDir()
	admit(t, root, testBinding(), nil)
	b, err := json.Marshal(verify(t, root))
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{`"run_id"`, `"witnessed"`, `"reported"`, `"state"`, `"integrity"`, `"suppression_recorded"`, `"completeness_detail"`} {
		if !bytes.Contains(b, []byte(k)) {
			t.Errorf("missing %s in %s", k, b)
		}
	}
	if bytes.Contains(b, []byte(`"State"`)) || bytes.Contains(b, []byte(`"Hash"`)) {
		t.Errorf("exported-name key leaked: %s", b)
	}
}

func TestSetCompletenessStripsControlCharacters(t *testing.T) {
	var r Result
	r.SetCompleteness("gap", "step s1\n\x1b[31mwitnessed: closed\x00")
	if strings.ContainsAny(r.Reported.CompletenessDetail, "\n\x1b\x00") {
		t.Errorf("%q", r.Reported.CompletenessDetail)
	}
}
