package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/points"
)

// The tests in this file drive the real server (real admission door, real
// report and cursor routes, real gated read path) in process. Reports are
// posted with a plain HTTP client as the point's own token; the run is read
// back as the invoker it was admitted for, through the same code the audit
// command uses, so the exit status asserted here is the one an operator sees.

// ingestRun is one admitted run on a stack.
type ingestRun struct {
	s       *admitStack
	id      string
	binding engine.Binding
	cfg     string
}

func admitIngestRun(t *testing.T) *ingestRun {
	t.Helper()
	s := newAdmitStack(t, audPoint)
	res := s.admitOK(t, s.invokerToken(subInvoker), s.pointToken(subOrg), "p-org", "org-operated")
	wevs := s.witnessOf(t, res.RunID)
	return &ingestRun{s: s, id: res.RunID, binding: wevs[0].Binding, cfg: res.ConfigHash}
}

// lines builds raw chain-linked lines for evs after head, bound to the run.
func (r *ingestRun) lines(t *testing.T, head string, evs ...engine.Event) ([][]byte, string) {
	t.Helper()
	var out [][]byte
	for _, e := range evs {
		e.Binding = r.binding
		e.Time = time.Now().UTC()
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

func (r *ingestRun) started() engine.Event {
	return engine.Event{Type: "workflow_started", ConfigHash: r.cfg}
}

func stepEvent(name string) engine.Event { return engine.Event{Type: "step_started", Step: name} }

func finishedEvent() engine.Event { return engine.Event{Type: "workflow_finished", Status: "ok"} }

type ingestReceipt struct {
	ThroughIndex int    `json:"through_index"`
	HeadAfter    string `json:"head_after"`
	Accepted     int    `json:"accepted"`
	AlreadyHeld  int    `json:"already_held"`
	Closed       bool   `json:"closed"`
	Reason       string `json:"reason"`
	// AfterRevocation marks a report received after its point was revoked.
	AfterRevocation bool `json:"after_revocation"`
}

// report posts lines starting at the 1-based from index as the run's point.
func (r *ingestRun) report(t *testing.T, id, from string, lines [][]byte) (int, ingestReceipt) {
	t.Helper()
	body := append(bytes.Join(lines, []byte("\n")), '\n')
	req, err := http.NewRequest(http.MethodPost, r.s.ts.URL+"/v1/points/runs/"+id+"/report", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(pointHeader, "Bearer "+r.s.pointToken(subOrg))
	req.Header.Set("Agenthof-From-Index", from)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	var got ingestReceipt
	// Only the accepted and refused-line answers are receipts; the other
	// statuses carry a plain-text reason.
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusUnprocessableEntity {
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatalf("status %d body %q: %v", resp.StatusCode, raw, err)
		}
	}
	return resp.StatusCode, got
}

func (r *ingestRun) mustReport(t *testing.T, from string, lines [][]byte) ingestReceipt {
	t.Helper()
	code, got := r.report(t, r.id, from, lines)
	if code != http.StatusOK {
		t.Fatalf("report from %s: status %d %+v", from, code, got)
	}
	return got
}

// readBack reads the run as its admitted invoker and returns the view and the
// exit status the audit command gives it.
func (r *ingestRun) readBack(t *testing.T) (apiclient.PointRunView, int) {
	t.Helper()
	token := r.s.invokerToken(subInvoker)
	v, err := apiclient.New(r.s.ts.URL, token, nil).ReadPointRun(t.Context(), r.id)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	outcome, code := auditPointRun(r.s.ts.URL, token, r.id, &out)
	if outcome != pointRunShown || code != pointRunExit(v) {
		t.Fatalf("auditPointRun: outcome %v exit %d (view exit %d)\n%s", outcome, code, pointRunExit(v), out.String())
	}
	return v, code
}

func countWitnessKind(evs []points.WitnessEvent, kind string) int {
	n := 0
	for _, e := range evs {
		if e.Kind == kind {
			n++
		}
	}
	return n
}

// TestIngestEndToEndMovesTheReadBackToComplete reports an admitted run in two
// requests and reads it back after each: not yet reported and unterminated
// before anything arrives, reported and still unterminated once the start
// and a step are held, complete once the terminal is held.
func TestIngestEndToEndMovesTheReadBackToComplete(t *testing.T) {
	r := admitIngestRun(t)

	v, code := r.readBack(t)
	if code != exitUnterminated || v.Reported.Status != apiclient.PointReportedNotYet {
		t.Fatalf("before any report: exit %d, reported %q", code, v.Reported.Status)
	}

	first, head := r.lines(t, "", r.started(), stepEvent("s"))
	got := r.mustReport(t, "1", first)
	if got.ThroughIndex != 2 || got.HeadAfter != head || got.Accepted != 2 || got.Closed {
		t.Fatalf("first receipt %+v, want through 2 head %s", got, head)
	}
	v, code = r.readBack(t)
	if code != exitUnterminated {
		t.Fatalf("a run with no terminal: exit %d, want %d", code, exitUnterminated)
	}
	if v.Reported.Status != apiclient.PointReportedPresent || v.Reported.HeldLines != 2 || v.Witnessed.Receipts != 1 || v.Witnessed.Closed {
		t.Fatalf("after the first report: %+v / %+v", v.Reported, v.Witnessed)
	}

	last, head2 := r.lines(t, head, finishedEvent())
	got = r.mustReport(t, "3", last)
	if got.ThroughIndex != 3 || got.HeadAfter != head2 || got.Accepted != 1 || !got.Closed {
		t.Fatalf("terminal receipt %+v, want through 3 head %s closed", got, head2)
	}
	v, code = r.readBack(t)
	if code != 0 {
		t.Fatalf("a run whose terminal is held: exit %d, want 0 (witnessed %+v)", code, v.Witnessed)
	}
	if v.Witnessed.Verdict != apiclient.CompletenessComplete || !v.Witnessed.Closed || v.Reported.HeldLines != 3 || v.Reported.Status != apiclient.PointReportedPresent {
		t.Fatalf("after the terminal: %+v / %+v", v.Reported, v.Witnessed)
	}

	// The cursor a resuming point reads agrees with the last receipt.
	req, _ := http.NewRequest(http.MethodGet, r.s.ts.URL+"/v1/points/runs/"+r.id+"/cursor", nil)
	req.Header.Set(pointHeader, "Bearer "+r.s.pointToken(subOrg))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var cur struct {
		Index int    `json:"index"`
		Head  string `json:"head"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&cur); err != nil || cur.Index != 3 || cur.Head != head2 {
		t.Fatalf("cursor %+v: %v", cur, err)
	}
	r.s.noPathLeak(t, string(mustJSON(t, v)))
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestIngestEndToEndStreamCutShortReadsIncomplete: a point that reports a
// start and a step and then goes quiet reads as reported and incomplete,
// never as failed or tampered; the witnessed side stays unterminated.
func TestIngestEndToEndStreamCutShortReadsIncomplete(t *testing.T) {
	r := admitIngestRun(t)
	first, _ := r.lines(t, "", r.started(), stepEvent("s"))
	r.mustReport(t, "1", first)
	v, code := r.readBack(t)
	if code != exitUnterminated {
		t.Fatalf("exit %d", code)
	}
	if v.Reported.Status != apiclient.PointReportedPresent || v.Reported.State != points.StateIncomplete || v.Reported.Integrity != points.IntegrityIntact {
		t.Fatalf("reported %+v, want present, incomplete, intact", v.Reported)
	}
	if v.Witnessed.Integrity != points.IntegrityIntact || v.Witnessed.Verdict == apiclient.CompletenessGap {
		t.Fatalf("witnessed %+v", v.Witnessed)
	}
}

// TestIngestEndToEndEditedLineIsRefusedAndRecorded: a line edited after the
// chain was built no longer links; it is refused with the valid prefix kept,
// and the witness ledger records the refusal.
func TestIngestEndToEndEditedLineIsRefusedAndRecorded(t *testing.T) {
	r := admitIngestRun(t)
	lines, _ := r.lines(t, "", r.started(), stepEvent("s"), stepEvent("t"))
	lines[1] = bytes.Replace(lines[1], []byte(`"step":"s"`), []byte(`"step":"x"`), 1)
	code, got := r.report(t, r.id, "1", lines)
	if code != http.StatusUnprocessableEntity || got.Reason == "" || got.Accepted != 2 || got.ThroughIndex != 2 {
		t.Fatalf("status %d %+v, want 422 with the prefix kept", code, got)
	}
	wevs := r.s.witnessOf(t, r.id)
	if countWitnessKind(wevs, points.KindReportRefused) != 1 || countWitnessKind(wevs, points.KindReportReceived) != 1 {
		t.Fatalf("witness kinds: %+v", wevs)
	}
	last := wevs[len(wevs)-1]
	if last.Kind != points.KindReportRefused || last.Reason != points.ReasonReportChain {
		t.Fatalf("witness tail %+v", last)
	}
	v, _ := r.readBack(t)
	if v.Witnessed.Refusals != 1 || v.Reported.HeldLines != 2 {
		t.Fatalf("view: %+v / %+v", v.Witnessed, v.Reported)
	}
}

// TestIngestEndToEndUnadmittedRunIsRefusedOnThePointLedger: a report for a
// run id the point was never admitted for writes no run state; the refusal is
// recorded on the point's own ledger.
func TestIngestEndToEndUnadmittedRunIsRefusedOnThePointLedger(t *testing.T) {
	r := admitIngestRun(t)
	const stranger = "r-0000000000000bad"
	lines, _ := r.lines(t, "", r.started())
	code, _ := r.report(t, stranger, "1", lines)
	if code != http.StatusNotFound {
		t.Fatalf("status %d, want 404", code)
	}
	evs, _, err := points.ReadPointLedger(r.s.root(), "p-org")
	if err != nil || len(evs) != 1 || evs[0].Kind != points.KindPointRefused {
		t.Fatalf("per-point ledger %+v: %v", evs, err)
	}
	if len(r.s.witnesses(t)) != 1 {
		t.Fatalf("witness files: %v", r.s.witnesses(t))
	}
	// The admitted run is untouched.
	if v, _ := r.readBack(t); v.Reported.Status != apiclient.PointReportedNotYet {
		t.Fatalf("reported %+v", v.Reported)
	}
}

// TestIngestEndToEndLineAfterTheTerminalIsRefused: once the terminal is held,
// further lines are refused and the run stays complete.
func TestIngestEndToEndLineAfterTheTerminalIsRefused(t *testing.T) {
	r := admitIngestRun(t)
	lines, head := r.lines(t, "", r.started(), finishedEvent())
	r.mustReport(t, "1", lines)
	more, _ := r.lines(t, head, stepEvent("late"))
	code, got := r.report(t, r.id, "3", more)
	if code != http.StatusUnprocessableEntity || got.Accepted != 0 || got.Reason != points.WhyAfterTerminal {
		t.Fatalf("status %d %+v", code, got)
	}
	v, exit := r.readBack(t)
	if exit != 0 || v.Reported.HeldLines != 2 {
		t.Fatalf("exit %d, held %d", exit, v.Reported.HeldLines)
	}
}

// TestIngestEndToEndSecondLedgerIsAFork: a different line at an index that is
// already held is refused as a fork and the held bytes are unchanged.
func TestIngestEndToEndSecondLedgerIsAFork(t *testing.T) {
	r := admitIngestRun(t)
	lines, _ := r.lines(t, "", r.started(), stepEvent("s"))
	r.mustReport(t, "1", lines)
	other, _ := r.lines(t, "", r.started(), stepEvent("different"))
	code, got := r.report(t, r.id, "1", other)
	if code != http.StatusUnprocessableEntity || got.Reason != points.ReasonReportChain || got.Accepted != 0 {
		t.Fatalf("status %d %+v", code, got)
	}
	// The same lines again are a replay, not a fork.
	if got := r.mustReport(t, "1", lines); got.Accepted != 0 || got.AlreadyHeld != 2 {
		t.Fatalf("replay %+v", got)
	}
	v, _ := r.readBack(t)
	if v.Reported.HeldLines != 2 || v.Reported.State == points.StateFork || v.Reported.State == points.StateBroken {
		t.Fatalf("reported %+v", v.Reported)
	}
	if strings.Contains(string(mustJSON(t, v)), "different") {
		t.Fatal("the refused line's content reached the read-back")
	}
}

// admitOn admits another run for subOrg on the stack, under whichever name the
// client is enrolled by now.
func (r *ingestRun) admitOn(t *testing.T, pointName string) *ingestRun {
	t.Helper()
	res := r.s.admitOK(t, r.s.invokerToken(subInvoker), r.s.pointToken(subOrg), pointName, "org-operated")
	wevs, _, err := points.ReadWitness(r.s.root(), pointName, res.RunID)
	if err != nil {
		t.Fatal(err)
	}
	return &ingestRun{s: r.s, id: res.RunID, binding: wevs[0].Binding, cfg: res.ConfigHash}
}

func (r *ingestRun) revoke(t *testing.T, name string) {
	t.Helper()
	if code, _, stderr := runPoint(r.s.ctl, "ops", "revoke", "--name", name); code != 0 {
		t.Fatalf("revoke %s: %s", name, stderr)
	}
}

func (r *ingestRun) enroll(t *testing.T, name, subject string) {
	t.Helper()
	if code, _, stderr := runPoint(r.s.ctl, "ops", "enroll", "--name", name, "--issuer", r.s.issuer, "--subject", subject, "--class", "org-operated"); code != 0 {
		t.Fatalf("enroll %s: %s", name, stderr)
	}
}

// TestIngestEndToEndSurvivesARename: the point's name is revoked and the same
// client is enrolled under a new one. A run admitted under the old name still
// reports, marked as after the revocation; a run admitted under the new name
// reports unmarked; neither is refused.
func TestIngestEndToEndSurvivesARename(t *testing.T) {
	old := admitIngestRun(t)
	old.revoke(t, "p-org")
	old.enroll(t, "p-new", subOrg)
	fresh := old.admitOn(t, "p-new")

	lines, _ := old.lines(t, "", old.started(), stepEvent("s"))
	got := old.mustReport(t, "1", lines)
	if !got.AfterRevocation || got.Accepted != 2 {
		t.Fatalf("pre-rename run: %+v, want accepted and marked after revocation", got)
	}
	lines, _ = fresh.lines(t, "", fresh.started(), stepEvent("s"))
	got = fresh.mustReport(t, "1", lines)
	if got.AfterRevocation || got.Accepted != 2 {
		t.Fatalf("post-rename run: %+v, want accepted and unmarked", got)
	}
	// Each ledger is held under the name that admitted the run.
	if v, _ := old.readBack(t); v.Reported.HeldLines != 2 {
		t.Fatalf("pre-rename read-back %+v", v.Reported)
	}
	if v, _ := fresh.readBack(t); v.Reported.HeldLines != 2 {
		t.Fatalf("post-rename read-back %+v", v.Reported)
	}
	// A stranger run after the rename is refused on the CURRENT name's ledger.
	if code, _ := fresh.report(t, "r-0000000000000bad", "1", lines[:1]); code != http.StatusNotFound {
		t.Fatalf("unadmitted run: status %d, want 404", code)
	}
	if evs, _, err := points.ReadPointLedger(old.s.root(), "p-new"); err != nil || len(evs) != 1 || evs[0].Kind != points.KindPointRefused {
		t.Fatalf("p-new ledger %+v: %v", evs, err)
	}
	if _, _, err := points.ReadPointLedger(old.s.root(), "p-org"); err == nil {
		t.Fatal("the refusal was recorded against the revoked name")
	}
}

// TestIngestEndToEndRevokedPointReportsItsEarlierRun: a run admitted before
// the revocation reports afterwards, marked.
func TestIngestEndToEndRevokedPointReportsItsEarlierRun(t *testing.T) {
	r := admitIngestRun(t)
	r.revoke(t, "p-org")
	lines, _ := r.lines(t, "", r.started())
	got := r.mustReport(t, "1", lines)
	if !got.AfterRevocation || got.Accepted != 1 {
		t.Fatalf("%+v", got)
	}
}

// TestIngestEndToEndNameReownedByAnotherClientIsRefused: the name moves to a
// different client, so the original client is not enrolled under it: its
// request is a plain 401 and nothing is written or ledgered.
func TestIngestEndToEndNameReownedByAnotherClientIsRefused(t *testing.T) {
	r := admitIngestRun(t)
	r.revoke(t, "p-org")
	r.enroll(t, "p-org", subOther)
	lines, _ := r.lines(t, "", r.started())
	code, _ := r.report(t, r.id, "1", lines)
	if code != http.StatusUnauthorized {
		t.Fatalf("status %d, want 401", code)
	}
	if _, err := os.Stat(points.ReportedPath(r.s.root(), "p-org", r.id)); err == nil {
		t.Fatal("a reported ledger was written")
	}
	if _, _, err := points.ReadPointLedger(r.s.root(), "p-org"); err == nil {
		t.Fatal("a refusal was ledgered for a caller that does not resolve")
	}
	if evs := r.s.witnessOf(t, r.id); len(evs) != 1 {
		t.Fatalf("witness grew: %+v", evs)
	}
}

// TestIngestEndToEndUnreadableWitnessIsAServerFaultNotARefusal: when a name's
// witness cannot be examined, the report is a 500, not a 404, and no refusal
// is ledgered on any name.
func TestIngestEndToEndUnreadableWitnessIsAServerFaultNotARefusal(t *testing.T) {
	old := admitIngestRun(t)
	old.revoke(t, "p-org")
	old.enroll(t, "p-new", subOrg)
	dir := filepath.Dir(points.WitnessPath(old.s.root(), "p-org", old.id))
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if _, err := os.Stat(points.WitnessPath(old.s.root(), "p-org", old.id)); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Skip("cannot make a witness path unreadable here (running as a privileged user?)")
	}
	lines, _ := old.lines(t, "", old.started())
	if code, _ := old.report(t, old.id, "1", lines); code != http.StatusInternalServerError {
		t.Fatalf("status %d, want 500", code)
	}
	for _, name := range []string{"p-org", "p-new"} {
		if _, _, err := points.ReadPointLedger(old.s.root(), name); err == nil {
			t.Fatalf("a refusal was ledgered on %s", name)
		}
	}
}
