package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/anchor"
	"github.com/agenthof/agenthof/internal/anchor/anchortest"
	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/ledger"
	"github.com/agenthof/agenthof/internal/points"
	"github.com/agenthof/agenthof/internal/sidecar"
)

const testRunID = "r-0123456789abcdef"

// runsBackend is a Stub that counts its Submits and can be told to fail them,
// since the shared Stub's Fail gates only Verify.
type runsBackend struct {
	*anchortest.Stub
	mu        sync.Mutex
	submits   int
	submitErr error
	onSubmit  func()
}

func (b *runsBackend) Submit(ctx context.Context, h anchor.Head) (anchor.Receipt, error) {
	b.mu.Lock()
	b.submits++
	err, hook := b.submitErr, b.onSubmit
	b.mu.Unlock()
	if hook != nil {
		hook()
	}
	if err != nil {
		return anchor.Receipt{}, err
	}
	return b.Stub.Submit(ctx, h)
}

func (b *runsBackend) count() int { b.mu.Lock(); defer b.mu.Unlock(); return b.submits }

// useRunsBackend routes every backend construction to one runsBackend.
func useRunsBackend(t *testing.T) *runsBackend {
	t.Helper()
	b := &runsBackend{Stub: anchortest.NewStub([]byte("test-secret"))}
	prev := newAnchorBackend
	newAnchorBackend = func(backendSpec) (anchor.Backend, error) { return b, nil }
	t.Cleanup(func() { newAnchorBackend = prev })
	return b
}

// runsFixture is an applied root with run anchoring on and one finished run.
type runsFixture struct {
	ctl, logDir, id string
}

func newRunsFixture(t *testing.T) runsFixture {
	t.Helper()
	t.Setenv("AGENTHOF_TOKEN", "")
	t.Setenv("AGENTHOF_LOG_LEVEL", "")
	t.Setenv("AGENTHOF_LOG_FORMAT", "")
	ctl := applied(t, anchorSample(t))
	writeIntegrity(t, ctl, "anchor: tlog\nanchor_backend:\n  url: http://stub.invalid\nanchor_runs: on-demand\n")
	logDir := t.TempDir()
	writeRunLedger(t, logDir, testRunID,
		engine.Event{Type: "workflow_started"},
		engine.Event{Type: "step_started", Step: "a"},
		engine.Event{Type: "workflow_finished", Status: "succeeded"})
	return runsFixture{ctl: ctl, logDir: logDir, id: testRunID}
}

func (f runsFixture) args(extra ...string) []string {
	return append([]string{"--control-log", f.ctl, "--as", "dana@example.com", "--groups", "platform-eng", "--log-dir", f.logDir}, extra...)
}

// anchorCmd drives cmdAuditAnchor with separate stdout and stderr.
func anchorCmd(args []string) (code int, stdout, stderr string) {
	var out, errb bytes.Buffer
	code = cmdAuditAnchor(args, &out, &errb)
	return code, out.String(), errb.String()
}

func lastControl(t *testing.T, ctl string) control.DecodedEvent {
	t.Helper()
	recs := controlRecords(t, ctl)
	d, err := control.Decode(recs[len(recs)-1].Raw)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func noSidecar(t *testing.T, f runsFixture) {
	t.Helper()
	if _, err := os.Lstat(sidecar.Path(f.logDir, f.id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a sidecar exists (or cannot be statted): %v", err)
	}
	if tmp, _ := filepath.Glob(filepath.Join(f.logDir, "*.tmp-*")); len(tmp) != 0 {
		t.Fatalf("temp files left behind: %v", tmp)
	}
}

// TestAuditAnchorRunShapeCheckedBeforeAnyPath: a --run value that is not a run
// id is refused right after flag parsing, before the posture is read, before
// any path is built and before the lock directory could be created: --log-dir
// names a path that does not exist and the answer is the id error, not ENOENT;
// the log directory is not created; nothing is recorded; no backend is built.
func TestAuditAnchorRunShapeCheckedBeforeAnyPath(t *testing.T) {
	f := newRunsFixture(t)
	b := useRunsBackend(t)
	missing := filepath.Join(t.TempDir(), "nope", "runs")
	before := len(controlRecords(t, f.ctl))
	for _, id := range []string{"../control", "../control.jsonl", "R-0123456789ABCDEF", "r-0123456789abcde", "r-0123456789abcdef0", "", "r-0123456789abcdef/../x"} {
		code, out, _ := anchorCmd([]string{"--control-log", f.ctl, "--as", "dana@example.com", "--groups", "platform-eng", "--log-dir", missing, "--run", id})
		if code != 1 || !strings.Contains(out, fmt.Sprintf("audit anchor: --run %q is not a run id (want r- followed by 16 lowercase hex)", id)) || strings.Contains(out, "no such file") {
			t.Fatalf("id %q: exit %d\n%s", id, code, out)
		}
		if strings.Contains(out, "control head:") {
			t.Fatalf("id %q: printed a control head\n%s", id, out)
		}
	}
	// Not even the posture is read: a control log that does not exist gives the
	// same answer.
	code, out, _ := anchorCmd([]string{"--control-log", filepath.Join(t.TempDir(), "absent", "control.jsonl"), "--log-dir", missing, "--run", "../control"})
	if code != 1 || !strings.Contains(out, "is not a run id") {
		t.Fatalf("absent control log: exit %d\n%s", code, out)
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the log directory was touched: %v", err)
	}
	if got := len(controlRecords(t, f.ctl)); got != before || b.count() != 0 {
		t.Fatalf("records %d -> %d, submits %d", before, got, b.count())
	}
}

// TestAuditAnchorRunWritesSidecarAndRunScopedRecord: one --run files the run's
// final head, writes <id>.anchor beside the ledger with the invoker's three
// identity keys and nothing more, records a run-scoped success carrying no
// proof, and prints the three lines then the control head.
func TestAuditAnchorRunWritesSidecarAndRunScopedRecord(t *testing.T) {
	f := newRunsFixture(t)
	b := useRunsBackend(t)
	runPath := filepath.Join(f.logDir, f.id+".jsonl")
	runBefore, err := os.ReadFile(runPath)
	if err != nil {
		t.Fatal(err)
	}
	_, runHead, err := ledger.ReadVerify(runPath, ledger.Unlocked)
	if err != nil {
		t.Fatal(err)
	}

	code, out, _ := anchorCmd(f.args("--run", f.id))
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if b.count() != 1 {
		t.Fatalf("submits = %d", b.count())
	}

	recs, found, err := sidecar.Read(sidecar.Path(f.logDir, f.id))
	if err != nil || !found || len(recs) != 1 {
		t.Fatalf("sidecar: %v %v %d", err, found, len(recs))
	}
	r := recs[0]
	if r.RunID != f.id || r.Seq != runHead.Count || r.Seq != 3 || r.Hash != runHead.Hash || r.Kind != "tlog" || r.Ref == "" || r.Proof == "" {
		t.Fatalf("sidecar record %+v (head %+v)", r, runHead)
	}
	if r.AnchoredBy.Subject != "dana@example.com" || r.AnchoredBy.Method != "asserted" {
		t.Fatalf("anchored_by %+v", r.AnchoredBy)
	}
	raw, err := os.ReadFile(sidecar.Path(f.logDir, f.id))
	if err != nil {
		t.Fatal(err)
	}
	var generic map[string]json.RawMessage
	if err := json.Unmarshal(bytes.TrimSpace(raw), &generic); err != nil {
		t.Fatal(err)
	}
	var by map[string]json.RawMessage
	if err := json.Unmarshal(generic["anchored_by"], &by); err != nil || len(by) != 3 {
		t.Fatalf("anchored_by keys = %v (%v)", by, err)
	}
	for _, k := range []string{"subject", "issuer", "method"} {
		if _, ok := by[k]; !ok {
			t.Fatalf("anchored_by lacks %q: %s", k, generic["anchored_by"])
		}
	}
	for _, banned := range []string{`"groups"`, `"witness"`} {
		if bytes.Contains(raw, []byte(banned)) {
			t.Fatalf("sidecar carries %s: %s", banned, raw)
		}
	}

	d := lastControl(t, f.ctl)
	if d.Action != "anchor" || d.Outcome != "success" || d.Anchor == nil || d.Anchor.RunID != f.id || d.Anchor.Seq != 3 || d.Anchor.Hash != runHead.Hash || d.Anchor.Ref != r.Ref || d.Anchor.Proof != "" {
		t.Fatalf("control record %+v / %+v", d, d.Anchor)
	}
	all := controlRecords(t, f.ctl)
	if bytes.Contains(all[len(all)-1].Raw, []byte(`"proof"`)) {
		t.Fatalf("the run-scoped control record carries a proof: %s", all[len(all)-1].Raw)
	}

	head := ledgerHeadOf(t, f.ctl)
	want := fmt.Sprintf("anchored run %s: events=3 sha256=%s\n", f.id, runHead.Hash)
	if !strings.HasPrefix(out, want) ||
		!strings.Contains(out, fmt.Sprintf("\n  log: %s  entry: %s  log key: none (as served)\n", r.Backend, r.Ref)) ||
		!strings.Contains(out, "\n  index: -  integrated: ") || !strings.Contains(out, "  (as reported by the log)\n") ||
		!strings.HasSuffix(out, fmt.Sprintf("control head: seq=%d sha256=%s\n", head.Count, head.Hash)) {
		t.Fatalf("stdout:\n%s", out)
	}

	runAfter, err := os.ReadFile(runPath)
	if err != nil || !bytes.Equal(runAfter, runBefore) {
		t.Fatalf("the run's ledger changed: %v", err)
	}
}

func ledgerHeadOf(t *testing.T, ctl string) ledger.Head {
	t.Helper()
	_, head, err := ledger.ReadVerify(ctl, ledger.Locked)
	if err != nil {
		t.Fatal(err)
	}
	return head
}

// TestAuditAnchorRunRePins: anchoring the same head again is a re-pin — a
// second sidecar line and a second control record, never a refusal.
func TestAuditAnchorRunRePins(t *testing.T) {
	f := newRunsFixture(t)
	b := useRunsBackend(t)
	base := len(controlRecords(t, f.ctl))
	for i := 0; i < 2; i++ {
		if code, out, _ := anchorCmd(f.args("--run", f.id)); code != 0 {
			t.Fatalf("pin %d: exit %d\n%s", i, code, out)
		}
	}
	recs, _, err := sidecar.Read(sidecar.Path(f.logDir, f.id))
	if err != nil || len(recs) != 2 || b.count() != 2 {
		t.Fatalf("sidecar %d records (%v), submits %d", len(recs), err, b.count())
	}
	if got := len(controlRecords(t, f.ctl)); got != base+2 {
		t.Fatalf("control records %d, want %d", got, base+2)
	}
}

// TestAuditAnchorRunRefusedUnderNone: without anchor_runs: on-demand there is
// nothing to do — exit 1, unrecorded, and the backend is never reached.
func TestAuditAnchorRunRefusedUnderNone(t *testing.T) {
	f := newRunsFixture(t)
	b := useRunsBackend(t)
	tlogPostureFor(t, f.ctl, "http://stub.invalid")
	before := len(controlRecords(t, f.ctl))
	code, out, _ := anchorCmd(f.args("--run", f.id))
	if code != 1 || !strings.Contains(out, "run anchoring is not configured") || strings.Contains(out, "control head:") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if got := len(controlRecords(t, f.ctl)); got != before || b.count() != 0 {
		t.Fatalf("records %d -> %d, submits %d", before, got, b.count())
	}
	noSidecar(t, f)
}

// TestAuditAnchorRunNotAnchorable: a run that is missing, unterminated or torn
// is exit 1 with nothing recorded and nothing written.
func TestAuditAnchorRunNotAnchorable(t *testing.T) {
	f := newRunsFixture(t)
	b := useRunsBackend(t)
	unterminated := "r-00000000000000a1"
	writeRunLedger(t, f.logDir, unterminated, engine.Event{Type: "workflow_started"}, engine.Event{Type: "step_started", Step: "a"})
	torn := "r-00000000000000a2"
	writeRunLedger(t, f.logDir, torn, engine.Event{Type: "workflow_started"}, engine.Event{Type: "workflow_finished", Status: "succeeded"})
	tornPath := filepath.Join(f.logDir, torn+".jsonl")
	st, err := os.Stat(tornPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(tornPath, st.Size()-5); err != nil {
		t.Fatal(err)
	}
	before := len(controlRecords(t, f.ctl))
	for _, c := range []struct{ id, want string }{
		{"r-00000000000000a0", fmt.Sprintf("audit anchor: no run r-00000000000000a0 under %s", f.logDir)},
		{unterminated, "audit anchor: run " + unterminated + " has no final event; still running or tail lost — not anchorable"},
		{torn, "audit anchor: run " + torn + ": "},
	} {
		code, out, _ := anchorCmd(f.args("--run", c.id))
		if code != 1 || !strings.Contains(out, c.want) || strings.Contains(out, "control head:") {
			t.Fatalf("%s: exit %d\n%s", c.id, code, out)
		}
		if c.id == torn && !strings.Contains(out, "; a run ledger has no repair — not anchorable") {
			t.Fatalf("torn: %s", out)
		}
		if _, err := os.Lstat(sidecar.Path(f.logDir, c.id)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: a sidecar was written: %v", c.id, err)
		}
	}
	if got := len(controlRecords(t, f.ctl)); got != before || b.count() != 0 {
		t.Fatalf("records %d -> %d, submits %d", before, got, b.count())
	}
}

// TestAuditAnchorRunSubmitFailureRecordsErrorWithRunID: a log that answers no
// is one recorded error naming the run and what was tried, exit 1, with no
// ref, no sidecar and no temp file.
func TestAuditAnchorRunSubmitFailureRecordsErrorWithRunID(t *testing.T) {
	f := newRunsFixture(t)
	b := useRunsBackend(t)
	b.submitErr = errors.New("status 429 from rekor.test")
	_, runHead, err := ledger.ReadVerify(filepath.Join(f.logDir, f.id+".jsonl"), ledger.Unlocked)
	if err != nil {
		t.Fatal(err)
	}
	code, out, _ := anchorCmd(f.args("--run", f.id))
	head := ledgerHeadOf(t, f.ctl)
	if code != 1 || !strings.Contains(out, "audit anchor: run "+f.id+": status 429 from rekor.test\n") || !strings.HasSuffix(out, fmt.Sprintf("control head: seq=%d sha256=%s\n", head.Count, head.Hash)) {
		t.Fatalf("exit %d\n%s", code, out)
	}
	d := lastControl(t, f.ctl)
	if d.Action != "anchor" || d.Outcome != "error" || d.Reason == nil || d.Reason.Code != control.CodeAnchorFailed || d.Anchor == nil ||
		d.Anchor.RunID != f.id || d.Anchor.Seq != 3 || d.Anchor.Hash != runHead.Hash || d.Anchor.Ref != "" || d.Anchor.Proof != "" || d.Anchor.Kind != "tlog" {
		t.Fatalf("record %+v / %+v", d, d.Anchor)
	}
	noSidecar(t, f)
}

// TestAuditAnchorRunProofNotWritten: the log took the head but the proof
// cannot be put beside the run — the operator is told, an error naming the run
// is recorded, and the command fails.
func TestAuditAnchorRunProofNotWritten(t *testing.T) {
	f := newRunsFixture(t)
	b := useRunsBackend(t)
	// A directory where the sidecar belongs makes sidecar.Append refuse.
	if err := os.Mkdir(sidecar.Path(f.logDir, f.id), 0o700); err != nil {
		t.Fatal(err)
	}
	code, out, _ := anchorCmd(f.args("--run", f.id))
	head := ledgerHeadOf(t, f.ctl)
	if code != 1 || b.count() != 1 ||
		!strings.Contains(out, "audit anchor: run "+f.id+": anchored at ") || !strings.Contains(out, " but the run's proof could NOT be written beside it: ") ||
		!strings.HasSuffix(out, fmt.Sprintf("control head: seq=%d sha256=%s\n", head.Count, head.Hash)) {
		t.Fatalf("exit %d submits %d\n%s", code, b.count(), out)
	}
	d := lastControl(t, f.ctl)
	// The log's entry exists whatever became of the local copy: the record points at it.
	if d.Outcome != "error" || d.Reason == nil || d.Reason.Code != control.CodeIOError || d.Anchor == nil || d.Anchor.RunID != f.id || d.Anchor.Seq != 3 || d.Anchor.Ref == "" {
		t.Fatalf("record %+v / %+v", d, d.Anchor)
	}
}

// TestAuditAnchorRunNotRecorded: the log took the head and the proof is beside
// the run, but the control ledger cannot take the record — said plainly, exit 1.
func TestAuditAnchorRunNotRecorded(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: file permissions are not enforced")
	}
	f := newRunsFixture(t)
	b := useRunsBackend(t)
	b.onSubmit = func() {
		if err := os.Chmod(f.ctl, 0o400); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { _ = os.Chmod(f.ctl, 0o600) })
	before := len(controlRecords(t, f.ctl))
	code, out, _ := anchorCmd(f.args("--run", f.id))
	if code != 1 || !strings.Contains(out, "audit anchor: anchored run "+f.id+" and its proof is beside the receipt, but the control ledger did NOT record it: ") || strings.Contains(out, "control head:") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if recs, found, err := sidecar.Read(sidecar.Path(f.logDir, f.id)); err != nil || !found || len(recs) != 1 {
		t.Fatalf("sidecar: %v %v %d", err, found, len(recs))
	}
	_ = os.Chmod(f.ctl, 0o600)
	if got := len(controlRecords(t, f.ctl)); got != before {
		t.Fatalf("control records %d -> %d", before, got)
	}
}

// TestAuditAnchorRunBusyWhenLockHeld: another holder of <log-dir>/.anchor.lock
// makes --run exit 1 with the busy text, unrecorded, before any network.
// It waits out the ledger's lock timeout (about 5 s) by design.
func TestAuditAnchorRunBusyWhenLockHeld(t *testing.T) {
	f := newRunsFixture(t)
	b := useRunsBackend(t)
	unlock, err := ledger.LockFile(sidecar.LockPath(f.logDir))
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	before := len(controlRecords(t, f.ctl))
	code, out, _ := anchorCmd(f.args("--run", f.id))
	want := fmt.Sprintf("audit anchor: another agenthof process is anchoring runs under %s; retry\n", f.logDir)
	if code != 1 || out != want {
		t.Fatalf("exit %d\n%q\nwant %q", code, out, want)
	}
	if got := len(controlRecords(t, f.ctl)); got != before || b.count() != 0 {
		t.Fatalf("records %d -> %d, submits %d", before, got, b.count())
	}
	noSidecar(t, f)
}

// TestAuditAnchorMutuallyExclusiveFlags: --run and --pending are two forms;
// asking for both is a usage error, and so is a non-positive --limit.
func TestAuditAnchorMutuallyExclusiveFlags(t *testing.T) {
	f := newRunsFixture(t)
	b := useRunsBackend(t)
	before := len(controlRecords(t, f.ctl))
	code, out, _ := anchorCmd(f.args("--run", "x", "--pending"))
	if code != 2 || !strings.Contains(out, "audit anchor: --run and --pending are mutually exclusive") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	for _, limit := range []string{"0", "-3"} {
		code, out, _ = anchorCmd(f.args("--run", f.id, "--limit", limit))
		if code != 2 || !strings.Contains(out, "audit anchor: --limit must be positive") {
			t.Fatalf("--limit %s: exit %d\n%s", limit, code, out)
		}
	}
	if got := len(controlRecords(t, f.ctl)); got != before || b.count() != 0 {
		t.Fatalf("records %d -> %d, submits %d", before, got, b.count())
	}
}

// TestAuditAnchorRunWarnsOnPublicLogAndNoPin: the two operational warnings
// reach stderr — never stdout — when the posture names the public log and no
// anchor.pub is pinned. (They are reachable only through cmdAuditAnchor, not
// through cmdAudit, which discards stderr.)
func TestAuditAnchorRunWarnsOnPublicLogAndNoPin(t *testing.T) {
	f := newRunsFixture(t)
	useRunsBackend(t)
	writeIntegrity(t, f.ctl, "anchor: tlog\nanchor_backend:\n  url: https://rekor.sigstore.dev\nanchor_runs: on-demand\n")
	code, out, errb := anchorCmd(f.args("--run", f.id))
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out, errb)
	}
	if !strings.Contains(errb, "anchor_backend names a public log") || !strings.Contains(errb, "no anchor.pub beside the control ledger") {
		t.Fatalf("stderr lacks the warnings:\n%s", errb)
	}
	if strings.Contains(out, "public log") || strings.Contains(out, "anchor.pub") || strings.Contains(strings.ToLower(out), "warn") {
		t.Fatalf("a warning reached stdout:\n%s", out)
	}
}

// TestAnchorRunClassifiesFaultsForTheSweep: anchorRun's outcome carries the
// distinction a sweep acts on. Only a log that ANSWERED and refused this head
// is per-entry (runSubmitFailed); a log that did not answer, a credential the
// broker could not resolve and a backend that could not be built are
// pass-fatal, because every later run would meet the same fault. Each is
// recorded as one error naming the run, and the real Rekor client and broker
// produce them — nothing here fakes the classification's input.
func TestAnchorRunClassifiesFaultsForTheSweep(t *testing.T) {
	const creds = "  credential:\n    grant_type: client_credentials\n    client_auth: client_secret_basic\n    token_endpoint: %s/token\n    client_id_env: ANCHOR_TEST_CLIENT_ID\n    client_secret_env: ANCHOR_TEST_CLIENT_SECRET\n"
	for _, c := range []struct {
		name     string
		posture  func(url string) string
		prepare  func(f *anchortest.RekorV1)
		build    func(backendSpec) (anchor.Backend, error) // overrides the real backend when set
		want     runAnchorOutcome
		wantReqs int
	}{
		{name: "log answered 429", want: runSubmitFailed, wantReqs: 1, prepare: func(f *anchortest.RekorV1) { f.Fail(429) }},
		{name: "log did not answer", want: runTransportFailed, wantReqs: 1, prepare: func(f *anchortest.RekorV1) { f.Drop() }},
		{name: "credential not resolvable", want: runBackendFailed, wantReqs: 0,
			posture: func(url string) string { return fmt.Sprintf(creds, url) }},
		{name: "backend not constructible", want: runBackendFailed, wantReqs: 0,
			build: func(backendSpec) (anchor.Backend, error) {
				return nil, errors.New("anchor backend kind \"x\" is not implemented")
			}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newRunsFixture(t)
			t.Setenv("ANCHOR_TEST_CLIENT_ID", "")
			t.Setenv("ANCHOR_TEST_CLIENT_SECRET", "")
			fake := anchortest.NewRekorV1()
			t.Cleanup(fake.Close)
			extra := ""
			if c.posture != nil {
				extra = c.posture(fake.URL)
			}
			writeIntegrity(t, f.ctl, "anchor: tlog\nanchor_backend:\n  url: "+fake.URL+"\n"+extra+"anchor_runs: on-demand\n")
			if c.prepare != nil {
				c.prepare(fake)
			}
			if c.build != nil {
				prev := newAnchorBackend
				newAnchorBackend = c.build
				t.Cleanup(func() { newAnchorBackend = prev })
			}
			var out bytes.Buffer
			s, code := openAnchorSession(anchorRuns, f.ctl, "dana@example.com", "platform-eng", "", 30*time.Second, &out, io.Discard)
			if s == nil {
				t.Fatalf("session: exit %d\n%s", code, out.String())
			}
			out.Reset()
			outcome, shipped, head, _ := s.anchorRun(f.logDir, f.id)
			if outcome != c.want || shipped != nil || head.Count == 0 {
				t.Fatalf("outcome %d (want %d), shipped %v, head %+v\n%s", outcome, c.want, shipped, head, out.String())
			}
			if got := len(fake.Requests()); got != c.wantReqs {
				t.Fatalf("log saw %d requests, want %d", got, c.wantReqs)
			}
			d := lastControl(t, f.ctl)
			if d.Outcome != "error" || d.Reason == nil || d.Reason.Code != control.CodeAnchorFailed || d.Anchor == nil || d.Anchor.RunID != f.id || d.Anchor.Ref != "" {
				t.Fatalf("record %+v / %+v", d, d.Anchor)
			}
			if !strings.HasPrefix(out.String(), "audit anchor: run "+f.id+": ") {
				t.Fatalf("stdout %q", out.String())
			}
			noSidecar(t, f)
		})
	}
}

// finishedRun writes a three-event finished run under f.logDir.
func (f runsFixture) finishedRun(t *testing.T, id string) {
	t.Helper()
	writeRunLedger(t, f.logDir, id,
		engine.Event{Type: "workflow_started"},
		engine.Event{Type: "step_started", Step: "a"},
		engine.Event{Type: "workflow_finished", Status: "succeeded"})
}

// anchorRecords counts the control ledger's run-scoped anchor records with the
// given outcome.
func anchorRecords(t *testing.T, ctl, outcome string) (ids []string) {
	t.Helper()
	for _, r := range controlRecords(t, ctl) {
		d, err := control.Decode(r.Raw)
		if err != nil {
			t.Fatal(err)
		}
		if d.Action == "anchor" && d.Outcome == outcome && d.Anchor != nil && d.Anchor.RunID != "" {
			ids = append(ids, d.Anchor.RunID)
		}
	}
	return ids
}

func hasSidecar(f runsFixture, id string) bool {
	_, err := os.Lstat(sidecar.Path(f.logDir, id))
	return err == nil
}

func sidecarLines(t *testing.T, f runsFixture, id string) int {
	t.Helper()
	recs, found, err := sidecar.Read(sidecar.Path(f.logDir, id))
	if err != nil || !found {
		t.Fatalf("sidecar %s: %v %v", id, err, found)
	}
	return len(recs)
}

func controlHeadLine(t *testing.T, ctl string) string {
	t.Helper()
	head := ledgerHeadOf(t, ctl)
	return fmt.Sprintf("control head: seq=%d sha256=%s\n", head.Count, head.Hash)
}

// TestPendingFilesEachRunOnce: a pass files every run without a sidecar —
// three submits, three sidecars, three run-scoped records — leaves the
// already-anchored run alone, and a second pass is silent but for its summary
// and the control head.
func TestPendingFilesEachRunOnce(t *testing.T) {
	f := newRunsFixture(t) // testRunID, finished
	b := useRunsBackend(t)
	if code, out, _ := anchorCmd(f.args("--run", f.id)); code != 0 { // the one already anchored
		t.Fatalf("seed: exit %d\n%s", code, out)
	}
	ids := []string{"r-00000000000000a1", "r-00000000000000a2", "r-00000000000000a3"}
	for _, id := range ids {
		f.finishedRun(t, id)
	}
	b.mu.Lock()
	b.submits = 0
	b.mu.Unlock()
	before := len(anchorRecords(t, f.ctl, "success"))

	code, out, _ := anchorCmd(f.args("--pending"))
	if code != 0 || b.count() != 3 {
		t.Fatalf("exit %d submits %d\n%s", code, b.count(), out)
	}
	for _, id := range ids {
		if sidecarLines(t, f, id) != 1 || !strings.Contains(out, "anchored run "+id+": events=3 sha256=") {
			t.Fatalf("%s not filed once\n%s", id, out)
		}
	}
	if sidecarLines(t, f, f.id) != 1 {
		t.Fatal("the already-anchored run was refiled")
	}
	if got := anchorRecords(t, f.ctl, "success"); len(got) != before+3 {
		t.Fatalf("success records %d, want %d", len(got), before+3)
	}
	if !strings.Contains(out, "\npending: 3 anchored, 0 skipped (not anchorable), 0 remaining\n") || !strings.HasSuffix(out, controlHeadLine(t, f.ctl)) {
		t.Fatalf("stdout:\n%s", out)
	}

	again := len(controlRecords(t, f.ctl))
	code, out, _ = anchorCmd(f.args("--pending"))
	if code != 0 || b.count() != 3 || len(controlRecords(t, f.ctl)) != again {
		t.Fatalf("second pass: exit %d submits %d\n%s", code, b.count(), out)
	}
	if want := "pending: 0 anchored, 0 skipped (not anchorable), 0 remaining\n" + controlHeadLine(t, f.ctl); out != want {
		t.Fatalf("second pass stdout:\n%q\nwant\n%q", out, want)
	}
}

// TestPendingSkipsUnanchorableWithoutBurningTheLimit: a torn run and an
// unterminated one sort first, are reported and skipped, and do not count
// against --limit: with --limit 1 the first good run behind them is filed and
// the other is left remaining.
func TestPendingSkipsUnanchorableWithoutBurningTheLimit(t *testing.T) {
	f := newRunsFixture(t)
	b := useRunsBackend(t)
	unterminated, torn := "r-00000000000000a1", "r-00000000000000a2"
	writeRunLedger(t, f.logDir, unterminated, engine.Event{Type: "workflow_started"}, engine.Event{Type: "step_started", Step: "a"})
	f.finishedRun(t, torn)
	tornPath := filepath.Join(f.logDir, torn+".jsonl")
	st, err := os.Stat(tornPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(tornPath, st.Size()-5); err != nil {
		t.Fatal(err)
	}
	good1, good2 := "r-00000000000000b1", "r-00000000000000b2"
	f.finishedRun(t, good1)
	f.finishedRun(t, good2)
	if err := os.Remove(filepath.Join(f.logDir, f.id+".jsonl")); err != nil { // keep the fixture's own run out of the way
		t.Fatal(err)
	}

	code, out, _ := anchorCmd(f.args("--pending", "--limit", "1"))
	if code != 0 || b.count() != 1 {
		t.Fatalf("exit %d submits %d\n%s", code, b.count(), out)
	}
	if !hasSidecar(f, good1) || hasSidecar(f, good2) || hasSidecar(f, torn) || hasSidecar(f, unterminated) {
		t.Fatalf("sidecars: good1 %v good2 %v torn %v unterminated %v", hasSidecar(f, good1), hasSidecar(f, good2), hasSidecar(f, torn), hasSidecar(f, unterminated))
	}
	for _, want := range []string{
		"audit anchor: run " + unterminated + " has no final event; still running or tail lost — not anchorable\n",
		"audit anchor: run " + torn + ": ",
		"\npending: 1 anchored, 2 skipped (not anchorable), 1 remaining\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout lacks %q:\n%s", want, out)
		}
	}
	if !strings.HasSuffix(out, controlHeadLine(t, f.ctl)) {
		t.Fatalf("stdout:\n%s", out)
	}
	if got := anchorRecords(t, f.ctl, "success"); len(got) != 1 || got[0] != good1 {
		t.Fatalf("success records %v", got)
	}
}

// TestPendingChildIsACandidate: a spawned child's ledger sits beside its
// parent's in the log directory and is anchored like any run (the pruner's
// root-only rule does not apply to anchoring).
func TestPendingChildIsACandidate(t *testing.T) {
	f := newRunsFixture(t)
	b := useRunsBackend(t)
	child := "r-00000000000000c1"
	log, err := engine.OpenLog(f.logDir, child)
	if err != nil {
		t.Fatal(err)
	}
	bind := engine.Binding{Invoker: identity.Static("dana@example.com"), Role: "r", Workflow: "w", RunID: child, ParentRunID: f.id, Depth: 1}
	for i, e := range []engine.Event{{Type: "workflow_started"}, {Type: "workflow_finished", Status: "succeeded"}} {
		e.Time, e.Binding = time.Unix(int64(i), 0).UTC(), bind
		if err := log.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	_ = log.Close()

	code, out, _ := anchorCmd(f.args("--pending"))
	if code != 0 || b.count() != 2 || !hasSidecar(f, child) || !hasSidecar(f, f.id) {
		t.Fatalf("exit %d submits %d child %v parent %v\n%s", code, b.count(), hasSidecar(f, child), hasSidecar(f, f.id), out)
	}
	if !strings.Contains(out, "pending: 2 anchored, 0 skipped (not anchorable), 0 remaining\n") {
		t.Fatalf("stdout:\n%s", out)
	}
}

// TestPendingStopsOnTransportFailure: a log that does not answer is learned
// once. The first run gets its error record, no sidecar and no temp file, the
// pass stops, exits 1, and counts the rest as remaining.
func TestPendingStopsOnTransportFailure(t *testing.T) {
	f := newRunsFixture(t)
	b := useRunsBackend(t)
	b.submitErr = &anchor.Transport{Host: "rekor.test", Err: errors.New("connection refused")}
	f.finishedRun(t, "r-00000000000000a1")
	f.finishedRun(t, "r-00000000000000a2")

	code, out, _ := anchorCmd(f.args("--pending"))
	if code != 1 || b.count() != 1 {
		t.Fatalf("exit %d submits %d\n%s", code, b.count(), out)
	}
	if got := anchorRecords(t, f.ctl, "error"); len(got) != 1 || got[0] != "r-00000000000000a1" {
		t.Fatalf("error records %v", got)
	}
	for _, id := range []string{"r-00000000000000a1", "r-00000000000000a2", f.id} {
		if hasSidecar(f, id) {
			t.Fatalf("sidecar for %s", id)
		}
	}
	if tmp, _ := filepath.Glob(filepath.Join(f.logDir, "*.tmp-*")); len(tmp) != 0 {
		t.Fatalf("temp files: %v", tmp)
	}
	if !strings.Contains(out, "\npending: 0 anchored, 0 skipped (not anchorable), 2 remaining\n") || !strings.HasSuffix(out, controlHeadLine(t, f.ctl)) {
		t.Fatalf("stdout:\n%s", out)
	}
}

// TestPendingStopsOnBackendFailure: a backend that cannot be built (or a
// credential that cannot be resolved) is as pass-fatal as a silent log: one
// error record, the pass stops.
func TestPendingStopsOnBackendFailure(t *testing.T) {
	f := newRunsFixture(t)
	prev := newAnchorBackend
	built := 0
	newAnchorBackend = func(backendSpec) (anchor.Backend, error) {
		built++
		return nil, errors.New("anchor backend kind \"x\" is not implemented")
	}
	t.Cleanup(func() { newAnchorBackend = prev })
	f.finishedRun(t, "r-00000000000000a1")
	f.finishedRun(t, "r-00000000000000a2")

	code, out, _ := anchorCmd(f.args("--pending"))
	if code != 1 || built != 1 {
		t.Fatalf("exit %d builds %d\n%s", code, built, out)
	}
	if got := anchorRecords(t, f.ctl, "error"); len(got) != 1 {
		t.Fatalf("error records %v", got)
	}
	if !strings.Contains(out, "\npending: 0 anchored, 0 skipped (not anchorable), 2 remaining\n") {
		t.Fatalf("stdout:\n%s", out)
	}
}

// TestPendingAdvancesOnPerEntryRejection: a log that answered no to one head
// costs that run an error record and the pass goes on to file the next.
func TestPendingAdvancesOnPerEntryRejection(t *testing.T) {
	f := newRunsFixture(t)
	b := useRunsBackend(t)
	first, second := "r-00000000000000a1", "r-00000000000000a2"
	f.finishedRun(t, first)
	f.finishedRun(t, second)
	if err := os.Remove(filepath.Join(f.logDir, f.id+".jsonl")); err != nil {
		t.Fatal(err)
	}
	// The first Submit reads submitErr, then this hook clears it: only the
	// first head is refused.
	b.submitErr = errors.New("status 429 from rekor.test")
	b.onSubmit = func() {
		b.mu.Lock()
		b.submitErr = nil
		b.mu.Unlock()
	}

	code, out, _ := anchorCmd(f.args("--pending"))
	if code != 1 || b.count() != 2 {
		t.Fatalf("exit %d submits %d\n%s", code, b.count(), out)
	}
	if hasSidecar(f, first) || !hasSidecar(f, second) {
		t.Fatalf("first %v second %v", hasSidecar(f, first), hasSidecar(f, second))
	}
	if got := anchorRecords(t, f.ctl, "error"); len(got) != 1 || got[0] != first {
		t.Fatalf("error records %v", got)
	}
	if got := anchorRecords(t, f.ctl, "success"); len(got) != 1 || got[0] != second {
		t.Fatalf("success records %v", got)
	}
	if !strings.Contains(out, "audit anchor: run "+first+": status 429 from rekor.test\n") ||
		!strings.Contains(out, "\npending: 1 anchored, 0 skipped (not anchorable), 0 remaining\n") {
		t.Fatalf("stdout:\n%s", out)
	}
}

// TestPendingStopsOnRepeatedIdenticalRejection: a log that answers the same
// refusal to every head is refusing systemically, not per-run. The sweep
// records it twice, stops, and leaves the rest for the next pass rather than
// writing one error record per candidate.
func TestPendingStopsOnRepeatedIdenticalRejection(t *testing.T) {
	f := newRunsFixture(t)
	b := useRunsBackend(t)
	b.submitErr = errors.New("status 403 from rekor.test") // never cleared: every head refused identically
	f.finishedRun(t, "r-00000000000000a1")
	f.finishedRun(t, "r-00000000000000a2")
	// Candidates in name order: a1, a2, then f.id (r-0123…) — three runs.

	code, out, _ := anchorCmd(f.args("--pending"))
	if code != 1 || b.count() != 2 {
		t.Fatalf("exit %d submits %d\n%s", code, b.count(), out)
	}
	if got := anchorRecords(t, f.ctl, "error"); len(got) != 2 || got[0] != "r-00000000000000a1" || got[1] != "r-00000000000000a2" {
		t.Fatalf("error records %v", got)
	}
	for _, id := range []string{"r-00000000000000a1", "r-00000000000000a2", f.id} {
		if hasSidecar(f, id) {
			t.Fatalf("sidecar for %s", id)
		}
	}
	if tmp, _ := filepath.Glob(filepath.Join(f.logDir, "*.tmp-*")); len(tmp) != 0 {
		t.Fatalf("temp files: %v", tmp)
	}
	if !strings.Contains(out, "audit anchor: same refusal twice running (status 403 from rekor.test); stopping the sweep\n") ||
		!strings.Contains(out, "\npending: 0 anchored, 0 skipped (not anchorable), 1 remaining\n") ||
		!strings.HasSuffix(out, controlHeadLine(t, f.ctl)) {
		t.Fatalf("stdout:\n%s", out)
	}
}

func TestPendingRejectsNonPositiveLimit(t *testing.T) {
	f := newRunsFixture(t)
	b := useRunsBackend(t)
	before := len(controlRecords(t, f.ctl))
	for _, l := range []string{"0", "-1"} {
		code, out, _ := anchorCmd(f.args("--pending", "--limit", l))
		if code != 2 || !strings.Contains(out, "audit anchor: --limit must be positive") {
			t.Fatalf("--limit %s: exit %d\n%s", l, code, out)
		}
	}
	if len(controlRecords(t, f.ctl)) != before || b.count() != 0 {
		t.Fatal("something happened")
	}
}

// TestPendingOnAbsentLogDirIsEmptyPass: nothing has run yet. The lock creates
// the directory, the pass is empty and succeeds.
func TestPendingOnAbsentLogDirIsEmptyPass(t *testing.T) {
	f := newRunsFixture(t)
	b := useRunsBackend(t)
	f.logDir = filepath.Join(t.TempDir(), "never", "ran")
	code, out, _ := anchorCmd(f.args("--pending"))
	if code != 0 || b.count() != 0 || !strings.Contains(out, "pending: 0 anchored, 0 skipped (not anchorable), 0 remaining\n") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if st, err := os.Stat(f.logDir); err != nil || !st.IsDir() {
		t.Fatalf("log dir: %v", err)
	}
}

// TestPendingRefusedRecordsOnceAndScansNothing: an invoker no role grants
// anchor to is refused and recorded once, before the lock and the scan.
func TestPendingRefusedRecordsOnceAndScansNothing(t *testing.T) {
	f := newRunsFixture(t)
	b := useRunsBackend(t)
	before := len(controlRecords(t, f.ctl))
	code, out, _ := anchorCmd([]string{"--control-log", f.ctl, "--as", "mallory@example.com", "--groups", "finance", "--log-dir", f.logDir, "--pending"})
	if code != 1 || !strings.Contains(out, "audit anchor: not authorized: no role grants anchor to the invoker") || strings.Contains(out, "pending:") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if got := len(controlRecords(t, f.ctl)); got != before+1 || b.count() != 0 || hasSidecar(f, f.id) {
		t.Fatalf("records %d -> %d, submits %d", before, got, b.count())
	}
	if d := lastControl(t, f.ctl); d.Outcome != "refused" || d.Anchor != nil {
		t.Fatalf("record %+v", d)
	}
}

// TestPendingStopsWhenTheControlLedgerCannotRecord: a run anchored at the log
// whose record the control ledger cannot take already has its sidecar, so it is
// never retried, and every later run would meet the same ledger. The pass makes
// one Submit, keeps that run's sidecar, leaves the rest unattempted and exits 1.
func TestPendingStopsWhenTheControlLedgerCannotRecord(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: file permissions are not enforced")
	}
	f := newRunsFixture(t)
	b := useRunsBackend(t)
	b.onSubmit = func() {
		if err := os.Chmod(f.ctl, 0o400); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { _ = os.Chmod(f.ctl, 0o600) })
	first := "r-00000000000000a1"
	f.finishedRun(t, first)
	f.finishedRun(t, "r-00000000000000a2")
	f.finishedRun(t, "r-00000000000000a3") // and the fixture's own run behind them
	before := len(controlRecords(t, f.ctl))

	code, out, _ := anchorCmd(f.args("--pending"))
	if code != 1 || b.count() != 1 {
		t.Fatalf("exit %d submits %d\n%s", code, b.count(), out)
	}
	if !strings.Contains(out, "audit anchor: anchored run "+first+" and its proof is beside the receipt, but the control ledger did NOT record it: ") ||
		!strings.Contains(out, "\npending: 0 anchored, 0 skipped (not anchorable), 3 remaining\n") {
		t.Fatalf("stdout:\n%s", out)
	}
	if !hasSidecar(f, first) {
		t.Fatal("the anchored run has no sidecar")
	}
	for _, id := range []string{"r-00000000000000a2", "r-00000000000000a3", f.id} {
		if hasSidecar(f, id) {
			t.Fatalf("%s was attempted", id)
		}
	}
	_ = os.Chmod(f.ctl, 0o600)
	if got := len(controlRecords(t, f.ctl)); got != before {
		t.Fatalf("control records %d -> %d", before, got)
	}
}

// TestPendingStopsWhenTheProofCannotBeWritten: a log directory that cannot take
// a sidecar (a full disk, a lost write permission) fails the same way for every
// run, and each attempt has already made a permanent Submit at the log. The
// pass makes one Submit, records one error naming the entry that now exists,
// leaves the rest unattempted and exits 1.
func TestPendingStopsWhenTheProofCannotBeWritten(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: file permissions are not enforced")
	}
	f := newRunsFixture(t)
	b := useRunsBackend(t)
	f.finishedRun(t, "r-00000000000000a1")
	f.finishedRun(t, "r-00000000000000a2")
	// The lock file already exists, so taking the lock still works; the sidecar's
	// temp file cannot be created.
	if err := os.WriteFile(sidecar.LockPath(f.logDir), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f.logDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(f.logDir, 0o700) })

	code, out, _ := anchorCmd(f.args("--pending"))
	if code != 1 || b.count() != 1 {
		t.Fatalf("exit %d submits %d\n%s", code, b.count(), out)
	}
	if !strings.Contains(out, " but the run's proof could NOT be written beside it: ") ||
		!strings.Contains(out, "\npending: 0 anchored, 0 skipped (not anchorable), 2 remaining\n") {
		t.Fatalf("stdout:\n%s", out)
	}
	if got := anchorRecords(t, f.ctl, "error"); len(got) != 1 {
		t.Fatalf("error records %v", got)
	}
	if d := lastControl(t, f.ctl); d.Reason == nil || d.Reason.Code != control.CodeIOError || d.Anchor == nil || d.Anchor.Ref == "" {
		t.Fatalf("record %+v / %+v", d, d.Anchor)
	}
	for _, id := range []string{"r-00000000000000a1", "r-00000000000000a2", f.id} {
		if hasSidecar(f, id) {
			t.Fatalf("sidecar for %s", id)
		}
	}
}

// TestAnchorRunMatchesAnchorLedgerOnAFlatLogDir pins anchorRun as the flat
// log directory form of anchorLedger: the same proof path, the same outcome.
func TestAnchorRunMatchesAnchorLedgerOnAFlatLogDir(t *testing.T) {
	open := func(f runsFixture) *anchorSession {
		t.Helper()
		var out bytes.Buffer
		s, code := openAnchorSession(anchorRuns, f.ctl, "dana@example.com", "platform-eng", "", 30*time.Second, &out, io.Discard)
		if s == nil {
			t.Fatalf("session: exit %d\n%s", code, out.String())
		}
		return s
	}
	run := func(direct bool) (runAnchorOutcome, string) {
		f := newRunsFixture(t)
		fake := anchortest.NewRekorV1()
		t.Cleanup(fake.Close)
		writeIntegrity(t, f.ctl, "anchor: tlog\nanchor_backend:\n  url: "+fake.URL+"\nanchor_runs: on-demand\n")
		s := open(f)
		var outcome runAnchorOutcome
		if direct {
			outcome, _, _, _ = s.anchorLedger(filepath.Join(f.logDir, f.id+".jsonl"), filepath.Join(f.logDir, f.id+".anchor"), f.id, reasonPaths{dir: f.logDir})
		} else {
			outcome, _, _, _ = s.anchorRun(f.logDir, f.id)
		}
		proof := sidecar.Path(f.logDir, f.id)
		if _, err := os.Stat(proof); err != nil {
			t.Fatalf("no proof at %s: %v", proof, err)
		}
		return outcome, filepath.Base(proof)
	}
	o1, p1 := run(false)
	o2, p2 := run(true)
	if o1 != runAnchored || o1 != o2 || p1 != p2 {
		t.Fatalf("anchorRun (%d, %s) != anchorLedger (%d, %s)", o1, p1, o2, p2)
	}
}

// pointRun admits and closes a finished run at point pt under the control
// root beside f.ctl: a witness ledger that records the close and a reported
// ledger holding the point's three lines.
func (f runsFixture) pointRun(t *testing.T, pt, id string) {
	t.Helper()
	root := filepath.Dir(f.ctl)
	b := engine.Binding{Invoker: identity.Static("dana@example.com"), Role: "r", Workflow: "w", RunID: id}
	w, err := points.OpenWitness(root, pt, b)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	if err := w.AppendAdmitted("cfg-abc", "standard", "cfg-abc", now.Add(time.Hour), time.Time{}, false); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	var lines [][]byte
	head := ""
	for _, e := range []engine.Event{
		{Type: "workflow_started", ConfigHash: "cfg-abc"},
		{Type: "step_started", Step: "a"},
		{Type: "workflow_finished", Status: "succeeded"},
	} {
		e.Binding, e.Time, e.Prev = b, now, head
		raw, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		head = hex.EncodeToString(sum[:])
		lines = append(lines, raw)
	}
	res, err := points.Ingest(root, pt, false, id, 1, lines, now)
	if err != nil || !res.Closed {
		t.Fatalf("ingest: %+v %v", res, err)
	}
}

func TestAnchorPendingAnchorsAPointRun(t *testing.T) {
	f := newRunsFixture(t)
	b := useRunsBackend(t)
	root := filepath.Dir(f.ctl)
	pid := "r-00000000000000b1"
	f.pointRun(t, "p1", pid)

	code, out, _ := anchorCmd(f.args("--pending"))
	if code != 0 || b.count() != 2 {
		t.Fatalf("exit %d submits %d\n%s", code, b.count(), out)
	}
	if !strings.Contains(out, "anchored reported ledger of run "+pid+" at point p1: events=3 sha256=") || !strings.Contains(out, "pending: 2 anchored, 0 skipped (not anchorable), 0 remaining\n") {
		t.Fatalf("stdout:\n%s", out)
	}
	proof := points.AnchorPath(root, "p1", pid)
	if _, err := os.Stat(proof); err != nil {
		t.Fatalf("no proof at %s: %v", proof, err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(proof), "reported", pid+".anchor")); err == nil {
		t.Fatal("proof landed under reported/")
	}
	if _, err := os.Stat(sidecar.Path(f.logDir, pid)); err == nil {
		t.Fatal("proof landed in the flat log dir")
	}
	v, _ := sidecar.VerifyRunAt(points.ReportedPath(root, "p1", pid), proof, pid, nil, verifyBackendFactory, true, 0)
	if !v.Found || v.Err != nil || len(v.Results) != 1 {
		t.Fatalf("verdict %+v", v)
	}
	if got := anchorRecords(t, f.ctl, "success"); !slices.Contains(got, pid) {
		t.Fatalf("no control record for %s: %v", pid, got)
	}
	// audit report reads the proof back from its points location
	var rep bytes.Buffer
	if code := cmdAuditReport([]string{"--point", "p1", "--run", pid, "--control-root", root}, &rep); code != 0 || !strings.Contains(rep.String(), "ledger anchor: ") || !strings.Contains(rep.String(), "the reported ledger only; the witnessed record is not anchored\n") || strings.Contains(rep.String(), "ledger anchor: not anchored") {
		t.Fatalf("audit report: exit %d\n%s", code, rep.String())
	}
	raw, err := os.ReadFile(proof)
	if err != nil {
		t.Fatal(err)
	}
	bad := bytes.Replace(raw, []byte(`"seq":3`), []byte(`"seq":2`), 1)
	if bytes.Equal(bad, raw) {
		t.Fatalf("no seq to corrupt in %s", raw)
	}
	if err := os.WriteFile(proof, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	rep.Reset()
	if code := cmdAuditReport([]string{"--point", "p1", "--run", pid, "--control-root", root}, &rep); code != 6 {
		t.Fatalf("corrupted proof: exit %d, want 6\n%s", code, rep.String())
	}
	if err := os.WriteFile(proof, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	// the witness was never a candidate, and a second pass has nothing to do
	code, out, _ = anchorCmd(f.args("--pending"))
	if code != 0 || b.count() != 2 || !strings.HasPrefix(out, "pending: 0 anchored, 0 skipped (not anchorable), 0 remaining\n") {
		t.Fatalf("second pass: exit %d\n%s", code, out)
	}
}

func TestAnchorPendingLimitSharedAcrossLogDirAndPoints(t *testing.T) {
	f := newRunsFixture(t) // one flat candidate
	b := useRunsBackend(t)
	root := filepath.Dir(f.ctl)
	f.pointRun(t, "p1", "r-00000000000000b1")
	f.pointRun(t, "p1", "r-00000000000000b2")

	code, out, _ := anchorCmd(f.args("--pending", "--limit", "2"))
	if code != 0 || b.count() != 2 || !strings.Contains(out, "pending: 2 anchored, 0 skipped (not anchorable), 1 remaining\n") {
		t.Fatalf("exit %d submits %d\n%s", code, b.count(), out)
	}
	if !hasSidecar(f, f.id) {
		t.Fatal("the flat run was starved")
	}
	if _, err := os.Stat(points.AnchorPath(root, "p1", "r-00000000000000b1")); err != nil {
		t.Fatalf("first point run not anchored: %v", err)
	}
	if _, err := os.Stat(points.AnchorPath(root, "p1", "r-00000000000000b2")); err == nil {
		t.Fatal("limit exceeded: second point run anchored")
	}
}

func TestAnchorPendingNoPointsDirUnchanged(t *testing.T) {
	f := newRunsFixture(t)
	b := useRunsBackend(t)
	code, out, _ := anchorCmd(f.args("--pending"))
	if code != 0 || b.count() != 1 {
		t.Fatalf("exit %d submits %d\n%s", code, b.count(), out)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(f.ctl), "points")); err == nil {
		t.Fatal("a points directory appeared")
	}
	if !strings.Contains(out, "anchored run "+f.id+": events=3 sha256=") ||
		!strings.Contains(out, "\npending: 1 anchored, 0 skipped (not anchorable), 0 remaining\n") ||
		!strings.HasSuffix(out, controlHeadLine(t, f.ctl)) {
		t.Fatalf("stdout:\n%s", out)
	}
}

// proofRecords is how many records the point run's proof holds.
func proofRecords(t *testing.T, root, pt, id string) int {
	t.Helper()
	recs, _, err := sidecar.Read(points.AnchorPath(root, pt, id))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0
		}
		t.Fatal(err)
	}
	return len(recs)
}

// Two sweeps can hold the same stale candidate (their --log-dir differs, so
// their locks do): the second finds the proof the first filed under the run's
// witness lock and files nothing.
func TestAnchorPointRunDoesNotFileAHeadTwice(t *testing.T) {
	f := newRunsFixture(t)
	b := useRunsBackend(t)
	root := filepath.Dir(f.ctl)
	pid := "r-00000000000000b1"
	f.pointRun(t, "p1", pid)
	var out bytes.Buffer
	s, code := openAnchorSession(anchorRuns, f.ctl, "dana@example.com", "platform-eng", "", 30*time.Second, &out, io.Discard)
	if s == nil {
		t.Fatalf("session: exit %d\n%s", code, out.String())
	}
	ref := points.RunRef{Point: "p1", RunID: pid}
	o1, _, _ := s.anchorPointRun(ref)
	before := out.Len()
	o2, shipped, _ := s.anchorPointRun(ref)
	if o1 != runAnchored || o2 != runNotAnchorable || len(shipped) != 0 {
		t.Fatalf("outcomes %d %d shipped %v", o1, o2, shipped)
	}
	if b.count() != 1 || proofRecords(t, root, "p1", pid) != 1 {
		t.Fatalf("submits %d, proof records %d; want 1 and 1", b.count(), proofRecords(t, root, "p1", pid))
	}
	if out.Len() != before {
		t.Fatalf("the already-anchored run was reported on: %q", out.String()[before:])
	}
}

// A witness-closed run whose held reported ledger is not the chain the control
// plane closed is skipped: nothing is submitted and no proof is written.
func TestAnchorPointRunSkipsAReportedLedgerThatIsNotWhatWasClosed(t *testing.T) {
	f := newRunsFixture(t)
	b := useRunsBackend(t)
	root := filepath.Dir(f.ctl)
	pid := "r-00000000000000b1"
	f.pointRun(t, "p1", pid)
	bd := engine.Binding{Invoker: identity.Static("dana@example.com"), Role: "r", Workflow: "w", RunID: pid}
	var data []byte
	head := ""
	for _, e := range []engine.Event{
		{Type: "workflow_started", ConfigHash: "cfg-abc"},
		{Type: "step_started", Step: "other"},
		{Type: "workflow_finished", Status: "succeeded"},
	} {
		e.Binding, e.Prev = bd, head
		raw, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		head = hex.EncodeToString(sum[:])
		data = append(append(data, raw...), '\n')
	}
	if err := os.WriteFile(points.ReportedPath(root, "p1", pid), data, 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	s, code := openAnchorSession(anchorRuns, f.ctl, "dana@example.com", "platform-eng", "", 30*time.Second, &out, io.Discard)
	if s == nil {
		t.Fatalf("session: exit %d\n%s", code, out.String())
	}
	o, shipped, _ := s.anchorPointRun(points.RunRef{Point: "p1", RunID: pid})
	if o != runNotAnchorable || len(shipped) != 0 || b.count() != 0 || proofRecords(t, root, "p1", pid) != 0 {
		t.Fatalf("outcome %d shipped %v submits %d proof records %d\n%s", o, shipped, b.count(), proofRecords(t, root, "p1", pid), out.String())
	}
	if !strings.Contains(out.String(), "is not what the control plane closed") {
		t.Fatalf("no reason printed:\n%s", out.String())
	}
}

// --log-dir may be the control root itself, which holds the points namespace
// beside the control ledger: every point run is still anchored once, and
// pruned once, and the control ledger is left alone.
func TestAnchorPendingAndPruneWithLogDirAtTheControlRoot(t *testing.T) {
	f := newRunsFixture(t)
	b := useRunsBackend(t)
	root := filepath.Dir(f.ctl)
	pid := "r-00000000000000b1"
	f.pointRun(t, "p1", pid)
	args := []string{"--control-log", f.ctl, "--as", "dana@example.com", "--groups", "platform-eng", "--log-dir", root, "--pending"}
	code, out, _ := anchorCmd(args)
	if code != 0 || b.count() != 1 || proofRecords(t, root, "p1", pid) != 1 || !strings.Contains(out, "pending: 1 anchored, 0 skipped (not anchorable), 0 remaining\n") {
		t.Fatalf("anchor: exit %d submits %d proofs %d\n%s", code, b.count(), proofRecords(t, root, "p1", pid), out)
	}

	old := time.Now().Add(-400 * 24 * time.Hour)
	oldID := "r-00000000000000e1"
	pointRun(t, root, "p2", oldID, "", 0, old, old.Add(time.Hour), old)
	var pout bytes.Buffer
	pc := cmdRuns(pruneArgs(f.ctl, "--older-than", "180d", "--log-dir", root, "--artifact-dir", filepath.Join(t.TempDir(), "none")), &pout)
	if pc != 0 || !strings.Contains(pout.String(), "pruned 1 run(s) and 0 artifact(s) older than 180d") {
		t.Fatalf("prune: exit %d\n%s", pc, pout.String())
	}
	wantSet(t, root, "p2", oldID, false)
	if w, r, a := setPresent(root, "p1", pid); !w || !r || !a {
		t.Fatalf("the recent run's set was touched: %v %v %v", w, r, a)
	}
	if _, err := os.Stat(f.ctl); err != nil {
		t.Fatalf("control ledger: %v", err)
	}
}
