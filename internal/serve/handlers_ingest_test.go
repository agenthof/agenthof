package serve

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/investigate"
	"github.com/agenthof/agenthof/internal/points"
)

// reportLines builds raw chain-linked lines for evs, bound to the run the
// fixture admitted for testInvoker.
func reportLines(t *testing.T, runID string, evs ...engine.Event) ([][]byte, string) {
	t.Helper()
	b := engine.Binding{Invoker: testInvoker, Role: "analyst", Workflow: "report", RunID: runID}
	var out [][]byte
	head := ""
	for _, e := range evs {
		e.Binding = b
		e.Time = time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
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

func startedStep() []engine.Event {
	return []engine.Event{{Type: "workflow_started", ConfigHash: "cfg1"}, {Type: "step_started", Step: "s1"}}
}

func (p *pointsFixture) resolveAs(name string, revoked bool) {
	p.admit.resolveName, p.admit.resolveRevoked, p.admit.resolveStatus = name, revoked, ResolveOK
}

func (p *pointsFixture) report(t *testing.T, id, from string, body []byte) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, p.ts.http.URL+"/v1/points/runs/"+id+"/report", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Agenthof-Point-Authorization", "Bearer pt.tok")
	if from != "" {
		req.Header.Set("Agenthof-From-Index", from)
	}
	return doReq(t, req)
}

func (p *pointsFixture) cursor(t *testing.T, id string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, p.ts.http.URL+"/v1/points/runs/"+id+"/cursor", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Agenthof-Point-Authorization", "Bearer pt.tok")
	return doReq(t, req)
}

func doReq(t *testing.T, req *http.Request) (*http.Response, []byte) {
	t.Helper()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(resp.Body)
	return resp, data
}

func joinLines(lines [][]byte) []byte {
	return append(bytes.Join(lines, []byte("\n")), '\n')
}

func TestReportRejectsBadRunID(t *testing.T) {
	p := newPointsFixture(t, fakeAuth{})
	p.resolveAs("p1", false)
	for _, id := range []string{"not-a-run", "r-" + strings.Repeat("a", 200), "r-..%2F..%2Fx"} {
		resp, _ := p.report(t, id, "1", nil)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%q: status %d", id, resp.StatusCode)
		}
		resp, _ = p.cursor(t, id)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%q: cursor status %d", id, resp.StatusCode)
		}
	}
	// The run id is checked before the resolver, which builds a path from it.
	if p.admit.resolveCalls != 0 {
		t.Fatalf("the resolver was called %d times for malformed run ids", p.admit.resolveCalls)
	}
}

func TestResolverReceivesTheValidatedRunID(t *testing.T) {
	p := newPointsFixture(t, fakeAuth{})
	_ = p.admitRun(t, pointRunID, testInvoker).Close()
	p.resolveAs("p1", false)
	if resp, body := p.cursor(t, pointRunID); resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	if p.admit.resolveRun != pointRunID {
		t.Fatalf("resolver got run %q, want %q", p.admit.resolveRun, pointRunID)
	}
}

func TestResolveFaultsMapToStatuses(t *testing.T) {
	p := newPointsFixture(t, fakeAuth{})
	_ = p.admitRun(t, pointRunID, testInvoker).Close()
	lines, _ := reportLines(t, pointRunID, startedStep()...)
	for _, c := range []struct {
		name       string
		status     ResolveStatus
		want       int
		retryAfter bool
	}{
		{"busy", ResolveBusy, http.StatusServiceUnavailable, true},
		{"unreadable", ResolveUnreadable, http.StatusInternalServerError, false},
		{"unknown", ResolveUnknown, http.StatusUnauthorized, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			p.admit.resolveName, p.admit.resolveStatus = "p1", c.status
			resp, body := p.report(t, pointRunID, "1", joinLines(lines))
			if resp.StatusCode != c.want || (resp.Header.Get("Retry-After") != "") != c.retryAfter {
				t.Fatalf("report: status %d retry-after %q: %s", resp.StatusCode, resp.Header.Get("Retry-After"), body)
			}
			resp, _ = p.cursor(t, pointRunID)
			if resp.StatusCode != c.want || (resp.Header.Get("Retry-After") != "") != c.retryAfter {
				t.Fatalf("cursor: status %d retry-after %q", resp.StatusCode, resp.Header.Get("Retry-After"))
			}
			if _, err := os.Stat(points.ReportedPath(p.root, "p1", pointRunID)); err == nil {
				t.Error("an unresolved request wrote a reported ledger")
			}
		})
	}
}

func TestReportHeldShorterThanReceiptIsNotRetryable(t *testing.T) {
	p := newPointsFixture(t, fakeAuth{})
	_ = p.admitRun(t, pointRunID, testInvoker).Close()
	p.resolveAs("p1", false)
	lines, _ := reportLines(t, pointRunID, startedStep()...)
	if resp, body := p.report(t, pointRunID, "1", joinLines(lines)); resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	// The held ledger loses a line the witness already receipted.
	if err := os.Truncate(points.ReportedPath(p.root, "p1", pointRunID), 0); err != nil {
		t.Fatal(err)
	}
	resp, body := p.report(t, pointRunID, "1", joinLines(lines))
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	if resp.Header.Get("Retry-After") != "" || strings.Contains(string(body), p.root) {
		t.Errorf("retry-after %q body %s", resp.Header.Get("Retry-After"), body)
	}
	if fi, err := os.Stat(points.ReportedPath(p.root, "p1", pointRunID)); err != nil || fi.Size() != 0 {
		t.Errorf("the short ledger was written to: %v %v", fi, err)
	}
}

func TestReportUnresolvedPointUnauthorized(t *testing.T) {
	p := newPointsFixture(t, fakeAuth{})
	_ = p.admitRun(t, pointRunID, testInvoker).Close()
	p.admit.resolveStatus = ResolveUnknown
	lines, _ := reportLines(t, pointRunID, startedStep()...)
	resp, body := p.report(t, pointRunID, "1", joinLines(lines))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	if _, err := os.Stat(points.ReportedPath(p.root, "p1", pointRunID)); err == nil {
		t.Error("an unresolved point wrote a reported ledger")
	}
	if _, err := os.Stat(points.PointLedgerPath(p.root, "p1")); err == nil {
		t.Error("an unresolved point was ledgered")
	}
	resp, _ = p.cursor(t, pointRunID)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("cursor status %d", resp.StatusCode)
	}
}

func TestReportAcceptedReturnsReceipt(t *testing.T) {
	p := newPointsFixture(t, fakeAuth{})
	_ = p.admitRun(t, pointRunID, testInvoker).Close()
	p.resolveAs("p1", false)
	lines, head := reportLines(t, pointRunID, startedStep()...)
	resp, body := p.report(t, pointRunID, "1", joinLines(lines))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	var got reportResponse
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got.ThroughIndex != 2 || got.HeadAfter != head || got.Accepted != 2 || got.AfterRevocation {
		t.Errorf("response = %+v", got)
	}
	// A replay of the same lines is held already, not an error.
	resp, body = p.report(t, pointRunID, "1", joinLines(lines))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("replay status %d: %s", resp.StatusCode, body)
	}
	got = reportResponse{}
	_ = json.Unmarshal(body, &got)
	if got.Accepted != 0 || got.AlreadyHeld != 2 {
		t.Errorf("replay = %+v", got)
	}
}

func TestReportRefusedLineIs422(t *testing.T) {
	p := newPointsFixture(t, fakeAuth{})
	_ = p.admitRun(t, pointRunID, testInvoker).Close()
	p.resolveAs("p1", false)
	lines, _ := reportLines(t, pointRunID, startedStep()...)
	lines[1] = []byte(`{"not":"an event chain"}`)
	resp, body := p.report(t, pointRunID, "1", joinLines(lines))
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	var got reportResponse
	_ = json.Unmarshal(body, &got)
	if got.Reason == "" || got.Accepted != 1 || got.ThroughIndex != 1 {
		t.Errorf("response = %+v", got)
	}
}

func TestReportNoWitnessNotFound(t *testing.T) {
	p := newPointsFixture(t, fakeAuth{})
	p.resolveAs("p1", false)
	lines, _ := reportLines(t, "r-0ffff", startedStep()...)
	resp, body := p.report(t, "r-0ffff", "1", joinLines(lines))
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	evs, _, err := points.ReadPointLedger(p.root, "p1")
	if err != nil || len(evs) != 1 {
		t.Fatalf("per-point refusal not recorded: %v %v", evs, err)
	}
}

func TestReportBusyWitness503(t *testing.T) {
	p := newPointsFixture(t, fakeAuth{})
	_ = p.admitRun(t, pointRunID, testInvoker).Close()
	held, err := points.OpenWitnessExisting(p.root, "p1", pointRunID) // holds the exclusive lock
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Close() }()
	p.resolveAs("p1", false)
	lines, _ := reportLines(t, pointRunID, startedStep()...)
	resp, body := p.report(t, pointRunID, "1", joinLines(lines))
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("status %d retry-after %q: %s", resp.StatusCode, resp.Header.Get("Retry-After"), body)
	}
}

func TestReportDamagedLedgerIsNotRetryable(t *testing.T) {
	p := newPointsFixture(t, fakeAuth{})
	_ = p.admitRun(t, pointRunID, testInvoker).Close()
	p.resolveAs("p1", false)
	lines, _ := reportLines(t, pointRunID, startedStep()...)
	if resp, body := p.report(t, pointRunID, "1", joinLines(lines)); resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	// Tear the held tail: a permanent condition until repaired.
	f, err := os.OpenFile(points.ReportedPath(p.root, "p1", pointRunID), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("{\"torn\":\n") // complete but unparseable: not a crash fragment
	_ = f.Close()
	resp, body := p.report(t, pointRunID, "3", joinLines(lines[:1]))
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	if resp.Header.Get("Retry-After") != "" || strings.Contains(string(body), p.root) {
		t.Errorf("retry-after %q body %s", resp.Header.Get("Retry-After"), body)
	}
}

func TestReportBodyTooLarge413(t *testing.T) {
	p := newPointsFixture(t, fakeAuth{})
	_ = p.admitRun(t, pointRunID, testInvoker).Close()
	p.resolveAs("p1", false)
	resp, _ := p.report(t, pointRunID, "1", bytes.Repeat([]byte("x"), apiclient.MaxReportBytesPerRequest+1))
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestReportTooManyLines413(t *testing.T) {
	p := newPointsFixture(t, fakeAuth{})
	_ = p.admitRun(t, pointRunID, testInvoker).Close()
	p.resolveAs("p1", false)
	resp, _ := p.report(t, pointRunID, "1", bytes.Repeat([]byte("\n"), apiclient.MaxReportLinesPerRequest+1))
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestReportBadFromIndex400(t *testing.T) {
	p := newPointsFixture(t, fakeAuth{})
	_ = p.admitRun(t, pointRunID, testInvoker).Close()
	p.resolveAs("p1", false)
	lines, _ := reportLines(t, pointRunID, startedStep()...)
	for _, from := range []string{"", "0", "-1", "abc", "1.5", strconv.Itoa(1<<62) + "0"} {
		resp, body := p.report(t, pointRunID, from, joinLines(lines))
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("from %q: status %d: %s", from, resp.StatusCode, body)
		}
	}
	if _, err := os.Stat(points.ReportedPath(p.root, "p1", pointRunID)); err == nil {
		t.Error("a bad request wrote a reported ledger")
	}
}

func TestReportRevokedPointAcceptedMarked(t *testing.T) {
	p := newPointsFixture(t, fakeAuth{})
	_ = p.admitRun(t, pointRunID, testInvoker).Close()
	p.resolveAs("p1", true)
	lines, _ := reportLines(t, pointRunID, startedStep()...)
	resp, body := p.report(t, pointRunID, "1", joinLines(lines))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	var got reportResponse
	_ = json.Unmarshal(body, &got)
	if !got.AfterRevocation || got.ThroughIndex != 2 {
		t.Errorf("response = %+v", got)
	}
}

func TestCursorReturnsHeldIndexHead(t *testing.T) {
	p := newPointsFixture(t, fakeAuth{})
	_ = p.admitRun(t, pointRunID, testInvoker).Close()
	p.resolveAs("p1", false)

	resp, body := p.cursor(t, pointRunID)
	var c cursorResponse
	if resp.StatusCode != http.StatusOK || json.Unmarshal(body, &c) != nil || c.Index != 0 || c.Head != "" {
		t.Fatalf("empty cursor: %d %s", resp.StatusCode, body)
	}
	lines, head := reportLines(t, pointRunID, startedStep()...)
	if r, b := p.report(t, pointRunID, "1", joinLines(lines)); r.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", r.StatusCode, b)
	}
	resp, body = p.cursor(t, pointRunID)
	if resp.StatusCode != http.StatusOK || json.Unmarshal(body, &c) != nil || c.Index != 2 || c.Head != head {
		t.Fatalf("cursor: %d %s", resp.StatusCode, body)
	}
}

func TestCursorNoWitnessUnderThisPointNotFound(t *testing.T) {
	p := newPointsFixture(t, fakeAuth{})
	_ = p.admitRun(t, pointRunID, testInvoker).Close() // admitted under p1
	p.resolveAs("p2", false)
	resp, body := p.cursor(t, pointRunID)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	if _, err := os.Stat(points.PointLedgerPath(p.root, "p2")); err == nil {
		t.Error("a cursor read recorded a per-point refusal")
	}
}

func TestReportRoutesAbsentWhenAdmitNil(t *testing.T) {
	ts := newTestServerCfg(t, &fakeHost{}, fakeAuth{}, 4, investigate.Options{}, nil)
	resp, _ := ts.do(t, http.MethodPost, "/v1/points/runs/"+pointRunID+"/report", goodToken, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("report status %d", resp.StatusCode)
	}
	resp, _ = ts.do(t, http.MethodGet, "/v1/points/runs/"+pointRunID+"/cursor", goodToken, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("cursor status %d", resp.StatusCode)
	}
}

// The report door's request bounds are the apiclient's shared constants, so a
// point that sizes its batches by them is never refused for size.
func TestReportCapsAreSharedWithServer(t *testing.T) {
	p := newPointsFixture(t, fakeAuth{})
	_ = p.admitRun(t, pointRunID, testInvoker).Close()
	p.resolveAs("p1", false)
	resp, _ := p.report(t, pointRunID, "1", bytes.Repeat([]byte("x"), apiclient.MaxReportBytesPerRequest))
	if resp.StatusCode == http.StatusRequestEntityTooLarge {
		t.Errorf("a body of exactly MaxReportBytesPerRequest was refused as too large")
	}
	resp, _ = p.report(t, pointRunID, "1", bytes.Repeat([]byte("\n"), apiclient.MaxReportLinesPerRequest+1))
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("MaxReportLinesPerRequest+1 lines: status %d", resp.StatusCode)
	}
}

func TestReportHealsATornTailAndLogsTheCut(t *testing.T) {
	p := newPointsFixture(t, fakeAuth{})
	_ = p.admitRun(t, pointRunID, testInvoker).Close()
	p.resolveAs("p1", false)
	lines, head := reportLines(t, pointRunID, startedStep()...)
	if resp, body := p.report(t, pointRunID, "1", joinLines(lines)); resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	f, err := os.OpenFile(points.ReportedPath(p.root, "p1", pointRunID), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"prev":"` + head[:8])
	_ = f.Close()
	resp, body := p.report(t, pointRunID, "3", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	logs := p.ts.logs.String()
	for _, want := range []string{"truncated a torn tail", "run=" + pointRunID, "point_subject=pt-1", "bytes=", "sha256="} {
		if !strings.Contains(logs, want) {
			t.Errorf("log lacks %q:\n%s", want, logs)
		}
	}
}

func TestCursorReportsReceiptedAndClosed(t *testing.T) {
	p := newPointsFixture(t, fakeAuth{})
	_ = p.admitRun(t, pointRunID, testInvoker).Close()
	p.resolveAs("p1", false)
	lines, _ := reportLines(t, pointRunID, startedStep()...)
	if r, b := p.report(t, pointRunID, "1", joinLines(lines)); r.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", r.StatusCode, b)
	}
	resp, body := p.cursor(t, pointRunID)
	var c cursorResponse
	if resp.StatusCode != http.StatusOK || json.Unmarshal(body, &c) != nil || c.Index != 2 || c.Receipted != 2 || c.Closed {
		t.Fatalf("open run cursor: %d %s", resp.StatusCode, body)
	}
}
