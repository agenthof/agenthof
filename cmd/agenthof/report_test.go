package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/ledger"
)

// writeLocalLedger writes n chained records to <dir>/<runID>.jsonl and returns
// the path and a headAt(k) giving the chain head after k lines.
func writeLocalLedger(t *testing.T, dir, runID string, n int) (string, func(int) string) {
	t.Helper()
	return writeLocalLedgerPad(t, dir, runID, n, 0)
}

// writeLocalLedgerPad is writeLocalLedger with each record padded by pad bytes.
func writeLocalLedgerPad(t *testing.T, dir, runID string, n, pad int) (string, func(int) string) {
	t.Helper()
	filler := strings.Repeat("x", pad)
	path := filepath.Join(dir, runID+".jsonl")
	c, err := ledger.Create(path, ledger.Unlocked)
	if err != nil {
		t.Fatal(err)
	}
	heads := []string{c.Prev()}
	for i := 1; i <= n; i++ {
		line, _ := json.Marshal(map[string]any{"prev": c.Prev(), "kind": "step", "n": i, "pad": filler})
		if err := c.Append(line); err != nil {
			t.Fatal(err)
		}
		heads = append(heads, c.Prev())
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	return path, func(k int) string { return heads[k] }
}

// doorStub is a stand-in for the report door and cursor.
type doorStub struct {
	mu        sync.Mutex
	held      int
	head      string
	headAt    func(int) string
	tokens    []string
	posts     []int // lines per POST
	postCnt   int
	cursorCnt int
	maxBytes  int
	// failures: status to answer for the first len(fail) POSTs.
	fail []int
	// cursorStatus, when non-zero, answers every cursor with it.
	cursorStatus int
	// script, when set, answers POST k (0-based) with script[k] when that is
	// non-zero, else normally.
	script []int
	bodies [][]byte
	// closed is whether the door has closed the run; closeOnEmpty makes an
	// empty request close it, as the real door does for a held terminal tail.
	closed       bool
	closeOnEmpty bool
	emptyPosts   int
	// commitThenZero makes the first request with lines commit them but answer
	// as the door does to a resend of what it already holds (through_index 0).
	commitThenZero bool
	postTimes      []time.Time
	// postDelay holds each request before it commits, as a busy door does;
	// postStarted (when set) is signalled as one arrives, and cancelledPosts
	// counts requests whose client gave up before they finished.
	postDelay      time.Duration
	postStarted    chan struct{}
	cancelledPosts int
}

func (d *doorStub) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.tokens = append(d.tokens, r.Header.Get("X-Agenthof-Point-Authorization")+"|"+r.Header.Get("Authorization"))
		switch {
		case strings.HasSuffix(r.URL.Path, "/cursor"):
			d.cursorCnt++
			if d.cursorStatus != 0 {
				w.WriteHeader(d.cursorStatus)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"index": d.held, "head": d.head, "closed": d.closed})
		case strings.HasSuffix(r.URL.Path, "/report"):
			d.postCnt++
			if d.postStarted != nil {
				select {
				case d.postStarted <- struct{}{}:
				default:
				}
			}
			if d.postDelay > 0 {
				// Read the body first so the server notices a client that leaves.
				b, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(bytes.NewReader(b))
				time.Sleep(d.postDelay)
				if r.Context().Err() != nil {
					d.cancelledPosts++
				}
			}
			if k := d.postCnt - 1; k < len(d.script) && d.script[k] != 0 {
				w.WriteHeader(d.script[k])
				return
			}
			if len(d.fail) > 0 {
				code := d.fail[0]
				d.fail = d.fail[1:]
				w.WriteHeader(code)
				if code == 422 {
					_, _ = w.Write([]byte(`{"reason":"bad line"}`))
				}
				return
			}
			var buf bytes.Buffer
			_, _ = buf.ReadFrom(r.Body)
			body := buf.Bytes()
			d.bodies = append(d.bodies, append([]byte(nil), body...))
			if len(body) > d.maxBytes {
				d.maxBytes = len(body)
			}
			n := bytes.Count(body, []byte("\n"))
			from, _ := strconv.Atoi(r.Header.Get("Agenthof-From-Index"))
			if from != d.held+1 {
				w.WriteHeader(409)
				return
			}
			d.postTimes = append(d.postTimes, time.Now())
			if n == 0 {
				d.emptyPosts++
				if d.closeOnEmpty {
					d.closed = true
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"through_index": d.held, "head_after": d.head, "closed": d.closed})
				return
			}
			d.posts = append(d.posts, n)
			d.held += n
			d.head = d.headAt(d.held)
			if d.commitThenZero {
				d.commitThenZero = false
				_ = json.NewEncoder(w).Encode(map[string]any{"through_index": 0, "already_held": n})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"through_index": d.held, "head_after": d.head})
		}
	})
}

func fastBackoff(t *testing.T) {
	t.Helper()
	old := reportBackoff
	reportBackoff = time.Millisecond
	oldY := reportBatchYield
	reportBatchYield = 0
	t.Cleanup(func() { reportBackoff, reportBatchYield = old, oldY })
}

func pointTok(tok string) func(context.Context) (string, error) {
	return func(context.Context) (string, error) { return tok, nil }
}

func newDoor(t *testing.T, headAt func(int) string, held int) (*doorStub, *httptest.Server) {
	d := &doorStub{held: held, head: headAt(held), headAt: headAt}
	ts := httptest.NewServer(d.handler())
	t.Cleanup(ts.Close)
	return d, ts
}

func TestDrainSendsFromCursor(t *testing.T) {
	path, headAt := writeLocalLedger(t, t.TempDir(), "r-aa", 5)
	d, ts := newDoor(t, headAt, 2)
	sent, err := drainReport(context.Background(), ts.URL, pointTok("pt"), "r-aa", path)
	if err != nil || sent != 3 {
		t.Fatalf("sent %d err %v", sent, err)
	}
	if d.held != 5 || d.head != headAt(5) {
		t.Fatalf("door holds %d %s", d.held, d.head)
	}
}

func TestDrainIsIdempotentFromCursor(t *testing.T) {
	path, headAt := writeLocalLedger(t, t.TempDir(), "r-aa", 4)
	d, ts := newDoor(t, headAt, 4)
	sent, err := drainReport(context.Background(), ts.URL, pointTok("pt"), "r-aa", path)
	if err != nil || sent != 0 || d.postCnt != 0 {
		t.Fatalf("sent %d posts %d err %v", sent, d.postCnt, err)
	}
	// A fresh run with nothing local past a zero cursor is also a no-op.
	path0, headAt0 := writeLocalLedger(t, t.TempDir(), "r-bb", 0)
	d0, ts0 := newDoor(t, headAt0, 0)
	if sent, err := drainReport(context.Background(), ts0.URL, pointTok("pt"), "r-bb", path0); err != nil || sent != 0 || d0.postCnt != 0 {
		t.Fatalf("empty: sent %d err %v", sent, err)
	}
}

func TestDrainRetriesOnlyRetryable(t *testing.T) {
	fastBackoff(t)
	path, headAt := writeLocalLedger(t, t.TempDir(), "r-aa", 3)

	d, ts := newDoor(t, headAt, 0)
	d.fail = []int{503}
	sent, err := drainReport(context.Background(), ts.URL, pointTok("pt"), "r-aa", path)
	if err != nil || sent != 3 || d.postCnt != 2 {
		t.Fatalf("503 then ok: sent %d posts %d err %v", sent, d.postCnt, err)
	}

	for _, tc := range []struct {
		code int
		is   func(error) bool
	}{
		{422, func(e error) bool { return errors.Is(e, apiclient.ErrReportRefused) }},
		{404, func(e error) bool { return errors.Is(e, apiclient.ErrNotFound) }},
		{500, func(e error) bool { var se *apiclient.StatusError; return errors.As(e, &se) }},
	} {
		d, ts := newDoor(t, headAt, 0)
		d.fail = []int{tc.code, tc.code, tc.code}
		_, err := drainReport(context.Background(), ts.URL, pointTok("pt"), "r-aa", path)
		if err == nil || !tc.is(err) || d.postCnt != 1 {
			t.Fatalf("%d: err %v posts %d (want one post, typed error)", tc.code, err, d.postCnt)
		}
	}

	d404, ts404 := newDoor(t, headAt, 0)
	d404.cursorStatus = 404
	_, err = drainReport(context.Background(), ts404.URL, pointTok("pt"), "r-aa", path)
	if !errors.Is(err, apiclient.ErrNotFound) || d404.postCnt != 0 || len(d404.tokens) != 1 {
		t.Fatalf("404: err %v requests %d", err, len(d404.tokens))
	}

	// A door that keeps answering 503 is given up on, with the retryable error.
	dd, tsd := newDoor(t, headAt, 0)
	dd.fail = make([]int, 50)
	for i := range dd.fail {
		dd.fail[i] = 503
	}
	_, err = drainReport(context.Background(), tsd.URL, pointTok("pt"), "r-aa", path)
	var re *apiclient.RetryableError
	if !errors.As(err, &re) || dd.postCnt > 10 {
		t.Fatalf("persistent 503: err %v posts %d", err, dd.postCnt)
	}
}

func TestDrainRefusesOnCursorHeadMismatch(t *testing.T) {
	path, headAt := writeLocalLedger(t, t.TempDir(), "r-aa", 5)
	d, ts := newDoor(t, headAt, 2)
	d.head = "sha256:not-what-the-point-wrote"
	sent, err := drainReport(context.Background(), ts.URL, pointTok("pt"), "r-aa", path)
	if err == nil || sent != 0 || d.postCnt != 0 || !strings.Contains(err.Error(), "does not reproduce") {
		t.Fatalf("sent %d posts %d err %v", sent, d.postCnt, err)
	}
	// A cursor beyond the local ledger is also refused before any post.
	d2, ts2 := newDoor(t, headAt, 3)
	d2.held, d2.head = 9, headAt(3)
	if _, err := drainReport(context.Background(), ts2.URL, pointTok("pt"), "r-aa", path); err == nil || d2.postCnt != 0 {
		t.Fatalf("beyond local: err %v posts %d", err, d2.postCnt)
	}
}

func TestDrainBatchesRespectCaps(t *testing.T) {
	fastBackoff(t)
	n := apiclient.MaxReportLinesPerRequest*2 + 7
	path, headAt := writeLocalLedger(t, t.TempDir(), "r-aa", n)
	d, ts := newDoor(t, headAt, 0)
	sent, err := drainReport(context.Background(), ts.URL, pointTok("pt"), "r-aa", path)
	if err != nil || sent != n {
		t.Fatalf("sent %d err %v", sent, err)
	}
	if len(d.posts) < 3 {
		t.Fatalf("posts %v", d.posts)
	}
	for _, c := range d.posts {
		if c > apiclient.MaxReportLinesPerRequest {
			t.Fatalf("batch of %d lines over the cap", c)
		}
	}
	if d.maxBytes > apiclient.MaxReportBytesPerRequest {
		t.Fatalf("a request of %d bytes is over the cap", d.maxBytes)
	}
}

func TestDrainSendsPointTokenNotInvoker(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "invoker-jwt")
	path, headAt := writeLocalLedger(t, t.TempDir(), "r-aa", 3)
	d, ts := newDoor(t, headAt, 0)
	d.fail = []int{503}
	fastBackoff(t)
	n := 0
	resolve := func(context.Context) (string, error) { n++; return fmt.Sprintf("pt-%d", n), nil }
	if _, err := drainReport(context.Background(), ts.URL, resolve, "r-aa", path); err != nil {
		t.Fatal(err)
	}
	if len(d.tokens) < 4 || n < 2 {
		t.Fatalf("requests %d, token resolutions %d", len(d.tokens), n)
	}
	for _, got := range d.tokens {
		if !strings.HasPrefix(got, "Bearer pt-") || !strings.HasSuffix(got, "|") || strings.Contains(got, "invoker-jwt") {
			t.Fatalf("request carried %q, want the point token alone", got)
		}
	}
}

func TestPointReportCommandDrainsAndReportsExit(t *testing.T) {
	dir := t.TempDir()
	_, headAt := writeLocalLedger(t, dir, "r-aa", 4)
	d, ts := newDoor(t, headAt, 1)
	t.Setenv("AGENTHOF_CONTROL_PLANE", "")
	restore := reportPointResolver
	reportPointResolver = func() func(context.Context) (string, error) { return pointTok("pt") }
	t.Cleanup(func() { reportPointResolver = restore })

	var out, errb bytes.Buffer
	code := cmdPointReport([]string{"r-aa", "--control-plane", ts.URL, "--log-dir", dir}, &out, &errb)
	if code != 0 || !strings.Contains(out.String(), "3 line") || d.held != 4 {
		t.Fatalf("exit %d out %q err %q held %d", code, out.String(), errb.String(), d.held)
	}

	// A terminal refusal exits non-zero with the reason and a hint.
	d2, ts2 := newDoor(t, headAt, 0)
	d2.fail = []int{422}
	out.Reset()
	errb.Reset()
	code = cmdPointReport([]string{"r-aa", "--control-plane", ts2.URL, "--log-dir", dir}, &out, &errb)
	if code == 0 || !strings.Contains(errb.String(), "bad line") || !strings.Contains(errb.String(), "hint") {
		t.Fatalf("exit %d err %q", code, errb.String())
	}

	// Usage mistakes: no run id, a path-shaped id, no control plane.
	for _, args := range [][]string{{}, {"../x", "--control-plane", ts.URL}, {"r-aa", "--log-dir", dir}} {
		errb.Reset()
		if c := cmdPointReport(args, &out, &errb); c != 2 {
			t.Fatalf("%v: exit %d", args, c)
		}
	}
	// No such local ledger.
	if c := cmdPointReport([]string{"r-bb", "--control-plane", ts.URL, "--log-dir", dir}, &out, &errb); c != 1 {
		t.Fatalf("missing ledger: exit %d", c)
	}
}

func TestDrainSendsVerifiedPrefixOfTornLocalLedger(t *testing.T) {
	path, headAt := writeLocalLedger(t, t.TempDir(), "r-aa", 4)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"prev":"` + headAt(4)[:6]); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	d, ts := newDoor(t, headAt, 1)
	sent, err := drainReport(context.Background(), ts.URL, pointTok("pt"), "r-aa", path)
	if err != nil || sent != 3 || d.held != 4 || d.head != headAt(4) {
		t.Fatalf("sent %d held %d err %v", sent, d.held, err)
	}
	// A cursor past the verified prefix is still fatal and posts nothing.
	d2, ts2 := newDoor(t, headAt, 4)
	d2.held, d2.head = 5, "sha256:x"
	if _, err := drainReport(context.Background(), ts2.URL, pointTok("pt"), "r-aa", path); err == nil || d2.postCnt != 0 {
		t.Fatalf("cursor past prefix: err %v posts %d", err, d2.postCnt)
	}
}

func TestDrainPostsTheLedgerBytesExactly(t *testing.T) {
	path, headAt := writeLocalLedger(t, t.TempDir(), "r-aa", 4)
	d, ts := newDoor(t, headAt, 0)
	if _, err := drainReport(context.Background(), ts.URL, pointTok("pt"), "r-aa", path); err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := bytes.Join(d.bodies, nil); !bytes.Equal(got, want) {
		t.Fatalf("posted bytes differ from the ledger:\n%q\n%q", got, want)
	}
}

func TestDrainBatchesRespectByteCap(t *testing.T) {
	path, headAt := writeLocalLedgerPad(t, t.TempDir(), "r-aa", 8, 300_000)
	d, ts := newDoor(t, headAt, 0)
	sent, err := drainReport(context.Background(), ts.URL, pointTok("pt"), "r-aa", path)
	if err != nil || sent != 8 || len(d.posts) < 3 || d.maxBytes > apiclient.MaxReportBytesPerRequest {
		t.Fatalf("sent %d posts %v max %d err %v", sent, d.posts, d.maxBytes, err)
	}
}

func TestDrainRetryBudgetResetsOnProgress(t *testing.T) {
	fastBackoff(t)
	path, headAt := writeLocalLedgerPad(t, t.TempDir(), "r-aa", 30, 300_000)
	d, ts := newDoor(t, headAt, 0)
	for i := 0; i < 12; i++ {
		d.script = append(d.script, 0, 503)
	}
	sent, err := drainReport(context.Background(), ts.URL, pointTok("pt"), "r-aa", path)
	if err != nil || sent != 30 {
		t.Fatalf("sent %d err %v after %d posts", sent, err, d.postCnt)
	}
}

// writeTypedLedger writes one chained record per type, each an event of that
// type, and returns the path and the chain head after k lines.
func writeTypedLedger(t *testing.T, dir, runID string, types ...string) (string, func(int) string) {
	t.Helper()
	path := filepath.Join(dir, runID+".jsonl")
	c, err := ledger.Create(path, ledger.Unlocked)
	if err != nil {
		t.Fatal(err)
	}
	heads := []string{c.Prev()}
	for _, ty := range types {
		line, _ := json.Marshal(map[string]any{"prev": c.Prev(), "type": ty})
		if err := c.Append(line); err != nil {
			t.Fatal(err)
		}
		heads = append(heads, c.Prev())
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	return path, func(k int) string { return heads[k] }
}

func TestDrainNoNewReceiptIsNotAnError(t *testing.T) {
	fastBackoff(t)
	path, headAt := writeLocalLedger(t, t.TempDir(), "r-aa", 4)
	d, ts := newDoor(t, headAt, 0)
	d.commitThenZero = true
	sent, err := drainReport(context.Background(), ts.URL, pointTok("pt"), "r-aa", path)
	if err != nil {
		t.Fatalf("a 200 that receipts nothing new must succeed: sent %d err %v", sent, err)
	}
	if d.held != 4 || d.postCnt != 1 {
		t.Fatalf("held %d after %d posts", d.held, d.postCnt)
	}
}

func TestDrainClosesAHeldTerminalLedgerWithAnEmptyRequest(t *testing.T) {
	fastBackoff(t)
	path, headAt := writeTypedLedger(t, t.TempDir(), "r-aa", "workflow_started", "step_started", "workflow_finished")
	d, ts := newDoor(t, headAt, 3) // every line held, no receipt or close yet
	d.closeOnEmpty = true
	sent, err := drainReport(context.Background(), ts.URL, pointTok("pt"), "r-aa", path)
	if err != nil || sent != 0 {
		t.Fatalf("sent %d err %v", sent, err)
	}
	if d.emptyPosts != 1 || !d.closed || len(d.posts) != 0 {
		t.Fatalf("empty posts %d closed %v line posts %v", d.emptyPosts, d.closed, d.posts)
	}
	// Already closed: nothing is sent.
	d2, ts2 := newDoor(t, headAt, 3)
	d2.closed = true
	if _, err := drainReport(context.Background(), ts2.URL, pointTok("pt"), "r-aa", path); err != nil || d2.postCnt != 0 {
		t.Fatalf("closed run: err %v posts %d", err, d2.postCnt)
	}
	// A lone run_refused is terminal too.
	pathR, headR := writeTypedLedger(t, t.TempDir(), "r-bb", "run_refused")
	d3, ts3 := newDoor(t, headR, 1)
	d3.closeOnEmpty = true
	if _, err := drainReport(context.Background(), ts3.URL, pointTok("pt"), "r-bb", pathR); err != nil || d3.emptyPosts != 1 {
		t.Fatalf("refused run: err %v empty posts %d", err, d3.emptyPosts)
	}
}

func TestDrainLeavesANonTerminalHeldLedgerAlone(t *testing.T) {
	fastBackoff(t)
	path, headAt := writeTypedLedger(t, t.TempDir(), "r-aa", "workflow_started", "step_started")
	d, ts := newDoor(t, headAt, 2)
	if sent, err := drainReport(context.Background(), ts.URL, pointTok("pt"), "r-aa", path); err != nil || sent != 0 || d.postCnt != 0 {
		t.Fatalf("sent %d err %v posts %d", sent, err, d.postCnt)
	}
}

func TestDrainCapsBatchesAndYieldsBetweenThem(t *testing.T) {
	fastBackoff(t)
	reportBatchYield = 20 * time.Millisecond
	path, headAt := writeLocalLedger(t, t.TempDir(), "r-aa", 600)
	d, ts := newDoor(t, headAt, 0)
	sent, err := drainReport(context.Background(), ts.URL, pointTok("pt"), "r-aa", path)
	if err != nil || sent != 600 {
		t.Fatalf("sent %d err %v", sent, err)
	}
	if fmt.Sprint(d.posts) != "[250 250 100]" {
		t.Fatalf("batches %v", d.posts)
	}
	for i := 1; i < len(d.postTimes); i++ {
		if gap := d.postTimes[i].Sub(d.postTimes[i-1]); gap < 20*time.Millisecond {
			t.Fatalf("batches %d and %d were %s apart", i-1, i, gap)
		}
	}
}

func TestDrainTreatsGatewayErrorsAsRetryable(t *testing.T) {
	fastBackoff(t)
	path, headAt := writeLocalLedger(t, t.TempDir(), "r-aa", 3)
	for _, code := range []int{502, 503, 504} {
		d, ts := newDoor(t, headAt, 0)
		d.fail = []int{code}
		if sent, err := drainReport(context.Background(), ts.URL, pointTok("pt"), "r-aa", path); err != nil || sent != 3 || d.postCnt != 2 {
			t.Fatalf("%d: sent %d err %v posts %d", code, sent, err, d.postCnt)
		}
	}
}

func TestReportReasonIsAFixedClass(t *testing.T) {
	for err, want := range map[error]string{
		&apiclient.RetryableError{Code: 503, Body: "/secret/path"}: "control plane unreachable or busy",
		&apiclient.ReportRefusedError{Reason: "x"}:                 "refused by the control plane",
		fmt.Errorf("%w: at /secret/path", errLedgerDisagrees):      "local ledger and control plane disagree",
		errors.New("/secret/path boom"):                            "unexpected answer",
	} {
		got := reportReason(err)
		if got != want || strings.Contains(got, "/secret") {
			t.Errorf("reportReason(%v) = %q, want %q", err, got, want)
		}
	}
}

func TestDrainReportClosedReportsRunClosed(t *testing.T) {
	fastBackoff(t)
	path, headAt := writeTypedLedger(t, t.TempDir(), "r-aa", "workflow_started", "step_started", "workflow_finished")
	d, ts := newDoor(t, headAt, 0)
	d.closeOnEmpty = true
	sent, closed, err := drainReportClosed(context.Background(), ts.URL, pointTok("pt"), "r-aa", path)
	if err != nil || sent != 3 || !closed {
		t.Fatalf("sent %d closed %v err %v", sent, closed, err)
	}
	if !d.closed {
		t.Fatal("the control plane did not close the run")
	}
	// A run the control plane already holds closed is reported closed without a post.
	d2, ts2 := newDoor(t, headAt, 3)
	d2.closed = true
	if sent, closed, err := drainReportClosed(context.Background(), ts2.URL, pointTok("pt"), "r-aa", path); err != nil || sent != 0 || !closed || d2.postCnt != 0 {
		t.Fatalf("already closed: sent %d closed %v err %v posts %d", sent, closed, err, d2.postCnt)
	}
}

func TestDrainReportClosedMidRunNotClosed(t *testing.T) {
	fastBackoff(t)
	path, headAt := writeTypedLedger(t, t.TempDir(), "r-aa", "workflow_started", "step_started")
	d, ts := newDoor(t, headAt, 0)
	sent, closed, err := drainReportClosed(context.Background(), ts.URL, pointTok("pt"), "r-aa", path)
	if err != nil || sent != 2 || closed {
		t.Fatalf("sent %d closed %v err %v", sent, closed, err)
	}
	if d.closed || d.emptyPosts != 0 {
		t.Fatalf("a non-terminal ledger must not be closed: closed %v empty posts %d", d.closed, d.emptyPosts)
	}
}

// writeTreeLedger writes a chained one-record ledger whose first event names
// parent (when non-empty), with n-1 further records.
func writeTreeLedger(t *testing.T, dir, runID, parent string, n int) func(int) string {
	t.Helper()
	c, err := ledger.Create(filepath.Join(dir, runID+".jsonl"), ledger.Unlocked)
	if err != nil {
		t.Fatal(err)
	}
	heads := []string{c.Prev()}
	for i := 1; i <= n; i++ {
		rec := map[string]any{"prev": c.Prev(), "kind": "step", "n": i}
		if i == 1 && parent != "" {
			rec["binding"] = map[string]any{"parent_run_id": parent}
		}
		line, _ := json.Marshal(rec)
		if err := c.Append(line); err != nil {
			t.Fatal(err)
		}
		heads = append(heads, c.Prev())
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	return func(k int) string { return heads[k] }
}

// treeDoor routes each run's cursor and report requests to its own stub.
func treeDoor(t *testing.T, doors map[string]*doorStub) *httptest.Server {
	t.Helper()
	handlers := map[string]http.Handler{}
	for id, d := range doors {
		handlers[id] = d.handler()
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) >= 4 {
			if h, ok := handlers[parts[3]]; ok {
				h.ServeHTTP(w, r)
				return
			}
		}
		w.WriteHeader(404)
	}))
	t.Cleanup(ts.Close)
	return ts
}

func useFixedPointToken(t *testing.T) {
	t.Helper()
	t.Setenv("AGENTHOF_CONTROL_PLANE", "")
	restore := reportPointResolver
	reportPointResolver = func() func(context.Context) (string, error) { return pointTok("pt") }
	t.Cleanup(func() { reportPointResolver = restore })
}

func TestPointReportTreeReportsAllRuns(t *testing.T) {
	fastBackoff(t)
	useFixedPointToken(t)
	dir := t.TempDir()
	h1 := writeTreeLedger(t, dir, "r-a1", "", 3)
	h2 := writeTreeLedger(t, dir, "r-b2", "r-a1", 2)
	h3 := writeTreeLedger(t, dir, "r-c3", "r-b2", 4)
	d1 := &doorStub{head: h1(0), headAt: h1}
	d2 := &doorStub{head: h2(0), headAt: h2}
	d3 := &doorStub{head: h3(0), headAt: h3}
	ts := treeDoor(t, map[string]*doorStub{"r-a1": d1, "r-b2": d2, "r-c3": d3})
	var out, errb bytes.Buffer
	code := cmdPointReport([]string{"r-a1", "--control-plane", ts.URL, "--log-dir", dir}, &out, &errb)
	if code != 0 || errb.Len() != 0 {
		t.Fatalf("exit %d err %q", code, errb.String())
	}
	if d1.held != 3 || d2.held != 2 || d3.held != 4 {
		t.Fatalf("held %d %d %d", d1.held, d2.held, d3.held)
	}
	for _, want := range []string{"reported 3 line(s) of run r-a1", "reported 2 line(s) of run r-b2", "reported 4 line(s) of run r-c3", "reported 9 line(s) across 3 run(s) of the tree under r-a1"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q in %q", want, out.String())
		}
	}
}

func TestPointReportTreeOfOneByteIdentical(t *testing.T) {
	fastBackoff(t)
	useFixedPointToken(t)
	dir := t.TempDir()
	_, headAt := writeLocalLedger(t, dir, "r-aa", 4)
	_, ts := newDoor(t, headAt, 1)
	var out, errb bytes.Buffer
	code := cmdPointReport([]string{"r-aa", "--control-plane", ts.URL, "--log-dir", dir}, &out, &errb)
	if code != 0 || out.String() != "reported 3 line(s) of run r-aa to the control plane\n" || errb.Len() != 0 {
		t.Fatalf("exit %d out %q err %q", code, out.String(), errb.String())
	}

	d2, ts2 := newDoor(t, headAt, 0)
	d2.fail = []int{422}
	out.Reset()
	errb.Reset()
	code = cmdPointReport([]string{"r-aa", "--control-plane", ts2.URL, "--log-dir", dir}, &out, &errb)
	hint := "hint: re-run `agenthof point report r-aa` to resume from where the control plane stopped; a refusal or a mismatch will not clear by retrying\n"
	if code != 1 || out.Len() != 0 || !strings.HasPrefix(errb.String(), "point report: ") ||
		!strings.Contains(errb.String(), "bad line") || !strings.Contains(errb.String(), " (sent 0 line(s) before stopping)\n") ||
		!strings.HasSuffix(errb.String(), hint) || strings.Count(errb.String(), "\n") != 2 {
		t.Fatalf("exit %d out %q err %q", code, out.String(), errb.String())
	}
}

func TestPointReportTreePartialFailureExit1(t *testing.T) {
	fastBackoff(t)
	useFixedPointToken(t)
	dir := t.TempDir()
	h1 := writeTreeLedger(t, dir, "r-a1", "", 3)
	h2 := writeTreeLedger(t, dir, "r-b2", "r-a1", 2)
	h3 := writeTreeLedger(t, dir, "r-c3", "r-a1", 4)
	d1 := &doorStub{head: h1(0), headAt: h1}
	d2 := &doorStub{head: h2(0), headAt: h2, fail: []int{422}}
	d3 := &doorStub{head: h3(0), headAt: h3}
	ts := treeDoor(t, map[string]*doorStub{"r-a1": d1, "r-b2": d2, "r-c3": d3})
	var out, errb bytes.Buffer
	code := cmdPointReport([]string{"r-a1", "--control-plane", ts.URL, "--log-dir", dir}, &out, &errb)
	if code != 1 {
		t.Fatalf("exit %d out %q err %q", code, out.String(), errb.String())
	}
	if d1.held != 3 || d3.held != 4 || d2.held != 0 {
		t.Fatalf("held %d %d %d", d1.held, d2.held, d3.held)
	}
	if !strings.Contains(out.String(), "run r-a1") || !strings.Contains(out.String(), "run r-c3") || strings.Contains(out.String(), "run r-b2") {
		t.Fatalf("out %q", out.String())
	}
	if !strings.Contains(errb.String(), "run r-b2") || !strings.Contains(errb.String(), "point report r-a1`") {
		t.Fatalf("err %q", errb.String())
	}
}

func TestDrainTreeAbortsOnUnreachableAndSkipsMissingLedger(t *testing.T) {
	fastBackoff(t)
	dir := t.TempDir()
	h1 := writeTreeLedger(t, dir, "r-a1", "", 2)
	writeTreeLedger(t, dir, "r-b2", "r-a1", 2)
	writeTreeLedger(t, dir, "r-c3", "r-a1", 1)
	if err := os.Remove(filepath.Join(dir, "r-b2.jsonl")); err != nil {
		t.Fatal(err)
	}
	d1 := &doorStub{head: h1(0), headAt: h1}
	ts := treeDoor(t, map[string]*doorStub{"r-a1": d1})
	// r-b2 has no ledger (skipped); r-c3's door answers 404 -> definite, recorded.
	perRun, err := drainTree(context.Background(), ts.URL, pointTok("pt"), "r-a1", dir)
	var te *treeDrainError
	if !errors.As(err, &te) || te.Aborted || len(te.Failures) != 1 || te.Failures[0].ID != "r-c3" || perRun["r-a1"] != 2 {
		t.Fatalf("perRun %v err %v", perRun, err)
	}
	// An unreachable control plane aborts and the later ids are not attempted.
	ts.Close()
	perRun, err = drainTree(context.Background(), ts.URL, pointTok("pt"), "r-a1", dir)
	if !errors.As(err, &te) || !te.Aborted || len(te.Failures) != 1 || len(perRun) != 0 {
		t.Fatalf("perRun %v err %v", perRun, err)
	}
}

func TestDrainTreeAbortsOnUnauthorized(t *testing.T) {
	fastBackoff(t)
	dir := t.TempDir()
	h1 := writeTreeLedger(t, dir, "r-a1", "", 2)
	h2 := writeTreeLedger(t, dir, "r-b2", "r-a1", 2)
	h3 := writeTreeLedger(t, dir, "r-c3", "r-a1", 2)
	d1 := &doorStub{head: h1(0), headAt: h1, cursorStatus: 401}
	d2 := &doorStub{head: h2(0), headAt: h2}
	d3 := &doorStub{head: h3(0), headAt: h3}
	ts := treeDoor(t, map[string]*doorStub{"r-a1": d1, "r-b2": d2, "r-c3": d3})
	perRun, err := drainTree(context.Background(), ts.URL, pointTok("pt"), "r-a1", dir)
	var te *treeDrainError
	if !errors.As(err, &te) || !te.Aborted || len(te.Failures) != 1 || len(perRun) != 0 {
		t.Fatalf("perRun %v err %v", perRun, err)
	}
	if len(d2.tokens) != 0 || len(d3.tokens) != 0 {
		t.Fatalf("later runs were attempted: %d %d", len(d2.tokens), len(d3.tokens))
	}
}
