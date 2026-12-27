package apiclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestClientSendsBearerAndDecodes(t *testing.T) {
	var polls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-1" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/runs":
			var req RunRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.Role != "se" {
				t.Errorf("role = %q", req.Role)
			}
			w.Header().Set("Location", "/v1/runs/r-1")
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(RunAccepted{RunID: "r-1", Status: StatusRunning})
		case "GET /v1/runs/r-1":
			polls++
			st := RunStatus{RunID: "r-1", Status: StatusRunning}
			if polls >= 2 {
				st.Status = "succeeded"
			}
			_ = json.NewEncoder(w).Encode(st)
		case "GET /v1/runs/r-1/audit":
			w.Header().Set(IntegrityHeader, IntegrityTorn)
			w.Header().Set(CompletenessHeader, CompletenessComplete)
			_, _ = w.Write([]byte("run r-1 — w (role se)\n"))
		case "GET /v1/investigate":
			if r.URL.Query().Get("run") != "r-1" {
				t.Errorf("query = %v", r.URL.Query())
			}
			_, _ = w.Write([]byte(`{"v":"investigate/1"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	c := New(srv.URL, "tok-1", srv.Client())
	ctx := context.Background()
	acc, err := c.StartRun(ctx, RunRequest{Role: "se", Workflow: "w", Input: "x"})
	if err != nil || acc.RunID != "r-1" || acc.Status != StatusRunning {
		t.Fatalf("acc=%+v err=%v", acc, err)
	}
	st, err := c.WaitRun(ctx, "r-1", time.Millisecond)
	if err != nil || st.Status != "succeeded" || polls < 2 {
		t.Fatalf("st=%+v err=%v polls=%d", st, err, polls)
	}
	res, err := c.Audit(ctx, "r-1")
	if err != nil || res.Integrity != IntegrityTorn || res.Completeness != CompletenessComplete || !strings.HasPrefix(res.Text, "run r-1") {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	doc, err := c.Investigate(ctx, InvestigateQuery{Run: "r-1"})
	if err != nil || string(doc) != `{"v":"investigate/1"}` {
		t.Fatalf("doc=%s err=%v", doc, err)
	}
}

func TestClientRefusalAndErrorsNeverEchoTheToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/runs":
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(RunAccepted{RunID: "r-2", Status: StatusRefused, Reason: "no"})
		case "/v1/runs/r-9":
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		default:
			http.Error(w, "boom "+strings.Repeat("x", 1000), http.StatusBadGateway)
		}
	}))
	t.Cleanup(srv.Close)
	const token = "super-secret-token"
	c := New(srv.URL, token, srv.Client())
	acc, err := c.StartRun(context.Background(), RunRequest{Role: "se", Workflow: "w", Input: "x"})
	if err != nil || acc.Status != StatusRefused || acc.Reason != "no" {
		t.Fatalf("a 403 is a refusal, not an error: acc=%+v err=%v", acc, err)
	}
	_, err = c.GetRun(context.Background(), "r-9")
	if !errors.Is(err, ErrUnauthorized) || strings.Contains(err.Error(), token) {
		t.Fatalf("err = %v", err)
	}
	_, err = c.Audit(context.Background(), "r-3")
	var se *StatusError
	if !errors.As(err, &se) || se.Code != http.StatusBadGateway || len(se.Body) > 200 || strings.Contains(err.Error(), token) {
		t.Fatalf("err = %v", err)
	}
}

func TestClientApplySendsPreconditionAndDecodesEveryStatus(t *testing.T) {
	var gotIfMatch, gotIfNoneMatch, gotBody string
	status := http.StatusOK
	body := `{"status":"installed","config_hash":"sha256:ab","head":{"hash":"h","count":1},"agents":1}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" || r.Method != http.MethodPost || r.URL.Path != "/v1/config/apply" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		gotIfMatch, gotIfNoneMatch = r.Header.Get("If-Match"), r.Header.Get("If-None-Match")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()
	c := New(srv.URL, "tok", nil)
	req := ApplyRequest{Files: map[string]string{"roles/ops.yaml": "name: ops\n"}}

	res, err := c.Apply(context.Background(), req, Precondition{ExpectInstalled: "sha256:cd"})
	if err != nil || res.Status != ApplyInstalled || res.ConfigHash != "sha256:ab" || res.Head == nil || res.Agents != 1 {
		t.Fatalf("res %+v err %v", res, err)
	}
	if gotIfMatch != "sha256:cd" || gotIfNoneMatch != "" || gotBody != `{"files":{"roles/ops.yaml":"name: ops\n"}}` {
		t.Fatalf("If-Match %q If-None-Match %q body %q", gotIfMatch, gotIfNoneMatch, gotBody)
	}
	if _, err := c.Apply(context.Background(), req, Precondition{ExpectNone: true}); err != nil || gotIfNoneMatch != "*" || gotIfMatch != "" {
		t.Fatalf("bootstrap: If-None-Match %q If-Match %q err %v", gotIfNoneMatch, gotIfMatch, err)
	}

	for _, c2 := range []struct {
		code int
		body string
		want string
	}{
		{http.StatusForbidden, `{"status":"refused","reason":"no"}`, ApplyRefused},
		{http.StatusPreconditionFailed, `{"status":"precondition_failed","current_hash":"sha256:ef"}`, ApplyPreconditionFailed},
		{http.StatusUnprocessableEntity, `{"status":"rejected","errors":["a","b"]}`, ApplyRejected},
		{http.StatusConflict, `{"status":"busy"}`, ApplyBusy},
		{http.StatusInternalServerError, `{"status":"ledger_damaged","reason":"control ledger damaged"}`, ApplyLedgerDamaged},
		{http.StatusInternalServerError, `{"status":"rotation_incomplete","reason":"control ledger rotation incomplete; an operator must run audit seal on the host"}`, ApplyRotationIncomplete},
	} {
		status, body = c2.code, c2.body
		res, err := c.Apply(context.Background(), req, Precondition{ExpectNone: true})
		if err != nil || res.Status != c2.want {
			t.Fatalf("%d: res %+v err %v", c2.code, res, err)
		}
	}
	status, body = http.StatusServiceUnavailable, "identity provider unavailable\n"
	_, err = c.Apply(context.Background(), req, Precondition{ExpectNone: true})
	var se *StatusError
	if !errors.As(err, &se) || se.Code != 503 || se.Body != "identity provider unavailable" {
		t.Fatalf("503 must be a StatusError: %v", err)
	}
	if _, err := New(srv.URL, "wrong", nil).Apply(context.Background(), req, Precondition{ExpectNone: true}); !errors.Is(err, ErrUnauthorized) || strings.Contains(err.Error(), "wrong") {
		t.Fatalf("401 → ErrUnauthorized without the token: %v", err)
	}
}

func TestClientPullConfigAndConfigHash(t *testing.T) {
	status := http.StatusOK
	body := `{"hash":"sha256:ab","version":3,"installed_at":"2026-10-09T02:12:01Z","files":{"roles/ops.yaml":"name: ops\n"}}`
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" || r.Method != http.MethodGet {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()
	c := New(srv.URL, "tok", nil)
	snap, err := c.PullConfig(context.Background())
	if err != nil || gotPath != "/v1/config" || snap.Hash != "sha256:ab" || snap.Version != 3 || snap.Files["roles/ops.yaml"] != "name: ops\n" || snap.InstalledAt.Year() != 2026 {
		t.Fatalf("snap %+v err %v path %q", snap, err, gotPath)
	}
	body = `{"hash":"sha256:ab","version":3,"installed_at":"2026-10-09T02:12:01Z"}`
	snap, err = c.ConfigHash(context.Background())
	if err != nil || gotPath != "/v1/config/hash" || snap.Hash != "sha256:ab" || snap.Files != nil {
		t.Fatalf("hash route: snap %+v err %v path %q", snap, err, gotPath)
	}
	status, body = http.StatusServiceUnavailable, PullBodyNotRecorded+"\n"
	_, err = c.PullConfig(context.Background())
	var se *StatusError
	if !errors.As(err, &se) || se.Code != 503 || se.Body != PullBodyNotRecorded {
		t.Fatalf("503 must be a StatusError with the body: %v", err)
	}
	status, body = http.StatusForbidden, PullBodyRefused+"\n"
	if _, err := c.ConfigHash(context.Background()); !errors.As(err, &se) || se.Code != 403 || se.Body != PullBodyRefused {
		t.Fatalf("403: %v", err)
	}
	if _, err := New(srv.URL, "wrong", nil).PullConfig(context.Background()); !errors.Is(err, ErrUnauthorized) || strings.Contains(err.Error(), "wrong") {
		t.Fatalf("401 → ErrUnauthorized without the token: %v", err)
	}
}

// TestPullConfigOverCapIsMalformedAnswer: a 200 body past the client's
// 8 MiB read cap is truncated by readBody and refused as a malformed answer
// — never a partial snapshot handed to the caller.
func TestPullConfigOverCapIsMalformedAnswer(t *testing.T) {
	big := strings.Repeat("a", 9<<20)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"hash":"sha256:ab","version":1,"installed_at":"2026-10-09T02:12:01Z","files":{"roles/ops.yaml":"`+big+`"}}`)
	}))
	defer srv.Close()
	_, err := New(srv.URL, "tok", nil).PullConfig(context.Background())
	if err == nil || !strings.Contains(err.Error(), "malformed answer") {
		t.Fatalf("over-cap body must be a malformed answer: %v", err)
	}
}

// TestClientStartRunBusy503IsAStatusError: StartRun decodes only 202/403/422;
// a 503 — the server's busy answer — is a *StatusError the CLI prints as
// "server answered 503: installed configuration is busy; retry".
func TestClientStartRunBusy503IsAStatusError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "installed configuration is busy; retry", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	_, err := New(srv.URL, "tok", nil).StartRun(context.Background(), RunRequest{Role: "se", Workflow: "w", Input: "x"})
	var se *StatusError
	if !errors.As(err, &se) || se.Code != 503 || se.Body != "installed configuration is busy; retry" {
		t.Fatalf("503 must be a StatusError with the body: %v", err)
	}
	if err.Error() != "server answered 503: installed configuration is busy; retry" {
		t.Fatalf("printed form: %q", err.Error())
	}
}

// TestAuditReadsAnchorHeader: the client carries the Agenthof-Anchor header
// verbatim and reads an absent one as "" — which callers treat as not
// anchored, never as a verdict.
func TestAuditReadsAnchorHeader(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(IntegrityHeader, IntegrityVerified)
		if r.URL.Path == "/v1/runs/r-1/audit" {
			w.Header().Set(AnchorHeader, AnchorMismatch)
		}
		_, _ = w.Write([]byte("run\n"))
	}))
	t.Cleanup(srv.Close)
	c := New(srv.URL, "tok", srv.Client())
	res, err := c.Audit(context.Background(), "r-1")
	if err != nil || res.Anchor != AnchorMismatch || res.Integrity != IntegrityVerified {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	res, err = c.Audit(context.Background(), "r-2")
	if err != nil || res.Anchor != "" {
		t.Fatalf("an older server sends no header: res=%+v err=%v", res, err)
	}
	if AnchorHeader != "Agenthof-Anchor" {
		t.Fatalf("header name %q", AnchorHeader)
	}
}

// TestRunEventsAnchorKeysAreAdditive: anchor and anchor_detail are omitted when
// empty, so a pre-anchoring document is byte-identical.
func TestRunEventsAnchorKeysAreAdditive(t *testing.T) {
	b, err := json.Marshal(RunEvents{Integrity: IntegrityVerified})
	if err != nil || strings.Contains(string(b), "anchor") {
		t.Fatalf("%s %v", b, err)
	}
	b, err = json.Marshal(RunEvents{Anchor: AnchorUnverifiable, AnchorDetail: "why"})
	if err != nil || !strings.Contains(string(b), `"anchor":"unverifiable","anchor_detail":"why"`) {
		t.Fatalf("%s %v", b, err)
	}
}

func TestAskResumeAnswerRoundTrip(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/ask":
			var b map[string]string
			_ = json.NewDecoder(r.Body).Decode(&b)
			if b["prompt"] != "hi" {
				t.Errorf("ask body = %v", b)
			}
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(RunAccepted{RunID: "r-9", Status: StatusRunning})
		case "POST /v1/runs/r-9/resume":
			var b map[string]string
			_ = json.NewDecoder(r.Body).Decode(&b)
			if b["request_id"] != "q1" || b["decision"] != "grant" {
				t.Errorf("resume body = %v", b)
			}
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"run_id":"r-9","status":"running"}`))
		case "POST /v1/runs/r-403/resume":
			http.Error(w, "forbidden", http.StatusForbidden)
		case "POST /v1/runs/r-409/resume":
			http.Error(w, "run is not awaiting that approval", http.StatusConflict)
		case "GET /v1/runs/r-9/answer":
			_, _ = w.Write([]byte("the answer\n"))
		case "GET /v1/runs/r-403/answer":
			http.Error(w, "forbidden", http.StatusForbidden)
		case "GET /v1/runs/r-9":
			_ = json.NewEncoder(w).Encode(RunStatus{RunID: "r-9", Status: StatusApprovalRequired,
				Pending: &PendingApproval{Subject: "s", Reason: "write", RequestID: "q1"}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	c := New(srv.URL, "tok", srv.Client())
	ctx := context.Background()

	acc, err := c.Ask(ctx, AskRequest{Prompt: "hi"})
	if err != nil || acc.RunID != "r-9" || acc.Status != StatusRunning {
		t.Fatalf("ask: %+v %v", acc, err)
	}
	if err := c.Resume(ctx, "r-9", ResumeRequest{RequestID: "q1", Decision: "grant"}); err != nil {
		t.Fatalf("resume: %v", err)
	}
	for id, code := range map[string]int{"r-403": 403, "r-409": 409} {
		var se *StatusError
		if err := c.Resume(ctx, id, ResumeRequest{RequestID: "q1", Decision: "deny"}); !errors.As(err, &se) || se.Code != code {
			t.Errorf("resume %s: %v", id, err)
		}
	}
	got, err := c.Answer(ctx, "r-9")
	if err != nil || got != "the answer\n" {
		t.Fatalf("answer: %q %v", got, err)
	}
	var se *StatusError
	if _, err := c.Answer(ctx, "r-403"); !errors.As(err, &se) || se.Code != 403 {
		t.Errorf("answer 403: %v", err)
	}
	st, err := c.GetRun(ctx, "r-9")
	if err != nil || st.Status != StatusApprovalRequired || st.Pending == nil || st.Pending.RequestID != "q1" || !Active(st.Status) {
		t.Fatalf("status: %+v %v", st, err)
	}
}

func TestIngestSendsRawBytesAndFromIndex(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/points/runs/r-1a/report" {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Agenthof-From-Index"); got != "1" {
			t.Errorf("from index = %q", got)
		}
		if got := r.Header.Get("X-Agenthof-Point-Authorization"); got != "Bearer pt" {
			t.Errorf("point auth = %q", got)
		}
		if got := r.Header.Get("Authorization"); got != "" {
			t.Errorf("ambient auth leaked: %q", got)
		}
		b, _ := io.ReadAll(r.Body)
		if string(b) != "lineA\nlineB\n" {
			t.Errorf("body = %q", b)
		}
		_, _ = io.WriteString(w, `{"through_index":2,"head_after":"h2","late":true,"after_revocation":true,"accepted":2,"already_held":0}`)
	}))
	defer srv.Close()
	got, err := New(srv.URL, "ambient", nil).Ingest(context.Background(), "r-1a", 1, [][]byte{[]byte("lineA"), []byte("lineB")}, "pt")
	if err != nil {
		t.Fatal(err)
	}
	want := Receipt{ThroughIndex: 2, HeadAfter: "h2", Late: true, AfterRevocation: true, Accepted: 2}
	if got != want {
		t.Errorf("receipt = %+v, want %+v", got, want)
	}
}

func TestIngestStatusMapping(t *testing.T) {
	var code int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch code {
		case 422:
			w.WriteHeader(code)
			_, _ = io.WriteString(w, `{"through_index":0,"accepted":0,"already_held":0,"reason":"line 2 is not a ledger record"}`)
		case 503:
			w.Header().Set("Retry-After", "3")
			http.Error(w, "busy", code)
		default:
			http.Error(w, "x", code)
		}
	}))
	defer srv.Close()
	c := New(srv.URL, "t", nil)
	ingest := func() error {
		_, err := c.Ingest(context.Background(), "r-1a", 1, [][]byte{[]byte("x")}, "pt")
		return err
	}
	code = 404
	if err := ingest(); !errors.Is(err, ErrNotFound) {
		t.Errorf("404 = %v", err)
	}
	code = 422
	err := ingest()
	var refused *ReportRefusedError
	if !errors.Is(err, ErrReportRefused) || !errors.As(err, &refused) || refused.Reason != "line 2 is not a ledger record" {
		t.Errorf("422 = %v", err)
	}
	code = 503
	var re *RetryableError
	if err := ingest(); !errors.As(err, &re) || re.RetryAfter != 3*time.Second {
		t.Errorf("503 = %v", err)
	}
	code = 500
	var se *StatusError
	if err := ingest(); !errors.As(err, &se) || se.Code != 500 {
		t.Errorf("500 = %v", err)
	}
}

func TestCursorReadsIndexAndHead(t *testing.T) {
	var code int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/points/runs/r-1a/cursor" {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("X-Agenthof-Point-Authorization") != "Bearer pt" || r.Header.Get("Authorization") != "" {
			t.Errorf("auth headers wrong: %v", r.Header)
		}
		if code != 200 {
			http.Error(w, "x", code)
			return
		}
		_, _ = io.WriteString(w, `{"index":4,"head":"h4","closed":true}`)
	}))
	defer srv.Close()
	c := New(srv.URL, "ambient", nil)
	code = 200
	cur, err := c.Cursor(context.Background(), "r-1a", "pt")
	if err != nil || cur.Index != 4 || cur.Head != "h4" || !cur.Closed {
		t.Errorf("cursor = %+v %v", cur, err)
	}
	code = 404
	if _, err := c.Cursor(context.Background(), "r-1a", "pt"); !errors.Is(err, ErrNotFound) {
		t.Errorf("404 = %v", err)
	}
	code = 503
	var re *RetryableError
	for _, c503 := range []int{502, 503, 504} {
		code = c503
		if _, err := c.Cursor(context.Background(), "r-1a", "pt"); !errors.As(err, &re) {
			t.Errorf("%d = %v", c503, err)
		}
	}
}

func TestListRunsDecodesRunList(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/runs" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"runs":[{"run_id":"r-aa","status":"active"},{"run_id":"r-bb","status":"succeeded"}]}`))
	}))
	t.Cleanup(srv.Close)
	got, err := New(srv.URL, "tok", srv.Client()).ListRuns(context.Background())
	want := RunList{Runs: []RunSummary{{RunID: "r-aa", Status: "active"}, {RunID: "r-bb", Status: "succeeded"}}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got=%+v err=%v", got, err)
	}
	if _, err := New(srv.URL, "wrong", srv.Client()).ListRuns(context.Background()); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("401 → ErrUnauthorized: %v", err)
	}
}

func TestEventsSnapshotDecodesRunEvents(t *testing.T) {
	var sawFollow string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/runs/r-aa/events" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		sawFollow = r.URL.Query().Get("follow")
		_, _ = w.Write([]byte(`{"events":[{"time":"2026-12-27T00:00:00Z","type":"run_started"},{"time":"2026-12-27T00:00:01Z","type":"run_finished","status":"succeeded"}],"head":{"hash":"abc","count":2},"integrity":"ok"}`))
	}))
	t.Cleanup(srv.Close)
	got, err := New(srv.URL, "tok", srv.Client()).Events(context.Background(), "r-aa")
	if err != nil {
		t.Fatalf("Events: %v", err)
	}
	if len(got.Events) != 2 || got.Events[0].Type != "run_started" || got.Events[1].Status != "succeeded" {
		t.Fatalf("events = %+v", got.Events)
	}
	if got.Integrity != "ok" || got.Head != (Head{Hash: "abc", Count: 2}) {
		t.Fatalf("integrity=%q head=%+v", got.Integrity, got.Head)
	}
	if sawFollow != "" {
		t.Fatalf("snapshot read sent follow=%q", sawFollow)
	}
	if _, err := New(srv.URL, "wrong", srv.Client()).Events(context.Background(), "r-aa"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("401 → ErrUnauthorized: %v", err)
	}
}
