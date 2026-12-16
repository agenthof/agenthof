package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// askStub is a serve stand-in for the governed ask loop: the first status
// poll reports a paused run, every later one the terminal status.
type askStub struct {
	mu       sync.Mutex
	polls    int
	decision string
	resumed  bool
	answered bool
	final    string
	subject  string // pending subject; default writer/draft
	noAnswer bool   // /answer answers 409, as for a run with no answer
}

func (s *askStub) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/ask", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"run_id":"r1","status":"running"}`))
	})
	mux.HandleFunc("/v1/runs/r1", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.polls++
		if s.polls == 1 {
			subj := s.subject
			if subj == "" {
				subj = "writer/draft"
			}
			_, _ = w.Write([]byte(`{"run_id":"r1","status":"approval_required","pending":{"subject":"` + subj + `","reason":"it can write files","request_id":"q1"}}`))
			return
		}
		st := s.final
		if st == "" {
			st = "succeeded"
		}
		_, _ = w.Write([]byte(`{"run_id":"r1","status":"` + st + `","reason":"boom"}`))
	})
	mux.HandleFunc("/v1/runs/r1/resume", func(w http.ResponseWriter, r *http.Request) {
		var b struct{ RequestID, Decision string }
		_ = json.NewDecoder(r.Body).Decode(&struct {
			RequestID *string `json:"request_id"`
			Decision  *string `json:"decision"`
		}{&b.RequestID, &b.Decision})
		s.mu.Lock()
		s.resumed, s.decision = true, b.RequestID+":"+b.Decision
		s.mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	})
	mux.HandleFunc("/v1/runs/r1/answer", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.answered = true
		s.mu.Unlock()
		if s.noAnswer {
			http.Error(w, "run has no answer", http.StatusConflict)
			return
		}
		_, _ = w.Write([]byte("the answer"))
	})
	mux.HandleFunc("/v1/runs/r1/audit", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("RECEIPT\n"))
	})
	mux.HandleFunc("/v1/runs/r1/receipt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"receipt":null,"text":"RECEIPT\n"}`))
	})
	return mux
}

func runAskStub(t *testing.T, s *askStub, approve map[string]bool, in string, interactive bool) (code int, out, msg string) {
	t.Helper()
	askPollInterval = time.Millisecond
	srv := httptest.NewServer(s.handler())
	defer srv.Close()
	var o, m bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	code = askViaServer(ctx, srv.URL, "tok", "hi", approve, strings.NewReader(in), &o, &m, interactive, false)
	return code, o.String(), m.String()
}

func TestAskViaServerPreApproved(t *testing.T) {
	s := &askStub{}
	code, out, msg := runAskStub(t, s, map[string]bool{"writer/draft": true}, "", false)
	if code != 0 || strings.TrimSpace(out) != "the answer" {
		t.Fatalf("code=%d out=%q msg=%q", code, out, msg)
	}
	if s.decision != "q1:grant" {
		t.Fatalf("decision = %q", s.decision)
	}
	if !strings.Contains(msg, "RECEIPT") {
		t.Fatalf("receipt missing from msg: %q", msg)
	}
	if !strings.Contains(msg, "writer/draft") {
		t.Fatalf("pending subject not printed: %q", msg)
	}
}

func TestAskViaServerInteractiveDecline(t *testing.T) {
	s := &askStub{}
	code, out, msg := runAskStub(t, s, nil, "n\n", true)
	if code == 0 || out != "" || s.answered {
		t.Fatalf("code=%d out=%q answered=%v", code, out, s.answered)
	}
	if s.decision != "q1:deny" || !strings.Contains(msg, "writer/draft") {
		t.Fatalf("decision=%q msg=%q", s.decision, msg)
	}
}

func TestAskViaServerInteractiveAccept(t *testing.T) {
	s := &askStub{}
	code, out, _ := runAskStub(t, s, nil, "y\n", true)
	if code != 0 || strings.TrimSpace(out) != "the answer" || s.decision != "q1:grant" {
		t.Fatalf("code=%d out=%q decision=%q", code, out, s.decision)
	}
}

func TestAskViaServerNonInteractiveDenies(t *testing.T) {
	s := &askStub{}
	code, out, msg := runAskStub(t, s, nil, "", false)
	if code == 0 || out != "" || s.answered {
		t.Fatalf("code=%d out=%q", code, out)
	}
	if s.decision != "q1:deny" || !strings.Contains(msg, "--approve writer/draft") {
		t.Fatalf("decision=%q msg=%q", s.decision, msg)
	}
}

func TestAskViaServerFailedStatus(t *testing.T) {
	s := &askStub{final: "failed"}
	code, out, msg := runAskStub(t, s, map[string]bool{"writer/draft": true}, "", false)
	if code == 0 || out != "" || !strings.Contains(msg, "failed: boom") {
		t.Fatalf("code=%d out=%q msg=%q", code, out, msg)
	}
}

func TestAskViaServerViaSubjectMatchesPick(t *testing.T) {
	s := &askStub{subject: "orch/route via writer/draft"}
	code, out, msg := runAskStub(t, s, map[string]bool{"orch/route": true}, "", false)
	if code != 0 || strings.TrimSpace(out) != "the answer" || s.decision != "q1:grant" {
		t.Fatalf("code=%d out=%q decision=%q msg=%q", code, out, s.decision, msg)
	}
}

func TestAskViaServerViaSubjectHintIsRunnable(t *testing.T) {
	s := &askStub{subject: "orch/route via writer/draft"}
	code, _, msg := runAskStub(t, s, nil, "", false)
	if code == 0 || s.decision != "q1:deny" || !strings.Contains(msg, "--approve orch/route\n") {
		t.Fatalf("code=%d decision=%q msg=%q", code, s.decision, msg)
	}
}

func TestAskViaServerDenyPrintsReceipt(t *testing.T) {
	s := &askStub{}
	code, _, msg := runAskStub(t, s, nil, "", false)
	if code == 0 || !strings.Contains(msg, "RECEIPT") {
		t.Fatalf("code=%d msg=%q", code, msg)
	}
}

func TestAskViaServerNoMatchIsNotAnError(t *testing.T) {
	s := &askStub{noAnswer: true}
	code, out, msg := runAskStub(t, s, map[string]bool{"writer/draft": true}, "", false)
	if code != 0 || out != "" {
		t.Fatalf("code=%d out=%q msg=%q", code, out, msg)
	}
	if !strings.Contains(msg, "no agent matched") || !strings.Contains(msg, "RECEIPT") || strings.Contains(msg, "409") {
		t.Fatalf("msg=%q", msg)
	}
}
