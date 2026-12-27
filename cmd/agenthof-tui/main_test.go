package main

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func stubServe(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/runs/r-aa", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"run_id":"r-aa","status":"running"}`)
	})
	mux.HandleFunc("/v1/runs/r-aa/events", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "id: 1\ndata: {\"type\":\"run_started\"}\n\n")
		_, _ = fmt.Fprint(w, "id: 2\ndata: {\"type\":\"run_finished\"}\n\n")
		_, _ = fmt.Fprint(w, "event: done\ndata: {\"reason\":\"terminal\",\"integrity\":\"verified\",\"completeness\":\"complete\",\"head\":{\"hash\":\"h\",\"count\":2}}\n\n")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestRunPlainSmoke(t *testing.T) {
	srv := stubServe(t)
	var out, errw bytes.Buffer
	code := run([]string{"--server", srv.URL, "--token", "t", "--plain", "--run", "r-aa"}, &out, &errw)
	if code != 0 {
		t.Fatalf("exit = %d, out=%q err=%q", code, out.String(), errw.String())
	}
	if !strings.Contains(out.String(), "| run_started") || !strings.Contains(out.String(), "| run_finished") || !strings.Contains(out.String(), "\n== ") {
		t.Fatalf("out = %q", out.String())
	}
}

func TestPlainWithoutRunIsUsageError(t *testing.T) {
	var out, errw bytes.Buffer
	code := run([]string{"--server", "http://127.0.0.1:1", "--plain"}, &out, &errw)
	if code == 0 || !strings.Contains(errw.String(), "--run") {
		t.Fatalf("exit = %d err=%q", code, errw.String())
	}
}

func TestMissingServerIsUsageError(t *testing.T) {
	t.Setenv("AGENTHOF_SERVER", "")
	var out, errw bytes.Buffer
	code := run([]string{"--plain", "--run", "x"}, &out, &errw)
	if code == 0 || !strings.Contains(errw.String(), "--server") {
		t.Fatalf("exit = %d err=%q", code, errw.String())
	}
}
