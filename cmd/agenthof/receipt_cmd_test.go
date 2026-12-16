package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestCmdReceipt covers the native `agenthof receipt <run-id>` command over a
// local ask-run fixture: the text receipt, the --json form, the non-ask-run
// refusal, and the unavailable-ledger path.
func TestCmdReceipt(t *testing.T) {
	dir := receiptLedgers(t, "grounded")

	// Text form: an answered ask run renders its receipt with grounding.
	var text strings.Builder
	if code := cmdReceipt([]string{"r-orch", "--log-dir", dir}, &text); code != 0 {
		t.Fatalf("receipt r-orch: code=%d\n%s", code, text.String())
	}
	if !strings.Contains(text.String(), "receipt for ask r-orch") || !strings.Contains(text.String(), "enforced by construction") {
		t.Fatalf("text receipt missing its shape:\n%s", text.String())
	}

	// JSON form: the structured receipt, schema + outcome present.
	var js strings.Builder
	if code := cmdReceipt([]string{"r-orch", "--log-dir", dir, "--json"}, &js); code != 0 {
		t.Fatalf("receipt --json: code=%d\n%s", code, js.String())
	}
	for _, want := range []string{`"schema": "receipt/1"`, `"outcome": "answered"`, `"operator_declared"`} {
		if !strings.Contains(js.String(), want) {
			t.Fatalf("json receipt missing %q:\n%s", want, js.String())
		}
	}

	// A non-ask run id (the leaf run) is refused, not rendered as "receipt for ask".
	var leaf strings.Builder
	if code := cmdReceipt([]string{"r-leaf", "--log-dir", dir}, &leaf); code != 2 {
		t.Fatalf("receipt r-leaf: code=%d, want 2\n%s", code, leaf.String())
	}
	if !strings.Contains(leaf.String(), "is not an ask run") || strings.Contains(leaf.String(), "receipt for ask") {
		t.Fatalf("a non-ask run id must be refused cleanly:\n%s", leaf.String())
	}

	// An unknown run id is unavailable, exit 1.
	var absent strings.Builder
	if code := cmdReceipt([]string{"r-absent", "--log-dir", dir}, &absent); code != 1 {
		t.Fatalf("receipt r-absent: code=%d, want 1\n%s", code, absent.String())
	}
	if !strings.Contains(absent.String(), "receipt unavailable") {
		t.Fatalf("an unknown run must be unavailable:\n%s", absent.String())
	}
}

// TestCmdReceiptViaServer covers `agenthof receipt <id> --server <url>`: it
// fetches GET /v1/runs/{id}/receipt and prints the server-rendered text.
func TestCmdReceiptViaServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/runs/r-a5c/receipt" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"receipt":{"schema":"receipt/1"},"text":"receipt for ask r-a5c\ngrounded line\n"}`))
	}))
	defer srv.Close()

	var out strings.Builder
	if code := cmdReceipt([]string{"r-a5c", "--server", srv.URL, "--token", "t"}, &out); code != 0 {
		t.Fatalf("receipt --server: code=%d\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), "receipt for ask r-a5c") || !strings.Contains(out.String(), "grounded line") {
		t.Fatalf("served receipt text not printed:\n%s", out.String())
	}

	// --json is local-only: refused for a --server fetch.
	var j strings.Builder
	if code := cmdReceipt([]string{"r-a5c", "--server", srv.URL, "--json"}, &j); code != 2 {
		t.Fatalf("receipt --server --json: code=%d, want 2\n%s", code, j.String())
	}
}
