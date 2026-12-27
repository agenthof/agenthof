package clientenv_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/agenthof/agenthof/internal/clientenv"
)

func TestSanitizeForTerminalStripsControlAndEscape(t *testing.T) {
	got := clientenv.SanitizeForTerminal("line one\n\tindented\x1b[2Jcleared\rpast café　日本語\x00\x07\x7f")
	// ESC, CR, NUL, BEL and DEL are dropped; the CSI tail is plain graphic
	// text once ESC is gone, so it stays. Newline, tab and non-ASCII text stay.
	want := "line one\n\tindented[2Jclearedpast café　日本語"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if strings.ContainsRune(got, 0x1b) {
		t.Fatal("ESC survived")
	}
	if clientenv.SanitizeForTerminal("a\xffb") != "ab" {
		t.Fatal("invalid UTF-8 must be dropped")
	}
}

func TestServerBaseAndTokenPrecedence(t *testing.T) {
	t.Setenv("AGENTHOF_SERVER", "http://env-server")
	t.Setenv("AGENTHOF_TOKEN", "env-token")
	if got := clientenv.ServerBase("http://flag"); got != "http://flag" {
		t.Fatalf("flag must win, got %q", got)
	}
	if got := clientenv.ServerBase(""); got != "http://env-server" {
		t.Fatalf("empty flag must fall to env, got %q", got)
	}
	if got := clientenv.ServerToken("flag-token"); got != "flag-token" {
		t.Fatalf("flag must win, got %q", got)
	}
	if got := clientenv.ServerToken(""); got != "env-token" {
		t.Fatalf("empty flag must fall to env, got %q", got)
	}
	t.Setenv("AGENTHOF_SERVER", "")
	t.Setenv("AGENTHOF_TOKEN", "")
	if clientenv.ServerBase("") != "" || clientenv.ServerToken("") != "" {
		t.Fatal("both empty must resolve to empty")
	}
}

func TestWarnInsecureServer(t *testing.T) {
	for base, warns := range map[string]bool{
		"http://example.com":    true,
		"http://127.0.0.1:8080": false,
		"http://localhost:1":    false,
		"https://example.com":   false,
		"":                      false,
	} {
		var b bytes.Buffer
		clientenv.WarnInsecureServer(base, &b)
		if (b.Len() > 0) != warns {
			t.Errorf("%q: warned=%v, want %v", base, b.Len() > 0, warns)
		}
	}
}
