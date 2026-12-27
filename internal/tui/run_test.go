package tui

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
)

// Run turns autowrap off before the alternate screen is entered and back on
// after it is left, and leaves it on when it returns.
func TestRunBracketsSessionWithAutowrapOff(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"runs":[]}`)
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	const altOn, altOff = "\x1b[?1049h", "\x1b[?1049l"
	var out bytes.Buffer
	if err := Run(ctx, apiclient.New(srv.URL, "t", nil), "", strings.NewReader("q"), &out); err != nil {
		t.Fatalf("Run: %v", err)
	}
	got := out.String()
	off, on := strings.Index(got, autowrapOff), strings.LastIndex(got, autowrapOn)
	enter, leave := strings.Index(got, altOn), strings.LastIndex(got, altOff)
	if off != 0 || enter < 0 || leave < enter {
		t.Fatalf("autowrap off at %d, alternate screen entered at %d, left at %d: %q", off, enter, leave, got)
	}
	if on < leave || !strings.HasSuffix(got, autowrapOn) || strings.Count(got, autowrapOn) != 1 {
		t.Fatalf("autowrap not restored last, after leaving the alternate screen: %q", got)
	}
	if strings.Count(got, autowrapOff) != 1 {
		t.Fatalf("autowrap switched off more than once: %q", got)
	}
}
