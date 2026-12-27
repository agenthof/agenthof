package serve

import (
	"bufio"
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// buildTUI compiles the agenthof-tui binary into a temp dir and returns its
// path.
func buildTUI(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "agenthof-tui")
	cmd := exec.Command("go", "build", "-o", bin, "github.com/agenthof/agenthof/cmd/agenthof-tui")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building agenthof-tui: %v\n%s", err, out)
	}
	return bin
}

// TestTUIBinaryFollowsRealSSE runs the compiled agenthof-tui in plain mode
// against the real serve handler and a real engine run held mid-flight. It
// proves the binary follows the live SSE stream (event lines arrive before the
// run finishes), prints the closing integrity line, and exits 0 for a verified
// and complete run.
func TestTUIBinaryFollowsRealSSE(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a binary")
	}
	bin := buildTUI(t)
	ts := followServerCfg(t, 1, func(c *Config) { c.FollowFileWait = 5 * time.Second })
	release := make(chan struct{})
	runID := startGatedRun(t, ts, release, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "--plain", "--run", runID, "--server", ts.http.URL, "--token", goodToken)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	sc := bufio.NewScanner(stdout)
	if !sc.Scan() {
		t.Fatalf("no output while the run was held: %v (stderr %q)", sc.Err(), stderr.String())
	}
	lines := []string{sc.Text()}
	if !strings.HasPrefix(lines[0], "| ") {
		t.Fatalf("first line is not an event line: %q", lines[0])
	}

	// The first event streamed before the run could finish: it is still held.
	close(release)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("agenthof-tui exit: %v (stderr %q)", err, stderr.String())
	}

	if len(lines) < 3 {
		t.Fatalf("too few lines: %q", lines)
	}
	last := lines[len(lines)-1]
	if !strings.HasPrefix(last, "== ") {
		t.Fatalf("last line is not the closing line: %q", last)
	}
	for _, l := range lines[:len(lines)-1] {
		if !strings.HasPrefix(l, "| ") {
			t.Fatalf("non-event line before the closing line: %q", l)
		}
	}
	if !strings.Contains(lines[len(lines)-2], "workflow_finished") {
		t.Fatalf("terminal event not rendered before the closing line: %q", lines)
	}
	if !strings.Contains(stderr.String(), "verdict: verified complete") {
		t.Fatalf("stderr verdict = %q", stderr.String())
	}
}
