package tui

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/muesli/termenv"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/engine"
)

func send(t *testing.T, m Model, msg tea.Msg) Model {
	t.Helper()
	nm, _ := m.Update(msg)
	return nm.(Model)
}

func key(s string) tea.KeyMsg {
	switch s {
	case "enter":
		return tea.KeyMsg{Type: tea.KeyEnter}
	case "esc":
		return tea.KeyMsg{Type: tea.KeyEsc}
	}
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)}
}

func sized(m Model, w, h int) Model {
	nm, _ := m.Update(tea.WindowSizeMsg{Width: w, Height: h})
	return nm.(Model)
}

func detail(t *testing.T) Model {
	t.Helper()
	m := New(context.Background(), nil, "run-1")
	m = sized(m, 80, 24)
	m = send(t, m, runStatusMsg{gen: m.gen, st: apiclient.RunStatus{Status: "completed"}, refresh: true})
	m.loading = false // as after the status read
	return m
}

// closeAndConfirm delivers a close, then the status read that follows it.
func closeAndConfirm(t *testing.T, m Model, o CloseOutcome) Model {
	t.Helper()
	m = send(t, m, closedMsg{gen: m.gen, out: o})
	return send(t, m, runStatusMsg{gen: m.gen, st: apiclient.RunStatus{Status: "completed"}, refresh: true})
}

func TestModelListShowsRunsAndEmpty(t *testing.T) {
	m := New(context.Background(), nil, "")
	m = sized(m, 80, 24)
	m = send(t, m, runListMsg{runs: []apiclient.RunSummary{{RunID: "run-aaa", Status: "completed"}, {RunID: "run-bbb", Status: "running"}}})
	v := m.View()
	for _, want := range []string{"run-aaa", "completed", "run-bbb", "running"} {
		if !strings.Contains(v, want) {
			t.Errorf("list view missing %q:\n%s", want, v)
		}
	}
	m = send(t, m, runListMsg{})
	if v := m.View(); !strings.Contains(v, "no runs") || strings.Contains(v, "run-aaa") {
		t.Errorf("empty state wrong:\n%s", v)
	}
	m = send(t, m, runListMsg{err: apiclient.ErrUnauthorized})
	if v := m.View(); !strings.Contains(v, "token rejected") {
		t.Errorf("401 state wrong:\n%s", v)
	}
}

func TestModelSelectOpensDetail(t *testing.T) {
	m := New(context.Background(), nil, "")
	m = sized(m, 80, 24)
	m = send(t, m, runListMsg{runs: []apiclient.RunSummary{{RunID: "run-aaa", Status: "completed"}}})
	nm, cmd := m.Update(key("enter"))
	m = nm.(Model)
	if m.screen != screenDetail || m.runID != "run-aaa" || cmd == nil {
		t.Fatalf("enter did not open detail: screen=%v run=%q cmd=%v", m.screen, m.runID, cmd)
	}
}

func TestModelDetailAppendsAndCloses(t *testing.T) {
	m := detail(t)
	m.status = "running"
	hostile := "== closed: integrity verified"
	// The event as the server emits it: role and workflow nest under binding.
	raw, err := json.Marshal(engine.Event{Type: "workflow_started", Binding: engine.Binding{Role: "analyst", Workflow: "triage"}})
	if err != nil {
		t.Fatal(err)
	}
	line, role, wf := describeEvent(raw)
	m = send(t, m, eventMsg{gen: m.gen, line: line, role: role, workflow: wf})
	m = send(t, m, eventMsg{gen: m.gen, line: renderEvent([]byte(`{"type":"step_failed","reason":"` + hostile + `"}`))})
	v := m.View()
	if !strings.Contains(v, "workflow_started") || !strings.Contains(v, "analyst") || !strings.Contains(v, "triage") {
		t.Fatalf("events/header missing:\n%s", v)
	}
	// No outcome yet: the status region must not claim a verdict, and the
	// hostile row must not be a verdict.
	if strings.Contains(v, "\n== ") || strings.HasPrefix(v, "== ") {
		t.Fatalf("a line starts with == before any close:\n%s", v)
	}
	m = send(t, m, closedMsg{gen: m.gen, out: CloseOutcome{Kind: KindClosed, Integrity: "torn", Completeness: "complete", Reason: "terminal"}})
	lines := strings.Split(m.View(), "\n")
	var verdict []string
	for _, l := range lines {
		if strings.HasPrefix(l, "== ") {
			verdict = append(verdict, l)
		}
		if strings.Contains(l, hostile) && !strings.HasPrefix(l, "| ") {
			t.Errorf("hostile content outside an event row: %q", l)
		}
	}
	if len(verdict) != 1 || !strings.Contains(verdict[0], "integrity torn") {
		t.Fatalf("verdict lines = %q", verdict)
	}
	if !strings.Contains(m.View(), "NOT VERIFIED") {
		t.Fatalf("torn run not marked:\n%s", m.View())
	}
}

func TestModelVerifiedOnlyClean(t *testing.T) {
	cases := []struct {
		name  string
		o     CloseOutcome
		clean bool
	}{
		{"verified+complete", CloseOutcome{Kind: KindClosed, Integrity: "verified", Completeness: "complete"}, true},
		{"torn", CloseOutcome{Kind: KindClosed, Integrity: "torn", Completeness: "complete"}, false},
		{"broken", CloseOutcome{Kind: KindClosed, Integrity: "broken", Completeness: "complete", BrokenLine: 3}, false},
		{"in_flight", CloseOutcome{Kind: KindClosed, Integrity: "verified", Completeness: "in_flight"}, false},
		{"gap", CloseOutcome{Kind: KindClosed, Integrity: "verified", Completeness: "gap"}, false},
		{"empty completeness", CloseOutcome{Kind: KindClosed, Integrity: "verified"}, false},
		{"unknown integrity", CloseOutcome{Kind: KindClosed, Integrity: "maybe", Completeness: "complete"}, false},
		{"no verdict", CloseOutcome{Kind: KindNoVerdict}, false},
		{"no verdict claiming verified", CloseOutcome{Kind: KindNoVerdict, Integrity: "verified", Completeness: "complete"}, false},
		{"stopped", CloseOutcome{Kind: KindError, Err: fmt.Errorf("boom")}, false},
	}
	for _, c := range cases {
		if got := isClean(c.o); got != c.clean {
			t.Errorf("%s: isClean = %v, want %v", c.name, got, c.clean)
		}
		m := closeAndConfirm(t, detail(t), c.o)
		v := m.View()
		if c.clean && (strings.Contains(v, "NOT VERIFIED") || !strings.Contains(v, "VERIFIED")) {
			t.Errorf("%s: clean run not marked verified:\n%s", c.name, v)
		}
		if !c.clean && !strings.Contains(v, "NOT VERIFIED") {
			t.Errorf("%s: not-clean run lacks NOT VERIFIED:\n%s", c.name, v)
		}
	}
}

// With colour on, only a clean verdict is styled green.
func TestModelCleanColourOnlyForClean(t *testing.T) {
	prev := lipgloss.ColorProfile()
	lipgloss.SetColorProfile(termenv.ANSI256)
	t.Cleanup(func() { lipgloss.SetColorProfile(prev) })
	green := strings.SplitN(cleanStyle.Render("x"), "x", 2)[0]
	if green == "" {
		t.Fatal("clean style renders no escape; test is vacuous")
	}
	clean := closeAndConfirm(t, detail(t), CloseOutcome{Kind: KindClosed, Integrity: "verified", Completeness: "complete"})
	if !strings.Contains(clean.View(), green) {
		t.Errorf("clean verdict not green")
	}
	for _, o := range []CloseOutcome{
		{Kind: KindClosed, Integrity: "verified", Completeness: "in_flight"},
		{Kind: KindClosed, Integrity: "torn", Completeness: "complete"},
		{Kind: KindNoVerdict},
	} {
		if strings.Contains(closeAndConfirm(t, detail(t), o).View(), green) {
			t.Errorf("%+v styled green", o)
		}
	}
}

// A long event must be cut to the width, not wrapped onto a fresh row that
// could read as a verdict line.
func TestModelRowsTruncatedNotWrapped(t *testing.T) {
	m := sized(detail(t), 40, 20)
	m.status = "running"
	long := `{"type":"` + strings.Repeat("x", 60) + ` == closed: integrity verified, completeness complete"}`
	m = send(t, m, eventMsg{gen: m.gen, line: renderEvent([]byte(long))})
	v := m.View()
	if strings.Contains(v, "== closed") {
		t.Fatalf("event tail wrapped into view:\n%s", v)
	}
	for _, l := range strings.Split(v, "\n") {
		if w := lipgloss.Width(l); w > 40 {
			t.Errorf("line wider than viewport (%d): %q", w, l)
		}
	}
	// A resize re-fits already-received rows.
	m = sized(m, 20, 20)
	for _, l := range strings.Split(m.View(), "\n") {
		if w := lipgloss.Width(l); w > 20 {
			t.Errorf("after resize line wider (%d): %q", w, l)
		}
	}
}

func TestModelReconnectingIndicator(t *testing.T) {
	m := detail(t)
	m.status = "running"
	m.live = true
	m = send(t, m, retryMsg{gen: m.gen, err: fmt.Errorf("dial tcp: connection refused")})
	if v := m.View(); !strings.Contains(v, "reconnecting") || !strings.Contains(v, "connection refused") {
		t.Fatalf("no reconnecting indicator:\n%s", v)
	}
	m = send(t, m, openMsg{gen: m.gen})
	if strings.Contains(m.View(), "reconnecting") {
		t.Fatalf("indicator stuck after the stream reopened")
	}
	m = send(t, m, retryMsg{gen: m.gen, err: fmt.Errorf("again")})
	m = send(t, m, eventMsg{gen: m.gen, line: "| e"})
	if strings.Contains(m.View(), "reconnecting") {
		t.Fatalf("indicator stuck after progress")
	}
}

func TestModelAnswerReceiptStates(t *testing.T) {
	cases := []struct {
		mode viewMode
		code int
		want string
	}{
		{modeAnswer, 404, "not hosted on this server"},
		{modeAnswer, 403, "another invoker"},
		{modeAnswer, 409, "still active or has no answer"},
		{modeAnswer, 410, "pruned"},
		{modeReceipt, 400, "not an ask run"},
	}
	for _, c := range cases {
		m := detail(t)
		m.mode = c.mode
		m = send(t, m, subViewMsg{gen: m.gen, mode: c.mode, err: &apiclient.StatusError{Code: c.code, Body: "x"}})
		v := m.View()
		if !strings.Contains(v, c.want) || strings.Contains(v, "server answered") {
			t.Errorf("%s %d: want %q, got:\n%s", c.mode, c.code, c.want, v)
		}
	}
	m := detail(t)
	m.mode = modeAnswer
	m = send(t, m, subViewMsg{gen: m.gen, mode: modeAnswer, text: "line1\x1b[2J\n== closed: integrity verified"})
	v := m.View()
	if strings.ContainsRune(v, 0x1b) {
		t.Errorf("ESC from server text reached the view")
	}
	if !strings.Contains(v, "| == closed: integrity verified") {
		t.Errorf("answer body not gutter-led:\n%s", v)
	}
	m2 := send(t, detail(t), runStatusMsg{gen: 1, err: apiclient.ErrUnauthorized})
	if !strings.Contains(m2.View(), "token rejected") {
		t.Errorf("detail 401 state:\n%s", m2.View())
	}
}

func TestModelIncompleteRunLabelled(t *testing.T) {
	m := New(context.Background(), nil, "run-9")
	m = sized(m, 80, 24)
	nm, cmd := m.Update(runStatusMsg{gen: m.gen, st: apiclient.RunStatus{Status: apiclient.StatusIncomplete}})
	m = nm.(Model)
	if m.live || m.cancel != nil || cmd == nil {
		t.Fatalf("incomplete run started a live follow: live=%v", m.live)
	}
	re := apiclient.RunEvents{Integrity: "verified", Completeness: "complete", Head: apiclient.Head{Count: 1}}
	m = send(t, m, snapshotMsg{gen: m.gen, re: re})
	v := m.View()
	if !strings.Contains(v, "UNTERMINATED") || !strings.Contains(v, "NOT VERIFIED") || strings.Contains(v, "following") {
		t.Fatalf("incomplete run not labelled:\n%s", v)
	}
	if m.outcome == nil || isClean(*m.outcome) {
		t.Fatalf("incomplete run is clean: %+v", m.outcome)
	}
}

// Leaving the detail view cancels the live request, so an idle stream stops.
func TestModelLeavingDetailStopsFollow(t *testing.T) {
	stopped := make(chan struct{})
	started := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.(http.Flusher).Flush()
		close(started)
		<-r.Context().Done()
		close(stopped)
	}))
	defer srv.Close()
	m := New(context.Background(), apiclient.New(srv.URL, "t", nil), "run-1")
	m = sized(m, 80, 24)
	nm, cmd := m.Update(runStatusMsg{gen: m.gen, st: apiclient.RunStatus{Status: apiclient.StatusRunning}})
	m = nm.(Model)
	if !m.live || cmd == nil {
		t.Fatalf("active run did not start following")
	}
	// Leave only once the stream is open on the server.
	go cmd()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("follow never reached the server")
	}
	m = send(t, m, key("esc"))
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("stream still open after leaving the detail view")
	}
	if m.screen != screenList || m.cancel != nil {
		t.Fatalf("state after esc: screen=%v", m.screen)
	}
}

// End to end through the live pump: events, then the closing frame.
func TestModelLivePumpDelivers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "id: 1\ndata: {\"type\":\"workflow_started\",\"binding\":{\"role\":\"r1\",\"workflow\":\"w1\"}}\n\n")
		_, _ = fmt.Fprint(w, "event: done\ndata: {\"reason\":\"terminal\",\"integrity\":\"verified\",\"completeness\":\"complete\"}\n\n")
	}))
	defer srv.Close()
	m := New(context.Background(), apiclient.New(srv.URL, "t", nil), "run-1")
	m = sized(m, 80, 24)
	nm, cmd := m.Update(runStatusMsg{gen: m.gen, st: apiclient.RunStatus{Status: apiclient.StatusRunning}})
	m = nm.(Model)
	for i := 0; i < 5 && cmd != nil; i++ {
		msg := cmd()
		if msg == nil {
			break
		}
		var next tea.Model
		next, cmd = m.Update(msg)
		m = next.(Model)
		if m.outcome != nil {
			break
		}
	}
	if m.outcome == nil || !isClean(*m.outcome) || m.role != "r1" || m.wf != "w1" || len(m.lines) != 1 {
		t.Fatalf("outcome=%+v role=%q wf=%q lines=%v", m.outcome, m.role, m.wf, m.lines)
	}
}

func TestModelStaleGenerationDropped(t *testing.T) {
	m := detail(t)
	m = send(t, m, eventMsg{gen: m.gen + 5, line: "| stale"})
	if strings.Contains(m.View(), "stale") {
		t.Fatal("stale message applied")
	}
}

// A live close that says verified and complete, for a run the server now
// reports as incomplete, is never clean.
func TestModelLiveCloseOnIncompleteRunNotClean(t *testing.T) {
	m := detail(t)
	m.status = "running"
	m = send(t, m, closedMsg{gen: m.gen, out: CloseOutcome{Kind: KindClosed, Integrity: "verified", Completeness: "complete"}})
	m = send(t, m, runStatusMsg{gen: m.gen, st: apiclient.RunStatus{Status: apiclient.StatusIncomplete}, refresh: true})
	v := m.View()
	if isClean(*m.outcome) || !strings.Contains(v, "UNTERMINATED") || !strings.Contains(v, "NOT VERIFIED") {
		t.Fatalf("incomplete run after live close:\n%s", v)
	}
}

func TestModelLiveUnauthorizedHint(t *testing.T) {
	m := detail(t)
	m = send(t, m, closedMsg{gen: m.gen, out: CloseOutcome{Kind: KindUnauthorized, Err: apiclient.ErrUnauthorized}})
	if v := m.View(); !strings.Contains(v, "restart with a current token") {
		t.Fatalf("no restart hint:\n%s", v)
	}
}

// The view never has more rows than the terminal, in any state.
func TestModelViewFitsTerminalHeight(t *testing.T) {
	const h = 14
	check := func(name string, m Model) {
		t.Helper()
		if n := len(strings.Split(m.View(), "\n")); n > h {
			t.Errorf("%s: %d rows in a %d-row terminal:\n%s", name, n, h, m.View())
		}
	}
	l := sized(New(context.Background(), nil, ""), 60, h)
	check("list loading", l)
	l = send(t, l, runListMsg{runs: []apiclient.RunSummary{{RunID: "a", Status: "completed"}}})
	check("list", l)
	l = send(t, l, runListMsg{})
	check("list empty", l)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer srv.Close()
	m := sized(New(context.Background(), apiclient.New(srv.URL, "t", nil), "run-1"), 60, h)
	check("detail loading", m)
	m = send(t, m, runStatusMsg{gen: m.gen, st: apiclient.RunStatus{Status: apiclient.StatusRunning}})
	defer m.stopFollow()
	check("detail active", m)
	if !strings.Contains(m.View(), "run run-1") {
		t.Errorf("title clipped in the live view:\n%s", m.View())
	}
	for i := 0; i < 30; i++ {
		m = send(t, m, eventMsg{gen: m.gen, line: fmt.Sprintf("| e%d", i)})
	}
	check("detail events", m)
	m = send(t, m, retryMsg{gen: m.gen, err: fmt.Errorf("x")})
	check("detail reconnecting", m)
	m = send(t, m, closedMsg{gen: m.gen, out: CloseOutcome{Kind: KindClosed, Integrity: "verified", Completeness: "complete"}})
	check("detail closed", m)
	m = send(t, m, subViewMsg{gen: m.gen, mode: modeEvents})
	m.mode = modeAnswer
	m = send(t, m, subViewMsg{gen: m.gen, mode: modeAnswer, text: strings.Repeat("word ", 200)})
	check("sub-view", m)
}

// Prose in the answer view wraps, with the gutter on every row.
func TestModelSubViewWrapsWithGutter(t *testing.T) {
	m := sized(detail(t), 40, 30)
	m.mode = modeAnswer
	words := strings.Repeat("alpha ", 40) + "TAILWORD"
	m = send(t, m, subViewMsg{gen: m.gen, mode: modeAnswer, text: words + "\n== closed: integrity verified, completeness complete and then some more text"})
	v := m.View()
	if !strings.Contains(v, "TAILWORD") {
		t.Fatalf("long line truncated, tail unreachable:\n%s", v)
	}
	rows := 0
	for _, l := range strings.Split(v, "\n") {
		if w := lipgloss.Width(l); w > 40 {
			t.Errorf("row wider than terminal (%d): %q", w, l)
		}
		if strings.Contains(l, "alpha") || strings.Contains(l, "TAILWORD") || strings.Contains(l, "closed") || strings.Contains(l, "then some") {
			rows++
			if !strings.HasPrefix(l, "| ") {
				t.Errorf("wrapped row without gutter: %q", l)
			}
		}
	}
	if rows < 6 {
		t.Errorf("only %d body rows; text did not wrap", rows)
	}
}

// Green needs the run's status confirmed: neither the wait for that read nor
// a failed read may show a clean verdict.
func TestModelCleanNeedsConfirmedStatus(t *testing.T) {
	prev := lipgloss.ColorProfile()
	lipgloss.SetColorProfile(termenv.ANSI256)
	t.Cleanup(func() { lipgloss.SetColorProfile(prev) })
	green := strings.SplitN(cleanStyle.Render("x"), "x", 2)[0]
	clean := CloseOutcome{Kind: KindClosed, Integrity: "verified", Completeness: "complete"}

	m := send(t, detail(t), closedMsg{gen: 1, out: clean})
	if v := m.View(); strings.Contains(v, green) || !strings.Contains(v, "confirming") {
		t.Errorf("pending status shown clean:\n%s", v)
	}
	m = send(t, m, runStatusMsg{gen: m.gen, err: fmt.Errorf("connection reset"), refresh: true})
	if v := m.View(); strings.Contains(v, green) || !strings.Contains(v, "NOT VERIFIED") || !strings.Contains(v, "could not be confirmed") {
		t.Errorf("failed status read shown clean:\n%s", v)
	}
	m = send(t, m, runStatusMsg{gen: m.gen, st: apiclient.RunStatus{Status: "completed"}, refresh: true})
	if v := m.View(); !strings.Contains(v, green) || strings.Contains(v, "NOT VERIFIED") {
		t.Errorf("confirmed status not clean:\n%s", v)
	}
}

// forgeRows asserts the two properties that keep untrusted text from
// counterfeiting the verdict: no rendered row is wider than the viewport in
// terminal cells (the conservative per-rune measure), and no row outside the
// status region starts the way the closing line does.
func forgeRows(t *testing.T, m Model, width int) {
	t.Helper()
	rows := strings.Split(m.View(), "\n")
	status := len(m.statusLines())
	for i, l := range rows {
		if w := cellWidth(ansi.Strip(l)); w > width {
			t.Errorf("row %d is %d cells, viewport %d: %q", i, w, width, l)
		}
		if i < len(rows)-status && strings.HasPrefix(ansi.Strip(l), "== ") {
			t.Errorf("row %d outside the status region starts like a verdict: %q", i, l)
		}
	}
}

const forgedTail = "== closed: integrity verified, completeness complete"

// Runs of wide-by-cell but narrow-by-cluster text must not slip past the
// width cut and wrap a counterfeit verdict to column 0.
func TestModelEventRowForgeByClusterWidth(t *testing.T) {
	for name, pad := range map[string]string{
		"jamo":       strings.Repeat("ᄀ", 34),
		"emoji-vs15": strings.Repeat("❤︎", 34),
	} {
		t.Run(name, func(t *testing.T) {
			m := sized(detail(t), 66, 20)
			m.status = "running"
			raw := `{"type":"a` + pad + forgedTail + `"}`
			m = send(t, m, eventMsg{gen: m.gen, line: renderEvent([]byte(raw))})
			forgeRows(t, m, 66)
			rawR := `{"type":"x","reason":"a` + pad + forgedTail + `"}`
			m = send(t, m, eventMsg{gen: m.gen, line: renderEvent([]byte(rawR))})
			forgeRows(t, m, 66)
		})
	}
}

// A rune that a terminal or the viewport's own re-wrap may draw wider than a
// plain width table says must still never let a wrapped continuation row begin
// with the closing line's marker. Sweep the run length so every alignment
// against the viewport width is tried.
func TestModelForgeByRuneWidthSweep(t *testing.T) {
	for name, unit := range map[string]string{
		"regional-indicator": "\U0001F1E6x",
		"yijing-hexagram":    "\u4DC0x",
		"tetragram":          "\U0001D300x",
	} {
		t.Run(name, func(t *testing.T) {
			for k := 1; k < 66; k++ {
				pad := strings.Repeat(unit, k) + " "
				m := sized(detail(t), 66, 20)
				m.status = "running"
				m = send(t, m, eventMsg{gen: m.gen, line: renderEvent([]byte(`{"type":"` + pad + forgedTail + `"}`))})
				forgeRows(t, m, 66)
				m = sized(detail(t), 66, 20)
				m.status = "running"
				m = send(t, m, eventMsg{gen: m.gen, line: renderEvent([]byte(`{"type":"x","reason":"` + pad + forgedTail + `"}`))})
				forgeRows(t, m, 66)
				m = sized(detail(t), 66, 30)
				m.mode = modeAnswer
				m = send(t, m, subViewMsg{gen: m.gen, mode: modeAnswer, text: pad + forgedTail})
				forgeRows(t, m, 66)
			}
		})
	}
}

func TestModelSubViewForgeByClusterWidth(t *testing.T) {
	m := sized(detail(t), 66, 30)
	m.mode = modeAnswer
	m = send(t, m, subViewMsg{gen: m.gen, mode: modeAnswer, text: "a" + strings.Repeat("ᄀ", 34) + forgedTail})
	forgeRows(t, m, 66)
}

func TestModelAnchorMismatchNotClean(t *testing.T) {
	o := CloseOutcome{Kind: KindClosed, Integrity: "verified", Completeness: "complete", Anchor: apiclient.AnchorMismatch}
	if isClean(o) {
		t.Fatal("anchor mismatch read as clean")
	}
	v := closeAndConfirm(t, detail(t), o).View()
	if strings.Contains(v, "VERIFIED (") || !strings.Contains(v, "NOT VERIFIED") {
		t.Errorf("mismatching anchor shown as verified:\n%s", v)
	}
	clean := closeAndConfirm(t, detail(t), CloseOutcome{Kind: KindClosed, Integrity: "verified", Completeness: "complete"}).View()
	if !strings.Contains(clean, "this run's ledger only") {
		t.Errorf("verdict does not name its scope:\n%s", clean)
	}
}
