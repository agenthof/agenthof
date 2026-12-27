package tui

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"
	"unicode"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/clientenv"
	"github.com/agenthof/agenthof/internal/engine"
)

// frameViolations checks one rendered frame against the layout the viewer
// promises: exactly height rows; the two header rows led by the viewer's own
// words; every non-empty body row led by the gutter; and no row starting with
// the closing line's marker except the one closing line the model built from
// its outcome, inside the status region.
func frameViolations(m Model, height int) []string {
	var bad []string
	rows := strings.Split(m.View(), "\n")
	if len(rows) != height {
		bad = append(bad, fmt.Sprintf("frame has %d rows in a %d-row terminal", len(rows), height))
	}
	head, status := len(m.headerLines()), len(m.statusLines())
	want := ""
	if m.outcome != nil {
		want = fit(closingLine(*m.outcome), m.width)
	}
	closing := 0
	for i, raw := range rows {
		l := ansi.Strip(raw)
		switch {
		case i == 0:
			if !strings.HasPrefix(l, "run ") {
				bad = append(bad, fmt.Sprintf("title row %q does not start with the viewer's own word", l))
			}
		case i == 1:
			if !strings.HasPrefix(l, "status: ") {
				bad = append(bad, fmt.Sprintf("meta row %q does not start with the viewer's own word", l))
			}
		case i >= head && i < len(rows)-status:
			if strings.TrimRight(l, " ") != "" && !strings.HasPrefix(l, eventGutter) {
				bad = append(bad, fmt.Sprintf("body row %d has no gutter: %q", i, l))
			}
			if raw != l {
				bad = append(bad, fmt.Sprintf("body row %d carries a terminal control sequence: %q", i, raw))
			}
			for _, r := range l {
				if !inRowAlphabet(r) {
					bad = append(bad, fmt.Sprintf("body row %d holds U+%04X, outside the row alphabet", i, r))
				}
			}
		}
		if strings.HasPrefix(l, "== ") {
			if i < len(rows)-status || l != want {
				bad = append(bad, fmt.Sprintf("row %d starts like the closing line but is not it: %q", i, l))
			} else {
				closing++
			}
		}
	}
	if want != "" && closing != 1 {
		bad = append(bad, fmt.Sprintf("%d closing lines in the status region, want 1", closing))
	}
	return bad
}

// inRowAlphabet reports a rune a row may hold: U+0020, or a graphic rune that
// is not a space. That leaves out every control, format, separator,
// private-use and unassigned rune, and every blank other than U+0020.
func inRowAlphabet(r rune) bool {
	return r == ' ' || (unicode.IsGraphic(r) && !unicode.IsSpace(r))
}

// sweepUnits are runes and short clusters that pass the sanitizer and that some
// width table, wrapper or terminal measures differently from the next one:
// dashes a cluster table draws three and four cells wide, every Unicode space,
// jamo and fillers, emoji with either presentation selector, regional
// indicators, symbols newer tables widen, a ligature fonts draw very wide, and
// combining sequences.
var sweepUnits = []struct{ name, unit string }{
	{"ascii", "w"},
	{"tab", "\t"},
	{"nbsp U+00A0", " "},
	{"ogham space U+1680", " "},
	{"en quad U+2000", " "},
	{"em space U+2003", " "},
	{"thin space U+2009", " "},
	{"hair space U+200A", " "},
	{"narrow nbsp U+202F", " "},
	{"math space U+205F", " "},
	{"ideographic space U+3000", "　"},
	{"two-em dash U+2E3A", "⸺"},
	{"three-em dash U+2E3B", "⸻"},
	{"jamo U+1100", "ᄀ"},
	{"jamo filler U+115F", "ᅟ"},
	{"hangul filler U+3164", "ㅤ"},
	{"heart+VS15", "❤︎"},
	{"heart+VS16", "❤️"},
	{"emoji U+1F600", "\U0001F600"},
	{"regional indicator U+1F1E6", "\U0001F1E6"},
	{"hexagram U+4DC0", "䷀"},
	{"tetragram U+1D300", "\U0001D300"},
	{"cjk U+4E00", "一"},
	{"fullwidth A U+FF21", "Ａ"},
	{"ligature U+FDFD", "﷽"},
	{"combining acute", "é"},
	{"devanagari conjunct", "क्ष"},
	{"braille blank U+2800", "⠀"},
}

var sweepWidths = []int{66, 80, 100, 120, 160, 200}

// sweepHeight leaves a body tall enough to show every row a sweep step makes.
const sweepHeight = 40

// TestFrameHoldsForEveryRuneWidthAndSurface places hostile text on each
// surface that shows untrusted text - an event's type, an event's reason, the
// header's role and workflow, and the audit, receipt and answer bodies - and
// checks the layout of every frame. The hostile text is a run of one unit
// followed by a counterfeit closing line, in four forms (the unit alone or
// alternated with a letter, the counterfeit joined on or after a space), at
// every run length below the terminal width so every alignment against the
// right edge is tried. Under the race detector, where the sweep's per-rune
// work is several times slower, it takes every eleventh run length, starting
// from a different one for each unit and width.
func TestFrameHoldsForEveryRuneWidthAndSurface(t *testing.T) {
	stride := 1
	if raceBuild {
		stride = 11
	}
	for _, u := range sweepUnits {
		if got := clientenv.SanitizeForTerminal(u.unit); got != u.unit {
			t.Fatalf("%s does not pass the sanitizer (%q); the sweep would be vacuous", u.name, got)
		}
	}
	type fail struct {
		n     int
		first string
	}
	fails := map[string]*fail{}
	frames := 0
	check := func(surface, unit string, w, k int, m Model) {
		t.Helper()
		frames++
		if len(m.rows) > m.vp.Height {
			t.Fatalf("%s / %s w=%d k=%d: %d body rows in a body of %d; raise sweepHeight", surface, unit, w, k, len(m.rows), m.vp.Height)
		}
		for _, v := range frameViolations(m, sweepHeight) {
			key := surface + " / " + unit
			f := fails[key]
			if f == nil {
				f = &fail{first: fmt.Sprintf("w=%d k=%d: %s", w, k, v)}
				fails[key] = f
			}
			f.n++
		}
	}
	for wi, w := range sweepWidths {
		base := sized(New(context.Background(), nil, "run-1"), w, sweepHeight)
		base = send(t, base, runStatusMsg{gen: base.gen, st: apiclient.RunStatus{Status: "completed"}})
		for ui, u := range sweepUnits {
			for k := 1 + (ui+wi)%stride; k < w; k += stride {
				run, mixed := strings.Repeat(u.unit, k), strings.Repeat(u.unit+"x", k)
				forms := []string{"a" + run + forgedTail, "a" + run + " " + forgedTail, "a" + mixed + forgedTail, "a" + mixed + " " + forgedTail}

				// Body rows, in order: the workflow_started event whose role
				// and workflow fill the header, then each form as a type, then
				// each form as a reason.
				events := []engine.Event{{Type: "workflow_started", Binding: engine.Binding{Role: forms[1], Workflow: forms[2]}}}
				for _, f := range forms {
					events = append(events, engine.Event{Type: f})
				}
				for _, f := range forms {
					events = append(events, engine.Event{Type: "x", Reason: f})
				}
				m := send(t, base, snapshotMsg{gen: base.gen, re: apiclient.RunEvents{Events: events, Integrity: "torn", Completeness: "complete"}})
				if m.outcome == nil || len(m.lines) != len(events) || m.role == "" || m.wf == "" {
					t.Fatalf("snapshot not applied: outcome=%v lines=%d role=%q wf=%q", m.outcome, len(m.lines), m.role, m.wf)
				}
				check("events and header", u.name, w, k, m)

				text := strings.Join(forms, "\n") + "\n" + forgedTail
				for _, mode := range []viewMode{modeAudit, modeReceipt, modeAnswer} {
					s := m
					s.mode = mode
					s = send(t, s, subViewMsg{gen: s.gen, mode: mode, text: text})
					check(mode.String()+" body", u.name, w, k, s)
				}
			}
		}
	}
	keys := make([]string, 0, len(fails))
	for k := range fails {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		t.Errorf("%s: %d violations, first at %s", k, fails[k].n, fails[k].first)
	}
	t.Logf("%d frames checked: %d units, four forms each, every run length in steps of %d below each of %v columns", frames, len(sweepUnits), stride, sweepWidths)
}

// Every code point, through both ways text reaches a row, comes out over the
// row alphabet: nothing that moves the cursor, changes direction or is drawn as
// a blank of its own width survives.
func TestRowTextAlphabet(t *testing.T) {
	for r := rune(0); r <= unicode.MaxRune; r++ {
		in := "a" + string(r) + "b"
		for _, l := range append(bodyLines(in), oneLine(in)) {
			for _, c := range l {
				if !inRowAlphabet(c) {
					t.Errorf("U+%04X reaches a row as U+%04X (%q)", r, c, l)
				}
			}
		}
	}
}

// Format and direction controls and line separators are dropped; every space
// becomes U+0020, a tab four of them in prose.
func TestRowTextDropsFormatFoldsSpace(t *testing.T) {
	for _, r := range []rune{
		0x00AD, 0x061C, 0x180E, 0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x2028, 0x2029,
		0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2060, 0x2066, 0x2067, 0x2068, 0x2069,
		0xFEFF, 0xFFF9, 0xE0001, 0xE0020, 0x0085, 0x009B, 0x001B, 0x0008, 0x000D, 0x000B, 0x000C,
	} {
		in := "a" + string(r) + "b"
		if got := oneLine(in); got != "ab" {
			t.Errorf("oneLine keeps U+%04X: %q", r, got)
		}
		if got := bodyLines(in); len(got) != 1 || got[0] != "ab" {
			t.Errorf("bodyLines keeps U+%04X: %q", r, got)
		}
	}
	spaces := 0
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if !unicode.Is(unicode.Zs, r) {
			continue
		}
		spaces++
		in := "a" + string(r) + "b"
		if got := oneLine(in); got != "a b" {
			t.Errorf("oneLine does not fold U+%04X: %q", r, got)
		}
		if got := bodyLines(in); len(got) != 1 || got[0] != "a b" {
			t.Errorf("bodyLines does not fold U+%04X: %q", r, got)
		}
	}
	if spaces < 17 {
		t.Fatalf("only %d space runes checked", spaces)
	}
	if got := oneLine("a\tb"); got != "a b" {
		t.Errorf("oneLine tab: %q", got)
	}
	if got := bodyLines("a\tb"); len(got) != 1 || got[0] != "a    b" {
		t.Errorf("bodyLines tab: %q", got)
	}
}

// drawn lays a frame out the way a terminal does: a row at a time, rune by
// rune, each rune taking the terminal's own number of cells. Each row is first
// cut by the program's renderer, as it is before it is written. A rune that
// does not fit the row starts the next row when autowrap is on; with autowrap
// off it is drawn over the last cell, which the model shows as dropped.
func drawn(frame string, cols int, cells func(rune) int, autowrap bool) []string {
	var rows []string
	for _, line := range strings.Split(frame, "\n") {
		var b strings.Builder
		used := 0
		for _, r := range ansi.Strip(ansi.Truncate(line, cols, "")) {
			c := cells(r)
			if used+c > cols {
				if !autowrap {
					continue
				}
				rows = append(rows, b.String())
				b.Reset()
				used = 0
			}
			b.WriteRune(r)
			used += c
		}
		rows = append(rows, b.String())
	}
	return rows
}

// A terminal that draws jamo wider than the viewer estimates - the estimate
// undercounting - wraps a counterfeit closing line to column 0 when autowrap
// is on, whatever the viewer measured. With autowrap off, as Run sets it, the
// same frames keep their height and every body row keeps its gutter. This
// models the terminal; it is the reason for the mode, not a terminal test.
func TestFrameOnTerminalDrawingWiderThanEstimated(t *testing.T) {
	const w, h = 66, 20
	wider := func(r rune) int {
		if r >= wideFloor {
			return runeCells(r) + 1
		}
		return 1
	}
	forged := 0
	for k := 1; k < w; k++ {
		hostile := "a" + strings.Repeat("\u1100", k) + forgedTail
		m := sized(New(context.Background(), nil, "run-1"), w, h)
		m = send(t, m, runStatusMsg{gen: m.gen, st: apiclient.RunStatus{Status: "completed"}})
		m = send(t, m, snapshotMsg{gen: m.gen, re: apiclient.RunEvents{
			Events: []engine.Event{{Type: hostile}}, Integrity: "torn", Completeness: "complete",
		}})
		answer := m
		answer.mode = modeAnswer
		answer = send(t, answer, subViewMsg{gen: answer.gen, mode: modeAnswer, text: hostile})
		for name, m := range map[string]Model{"event": m, "answer": answer} {
			// The terminal may clip the model's own closing line too, so a
			// drawn row is the real one when it is a prefix of it.
			real := fit(closingLine(*m.outcome), w)
			for _, row := range drawn(m.View(), w, wider, true) {
				if strings.HasPrefix(row, "== ") && !strings.HasPrefix(real, row) {
					forged++
				}
			}
			rows := drawn(m.View(), w, wider, false)
			if len(rows) != h {
				t.Fatalf("%s k=%d: %d rows on a %d-row terminal with autowrap off", name, k, len(rows), h)
			}
			status := len(m.statusLines())
			for i, row := range rows {
				body := i >= len(m.headerLines()) && i < h-status
				if body && row != "" && !strings.HasPrefix(row, eventGutter) {
					t.Errorf("%s k=%d: body row %d has no gutter with autowrap off: %q", name, k, i, row)
				}
				if strings.HasPrefix(row, "== ") && (i < h-status || !strings.HasPrefix(real, row)) {
					t.Errorf("%s k=%d: row %d counterfeits the closing line with autowrap off: %q", name, k, i, row)
				}
			}
		}
	}
	if forged == 0 {
		t.Fatal("no run length forged a closing line with autowrap on; the check proves nothing")
	}
}

// At any terminal size, however small, the frame is exactly the terminal's
// height and a body row still leads with the whole gutter.
func TestFrameAtSmallSizes(t *testing.T) {
	hostile := "a" + strings.Repeat("ᄀ", 9) + " " + forgedTail
	for h := 1; h <= 12; h++ {
		for w := 1; w <= 12; w++ {
			m := sized(New(context.Background(), nil, "run-1"), w, h)
			m = send(t, m, runStatusMsg{gen: m.gen, st: apiclient.RunStatus{Status: "completed"}})
			m = send(t, m, snapshotMsg{gen: m.gen, re: apiclient.RunEvents{
				Events: []engine.Event{{Type: hostile}, {Type: "x", Reason: hostile}}, Integrity: "torn", Completeness: "complete",
			}})
			answer := m
			answer.mode = modeAnswer
			answer = send(t, answer, subViewMsg{gen: answer.gen, mode: modeAnswer, text: hostile + "\n\n" + forgedTail})
			failed := answer
			failed.mode = modeReceipt
			failed = send(t, failed, subViewMsg{gen: failed.gen, mode: modeReceipt, err: &apiclient.StatusError{Code: 400}})
			for name, m := range map[string]Model{"events": m, "answer": answer, "receipt note": failed} {
				rows := strings.Split(m.View(), "\n")
				if len(rows) != h {
					t.Fatalf("%s %dx%d: %d rows", name, w, h, len(rows))
				}
				// What is left of the header after a short terminal took rows
				// from the top, then the body, then the status region.
				status := min(len(m.statusLines()), h)
				head := min(len(m.headerLines()), h-status)
				for i, raw := range rows {
					l := ansi.Strip(raw)
					if i >= head && i < h-status && l != "" && !strings.HasPrefix(l, eventGutter) {
						t.Errorf("%s %dx%d: body row %d has no gutter: %q", name, w, h, i, l)
					}
					if i < h-status && strings.HasPrefix(l, "== ") {
						t.Errorf("%s %dx%d: row %d outside the status region starts like the closing line: %q", name, w, h, i, l)
					}
				}
				for _, r := range m.rows {
					if !strings.HasPrefix(r, eventGutter) {
						t.Errorf("%s %dx%d: body row without the gutter: %q", name, w, h, r)
					}
				}
			}
		}
	}
}

// The body scrolls over the viewer's own rows: a live follow stays on the
// newest row, and the scroll keys move through the rest.
func TestFrameBodyScrolls(t *testing.T) {
	m := sized(detail(t), 60, 12)
	m.status = "running"
	for i := 0; i < 40; i++ {
		m = send(t, m, eventMsg{gen: m.gen, line: fmt.Sprintf("| e%02d", i)})
	}
	body := func(m Model) []string {
		rows := strings.Split(m.View(), "\n")
		return rows[len(m.headerLines()) : len(rows)-len(m.statusLines())]
	}
	b := body(m)
	if len(b) != m.vp.Height || b[len(b)-1] != "| e39" {
		t.Fatalf("live follow not on the newest row: %q", b)
	}
	m = send(t, m, tea.KeyMsg{Type: tea.KeyPgUp})
	if up := body(m); up[len(up)-1] != fmt.Sprintf("| e%02d", 39-len(up)) {
		t.Fatalf("page up: %q", up)
	}
	for i := 0; i < 10; i++ {
		m = send(t, m, tea.KeyMsg{Type: tea.KeyPgUp})
	}
	if top := body(m); top[0] != "| e00" {
		t.Fatalf("top: %q", top)
	}
	m = send(t, m, tea.KeyMsg{Type: tea.KeyDown})
	if down := body(m); down[0] != "| e01" {
		t.Fatalf("line down: %q", down)
	}
	// A shorter body is padded with empty rows, not drawn short.
	m = sized(detail(t), 60, 12)
	m = send(t, m, eventMsg{gen: m.gen, line: "| only"})
	if b := body(m); len(b) != m.vp.Height || b[0] != "| only" || strings.Join(b[1:], "") != "" {
		t.Fatalf("short body: %q", b)
	}
}

// A row that came back from a style renderer as more than one line is held to
// its first.
func TestOneRow(t *testing.T) {
	for in, want := range map[string]string{"": "", "a": "a", "a\nb": "a", "\nb": "", "a\n": "a"} {
		if got := oneRow(in); got != want {
			t.Errorf("oneRow(%q) = %q, want %q", in, got, want)
		}
	}
}
