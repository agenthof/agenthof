package runstream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/ledger"
)

// sum is the chain's per-record head: the hex sha256 of the raw line bytes.
func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// buildLines builds a valid no-seq chain from the given canonical JSON bodies
// (each without a "prev"), returning the raw line bytes. It appends through the
// real ledger so the chain links and keys are exactly what the writer produces;
// a body that is chain-valid but not engine.Event-decodable (e.g. `"time":5`)
// is accepted here just as Append accepts it.
func buildLines(t *testing.T, bodies ...string) [][]byte {
	t.Helper()
	c, err := ledger.Create(filepath.Join(t.TempDir(), "build.jsonl"), ledger.Unlocked)
	if err != nil {
		t.Fatalf("create build chain: %v", err)
	}
	var lines [][]byte
	for _, b := range bodies {
		line := []byte(fmt.Sprintf(`{%s,"prev":%q}`, b, c.Prev()))
		if err := c.Append(line); err != nil {
			t.Fatalf("append %q: %v", b, err)
		}
		lines = append(lines, line)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("close build chain: %v", err)
	}
	return lines
}

// writeLines writes the lines to path, each followed by '\n' except the last
// when finalTerminated is false (a partial trailing record).
func writeLines(t *testing.T, path string, lines [][]byte, finalTerminated bool) {
	t.Helper()
	var buf bytes.Buffer
	for i, l := range lines {
		buf.Write(l)
		if i < len(lines)-1 || finalTerminated {
			buf.WriteByte('\n')
		}
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func appendRaw(t *testing.T, path string, b []byte) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open append %s: %v", path, err)
	}
	if _, err := f.Write(b); err != nil {
		t.Fatalf("append write: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("append close: %v", err)
	}
}

func openRead(t *testing.T, path string) *os.File {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

// collector records emitted ids (and the last raw) for assertions.
type collector struct {
	ids  []uint64
	raws map[uint64][]byte
}

func newCollector() *collector { return &collector{raws: map[uint64][]byte{}} }

func (c *collector) emit(e Event) error {
	c.ids = append(c.ids, e.ID)
	c.raws[e.ID] = append([]byte(nil), e.Raw...)
	return nil
}

// --- ReadFrom (synchronous core) -------------------------------------------

func TestReadFrom_CompleteLinesOnly(t *testing.T) {
	lines := buildLines(t, `"type":"workflow_started"`, `"type":"step_started"`)
	path := filepath.Join(t.TempDir(), "r.jsonl")
	// l1 complete, l2 as a partial trailing record (no newline yet).
	writeLines(t, path, lines, false)

	f := openRead(t, path)
	cur := &Cursor{}
	col := newCollector()

	end, more, err := ReadFrom(f, cur, 0, col.emit)
	if err != nil {
		t.Fatalf("ReadFrom (partial): %v", err)
	}
	if !more {
		t.Fatalf("partial trailing line: want more=true, got End=%+v", end)
	}
	if len(col.ids) != 1 || col.ids[0] != 1 {
		t.Fatalf("partial trailing line: want only id 1 emitted, got %v", col.ids)
	}
	wantOff := int64(len(lines[0]) + 1)
	if cur.Offset() != wantOff {
		t.Fatalf("partial trailing line: offset moved to %d, want %d (end of line 1)", cur.Offset(), wantOff)
	}
	if !bytes.Equal(col.raws[1], lines[0]) {
		t.Fatalf("emitted raw for id 1 = %q, want %q", col.raws[1], lines[0])
	}

	// Complete the record; a second ReadFrom on the SAME cursor emits it once.
	appendRaw(t, path, []byte("\n"))
	end, more, err = ReadFrom(f, cur, 0, col.emit)
	if err != nil {
		t.Fatalf("ReadFrom (completed): %v", err)
	}
	if !more {
		t.Fatalf("completed non-terminal: want more=true, got End=%+v", end)
	}
	if len(col.ids) != 2 || col.ids[1] != 2 {
		t.Fatalf("after completion: want ids [1 2], got %v", col.ids)
	}
	wantOff = int64(len(lines[0]) + 1 + len(lines[1]) + 1)
	if cur.Offset() != wantOff {
		t.Fatalf("after completion: offset %d, want %d", cur.Offset(), wantOff)
	}
}

func TestReadFrom_Backfill(t *testing.T) {
	lines := buildLines(t, `"type":"workflow_started"`, `"type":"step_started"`, `"type":"step_succeeded"`)
	path := filepath.Join(t.TempDir(), "r.jsonl")
	writeLines(t, path, lines, true)

	col := newCollector()
	end, more, err := ReadFrom(openRead(t, path), &Cursor{}, 0, col.emit)
	if err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if !more {
		t.Fatalf("no terminal: want more=true, got %+v", end)
	}
	want := []uint64{1, 2, 3}
	if fmt.Sprint(col.ids) != fmt.Sprint(want) {
		t.Fatalf("backfill ids = %v, want %v", col.ids, want)
	}
}

func TestReadFrom_Resume(t *testing.T) {
	// Non-terminal chain of 3 records.
	lines := buildLines(t, `"type":"workflow_started"`, `"type":"step_started"`, `"type":"step_succeeded"`)
	path := filepath.Join(t.TempDir(), "r.jsonl")
	writeLines(t, path, lines, true)

	t.Run("from=k", func(t *testing.T) {
		col := newCollector()
		_, more, err := ReadFrom(openRead(t, path), &Cursor{}, 2, col.emit)
		if err != nil || !more {
			t.Fatalf("ReadFrom err=%v more=%v", err, more)
		}
		if fmt.Sprint(col.ids) != fmt.Sprint([]uint64{3}) {
			t.Fatalf("from=2 ids = %v, want [3]", col.ids)
		}
	})
	t.Run("from=0", func(t *testing.T) {
		col := newCollector()
		_, more, err := ReadFrom(openRead(t, path), &Cursor{}, 0, col.emit)
		if err != nil || !more {
			t.Fatalf("ReadFrom err=%v more=%v", err, more)
		}
		if fmt.Sprint(col.ids) != fmt.Sprint([]uint64{1, 2, 3}) {
			t.Fatalf("from=0 ids = %v", col.ids)
		}
	})
	t.Run("from>=count live -> more", func(t *testing.T) {
		col := newCollector()
		end, more, err := ReadFrom(openRead(t, path), &Cursor{}, 3, col.emit)
		if err != nil {
			t.Fatalf("ReadFrom: %v", err)
		}
		if !more {
			t.Fatalf("live resume past end: want more=true, got %+v", end)
		}
		if len(col.ids) != 0 {
			t.Fatalf("live resume past end: want nothing emitted, got %v", col.ids)
		}
	})

	t.Run("from>=count finished -> terminal", func(t *testing.T) {
		fin := buildLines(t, `"type":"workflow_started"`, `"type":"workflow_finished"`)
		fp := filepath.Join(t.TempDir(), "r.jsonl")
		writeLines(t, fp, fin, true)
		col := newCollector()
		end, more, err := ReadFrom(openRead(t, fp), &Cursor{}, 2, col.emit)
		if err != nil {
			t.Fatalf("ReadFrom: %v", err)
		}
		if more || end.Reason != ReasonTerminal {
			t.Fatalf("finished resume: want terminal/done, got more=%v End=%+v", more, end)
		}
		if len(col.ids) != 0 {
			t.Fatalf("finished resume past end: want nothing emitted, got %v", col.ids)
		}
	})
}

func TestReadFrom_BackfillEndsAtTerminal(t *testing.T) {
	lines := buildLines(t, `"type":"workflow_started"`, `"type":"workflow_finished"`)
	path := filepath.Join(t.TempDir(), "r.jsonl")
	writeLines(t, path, lines, true)

	col := newCollector()
	end, more, err := ReadFrom(openRead(t, path), &Cursor{}, 0, col.emit)
	if err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if more || end.Reason != ReasonTerminal {
		t.Fatalf("want terminal, got more=%v End=%+v", more, end)
	}
	if fmt.Sprint(col.ids) != fmt.Sprint([]uint64{1, 2}) {
		t.Fatalf("ids = %v, want [1 2]", col.ids)
	}
}

func TestReadFrom_BreakUndecodable(t *testing.T) {
	// line 2 is chain-valid (has prev, canonical keys) but not engine.Event
	// decodable ("time" as a number, not an RFC3339 string).
	lines := buildLines(t, `"type":"workflow_started"`, `"time":5`)
	dir := t.TempDir()
	id := "r-break"
	path := filepath.Join(dir, id+".jsonl")
	writeLines(t, path, lines, true)

	// The async snapshot reader reports the break line; the follower must agree.
	wantLine := brokenLineFromReadLog(t, dir, id)

	// Break sits before the resume point: still reported, nothing emitted.
	col := newCollector()
	end, more, err := ReadFrom(openRead(t, path), &Cursor{}, 5, col.emit)
	if err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if more || end.Reason != ReasonBroken {
		t.Fatalf("want broken/done, got more=%v End=%+v", more, end)
	}
	if end.BrokenLine != wantLine {
		t.Fatalf("broken line = %d, engine.ReadLog reports %d", end.BrokenLine, wantLine)
	}
	if len(col.ids) != 0 {
		t.Fatalf("break before from: want nothing emitted, got %v", col.ids)
	}
}

func TestReadFrom_BreakLinkTamper(t *testing.T) {
	lines := buildLines(t, `"type":"workflow_started"`, `"type":"step_started"`, `"type":"step_succeeded"`)
	dir := t.TempDir()
	id := "r-tamper"
	path := filepath.Join(dir, id+".jsonl")
	writeLines(t, path, lines, true)

	// Flip one byte inside line 2's content (not its prev): line 2 still links
	// to line 1's head and stays Event-decodable, so the break surfaces at
	// line 3, whose prev no longer matches line 2's (now different) hash.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	off := bytes.Index(raw, []byte("step_started"))
	if off < 0 {
		t.Fatalf("marker not found")
	}
	raw[off+4] = 'X' // "step" -> "steX", same length, valid JSON + Event
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("rewrite: %v", err)
	}

	wantLine := brokenLineFromReadLog(t, dir, id)
	if wantLine != 3 {
		t.Fatalf("precondition: engine.ReadLog should break at 3, got %d", wantLine)
	}

	col := newCollector()
	end, more, err := ReadFrom(openRead(t, path), &Cursor{}, 0, col.emit)
	if err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if more || end.Reason != ReasonBroken {
		t.Fatalf("want broken/done, got more=%v End=%+v", more, end)
	}
	if end.BrokenLine != wantLine {
		t.Fatalf("broken line = %d, engine.ReadLog reports %d", end.BrokenLine, wantLine)
	}
	// Lines 1 and 2 are emitted before the break at line 3.
	if fmt.Sprint(col.ids) != fmt.Sprint([]uint64{1, 2}) {
		t.Fatalf("emitted before break = %v, want [1 2]", col.ids)
	}
}

func TestReadFrom_NULTrailingHeld(t *testing.T) {
	lines := buildLines(t, `"type":"workflow_started"`, `"type":"step_started"`)
	wantOff := int64(len(lines[0]) + 1) // end of line 1; the held tail never moves it

	t.Run("unterminated held", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "r.jsonl")
		writeLines(t, path, lines[:1], true)
		appendRaw(t, path, lines[1]) // no trailing newline
		cur := &Cursor{}
		col := newCollector()
		end, more, err := ReadFrom(openRead(t, path), cur, 0, col.emit)
		if err != nil {
			t.Fatalf("ReadFrom: %v", err)
		}
		if !more {
			t.Fatalf("unterminated trailing: want more=true, got %+v", end)
		}
		if fmt.Sprint(col.ids) != fmt.Sprint([]uint64{1}) {
			t.Fatalf("want only id 1, got %v", col.ids)
		}
		if cur.Offset() != wantOff {
			t.Fatalf("held tail moved offset to %d, want %d", cur.Offset(), wantOff)
		}
	})

	t.Run("NUL-bearing final line held", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "r.jsonl")
		writeLines(t, path, lines[:1], true)
		nul := append(append([]byte(nil), lines[1]...), 0x00)
		appendRaw(t, path, append(nul, '\n')) // terminated, but contains NUL, and is final
		cur := &Cursor{}
		col := newCollector()
		end, more, err := ReadFrom(openRead(t, path), cur, 0, col.emit)
		if err != nil {
			t.Fatalf("ReadFrom: %v", err)
		}
		if !more {
			t.Fatalf("NUL final line: want more=true (held), got %+v", end)
		}
		if fmt.Sprint(col.ids) != fmt.Sprint([]uint64{1}) {
			t.Fatalf("NUL final line: want only id 1 emitted, got %v", col.ids)
		}
		if cur.Offset() != wantOff {
			t.Fatalf("held NUL tail moved offset to %d, want %d", cur.Offset(), wantOff)
		}
	})

	t.Run("NUL non-final line broken", func(t *testing.T) {
		// A NUL line with a complete line after it is NOT a torn tail: it falls
		// through and is rejected, exactly where engine.ReadLog reports it.
		three := buildLines(t, `"type":"workflow_started"`, `"type":"step_started"`, `"type":"step_succeeded"`)
		dir := t.TempDir()
		id := "r-nulmid"
		path := filepath.Join(dir, id+".jsonl")
		nul := append(append([]byte(nil), three[1]...), 0x00)
		writeLines(t, path, [][]byte{three[0], nul, three[2]}, true)

		wantLine := brokenLineFromReadLog(t, dir, id)
		col := newCollector()
		end, more, err := ReadFrom(openRead(t, path), &Cursor{}, 0, col.emit)
		if err != nil {
			t.Fatalf("ReadFrom: %v", err)
		}
		if more || end.Reason != ReasonBroken {
			t.Fatalf("NUL non-final: want broken/done, got more=%v End=%+v", more, end)
		}
		if end.BrokenLine != wantLine {
			t.Fatalf("broken line = %d, engine.ReadLog reports %d", end.BrokenLine, wantLine)
		}
	})
}

// TestFollow_NULTrailingUnterminated exercises the unresolved-tail path: a held
// trailing record that never completes ends the follow as unterminated, with
// only the complete prefix emitted — under both liveness shapes.
func TestFollow_NULTrailingUnterminated(t *testing.T) {
	lines := buildLines(t, `"type":"workflow_started"`, `"type":"step_started"`)

	run := func(t *testing.T, alive func() bool, maxIdle time.Duration) {
		path := filepath.Join(t.TempDir(), "r.jsonl")
		writeLines(t, path, lines[:1], true)
		appendRaw(t, path, lines[1]) // partial trailing record, never completed
		col := newCollector()
		end, err := Follow(deadlineCtx(t), path, 0, alive, time.Millisecond, maxIdle, col.emit, nil)
		if err != nil {
			t.Fatalf("Follow: %v", err)
		}
		if end.Reason != ReasonUnterminated {
			t.Fatalf("want unterminated, got %+v", end)
		}
		if fmt.Sprint(col.ids) != fmt.Sprint([]uint64{1}) {
			t.Fatalf("emitted = %v, want [1]", col.ids)
		}
	}
	t.Run("file-only idle", func(t *testing.T) { run(t, nil, 10*time.Millisecond) })
	t.Run("hosted dead", func(t *testing.T) { run(t, func() bool { return false }, 0) })
}

// TestReadFrom_FinalTailAgreesWithReadLog checks that the follower's verdict on
// a final tail matches engine.ReadLog's for every real on-disk shape: a torn
// tail (blank line, missing or non-string "prev", truncated object) is HELD —
// engine.ReadLog calls it TornError, so the stream ends unterminated with a
// "torn" closing frame rather than a contradicting break — while a
// non-canonical key and a tail that gains more bytes break both at the same
// line.
func TestReadFrom_FinalTailAgreesWithReadLog(t *testing.T) {
	l1 := buildLines(t, `"type":"workflow_started"`)[0]
	h := sum(l1)

	torn := map[string][]byte{
		"blank final line": []byte(``),
		"missing prev":     []byte(`{"type":"x"}`),
		"non-string prev":  []byte(`{"type":"x","prev":123}`),
		"truncated object": []byte(fmt.Sprintf(`{"type":"x","prev":%q`, h)),
	}
	for name, tail := range torn {
		t.Run("torn/"+name, func(t *testing.T) {
			dir := t.TempDir()
			id := "r-tail"
			path := filepath.Join(dir, id+".jsonl")
			writeLines(t, path, [][]byte{l1}, true)
			appendRaw(t, path, append(append([]byte(nil), tail...), '\n'))

			// engine.ReadLog calls this tail torn, not broken.
			_, _, rerr := engine.ReadLog(dir, id)
			var te *ledger.TornError
			if !errors.As(rerr, &te) {
				t.Fatalf("engine.ReadLog: want TornError, got %T %v", rerr, rerr)
			}
			// The follower holds it — same verdict, no break emitted.
			cur := &Cursor{}
			col := newCollector()
			end, more, err := ReadFrom(openRead(t, path), cur, 0, col.emit)
			if err != nil {
				t.Fatalf("ReadFrom: %v", err)
			}
			if !more || end.Reason != "" {
				t.Fatalf("torn tail: want held (more=true, no break), got more=%v End=%+v", more, end)
			}
			if fmt.Sprint(col.ids) != fmt.Sprint([]uint64{1}) {
				t.Fatalf("torn tail: want only id 1 emitted, got %v", col.ids)
			}
			if cur.Offset() != int64(len(l1)+1) {
				t.Fatalf("torn tail moved offset to %d, want %d", cur.Offset(), len(l1)+1)
			}
		})
	}

	// Once bytes arrive after a torn tail it is no longer final, so it becomes a
	// genuine break — again at engine.ReadLog's line.
	t.Run("torn tail becomes broken when more bytes follow", func(t *testing.T) {
		dir := t.TempDir()
		id := "r-tail2"
		path := filepath.Join(dir, id+".jsonl")
		writeLines(t, path, [][]byte{l1}, true)
		appendRaw(t, path, []byte("{\"type\":\"x\"}\n"))             // missing prev, now non-final
		appendRaw(t, path, append(append([]byte(nil), l1...), '\n')) // a following line

		wantLine := brokenLineFromReadLog(t, dir, id)
		col := newCollector()
		end, more, err := ReadFrom(openRead(t, path), &Cursor{}, 0, col.emit)
		if err != nil {
			t.Fatalf("ReadFrom: %v", err)
		}
		if more || end.Reason != ReasonBroken || end.BrokenLine != wantLine {
			t.Fatalf("want broken at %d, got more=%v End=%+v", wantLine, more, end)
		}
	})

	// A non-canonical top-level key is a broken chain at any position, final or
	// not — both readers break at the same line.
	t.Run("broken/non-canonical key", func(t *testing.T) {
		dir := t.TempDir()
		id := "r-key"
		path := filepath.Join(dir, id+".jsonl")
		writeLines(t, path, [][]byte{l1}, true)
		appendRaw(t, path, []byte(fmt.Sprintf("{\"Type\":\"x\",\"prev\":%q}\n", h))) // "Type" non-canonical
		wantLine := brokenLineFromReadLog(t, dir, id)
		col := newCollector()
		end, more, err := ReadFrom(openRead(t, path), &Cursor{}, 0, col.emit)
		if err != nil {
			t.Fatalf("ReadFrom: %v", err)
		}
		if more || end.Reason != ReasonBroken || end.BrokenLine != wantLine {
			t.Fatalf("non-canonical key: want broken at %d, got more=%v End=%+v", wantLine, more, end)
		}
	})
}

// --- Follow (poll + liveness + heartbeat) ----------------------------------

func deadlineCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestFollow_Unterminated(t *testing.T) {
	lines := buildLines(t, `"type":"workflow_started"`, `"type":"step_started"`)
	path := filepath.Join(t.TempDir(), "r.jsonl")
	writeLines(t, path, lines, true)

	col := newCollector()
	dead := func() bool { return false } // never alive: the run is gone
	end, err := Follow(deadlineCtx(t), path, 0, dead, time.Millisecond, 0, col.emit, nil)
	if err != nil {
		t.Fatalf("Follow: %v", err)
	}
	if end.Reason != ReasonUnterminated {
		t.Fatalf("want unterminated, got %+v", end)
	}
	if fmt.Sprint(col.ids) != fmt.Sprint([]uint64{1, 2}) {
		t.Fatalf("emitted = %v, want [1 2]", col.ids)
	}
}

// TestFollow_UnterminatedRace proves alive() is sampled BEFORE the final drain:
// the liveness probe appends the terminal and then reports dead, so the drain
// that follows must observe the terminal — not report unterminated.
func TestFollow_UnterminatedRace(t *testing.T) {
	lines := buildLines(t, `"type":"workflow_started"`, `"type":"workflow_finished"`)
	path := filepath.Join(t.TempDir(), "r.jsonl")
	writeLines(t, path, lines[:1], true) // only the non-terminal record on disk

	var once sync.Once
	alive := func() bool {
		once.Do(func() { appendRaw(t, path, append(append([]byte(nil), lines[1]...), '\n')) })
		return false // dead — yet the terminal was just appended
	}
	col := newCollector()
	end, err := Follow(deadlineCtx(t), path, 0, alive, time.Millisecond, 0, col.emit, nil)
	if err != nil {
		t.Fatalf("Follow: %v", err)
	}
	if end.Reason != ReasonTerminal {
		t.Fatalf("alive sampled before drain: want terminal, got %+v", end)
	}
	if fmt.Sprint(col.ids) != fmt.Sprint([]uint64{1, 2}) {
		t.Fatalf("emitted = %v, want [1 2]", col.ids)
	}
}

func TestFollow_FileOnlyIdle(t *testing.T) {
	lines := buildLines(t, `"type":"workflow_started"`, `"type":"step_started"`)
	path := filepath.Join(t.TempDir(), "r.jsonl")
	writeLines(t, path, lines, true)

	col := newCollector()
	end, err := Follow(deadlineCtx(t), path, 0, nil, time.Millisecond, 10*time.Millisecond, col.emit, nil)
	if err != nil {
		t.Fatalf("Follow: %v", err)
	}
	if end.Reason != ReasonUnterminated {
		t.Fatalf("file-only idle: want unterminated, got %+v", end)
	}
	if fmt.Sprint(col.ids) != fmt.Sprint([]uint64{1, 2}) {
		t.Fatalf("emitted = %v, want [1 2]", col.ids)
	}
}

// TestFollow_HostedNoIdleTimeout proves a hosted run (alive != nil) ignores
// maxIdle: it stays Active and silent well past a tiny maxIdle, and only the
// terminal appended later ends the follow — a mutant that applied an idle
// timeout to hosted runs would wrongly report unterminated here.
func TestFollow_HostedNoIdleTimeout(t *testing.T) {
	lines := buildLines(t, `"type":"workflow_started"`, `"type":"workflow_finished"`)
	path := filepath.Join(t.TempDir(), "r.jsonl")
	writeLines(t, path, lines[:1], true) // only the non-terminal record

	var once sync.Once
	onIdle := func() error {
		// After the first silent (idle) poll, the still-Active writer finally
		// appends the terminal — long after maxIdle would have fired.
		once.Do(func() { appendRaw(t, path, append(append([]byte(nil), lines[1]...), '\n')) })
		return nil
	}
	col := newCollector()
	end, err := Follow(deadlineCtx(t), path, 0, func() bool { return true }, time.Millisecond, time.Nanosecond, col.emit, onIdle)
	if err != nil {
		t.Fatalf("Follow: %v", err)
	}
	if end.Reason != ReasonTerminal {
		t.Fatalf("hosted run must ignore maxIdle: want terminal, got %+v", end)
	}
	if fmt.Sprint(col.ids) != fmt.Sprint([]uint64{1, 2}) {
		t.Fatalf("emitted = %v, want [1 2]", col.ids)
	}
}

// TestFollow_RejectsNonPositivePoll guards against the hot-spin a zero or
// negative poll would cause.
func TestFollow_RejectsNonPositivePoll(t *testing.T) {
	path := filepath.Join(t.TempDir(), "r.jsonl")
	writeLines(t, path, buildLines(t, `"type":"workflow_started"`), true)
	if _, err := Follow(deadlineCtx(t), path, 0, nil, 0, time.Millisecond, newCollector().emit, nil); !errors.Is(err, ErrNonPositivePoll) {
		t.Fatalf("poll=0: want ErrNonPositivePoll, got %v", err)
	}
}

// TestFollow_EmitsEachOnce drives the loop deterministically through onIdle
// (which appends the next record when nothing was emitted) and asserts every
// id is delivered exactly once, in order — the guard against a re-emit bug.
func TestFollow_EmitsEachOnce(t *testing.T) {
	lines := buildLines(t,
		`"type":"workflow_started"`,
		`"type":"step_started"`,
		`"type":"step_succeeded"`,
		`"type":"workflow_finished"`,
	)
	path := filepath.Join(t.TempDir(), "r.jsonl")
	writeLines(t, path, nil, true) // empty file to start

	next := 0
	onIdle := func() error {
		if next < len(lines) {
			appendRaw(t, path, append(append([]byte(nil), lines[next]...), '\n'))
			next++
		}
		return nil
	}
	alive := func() bool { return true } // only the terminal ends this follow

	col := newCollector()
	end, err := Follow(deadlineCtx(t), path, 0, alive, time.Millisecond, 0, col.emit, onIdle)
	if err != nil {
		t.Fatalf("Follow: %v", err)
	}
	if end.Reason != ReasonTerminal {
		t.Fatalf("want terminal, got %+v", end)
	}
	if fmt.Sprint(col.ids) != fmt.Sprint([]uint64{1, 2, 3, 4}) {
		t.Fatalf("emitted ids = %v, want [1 2 3 4] each once", col.ids)
	}
}

func TestFollow_CtxCancel(t *testing.T) {
	lines := buildLines(t, `"type":"workflow_started"`)
	path := filepath.Join(t.TempDir(), "r.jsonl")
	writeLines(t, path, lines, true)

	ctx, cancel := context.WithCancel(deadlineCtx(t))
	alive := func() bool { return true } // would otherwise poll forever
	onIdle := func() error {
		cancel() // on the first idle poll, the client disconnects
		return nil
	}
	col := newCollector()
	end, err := Follow(ctx, path, 0, alive, time.Millisecond, 0, col.emit, onIdle)
	if err != nil {
		t.Fatalf("Follow: %v", err)
	}
	if end.Reason != ReasonAborted {
		t.Fatalf("want aborted, got %+v", end)
	}
}

// brokenLineFromReadLog returns the 1-based line engine.ReadLog reports for a
// chain-broken / undecodable ledger, so the follower can be asserted to agree.
func brokenLineFromReadLog(t *testing.T, dir, id string) int {
	t.Helper()
	_, _, err := engine.ReadLog(dir, id)
	var be *ledger.ChainBrokenError
	if !errors.As(err, &be) {
		t.Fatalf("engine.ReadLog: want ChainBrokenError, got %T %v", err, err)
	}
	return be.Line
}
