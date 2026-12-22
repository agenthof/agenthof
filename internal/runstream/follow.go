// Package runstream follows a run's append-only ledger file and turns it into
// an ordered stream of records a client can resume, so a live follower and the
// async snapshot (engine.ReadLog) agree on what the ledger says: the same
// records in the same order, and the same verdict on the tail — a broken chain
// breaks both at the same line, and a torn/partial tail is held by the follower
// (ending the run unterminated with a "torn" closing frame) exactly where
// engine.ReadLog reports TornError, never emitted as a contradicting break.
//
// The core is ReadFrom: a pure, synchronous read that, given a held file and a
// resumable Cursor, emits every COMPLETE, chain-valid, engine.Event-decodable
// record whose id is past the caller's resume point, holds a torn or partial
// trailing record (never emitting a half-written line), stops broken at the
// first link break or undecodable line exactly where engine.ReadLog would, and
// reports a terminal record. Follow wraps it with polling, a liveness probe and
// heartbeats to decide when a run with no terminal event has in fact stopped.
package runstream

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"github.com/agenthof/agenthof/internal/completeness"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/ledger"
)

// Event is one emitted run-log record: its 1-based record count (the stable id
// a client resumes from, == ledger head count) and the record's exact on-disk
// bytes without the trailing newline. The handler CR/NUL-guards Raw before SSE
// framing; this package does not.
type Event struct {
	ID  uint64
	Raw []byte
}

// End classifies why a follow (or a single ReadFrom) stopped. BrokenLine is set
// only for ReasonBroken: the 1-based ledger line that broke, the same line
// engine.ReadLog reports.
type End struct {
	Reason     string
	BrokenLine int
}

// End reasons.
const (
	// ReasonTerminal: the run's terminal record was read (workflow_finished, or
	// run_refused as the lone record).
	ReasonTerminal = "terminal"
	// ReasonUnterminated: the run stopped with no terminal record — a liveness
	// verdict, never an integrity one (that stays with audit's "torn").
	ReasonUnterminated = "unterminated"
	// ReasonBroken: a complete line failed chain verify or was not
	// engine.Event-decodable; the stream stops where the snapshot would refuse.
	ReasonBroken = "broken"
	// ReasonAborted: the caller's context was cancelled (client disconnect or
	// shutdown).
	ReasonAborted = "aborted"
)

// Cursor carries the resumable read state between synchronous ReadFrom calls:
// the byte offset at the end of the last COMPLETE record, the chain-verify
// state carried forward from that record, and the count of records read so far
// (the id of the last). A zero Cursor means "read from byte 0 against the
// genesis chain state" — the resume scan that rebuilds verify state and locates
// the resume point. There is no cheap seek into a hash chain, so the first read
// on a fresh Cursor scans from the start; subsequent reads continue forward
// from the held offset.
type Cursor struct {
	off   int64
	link  ledger.LinkVerifier
	count int
}

// Offset is the byte offset at the end of the last complete record read — where
// the next poll resumes, and the growth signal a file-only follow watches.
func (c *Cursor) Offset() int64 { return c.off }

// ReadFrom reads newline-terminated records forward from cur.Offset in f,
// advancing cur, and classifies the read:
//
//   - more=true, End{}: reached EOF with no terminal and no break — the caller
//     should poll again from cur.Offset.
//   - more=false, End{Reason:"terminal"}: a terminal record was read; done.
//   - more=false, End{Reason:"broken", BrokenLine:n}: line n failed chain
//     verify or was not engine.Event-decodable (the line engine.ReadLog
//     reports); done.
//
// Each complete, chain-valid, engine.Event-decodable record whose 1-based id is
// greater than from is passed to emit; records at or before from advance the
// chain state and are still checked for a terminal or a break, but are not
// re-emitted. A torn trailing record is HELD: never emitted, cur.Offset not
// advanced past it, so the next poll re-reads it once complete. The torn shapes
// are exactly loadChain's final-line ones — no terminating newline, a NUL-
// bearing final line, or a final line that fails to parse (blank, missing or
// non-string "prev", truncated object) — so a tail held here is a tail
// engine.ReadLog calls TornError. A non-canonical/duplicate key, a seq/prev
// mismatch, and an undecodable-but-chain-valid record are broken at their line
// regardless of position, matching engine.ReadLog. ReadFrom never trusts a
// line's own state; it rebuilds the chain head from the cursor and verifies
// each link.
func ReadFrom(f *os.File, cur *Cursor, from uint64, emit func(Event) error) (End, bool, error) {
	if _, err := f.Seek(cur.off, io.SeekStart); err != nil {
		return End{}, false, err
	}
	br := bufio.NewReader(f)
	for {
		chunk, rerr := br.ReadBytes('\n')
		if len(chunk) == 0 {
			if rerr == nil || errors.Is(rerr, io.EOF) {
				return End{}, true, nil // caught up to EOF; poll again
			}
			return End{}, false, rerr // a real read fault, never "nothing recorded"
		}
		terminated := chunk[len(chunk)-1] == '\n'
		if !terminated {
			// ReadBytes returns an unterminated chunk only alongside an error.
			// A real read fault must surface, never be mistaken for a partial
			// trailing record.
			if rerr != nil && !errors.Is(rerr, io.EOF) {
				return End{}, false, rerr
			}
			// A partial trailing record caught mid-append: hold it. This can
			// only be the final chunk (ReadBytes returns unterminated only at
			// the stream's end).
			return End{}, true, nil
		}
		raw := chunk[:len(chunk)-1]
		if bytes.IndexByte(raw, 0) >= 0 {
			// A NUL-bearing line is a torn write only when it is the final line
			// (nothing follows). If more bytes follow, it is a genuine line and
			// falls through to be rejected as broken, matching loadChain. A NUL
			// need not make the JSON unparseable, so this explicit check mirrors
			// loadChain's own NUL guard rather than relying on Step.
			final, perr := trailing(br)
			if perr != nil {
				return End{}, false, perr
			}
			if final {
				return End{}, true, nil // held
			}
		}

		count := cur.count + 1
		// A rejected line still mutates a verifier's seq-mode state, so step a
		// copy and keep it only on success.
		vc := cur.link
		if _, serr := vc.Step(raw); serr != nil {
			// loadChain HOLDS (torn), not breaks, a FINAL line that fails to
			// parse — a blank line, a missing or non-string "prev", a truncated
			// object: the tail of an interrupted append. Match that, so the
			// stream's verdict equals engine.ReadLog's at every instant (a held
			// tail ends unterminated with a "torn" closing frame; it never
			// emits a contradicting integrity break). A non-canonical or
			// duplicate KEY is a broken chain at any position, and a well-formed
			// seq/prev MISMATCH is broken regardless of position; neither is a
			// torn tail.
			var le *ledger.LinkError
			if errors.As(serr, &le) && le.Kind == ledger.LinkParse && !ledger.IsNonCanonicalKeyError(serr) {
				final, perr := trailing(br)
				if perr != nil {
					return End{}, false, perr
				}
				if final {
					return End{}, true, nil // held; becomes broken only once more bytes follow
				}
			}
			return End{Reason: ReasonBroken, BrokenLine: count}, false, nil
		}
		var ev engine.Event
		if json.Unmarshal(raw, &ev) != nil {
			// Chain-valid but not an engine.Event: the async reader stops here,
			// so the stream does too (same line).
			return End{Reason: ReasonBroken, BrokenLine: count}, false, nil
		}
		// The line is accepted: commit the verifier and advance the cursor.
		cur.link = vc
		cur.count = count
		cur.off += int64(len(chunk))
		if uint64(count) > from {
			if err := emit(Event{ID: uint64(count), Raw: append([]byte(nil), raw...)}); err != nil {
				return End{}, false, err
			}
		}
		if completeness.IsRunTerminal(ev.Type, count) {
			// Stop at the FIRST terminal: every shipped writer emits
			// workflow_finished (or a lone run_refused) last, so nothing of the
			// run follows it.
			return End{Reason: ReasonTerminal}, false, nil
		}
		// A terminated line is returned with a nil error (ReadBytes found the
		// delimiter), so the loop reads on; EOF arrives as an empty next chunk.
	}
}

// trailing reports whether the line just read is the last in the file (nothing
// follows it), distinguishing a clean end-of-file — a torn or partial tail to
// hold — from a real read fault, which must be surfaced rather than mistaken
// for one. Peek does not consume, so calling it per candidate line is cheap and
// side-effect-free.
func trailing(br *bufio.Reader) (final bool, err error) {
	switch _, perr := br.Peek(1); {
	case perr == nil:
		return false, nil
	case errors.Is(perr, io.EOF):
		return true, nil
	default:
		return false, perr
	}
}

// ErrNonPositivePoll is returned by Follow when poll is not strictly positive:
// a zero or negative interval would make the poll ticker fire without pause and
// never let the file-only idle counter advance — a hot spin, not a wait.
var ErrNonPositivePoll = errors.New("runstream: poll interval must be positive")

// Follow opens path, holds the fd, and polls ReadFrom until the run ends. It
// emits each new record via emit, drives heartbeats via onIdle on a poll that
// finds nothing new, and decides the end:
//
//   - a terminal record → End{Reason:"terminal"};
//   - a link break / undecodable line → End{Reason:"broken", BrokenLine:n};
//   - ctx cancelled → End{Reason:"aborted"};
//   - no terminal, but the run has stopped → End{Reason:"unterminated"}.
//
// The no-terminal exit has two shapes. For a HOSTED run, alive is non-nil (it
// reports whether the run is still active). alive is sampled BEFORE each read,
// so that read is, by construction, the final drain: if alive was false and the
// drain still finds no terminal, the run is unterminated — but a terminal
// appended just before the run went inactive is caught by that same drain, not
// mis-reported. A hosted run has NO idle timeout — maxIdle is ignored for it (a
// paused ask can sit Active and silent for minutes). For a FILE-ONLY run, alive
// is nil and liveness is inferred from the file: no growth in COMPLETE-line
// bytes (cur.Offset unchanged, so a partial append that never completes still
// counts as idle) for maxIdle → unterminated.
//
// onIdle fires on EVERY poll that emitted nothing, at the poll interval; it is
// NOT a heartbeat clock. A caller that wants heartbeats on its own cadence
// (heartbeat interval ≠ poll interval) must throttle inside onIdle. poll must
// be strictly positive (ErrNonPositivePoll otherwise).
//
// emit, onIdle and real read/open faults are returned as errors; the four end
// reasons above are returned in End with a nil error.
func Follow(ctx context.Context, path string, from uint64, alive func() bool, poll, maxIdle time.Duration, emit func(Event) error, onIdle func() error) (End, error) {
	if poll <= 0 {
		return End{}, ErrNonPositivePoll
	}
	f, err := os.Open(path)
	if err != nil {
		return End{}, err
	}
	defer func() { _ = f.Close() }()

	var cur Cursor
	lastOff := int64(-1)
	var idle time.Duration

	for {
		if ctx.Err() != nil {
			return End{Reason: ReasonAborted}, nil
		}
		// Sample liveness before the drain read (see the doc comment): a false
		// reading makes the read that follows the authoritative final drain.
		finishing := alive != nil && !alive()

		before := cur.count
		end, more, rerr := ReadFrom(f, &cur, from, emit)
		if rerr != nil {
			return End{}, rerr
		}
		if !more {
			return end, nil // terminal or broken
		}
		advanced := cur.count != before // did this read deliver new records?

		if alive != nil {
			if finishing {
				return End{Reason: ReasonUnterminated}, nil
			}
		} else {
			if cur.off != lastOff {
				lastOff = cur.off
				idle = 0
			} else {
				idle += poll
				if idle >= maxIdle {
					return End{Reason: ReasonUnterminated}, nil
				}
			}
		}

		if onIdle != nil && !advanced {
			if err := onIdle(); err != nil {
				return End{}, err
			}
		}

		select {
		case <-ctx.Done():
			return End{Reason: ReasonAborted}, nil
		case <-time.After(poll):
		}
	}
}
