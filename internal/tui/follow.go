// Package tui is the read-only run viewer: a follow/render core that works
// without a terminal, and the interactive front end built on it.
package tui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/clientenv"
)

// Kind says what a follow attempt ended in.
type Kind int

const (
	// KindClosed: the server sent a closing frame carrying an integrity verdict.
	KindClosed Kind = iota + 1
	// KindNoVerdict: a closing frame arrived with no integrity verdict. It is
	// never shown as clean.
	KindNoVerdict
	// KindReconnect: the stream dropped without a closing frame; resume from
	// the last seen id.
	KindReconnect
	// KindDrainReconnect: the server is draining ("aborted"); reconnect, not a
	// verdict.
	KindDrainReconnect
	// KindRetryAfter: the server asked to retry later (429/503).
	KindRetryAfter
	// KindUnauthorized: the token was rejected; stop.
	KindUnauthorized
	// KindNotFound: the run does not exist; stop.
	KindNotFound
	// KindCancelled: the caller's context ended.
	KindCancelled
	// KindError: any other failure; stop.
	KindError
)

// CloseOutcome is how a follow attempt ended. Integrity, Completeness, Reason
// and Head come from the server's closing frame only, never from event content.
type CloseOutcome struct {
	Kind         Kind
	Reason       string
	Integrity    string
	Completeness string
	Head         apiclient.Head
	BrokenLine   int
	// Anchor is the run's anchor state when the outcome came from a snapshot
	// read; a live closing frame carries none, so it is "" there.
	Anchor     string
	RetryAfter time.Duration
	Err        error
}

// Terminal reports whether following should stop for this outcome.
func (o CloseOutcome) Terminal() bool {
	switch o.Kind {
	case KindReconnect, KindDrainReconnect, KindRetryAfter:
		return false
	}
	return true
}

// classifyClose maps the result of one FollowEvents call to an outcome.
func classifyClose(fc apiclient.FollowClose, err error) CloseOutcome {
	if err == nil {
		if fc.Reason == "aborted" {
			return CloseOutcome{Kind: KindDrainReconnect, Reason: fc.Reason}
		}
		o := CloseOutcome{
			Kind: KindClosed, Reason: fc.Reason, Integrity: fc.Integrity,
			Completeness: fc.Completeness, Head: fc.Head, BrokenLine: fc.BrokenLine,
		}
		if fc.Integrity == "" {
			o.Kind = KindNoVerdict
		}
		return o
	}
	var re *apiclient.RetryableError
	var se *apiclient.StatusError
	switch {
	case errors.Is(err, context.Canceled):
		return CloseOutcome{Kind: KindCancelled, Err: err}
	case errors.Is(err, apiclient.ErrStreamClosedWithoutClose):
		return CloseOutcome{Kind: KindReconnect, Err: err}
	case errors.Is(err, apiclient.ErrUnauthorized):
		return CloseOutcome{Kind: KindUnauthorized, Err: err}
	case errors.As(err, &re):
		return CloseOutcome{Kind: KindRetryAfter, RetryAfter: re.RetryAfter, Err: err}
	case errors.As(err, &se) && se.Code == 404:
		return CloseOutcome{Kind: KindNotFound, Err: err}
	case errors.As(err, &se):
		return CloseOutcome{Kind: KindError, Err: err}
	case isTransport(err):
		// A dial failure, reset or timeout: the server may be restarting, so
		// the live view reconnects. A user quit is told apart by the caller,
		// which checks its own context first.
		return CloseOutcome{Kind: KindReconnect, Err: err}
	}
	return CloseOutcome{Kind: KindError, Err: err}
}

// isTransport reports a network-level failure: the connection could not be
// made, broke, or timed out, as opposed to a definite answer from the server.
func isTransport(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF)
}

// oneLine sanitizes s for a terminal and folds it onto a single line.
func oneLine(s string) string {
	s = clientenv.SanitizeForTerminal(s)
	return strings.Join(strings.Fields(s), " ")
}

// eventGutter leads every event line. It is a constant added by the viewer,
// never taken from the event, so an event line cannot begin with the "== "
// that marks the closing frame, whatever the event says.
const eventGutter = "| "

// closingLine is the closing frame the viewer shows. It is built only from
// the outcome, so nothing an event says can stand in for it; every event line
// is single-line and starts with eventGutter, never "== ".
func closingLine(o CloseOutcome) string {
	switch o.Kind {
	case KindClosed:
		s := fmt.Sprintf("== closed: integrity %s", oneLine(o.Integrity))
		if o.Completeness != "" {
			s += ", completeness " + oneLine(o.Completeness)
		}
		if o.Reason != "" {
			s += " (" + oneLine(o.Reason) + ")"
		}
		if o.BrokenLine > 0 {
			s += fmt.Sprintf(", broken at line %d", o.BrokenLine)
		}
		if o.Anchor == apiclient.AnchorMismatch || o.Anchor == apiclient.AnchorUnverifiable {
			s += ", anchor " + oneLine(o.Anchor)
		}
		return s + " [" + verdictScope + "]"
	case KindNoVerdict:
		return "== closed: no integrity verdict was given; this run is not verified"
	case KindUnauthorized:
		return "== stopped: the server rejected the token - restart with a current token"
	case KindNotFound:
		return "== stopped: run not found"
	case KindCancelled:
		return "== stopped"
	case KindError:
		return "== stopped: " + oneLine(fmt.Sprint(o.Err))
	}
	return "== disconnected"
}

// eventView is the part of a run event a viewer shows. Decoding is lenient:
// unknown fields are ignored and every field is optional.
type eventView struct {
	Type   string `json:"type"`
	Time   string `json:"time"`
	Step   string `json:"step"`
	Agent  string `json:"agent"`
	Status string `json:"status"`
	Reason string `json:"reason"`
}

// renderEvent formats one event as a single display line. Every string that
// came from the event is sanitized first.
func renderEvent(raw []byte) string {
	var ev eventView
	if err := json.Unmarshal(raw, &ev); err != nil {
		return eventGutter + "? " + oneLine(string(raw))
	}
	parts := make([]string, 0, 6)
	if ev.Time != "" {
		parts = append(parts, oneLine(ev.Time))
	}
	typ := oneLine(ev.Type)
	if typ == "" {
		typ = "(untyped)"
	}
	parts = append(parts, typ)
	for _, kv := range [][2]string{{"step", ev.Step}, {"agent", ev.Agent}, {"status", ev.Status}, {"reason", ev.Reason}} {
		if v := oneLine(kv[1]); v != "" {
			parts = append(parts, kv[0]+"="+v)
		}
	}
	return eventGutter + strings.Join(parts, " ")
}

const (
	followBackoff    = 500 * time.Millisecond
	followBackoffMax = 15 * time.Second
)

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// follow streams a run's events, emitting one rendered line per event, and
// reconnects from the last seen id until the stream ends in a terminal
// outcome. reqCtx bounds requests; waitCtx bounds the waits between them, so
// cancelling it stops following at the next wait without abandoning a
// request in flight. The returned outcome is never a reconnect kind.
func follow(reqCtx, waitCtx context.Context, client *apiclient.Client, runID string, fromID uint64, emit func(line string)) CloseOutcome {
	return followRaw(reqCtx, waitCtx, client, runID, fromID, func(raw []byte) { emit(renderEvent(raw)) }, nil, nil)
}

// followRaw is follow with the event delivered as received, and an optional
// onRetry called with the reason each time it is about to wait and reconnect,
// so a front end can show that it is not hung, and an optional onOpen called
// each time the server accepts the stream.
func followRaw(reqCtx, waitCtx context.Context, client *apiclient.Client, runID string, fromID uint64, emit func(raw []byte), onRetry func(error), onOpen func()) CloseOutcome {
	last := fromID
	backoff := followBackoff
	for {
		progressed := false
		fc, err := client.FollowEventsOpen(reqCtx, runID, last, onOpen, func(id uint64, raw []byte) error {
			if id <= last {
				return nil // a server that ignored the cursor must not duplicate lines
			}
			emit(raw)
			last = id
			progressed = true
			return nil
		})
		if err != nil && reqCtx.Err() != nil {
			return CloseOutcome{Kind: KindCancelled, Err: reqCtx.Err()}
		}
		out := classifyClose(fc, err)
		if out.Terminal() {
			return out
		}
		if progressed {
			backoff = followBackoff
		}
		wait := backoff
		if out.Kind == KindRetryAfter && out.RetryAfter > wait {
			wait = out.RetryAfter
		}
		// Deliberate: a long Retry-After is clipped so a live view keeps probing.
		wait = min(wait, followBackoffMax)
		if onRetry != nil {
			onRetry(out.Err)
		}
		if err := sleepCtx(waitCtx, wait); err != nil {
			return CloseOutcome{Kind: KindCancelled, Err: err}
		}
		backoff = min(backoff*2, followBackoffMax)
	}
}

// snapshotOutcome is the verdict of a read-back run, built from the server's
// answer only. An unterminated run is never clean whatever completeness the
// server reported.
func snapshotOutcome(re apiclient.RunEvents, status string) CloseOutcome {
	o := CloseOutcome{
		Kind: KindClosed, Integrity: re.Integrity, Completeness: re.Completeness,
		Head: re.Head, BrokenLine: re.BrokenLine, Anchor: re.Anchor,
	}
	if re.Integrity == "" {
		o.Kind = KindNoVerdict
	}
	if status == apiclient.StatusIncomplete {
		o.Completeness = apiclient.CompletenessUnterminated
	}
	return o
}

// anchorProblem reports an anchor that mismatches or that the server could not
// decide.
func anchorProblem(o CloseOutcome) bool {
	return o.Anchor == apiclient.AnchorMismatch || o.Anchor == apiclient.AnchorUnverifiable
}

// isClean reports whether an outcome is the one clean verdict: a closing
// frame saying integrity verified and completeness complete, with no anchor
// problem where the anchor was read. A run that is not anchored, or whose
// anchor state was not sent, is not penalised; a mismatch or an anchor the
// server could not decide is not clean.
func isClean(o CloseOutcome) bool {
	if anchorProblem(o) {
		return false
	}
	return o.Kind == KindClosed && o.Integrity == apiclient.IntegrityVerified && o.Completeness == apiclient.CompletenessComplete
}

// verdictScope says what a verdict covers: this run's own ledger, not its
// delegation tree. The anchor is read only on a snapshot.
const verdictScope = "this run's ledger only - run audit for descendants and anchor"
