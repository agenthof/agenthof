// Package tui is the read-only run viewer: a follow/render core that works
// without a terminal, and the interactive front end built on it.
package tui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	RetryAfter   time.Duration
	Err          error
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
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return CloseOutcome{Kind: KindCancelled, Err: err}
	case errors.Is(err, apiclient.ErrStreamClosedWithoutClose):
		return CloseOutcome{Kind: KindReconnect, Err: err}
	case errors.Is(err, apiclient.ErrUnauthorized):
		return CloseOutcome{Kind: KindUnauthorized, Err: err}
	case errors.As(err, &re):
		return CloseOutcome{Kind: KindRetryAfter, RetryAfter: re.RetryAfter, Err: err}
	case errors.As(err, &se) && se.Code == 404:
		return CloseOutcome{Kind: KindNotFound, Err: err}
	}
	return CloseOutcome{Kind: KindError, Err: err}
}

// oneLine sanitizes s for a terminal and folds it onto a single line.
func oneLine(s string) string {
	s = clientenv.SanitizeForTerminal(s)
	return strings.Join(strings.Fields(s), " ")
}

// closingLine is the closing frame the viewer shows. It is built only from
// the outcome, so nothing an event says can stand in for it; every event line
// is single-line and never starts with the "== " that marks this one.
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
		return s
	case KindNoVerdict:
		return "== closed: no integrity verdict was given; this run is not verified"
	case KindUnauthorized:
		return "== stopped: the server rejected the token"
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
		return "? " + oneLine(string(raw))
	}
	parts := make([]string, 0, 6)
	if ev.Time != "" {
		parts = append(parts, oneLine(ev.Time))
	}
	parts = append(parts, oneLine(ev.Type))
	for _, kv := range [][2]string{{"step", ev.Step}, {"agent", ev.Agent}, {"status", ev.Status}, {"reason", ev.Reason}} {
		if v := oneLine(kv[1]); v != "" {
			parts = append(parts, kv[0]+"="+v)
		}
	}
	return strings.Join(parts, " ")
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
	last := fromID
	backoff := followBackoff
	for {
		progressed := false
		fc, err := client.FollowEvents(reqCtx, runID, last, func(id uint64, raw []byte) error {
			emit(renderEvent(raw))
			if id > last {
				last = id
			}
			progressed = true
			return nil
		})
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
		wait = min(wait, followBackoffMax)
		if err := sleepCtx(waitCtx, wait); err != nil {
			return CloseOutcome{Kind: KindCancelled, Err: err}
		}
		backoff = min(backoff*2, followBackoffMax)
	}
}
