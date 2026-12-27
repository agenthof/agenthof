package tui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
)

// plainMaxFollow bounds how long plain mode follows one run, reconnects
// included, so a server that dies mid-follow ends a script with a message and
// a non-zero exit instead of retrying forever. A variable so tests can shorten
// it.
var plainMaxFollow = 30 * time.Minute

// Exit codes of RunPlain.
const (
	// ExitVerified: the run's ledger read back verified and complete, with no
	// anchor problem.
	ExitVerified = 0
	// ExitNotVerified: the run was read but is not verified and complete
	// (torn, in flight, broken, unterminated, no verdict, a gap, or an anchor
	// that mismatches or could not be decided).
	ExitNotVerified = 1
	// ExitFailed: the run could not be read (unreachable, rejected, not found,
	// or an error while following).
	ExitFailed = 2
)

// RunPlain prints a run's events as plain lines, with no terminal control, and
// returns an exit code. It reads the run's status first; an active run is
// followed, anything else is read as a snapshot. The last line written to out
// is the closing line, built only from the server's verdict. Because out may
// be wrapped by whatever reads it, the verdict is also written to errw as one
// short line, "verdict: <integrity> <completeness>" or "verdict: unverified"
// (or "verdict: unverified anchor <state>" when the run's anchor did not
// check out). The exit code is ExitVerified only when the server reported
// integrity "verified" and completeness "complete" and, where the anchor was
// read, did not report it mismatching or undecidable; every other outcome is
// non-zero, and the verdict line always agrees with it.
func RunPlain(ctx context.Context, client *apiclient.Client, runID string, out, errw io.Writer) int {
	st, err := client.GetRun(ctx, runID)
	if err != nil {
		return plainFail(errw, runID, classifyClose(apiclient.FollowClose{}, err), err)
	}
	if !apiclient.Active(st.Status) {
		return plainSnapshot(ctx, client, runID, st.Status, out, errw)
	}

	reqCtx, cancel := context.WithTimeout(ctx, plainMaxFollow)
	defer cancel()
	o := follow(reqCtx, reqCtx, client, runID, 0, func(line string) {
		_, _ = fmt.Fprintln(out, line)
	})
	if o.Kind == KindCancelled && ctx.Err() == nil {
		o.Err = fmt.Errorf("gave up following after %s; the run may still be active, re-run --plain to resume", plainMaxFollow)
		o.Kind = KindError
	}
	_, _ = fmt.Fprintln(out, closingLine(o))
	return plainVerdict(errw, runID, o)
}

// plainSnapshot prints a run that is not in flight from the one-shot events
// read.
func plainSnapshot(ctx context.Context, client *apiclient.Client, runID, status string, out, errw io.Writer) int {
	re, err := client.Events(ctx, runID)
	if err != nil {
		return plainFail(errw, runID, classifyClose(apiclient.FollowClose{}, err), err)
	}
	for _, ev := range re.Events {
		raw, err := json.Marshal(ev)
		if err != nil {
			_, _ = fmt.Fprintln(out, eventGutter+"? (event could not be rendered)")
			continue
		}
		_, _ = fmt.Fprintln(out, renderEvent(raw))
	}
	if status == apiclient.StatusIncomplete {
		_, _ = fmt.Fprintln(out, "== unterminated: the run's ledger has no terminal event")
	}
	o := snapshotOutcome(re, status)
	_, _ = fmt.Fprintln(out, closingLine(o))
	return plainVerdict(errw, runID, o)
}

// plainVerdict writes the machine verdict line and maps the outcome to an exit
// code. Only a closed outcome with integrity "verified", completeness
// "complete" and no anchor problem is clean.
func plainVerdict(errw io.Writer, runID string, o CloseOutcome) int {
	if o.Kind == KindClosed || o.Kind == KindNoVerdict {
		if o.Kind == KindClosed && !isClean(o) && anchorProblem(o) {
			_, _ = fmt.Fprintf(errw, "verdict: unverified anchor %s\n", oneLine(o.Anchor))
		} else if o.Kind == KindClosed {
			_, _ = fmt.Fprintf(errw, "verdict: %s %s\n", oneLine(o.Integrity), oneLine(o.Completeness))
		} else {
			_, _ = fmt.Fprintln(errw, "verdict: unverified")
		}
		if isClean(o) {
			return ExitVerified
		}
		return ExitNotVerified
	}
	return plainFail(errw, runID, o, o.Err)
}

// plainFail reports a run that could not be read, as a message on errw.
func plainFail(errw io.Writer, runID string, o CloseOutcome, err error) int {
	var msg string
	switch o.Kind {
	case KindUnauthorized:
		msg = "the server rejected the token"
	case KindNotFound:
		msg = "run not found"
	case KindCancelled:
		msg = "stopped"
	default:
		msg = oneLine(fmt.Sprint(err))
		if err == nil || errors.Is(err, context.Canceled) {
			msg = "stopped"
		}
	}
	_, _ = fmt.Fprintf(errw, "agenthof: run %s: %s\n", oneLine(runID), msg)
	_, _ = fmt.Fprintln(errw, "verdict: unverified")
	return ExitFailed
}
