package serve

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/completeness"
	"github.com/agenthof/agenthof/internal/runstream"
)

// followCursor is the resume point of a followed stream: the Last-Event-ID
// header a reconnecting client sends, else ?from=. Absent means the start.
func followCursor(r *http.Request) (uint64, error) {
	v := r.Header.Get("Last-Event-ID")
	if v == "" {
		v = r.URL.Query().Get("from")
	}
	if v == "" {
		return 0, nil
	}
	return strconv.ParseUint(v, 10, 64)
}

// sseData makes a record safe as one SSE data line. A bare CR or LF would
// end the line (CR is also legal JSON whitespace), so a record that held one
// could split or inject a frame; both become spaces, which JSON ignores
// between tokens.
func sseData(raw []byte) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(string(raw))
}

// followEvents streams a run's ledger as text/event-stream: one `id:`/`data:`
// frame per verified record (id = the record's 1-based line), then a closing
// frame built from a single read of the ledger. A write failure means the
// client is gone and stops the stream.
func (s *Server) followEvents(w http.ResponseWriter, r *http.Request, id string) {
	// A bad cursor is a 400 regardless of load: validate it before the cap, so
	// a full pool does not turn a malformed request into a misleading 429.
	from, err := followCursor(r)
	if err != nil {
		http.Error(w, "invalid resume cursor", http.StatusBadRequest)
		return
	}
	// A follow is a read: cap it against its OWN pool, never a run slot, so a
	// flood of readers cannot exhaust fds and starve the governed write path.
	// Acquire before any header is written, so an over-cap follow is a clean
	// 429 with no stream.
	select {
	case s.followSlots <- struct{}{}:
	default:
		w.Header().Set("Retry-After", "1")
		http.Error(w, "too many follow connections", http.StatusTooManyRequests)
		return
	}
	defer func() { <-s.followSlots }()

	if _, ok := w.(http.Flusher); !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	// Flushing goes through rc.Flush below, which (unlike the bare Flusher)
	// surfaces the write error so a gone client stops the stream.
	rc := http.NewResponseController(w)
	// Probe write-deadline support like the Flusher check: a zero time sets no
	// deadline but errors if the real conn cannot carry one.
	if err := rc.SetWriteDeadline(time.Time{}); err != nil {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	// No deferred clear: net/http resets the write deadline after each request
	// (conn.serve, just after finishRequest), so a leftover deadline cannot
	// reach the next keep-alive request — and clearing it here, before the
	// handler's final chunk is flushed, would leave that flush unbounded.

	// merged is done when the request ends OR the server drains. It drives the
	// paths that have no run context of their own — the connect-race wait and a
	// file-only tail — so shutdown ends them promptly instead of pinning the
	// drain deadline. A HOSTED follow keeps the plain request context: its run
	// is cancelled first (srv.Shutdown before the listener), appends its
	// terminal, and the follower drains it normally — watching s.base here would
	// race that terminal and report an abort instead.
	merged, cancel := context.WithCancel(r.Context())
	defer cancel()
	defer context.AfterFunc(s.base, cancel)()

	path := filepath.Join(s.cfg.LogDir, id+".jsonl")
	var alive func() bool
	if _, hosted := s.runs.get(id); hosted {
		alive = func() bool {
			st, ok := s.runs.get(id)
			return ok && apiclient.Active(st.status)
		}
	}

	switch s.awaitLog(merged, path, alive) {
	case logReady:
		// stream it
	case logMissing:
		http.Error(w, "run not found", http.StatusNotFound)
		return
	case logBusy:
		// Hosted and Active, but its ledger has not appeared in time: a retry
		// is honest, not a 404 for a run that exists.
		w.Header().Set("Retry-After", "1")
		http.Error(w, "run is starting; retry", http.StatusServiceUnavailable)
		return
	case logAborted:
		// The wait ended before the stream began. If the client is gone there
		// is nothing to answer; if the server is draining, say so, rather than
		// let net/http write an empty 200.
		if r.Context().Err() == nil {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "server is shutting down", http.StatusServiceUnavailable)
		}
		return
	default: // logUnreadable
		http.Error(w, "run ledger unreadable", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	// Arm the deadline before the header flush too: a keep-alive conn whose send
	// buffer is already full would otherwise block this first flush unbounded
	// while holding a follow-slot token.
	if err := rc.SetWriteDeadline(time.Now().Add(s.cfg.FollowWriteTimeout)); err != nil {
		s.logger.Debug("run follow: set write deadline failed", "run", id, "err", err)
		return
	}
	w.WriteHeader(http.StatusOK)
	lastWrite := time.Now()
	if err := rc.Flush(); err != nil {
		s.logger.Debug("run follow: initial flush failed", "run", id, "err", err)
		return
	}
	// frame writes one SSE frame under a fresh write deadline and flushes it;
	// a stalled client errors here, which stops the stream. It records the
	// time of the last successful write for the heartbeat throttle. frame runs
	// only on this goroutine (emit, onIdle and closeFollow all do), so lastWrite
	// needs no synchronisation.
	frame := func(format string, args ...any) error {
		if err := rc.SetWriteDeadline(time.Now().Add(s.cfg.FollowWriteTimeout)); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, format, args...); err != nil {
			return err
		}
		if err := rc.Flush(); err != nil {
			return err
		}
		lastWrite = time.Now()
		return nil
	}
	emit := func(ev runstream.Event) error {
		return frame("id: %d\ndata: %s\n\n", ev.ID, sseData(ev.Raw))
	}
	// onIdle fires on every idle poll; throttle it to the heartbeat cadence, so
	// a silent run (a paused ask, silent up to the approval timeout) keeps the
	// connection and its proxies alive with an SSE comment.
	onIdle := func() error {
		if time.Since(lastWrite) < s.cfg.FollowHeartbeat {
			return nil
		}
		return frame(":\n\n")
	}

	// A hosted run drains through its own cancelled terminal (see merged above);
	// a file-only tail has no run context, so it rides merged to end on shutdown.
	// If merged is ALREADY cancelled when shutdown catches a file-only follow of
	// an already-terminal ledger, Follow checks ctx first and returns aborted
	// with zero records emitted — honest (the client got no stale snapshot), and
	// closeFollow still writes the whole-ledger verdict from its own read.
	followCtx := r.Context()
	if alive == nil {
		followCtx = merged
	}
	end, err := runstream.Follow(followCtx, path, from, alive, s.cfg.FollowPoll, s.cfg.FollowMaxIdle, emit, onIdle)
	if err != nil {
		// Headers are out, so the status cannot change; a write error is a
		// gone client, anything else is logged.
		s.logger.Debug("run follow stopped", "run", id, "err", err)
		return
	}
	s.closeFollow(id, end, frame)
}

// logState is how awaitLog says a follow may proceed.
type logState int

const (
	logReady      logState = iota // the ledger exists; stream it
	logMissing                    // not found: 404
	logBusy                       // hosted and Active but not yet written: 503
	logAborted                    // the follow context ended before the stream began
	logUnreadable                 // the ledger could not be stat'd: 500
)

// awaitLog resolves a run's ledger before the stream begins. A run is
// registered in the table before its log is created, so a just-started hosted
// run must wait (bounded by FollowFileWait) rather than 404. alive is nil for a
// run this process does not host. Liveness is sampled BEFORE the stat, the same
// discipline runstream.Follow uses: a run that created its file and finished
// between the two checks is caught by the stat (the file is there), never
// mis-reported missing.
func (s *Server) awaitLog(ctx context.Context, path string, alive func() bool) logState {
	deadline := time.Now().Add(s.cfg.FollowFileWait)
	for {
		active := alive != nil && alive()
		_, err := os.Stat(path)
		switch {
		case err == nil:
			return logReady
		case !errors.Is(err, fs.ErrNotExist):
			s.logger.Error("run follow failed", "path", path, "err", err)
			return logUnreadable
		}
		if !active {
			// Not hosted, or the run went inactive without ever writing a file.
			return logMissing
		}
		if !time.Now().Before(deadline) {
			return logBusy
		}
		select {
		case <-ctx.Done():
			return logAborted
		case <-time.After(s.cfg.FollowPoll):
		}
	}
}

// closeFollow writes the closing frame from one read of the whole ledger, so
// the verdict agrees with the snapshot even where the follower stopped early
// (it stops at the first terminal record): a broken chain closes as an
// integrity frame naming the bad line and then an end frame with reason
// broken, whatever stopped the follower; otherwise done for a finished run and
// end for one that stopped or was abandoned.
func (s *Server) closeFollow(id string, end runstream.End, frame func(string, ...any) error) {
	events, head, verr, found, err := readLedger(s.cfg.LogDir, id)
	if err != nil || !found {
		if err != nil {
			s.logger.Error("run ledger read failed at stream close", "run", id, "err", err)
		} else {
			s.logger.Warn("run ledger vanished before stream close", "run", id)
		}
		// No verdict can be given; say the stream ended without claiming one.
		if data, merr := json.Marshal(apiclient.FollowClose{Reason: end.Reason}); merr == nil {
			_ = frame("event: end\ndata: %s\n\n", data)
		}
		return
	}
	integrity, line := s.integrityOf(id, verr)
	var comp completeness.Report
	if verr == nil {
		comp = completeness.Check(events)
	}
	reason, name := end.Reason, "end"
	if integrity == apiclient.IntegrityBroken {
		reason = runstream.ReasonBroken
		if line == 0 {
			line = end.BrokenLine
		}
	} else {
		line = 0
		if reason == runstream.ReasonTerminal {
			name = "done"
		}
	}
	data, err := json.Marshal(apiclient.FollowClose{
		Reason:       reason,
		Head:         apiclient.Head{Hash: head.Hash, Count: head.Count},
		Integrity:    integrity,
		Completeness: s.completenessOf(id, comp),
		BrokenLine:   line,
	})
	if err != nil {
		return
	}
	if integrity == apiclient.IntegrityBroken {
		if frame("event: integrity\ndata: {\"broken_line\":%d}\n\n", line) != nil {
			return
		}
	}
	_ = frame("event: %s\ndata: %s\n\n", name, data)
}
