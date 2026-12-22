package serve

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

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
	from, err := followCursor(r)
	if err != nil {
		http.Error(w, "invalid resume cursor", http.StatusBadRequest)
		return
	}
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	path := filepath.Join(s.cfg.LogDir, id+".jsonl")
	alive := func() bool {
		st, ok := s.runs.get(id)
		return ok && apiclient.Active(st.status)
	}
	if _, ok := s.runs.get(id); !ok {
		alive = nil // not hosted here: liveness is read off the file
	}
	// frame writes one SSE frame and flushes it.
	frame := func(format string, args ...any) error {
		if _, err := fmt.Fprintf(w, format, args...); err != nil {
			return err
		}
		fl.Flush()
		return nil
	}
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			http.Error(w, "run not found", http.StatusNotFound)
			return
		}
		s.logger.Error("run follow failed", "run", id, "err", err)
		http.Error(w, "run ledger unreadable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	fl.Flush()
	emit := func(ev runstream.Event) error {
		return frame("id: %d\ndata: %s\n\n", ev.ID, sseData(ev.Raw))
	}
	// Heartbeat cadence is not decided here: every idle poll lands in onIdle.
	onIdle := func() error { return nil }

	end, err := runstream.Follow(r.Context(), path, from, alive, s.cfg.FollowPoll, s.cfg.FollowMaxIdle, emit, onIdle)
	if err != nil {
		// Headers are out, so the status cannot change; a write error is a
		// gone client, anything else is logged.
		s.logger.Debug("run follow stopped", "run", id, "err", err)
		return
	}
	s.closeFollow(id, end, frame)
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
