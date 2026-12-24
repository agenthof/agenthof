package serve

import (
	"log/slog"
	"sync"

	"github.com/agenthof/agenthof/internal/points"
)

// maxAdmittedRuns caps the admitted runs the server holds a witness handle
// for. These runs execute off-process, so the table is the only backpressure
// on admission.
const maxAdmittedRuns = 1024

// admitRuns holds the open witness ledger of every admitted run until
// shutdown. A slot is reserved BEFORE admitting, so a witness is never opened
// when the table is full: pending reservations and stored handles together
// never exceed max.
type admitRuns struct {
	mu      sync.Mutex
	max     int
	pending int
	held    map[string]*points.WitnessLog
	logger  *slog.Logger
}

func newAdmitRuns(max int) *admitRuns {
	return &admitRuns{max: max, held: map[string]*points.WitnessLog{}, logger: slog.New(slog.DiscardHandler)}
}

// reserve takes one slot, or reports false at the cap.
func (a *admitRuns) reserve() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.held)+a.pending >= a.max {
		return false
	}
	a.pending++
	return true
}

// release gives back a reservation that produced no run.
func (a *admitRuns) release() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pending == 0 {
		a.logger.Error("admit table accounting breach: release without a reservation")
		return
	}
	a.pending--
}

// store converts one reservation into a held witness for runID.
func (a *admitRuns) store(runID string, w *points.WitnessLog) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pending == 0 {
		a.logger.Error("admit table accounting breach: store without a reservation", "run", runID)
	} else {
		a.pending--
	}
	if _, dup := a.held[runID]; dup {
		// Never orphan a live witness: keep the existing handle, close the new.
		a.logger.Error("admit table already holds a witness for this run", "run", runID)
		if w != nil {
			if err := w.Close(); err != nil {
				a.logger.Error("closing a duplicate witness failed", "run", runID, "err", err)
			}
		}
		return
	}
	a.held[runID] = w
}

func (a *admitRuns) size() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.held)
}

func (a *admitRuns) reserved() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.pending
}

// closeAll closes every held witness, best effort.
func (a *admitRuns) closeAll(logger *slog.Logger) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for id, w := range a.held {
		if w != nil {
			if err := w.Close(); err != nil {
				logger.Error("closing a witness ledger failed", "run", id, "err", err)
			}
		}
		delete(a.held, id)
	}
}
