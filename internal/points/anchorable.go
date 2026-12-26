package points

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/ledger"
)

// RunRef names one run held under a point.
type RunRef struct {
	Point, RunID string
}

// AnchorCandidates lists every run whose reported ledger is held, has no
// anchor proof yet, and whose witness ledger records the control plane having
// closed it. The list is name-sorted (point, then run), child runs included.
// A run still open is not a candidate, and the witness ledger never is: it is
// not final. An absent points directory has no candidates.
func AnchorCandidates(root string) ([]RunRef, error) {
	pts, err := os.ReadDir(filepath.Join(root, "points"))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []RunRef
	for _, p := range pts {
		if !p.IsDir() || checkName(p.Name()) != nil {
			continue
		}
		ents, err := os.ReadDir(filepath.Join(PointDir(root, p.Name()), "reported"))
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return nil, err
		}
		for _, e := range ents {
			id, ok := strings.CutSuffix(e.Name(), ".jsonl")
			if !ok || e.IsDir() || checkName(id) != nil {
				continue
			}
			if _, err := os.Lstat(AnchorPath(root, p.Name(), id)); err == nil {
				continue
			} else if !errors.Is(err, fs.ErrNotExist) {
				return nil, err
			}
			closed, err := RunClosed(root, p.Name(), id)
			if err != nil || !closed {
				continue // no readable witness, or the run is still open
			}
			out = append(out, RunRef{Point: p.Name(), RunID: id})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Point != out[j].Point {
			return out[i].Point < out[j].Point
		}
		return out[i].RunID < out[j].RunID
	})
	return out, nil
}

// Anchorable says whether the run's reported ledger may be anchored, and
// returns the ledger and proof paths to anchor with. It may only when the
// reported ledger is a whole, intact chain ending at the run's final event AND
// the witness ledger's run_closed names exactly that head and line count: the
// control plane's own record of what it closed is what the anchor vouches for.
// When not, why says what is missing.
func Anchorable(root, point, runID string) (ledgerPath, proofPath string, ok bool, why string) {
	if checkName(point) != nil || checkName(runID) != nil {
		return "", "", false, "not a point run name"
	}
	wevs, _, werr := ReadWitness(root, point, runID)
	if werr != nil {
		return "", "", false, "the witness ledger cannot be read whole"
	}
	var closed *WitnessEvent
	for i := range wevs {
		if wevs[i].Kind == KindRunClosed {
			closed = &wevs[i]
		}
	}
	if closed == nil {
		return "", "", false, "the control plane has not closed the run"
	}
	ledgerPath = ReportedPath(root, point, runID)
	chain, head, err := ledger.ReadVerify(ledgerPath, ledger.Unlocked)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", "", false, "no reported ledger is held"
		}
		return "", "", false, "the reported ledger is torn or broken"
	}
	if !finalEvent(chain) {
		return "", "", false, "the reported ledger has no final event"
	}
	if closed.FinalIndex != head.Count || closed.FinalHead != head.Hash {
		return "", "", false, fmt.Sprintf("the reported ledger (%d lines) is not what the control plane closed (%d lines)", head.Count, closed.FinalIndex)
	}
	return ledgerPath, AnchorPath(root, point, runID), true, ""
}

// finalEvent reports whether chain ends at the run's final event: a
// workflow_finished, or a lone run_refused. It is the rule the run-ledger
// anchoring uses; points cannot import that package.
func finalEvent(chain []ledger.Record) bool {
	if len(chain) == 0 {
		return false
	}
	var e engine.Event
	if json.Unmarshal(chain[len(chain)-1].Raw, &e) != nil {
		return false
	}
	return e.Type == "workflow_finished" || (e.Type == "run_refused" && len(chain) == 1)
}
