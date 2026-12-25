package points

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/ledger"
)

// ErrWitnessBusy: the run's witness ledger could not be read whole right now,
// typically because an append is in flight. The condition is transient; the
// caller may retry.
var ErrWitnessBusy = errors.New("points: witness ledger is being written; retry")

// AdmittedInvoker finds the witness ledger for runID under any enrolled point
// and returns the invoker its run_admitted record binds, with the point name.
// found is false (and err nil) when no point holds a witness for the run. A
// torn tail returns ErrWitnessBusy; a broken chain is returned as the ledger
// error. An invoker is never returned unless the first record is the
// admission. runID must be a safe name; it is only ever joined through
// WitnessPath.
func AdmittedInvoker(root, runID string) (inv identity.Invoker, point string, found bool, err error) {
	if err := checkName(runID); err != nil {
		return identity.Invoker{}, "", false, err
	}
	entries, err := os.ReadDir(filepath.Join(root, "points"))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return identity.Invoker{}, "", false, nil
		}
		return identity.Invoker{}, "", false, fmt.Errorf("points: list enrolled points: %w", err)
	}
	holder := ""
	for _, e := range entries {
		if !e.IsDir() || checkName(e.Name()) != nil {
			continue
		}
		if _, serr := os.Stat(WitnessPath(root, e.Name(), runID)); serr != nil {
			if errors.Is(serr, fs.ErrNotExist) {
				continue
			}
			return identity.Invoker{}, "", false, fmt.Errorf("points: stat witness: %w", serr)
		}
		if holder != "" {
			return identity.Invoker{}, "", false, fmt.Errorf("points: run %s has a witness under more than one point", runID)
		}
		holder = e.Name()
	}
	if holder == "" {
		return identity.Invoker{}, "", false, nil
	}
	wevs, _, rerr := ReadWitness(root, holder, runID)
	if rerr != nil {
		var te *ledger.TornError
		if errors.As(rerr, &te) {
			return identity.Invoker{}, "", false, ErrWitnessBusy
		}
		if errors.Is(rerr, fs.ErrNotExist) {
			return identity.Invoker{}, "", false, nil
		}
		return identity.Invoker{}, "", false, rerr
	}
	if len(wevs) == 0 || wevs[0].Kind != KindRunAdmitted {
		return identity.Invoker{}, "", false, nil
	}
	return wevs[0].Binding.Invoker, holder, true, nil
}
