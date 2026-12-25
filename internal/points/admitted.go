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

// ErrWitnessBusy is returned when the run's admission record cannot be read
// yet, typically because it is being written. The condition is transient; the
// caller may retry.
var ErrWitnessBusy = errors.New("points: witness ledger is being written; retry")

// AdmittedInvoker finds the witness ledger for runID under any enrolled point
// and returns the invoker its run_admitted record binds, with the point name.
// found is false (and err nil) when no point holds a witness for the run. A
// torn tail after an intact admission does not matter (the first record is
// immutable and chain-verified); a missing or torn first record returns
// ErrWitnessBusy; a chain whose first record no later record verifies is returned as the ledger
// error, while one broken after a verified first record still yields the
// invoker (the verify step reports the break). An invoker is
// never returned unless the first record is this run's admission and names a
// subject and issuer. Errors carry no host filesystem path. runID must be a safe name; it is only ever joined through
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
		return identity.Invoker{}, "", false, errors.New("points: cannot read the points namespace")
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
			return identity.Invoker{}, "", false, errors.New("points: cannot read the points namespace")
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
		switch {
		case errors.As(rerr, &te):
			// A torn tail leaves the verified prefix usable; only an
			// unreadable first record means the admission is mid-write.
			if len(wevs) == 0 {
				return identity.Invoker{}, "", false, ErrWitnessBusy
			}
		case errors.Is(rerr, fs.ErrNotExist):
			return identity.Invoker{}, "", false, nil
		default:
			var be *ledger.ChainBrokenError
			if errors.As(rerr, &be) {
				// A record is verified by the one after it, so the first is
				// verified only once a second links to it. Then the admission
				// is intact: the invoker is still known, and the caller's
				// verify step reports the break. Otherwise nothing is
				// trusted and the break is returned.
				if len(wevs) < 2 {
					return identity.Invoker{}, "", false, rerr
				}
				break
			}
			return identity.Invoker{}, "", false, errors.New("points: cannot read the witness ledger")
		}
	}
	if len(wevs) == 0 {
		// Created but not yet written: the admission is still to come.
		return identity.Invoker{}, "", false, ErrWitnessBusy
	}
	adm := wevs[0]
	if adm.Kind != KindRunAdmitted || adm.Binding.RunID != runID ||
		adm.Binding.Invoker.Subject == "" || adm.Binding.Invoker.Issuer == "" {
		return identity.Invoker{}, "", false, nil
	}
	return adm.Binding.Invoker, holder, true, nil
}
