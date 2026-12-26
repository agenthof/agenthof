package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/agenthof/agenthof/internal/ledger"
	"github.com/agenthof/agenthof/internal/points"
	"github.com/agenthof/agenthof/internal/sidecar"
)

// prunePointRuns removes the per-run sets of finished point runs from the
// control plane's points namespace, which sits beside the control ledger. A
// run's set is its witness ledger, its reported ledger and its anchor proof;
// they are removed as one unit, the witness last. It returns the number of runs removed.
//
// The key is the witnessed admission time, not file modification time: the
// control plane wrote the witness, so its recorded time says when the run was
// admitted however recently the files were touched (an ingest, a copy, an
// anchor). A tree (a root and the children admitted under it) is removed only
// when its root was admitted before the cutoff AND the root's child deadline
// has passed. The spawn cap counts a parent's children from their witness
// files and never gives a slot back, so a run that can still admit a child
// keeps every witness it has.
//
// A witness whose first record cannot be verified as an admission (torn,
// broken, or zero-length) has no admission time and is keyed on its
// modification time, in that case only; it is removed on its own, never with
// a tree. A non-empty one counts against its parent's spawn cap, so it is
// also kept while any run in the point can still admit a child.
//
// Per point the admission lock is held, as child admission holds it, and per
// run the witness lock, as ingest holds it; a point or run whose lock is busy
// is left for a later pass. Within a run the reported ledger and the proof go
// first and the witness last, because the witness carries the run's identity:
// a crash part-way leaves a witness that the next pass retries. A root whose
// descendant could not be removed survives (other descendants may be gone). A reported ledger or proof
// whose witness is already gone is cleaned in a final pass per point; those
// stragglers are not runs and are not counted.
//
// Per-point failures do not stop the sweep: the other points are still
// pruned, and the errors are joined and returned with the count.
func prunePointRuns(controlLog string, dur time.Duration) (int, error) {
	now := time.Now()
	return prunePointRunsAt(filepath.Dir(controlLog), now.Add(-dur), now)
}

// readWitness is the witness read the prune takes each admission from.
var readWitness = points.ReadWitness

func prunePointRunsAt(root string, cutoff, now time.Time) (int, error) {
	ents, err := os.ReadDir(filepath.Join(root, "points"))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	total := 0
	var errs []error
	for _, ent := range ents {
		if !ent.IsDir() {
			continue
		}
		n, err := prunePoint(root, ent.Name(), cutoff, now)
		total += n
		if err != nil {
			errs = append(errs, fmt.Errorf("point %s: %w", ent.Name(), err))
		}
	}
	return total, errors.Join(errs...)
}

func prunePoint(root, point string, cutoff, now time.Time) (int, error) {
	if _, err := points.AdmissionLinks(root, point); err != nil && errors.Is(err, points.ErrBadName) {
		return 0, nil // not a point directory
	}
	unlock, err := ledger.LockFile(filepath.Join(points.PointDir(root, point), "admission.lock"))
	if err != nil {
		if errors.Is(err, ledger.ErrLockHeld) {
			return 0, nil // an admission is in progress; try again next pass
		}
		return 0, err
	}
	defer unlock()
	// Listed under the lock, so the set cannot change between the read and
	// the removals.
	links, err := points.AdmissionLinks(root, point)
	if err != nil {
		return 0, err
	}

	// Read each witness's admission once. A witness whose first record cannot
	// be verified as an admission (torn, broken, not run_admitted) has no
	// usable admission time and is handled by modification time below.
	adm := map[string]points.WitnessEvent{}
	known := map[string]bool{}
	var timeless []string
	var errs []error
	openDeadline := false
	for _, l := range links {
		var evs []points.WitnessEvent
		if l.Known {
			var rerr error
			evs, _, rerr = readWitness(root, point, l.RunID)
			var torn *ledger.TornError
			var broken *ledger.ChainBrokenError
			if rerr != nil && !errors.As(rerr, &torn) && !errors.As(rerr, &broken) {
				// Not a verdict on the file: the read itself failed. Keep the
				// witness, say so, and let it hold the spawn cap as an admission
				// that may still be open.
				errs = append(errs, fmt.Errorf("run %s: %w", l.RunID, rerr))
				openDeadline = true
				continue
			}
		}
		if len(evs) == 0 || evs[0].Kind != points.KindRunAdmitted || evs[0].Binding.RunID != l.RunID {
			timeless = append(timeless, l.RunID)
			continue
		}
		adm[l.RunID] = evs[0]
		known[l.RunID] = true
		if !evs[0].ChildDeadline.Before(now) {
			openDeadline = true
		}
	}
	children := map[string][]string{}
	for id, e := range adm {
		if p := e.Binding.ParentRunID; p != "" && known[p] {
			children[p] = append(children[p], id)
		}
	}

	pruned := 0
	// removeRun removes one run's set under its witness lock and reports
	// whether the run is gone.
	removeRun := func(id string) bool {
		gone, counted, err := removePointRun(root, point, id)
		if err != nil {
			errs = append(errs, fmt.Errorf("run %s: %w", id, err))
		}
		if counted {
			pruned++
		}
		return gone
	}
	// removeTree removes the descendants first and the root last. A root whose
	// descendant remains (busy, or failed to go) is kept, so it survives to be
	// retried; siblings and other descendants may already be gone.
	var removeTree func(id string) bool
	removeTree = func(id string) bool {
		all := true
		for _, c := range children[id] {
			if !removeTree(c) {
				all = false
			}
		}
		return all && removeRun(id)
	}
	for id, e := range adm {
		if p := e.Binding.ParentRunID; p != "" && known[p] {
			continue // reached through its parent
		}
		if e.Time.Before(cutoff) && e.ChildDeadline.Before(now) {
			removeTree(id)
		}
	}

	// Witnesses with no admission time, keyed on modification time. The
	// zero-length files AdmissionLinks leaves out join them. A zero-length
	// file is never counted against a parent's spawn cap; a non-empty one is,
	// so while any run in the point can still admit a child it is kept.
	linked := map[string]bool{}
	for _, l := range links {
		linked[l.RunID] = true
	}
	wents, werr := os.ReadDir(filepath.Dir(points.WitnessPath(root, point, "x")))
	if werr != nil && !errors.Is(werr, fs.ErrNotExist) {
		errs = append(errs, werr)
	}
	for _, e := range wents {
		if id, ok := strings.CutSuffix(e.Name(), ".jsonl"); ok && !e.IsDir() && !linked[id] {
			timeless = append(timeless, id)
		}
	}
	for _, id := range timeless {
		if !sidecar.RunIDRE.MatchString(id) {
			continue
		}
		info, serr := os.Lstat(points.WitnessPath(root, point, id))
		if serr != nil || !info.Mode().IsRegular() || !info.ModTime().Before(cutoff) {
			continue
		}
		if info.Size() > 0 && openDeadline {
			continue
		}
		removeRun(id)
	}

	if err := pruneOrphans(root, point); err != nil {
		errs = append(errs, err)
	}
	return pruned, errors.Join(errs...)
}

// removePointRun removes one run's set while holding its witness lock. gone
// is whether the witness no longer exists afterwards; counted is whether this
// call removed it.
func removePointRun(root, point, id string) (gone, counted bool, err error) {
	wpath := points.WitnessPath(root, point, id)
	if _, serr := os.Lstat(wpath); serr != nil {
		return errors.Is(serr, fs.ErrNotExist), false, nil
	}
	unlock, lerr := ledger.LockFile(wpath)
	if lerr != nil {
		if errors.Is(lerr, ledger.ErrLockHeld) {
			return false, false, nil // in use; leave the whole run
		}
		return false, false, lerr
	}
	defer unlock()
	if err := removeIfPresent(points.ReportedPath(root, point, id)); err != nil {
		return false, false, err
	}
	if err := removeIfPresent(points.AnchorPath(root, point, id)); err != nil {
		return false, false, err
	}
	if err := removeAnchorTemps(root, point, id); err != nil {
		return false, false, err
	}
	// The witness is removed last: it holds the run's identity, so a failure
	// above leaves a witness a later pass retries.
	if err := os.Remove(wpath); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return true, false, nil
		}
		return false, false, err
	}
	return true, true, nil
}

func removeIfPresent(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// removeAnchorTemps removes a run's transient <run>.anchor.tmp-* files.
func removeAnchorTemps(root, point, id string) error {
	ents, err := os.ReadDir(points.PointDir(root, point))
	if err != nil {
		return err
	}
	prefix := id + ".anchor.tmp-"
	for _, e := range ents {
		if !e.IsDir() && strings.HasPrefix(e.Name(), prefix) {
			if err := removeIfPresent(filepath.Join(points.PointDir(root, point), e.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

// pruneOrphans removes reported ledgers, proofs and proof temps whose witness
// is gone. Only the exact shapes <run>.jsonl (reported/), <run>.anchor and
// <run>.anchor.tmp-* match; the point's own ledger and locks never do.
func pruneOrphans(root, point string) error {
	witnessGone := func(id string) bool {
		_, err := os.Lstat(points.WitnessPath(root, point, id))
		return errors.Is(err, fs.ErrNotExist)
	}
	var errs []error
	rdir := filepath.Dir(points.ReportedPath(root, point, "x"))
	if ents, err := os.ReadDir(rdir); err == nil {
		for _, e := range ents {
			id, ok := strings.CutSuffix(e.Name(), ".jsonl")
			if ok && !e.IsDir() && sidecar.RunIDRE.MatchString(id) && witnessGone(id) {
				if err := removeIfPresent(filepath.Join(rdir, e.Name())); err != nil {
					errs = append(errs, err)
				}
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		errs = append(errs, err)
	}
	pdir := points.PointDir(root, point)
	ents, err := os.ReadDir(pdir)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		id, _, isTemp := strings.Cut(name, ".anchor.tmp-")
		if !isTemp {
			var ok bool
			if id, ok = strings.CutSuffix(name, ".anchor"); !ok {
				continue
			}
		}
		if !sidecar.RunIDRE.MatchString(id) || !witnessGone(id) {
			continue
		}
		if err := removeIfPresent(filepath.Join(pdir, name)); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
