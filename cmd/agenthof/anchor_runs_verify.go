package main

import (
	"crypto/ecdsa"
	"path/filepath"
	"time"

	"github.com/agenthof/agenthof/internal/points"
	"github.com/agenthof/agenthof/internal/sidecar"
)

// verifyRunAnchor decides one run's anchor: only when sidecar.Path(logDir,
// runID) exists does it read the run's records (once, hash-verified,
// unlocked) and resolve the pin through key; a run with no sidecar touches
// neither, so an unanchored run never reads anchor.pub. The backend is built
// from each record's own backend_kind and backend through verifyBackendFactory
// — never integrity.yaml. The bool is Pinned: the resolved key was non-nil.
// key should be a sync.OnceValues over pinnedLogKey, shared across a tree.
func verifyRunAnchor(logDir, runID string, key func() (*ecdsa.PublicKey, error), offline bool, timeout time.Duration) (sidecar.Verdict, bool) {
	return sidecar.VerifyRun(logDir, runID, key, verifyBackendFactory, offline, timeout)
}

// verifyPointAnchor is verifyRunAnchor for a point run: its reported ledger is
// the ledger and its proof sits one directory up, at points.AnchorPath. The pin
// is the one beside the control ledger, root/anchor.pub.
func verifyPointAnchor(root, point, runID string, offline bool, timeout time.Duration) (sidecar.Verdict, bool) {
	key := func() (*ecdsa.PublicKey, error) { return pinnedLogKey(filepath.Join(root, "control.jsonl"), "") }
	return sidecar.VerifyRunAt(points.ReportedPath(root, point, runID), points.AnchorPath(root, point, runID), runID, key, verifyBackendFactory, offline, timeout)
}

// runAnchorExit is the worst anchor verdict in a tree, ranked 6 > 7 > 0 by
// sidecar.TreeExit (one definition for the codes and the ranking): a mismatch
// anywhere is 6, else an unverifiable anywhere is 7, else 0 — verified and not
// anchored are 0.
func runAnchorExit(root sidecar.Verdict, children []sidecar.Verdict) int {
	return sidecar.TreeExit(root, children)
}

// runExitCode folds a run's verdicts into one exit by the audit commands'
// precedence 1 > 6 > 11 > 12 > 4 > 7 > 0: the run's own torn or broken chain
// (or a descendant's) outranks everything; a definitive anchor verdict
// outranks completeness (the anchor is a verdict on the whole chain, a gap one
// inside it); every definitive verdict outranks the one transient; 12 keeps
// its place before 4 (a live run's head legitimately differs from any recorded
// expectation) and 7 comes after 4. comp is completeness.ExitCode(tree);
// anchor is runAnchorExit.
func runExitCode(comp, anchor int, expectFailed bool) int {
	switch {
	case comp == 1:
		return 1
	case anchor == exitAnchorMismatch:
		return exitAnchorMismatch
	case comp != 0:
		return comp // 11, then 12
	case expectFailed:
		return 4
	case anchor == exitAnchorUnverifiable:
		return exitAnchorUnverifiable
	}
	return 0
}
