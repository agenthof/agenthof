package main

import (
	"path/filepath"

	"github.com/agenthof/agenthof/internal/origin"
)

// cmdRoots is the set of host directories one command works under: the
// control directory (as given and symlink-resolved), the installed store,
// and whichever of the config, log and artifact directories it was given.
// A command binds it once and renders every error it records through
// recordedReason, so a ledger reason names files relative to those roots
// rather than the host layout. The operator's own output keeps the full
// error. The set is extendable with with, for a root only a later step
// learns (a key file's directory, a staging directory).
type cmdRoots struct {
	roots []string
}

// rootsFor binds the roots for a command. The installed store is derived
// from controlLog; the control directory's EvalSymlinks spelling is added
// when it differs, because a symlinked control log is recorded in its
// resolved form. Empty arguments are omitted.
func rootsFor(controlLog, cfgDir, logDir, artifactDir string) cmdRoots {
	var c cmdRoots
	if controlLog != "" {
		dir := filepath.Dir(controlLog)
		c.roots = append(c.roots, dir, installedStore(controlLog))
		if resolved, err := filepath.EvalSymlinks(dir); err == nil && resolved != dir {
			c.roots = append(c.roots, resolved, installedStore(filepath.Join(resolved, "control.jsonl")))
		}
	}
	for _, d := range []string{cfgDir, logDir, artifactDir} {
		if d == "" {
			continue
		}
		c.roots = append(c.roots, d)
		if resolved, err := filepath.EvalSymlinks(d); err == nil && resolved != d {
			c.roots = append(c.roots, resolved)
		}
	}
	return c
}

// with returns a copy of c extended by extra roots; c is not modified.
func (c cmdRoots) with(extra ...string) cmdRoots {
	roots := make([]string, 0, len(c.roots)+len(extra))
	roots = append(roots, c.roots...)
	for _, e := range extra {
		if e != "" {
			roots = append(roots, e)
		}
	}
	return cmdRoots{roots: roots}
}

// scrub renders err with host-layout paths removed and no length bound; it
// is for an operator-facing line that must not name a staging path.
func (c cmdRoots) scrub(err error) string {
	return origin.ScrubError(err, c.roots...)
}

// recordedReason renders err for a ledger reason: path-free, then capped at
// maxRecordedErrLen bytes. It scrubs BEFORE it caps: a cut through a root
// would leave a partial no later strip could match.
func (c cmdRoots) recordedReason(err error) string {
	s := c.scrub(err)
	if len(s) > maxRecordedErrLen {
		s = s[:maxRecordedErrLen]
	}
	return s
}
