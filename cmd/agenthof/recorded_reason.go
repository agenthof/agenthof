package main

import (
	"path/filepath"

	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/origin"
)

// cmdRoots is the set of host directories one command works under: the
// control directory (as given and symlink-resolved), the installed store,
// and whichever of the config, log and artifact directories it was given.
// A command binds it once and renders every error it RECORDS through
// recordedReason (scrubbed, then capped) or scrub (scrubbed only, for a
// reason already bounded), so a ledger reason names files relative to those
// roots rather than the host layout. A command's own operator output keeps the
// full error, except where it would name a staging copy (the registry flip and
// the grant edit door), which strip it on purpose. The set is extendable with
// `with`, for a root only a later step learns (a key file's directory, a staging
// directory).
type cmdRoots struct {
	roots []string
}

// add appends root and, when it is a symlink or sits under one, its
// EvalSymlinks spelling: the ledger and the filesystem report the resolved
// form. Empty roots are omitted.
func (c *cmdRoots) add(root string) {
	if root == "" {
		return
	}
	c.roots = append(c.roots, root)
	if resolved, err := filepath.EvalSymlinks(root); err == nil && resolved != root {
		c.roots = append(c.roots, resolved)
	}
}

// rootsFor binds the roots for a command. The installed store is derived
// from controlLog; so are the directory and store of the RESOLVED control
// log file, because a control log that is a symlink into another directory
// is recorded and formatted in its resolved form. Empty arguments are
// omitted.
func rootsFor(controlLog, cfgDir, logDir, artifactDir string) cmdRoots {
	var c cmdRoots
	if controlLog != "" {
		c.add(filepath.Dir(controlLog))
		c.add(installedStore(controlLog))
		// The store may not exist yet, so EvalSymlinks on it fails; bind the
		// store beside the resolved control DIRECTORY explicitly.
		if rd, err := filepath.EvalSymlinks(filepath.Dir(controlLog)); err == nil {
			c.add(installedStore(filepath.Join(rd, filepath.Base(controlLog))))
		}
		if resolved := control.ResolvedPath(controlLog); resolved != controlLog {
			c.add(filepath.Dir(resolved))
			c.add(installedStore(resolved))
		}
	}
	for _, d := range []string{cfgDir, logDir, artifactDir} {
		c.add(d)
	}
	return c
}

// with returns a copy of c extended by extra roots (each with its resolved
// spelling); c is not modified.
func (c cmdRoots) with(extra ...string) cmdRoots {
	n := cmdRoots{roots: append([]string(nil), c.roots...)}
	for _, e := range extra {
		n.add(e)
	}
	return n
}

// scrub renders err with host-layout paths removed and no length bound. It
// is for a reason that is bounded at its source (a verify refusal) and a line
// that must not name a staging path. Only the known roots are stripped for an
// error without an Unwrap, so a directory no root covers (a --verify-key
// directly under "/", or a directory name under three bytes) is kept as is.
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

// configInvalidReason is the recorded reason for a damaged installed
// configuration. The cause is scrubbed and capped FIRST and the fixed prefix
// added after: the tamper verdict is exactly the cap long and must be kept
// whole, which capping the prefixed string would cut.
func (c cmdRoots) configInvalidReason(cause error) string {
	return "configuration invalid: " + c.recordedReason(cause)
}

// runRoots binds the roots for a command that reads the installed
// configuration: rootsFor, plus the directory of --verify-key when one is
// given (the pinned key may live outside the control root).
func runRoots(controlLog, cfgDir, logDir, artifactDir, verifyKey string) cmdRoots {
	c := rootsFor(controlLog, cfgDir, logDir, artifactDir)
	if verifyKey != "" {
		c = c.with(filepath.Dir(verifyKey))
	}
	return c
}
