package ledger

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// ErrResumeMismatch reports that the ledger's tail does not match the head a
// caller asked OpenResume to resume from. No Chain is returned; the caller can
// fall back to Open, which verifies from genesis.
var ErrResumeMismatch = errors.New("ledger: resume head does not match the ledger tail")

// OpenResume opens the ledger at path for append, positioned at head — a head
// the caller already trusts — for a chain whose records carry no seq. Unlike
// Open it does not re-verify the chain from genesis: it confirms only that the
// file ends in a complete record whose bytes hash to head.Hash and that the
// file holds head.Count records, so a resume costs one read of the file and no
// per-record verification of the prefix. Anything else is ErrResumeMismatch.
//
// The chain is locked out of seq mode when head is non-empty, so a later line
// carrying "seq" is rejected exactly as a from-genesis verifier rejects it.
// The zero head resumes an empty chain: the file is created if absent and must
// otherwise be empty. A non-empty head on a path that does not exist is
// fs.ErrNotExist, and nothing is created.
//
// OpenResume trusts head: it does not prove the records before the tail. A
// caller that cannot vouch for head must use Open.
func OpenResume(path string, mode LockMode, head Head) (*Chain, error) {
	empty := head == Head{}
	flags := os.O_RDWR | os.O_APPEND
	if empty {
		flags |= os.O_CREATE
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return nil, err
	}
	if mode == Locked {
		if lerr := flockRetry(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); lerr != nil {
			_ = f.Close()
			return nil, fmt.Errorf("ledger: open %s: %w", path, lerr)
		}
	}
	if err := confirmTail(f, head); err != nil {
		_ = f.Close()
		return nil, err
	}
	return &Chain{f: f, mode: mode, link: resumeLink(0, head, !empty, false)}, nil
}

// confirmTail checks that f ends in a complete record hashing to head.Hash and
// holds exactly head.Count records.
func confirmTail(f *os.File, head Head) error {
	data, err := io.ReadAll(io.NewSectionReader(f, 0, 1<<62))
	if err != nil {
		return fmt.Errorf("read ledger: %w", err)
	}
	if head == (Head{}) {
		if len(data) != 0 {
			return ErrResumeMismatch
		}
		return nil
	}
	if head.Count <= 0 || head.Hash == "" || len(data) == 0 || data[len(data)-1] != '\n' {
		return ErrResumeMismatch
	}
	body := data[:len(data)-1]
	if bytes.Count(data, []byte{'\n'}) != head.Count {
		return ErrResumeMismatch
	}
	last := body[bytes.LastIndexByte(body, '\n')+1:]
	sum := sha256.Sum256(last)
	if hex.EncodeToString(sum[:]) != head.Hash {
		return ErrResumeMismatch
	}
	return nil
}
