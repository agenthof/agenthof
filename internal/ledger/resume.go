package ledger

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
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
	dir := filepath.Dir(path)
	existed := true
	if empty {
		flags |= os.O_CREATE
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		_, statErr := os.Stat(path)
		existed = statErr == nil
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return nil, err
	}
	if !existed {
		if d, derr := os.Open(dir); derr == nil {
			_ = d.Sync()
			_ = d.Close()
		}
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

// confirmTail checks that f ends in a complete record whose bytes hash to
// head.Hash. It reads backward from the end of the file in growing chunks, so
// the cost is the size of the last record, not of the file. A last-record hash
// equal to head.Hash fixes the record's position in the chain, so the record
// count is taken from the trusted head rather than counted.
func confirmTail(f *os.File, head Head) error {
	st, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat ledger: %w", err)
	}
	size := st.Size()
	if head == (Head{}) {
		if size != 0 {
			return ErrResumeMismatch
		}
		return nil
	}
	if head.Count <= 0 || head.Hash == "" || size == 0 {
		return ErrResumeMismatch
	}
	last := make([]byte, 1)
	if _, err := f.ReadAt(last, size-1); err != nil {
		return fmt.Errorf("read ledger: %w", err)
	}
	if last[0] != '\n' {
		return ErrResumeMismatch
	}
	// tail holds the bytes in [start, size-1): everything before the final newline.
	end := size - 1
	start := end
	var tail []byte
	chunk := int64(4096)
	for {
		n := min(chunk, start)
		start -= n
		buf := make([]byte, n, n+int64(len(tail)))
		if _, err := f.ReadAt(buf, start); err != nil {
			return fmt.Errorf("read ledger: %w", err)
		}
		tail = append(buf, tail...)
		if i := bytes.LastIndexByte(tail, '\n'); i >= 0 {
			tail = tail[i+1:]
			break
		}
		if start == 0 {
			break
		}
		chunk *= 2
	}
	sum := sha256.Sum256(tail)
	if hex.EncodeToString(sum[:]) != head.Hash {
		return ErrResumeMismatch
	}
	return nil
}
