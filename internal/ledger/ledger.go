//go:build unix

// Package ledger implements a shared, raw-byte-verified hash-chain for
// JSONL ledgers. Each line is a JSON object embedding "prev": the
// lowercase-hex SHA-256 of the exact on-disk bytes of the previous
// line, EXCLUDING its trailing '\n' (genesis "prev" is ""). Hashing is
// always over the literal on-disk bytes, never a re-marshaled form, so
// even a stray '\r' from CRLF endings changes the hash and is caught.
// Records may also embed "seq": if the first record has one, every
// record must, contiguous from Base+1 (Base is 0 for a chain from
// nothing); if not, none may.
//
// Open and ReadVerify classify any damage into exactly one bucket.
// Torn (*TornError) is only ever the FINAL record: a missing trailing
// newline, a NUL byte in it, or a JSON syntax or type error (including a
// missing "prev", unparseable for chain purposes) — the tail of an
// apparently interrupted write. Broken (*ChainBrokenError) is any
// record, final or not, whose JSON parses but disagrees with the
// chain: a wrong "prev", a "seq" breaking contiguity or the chain's
// seq/no-seq mode, a duplicate top-level key, or a
// top-level key outside lowercase [a-z0-9_] — such a record reads differently
// to a case-sensitive auditor and is never a torn write — or (non-final
// only) a JSON syntax or type error. Either way the valid prefix verified before the
// problem is returned with its Head, so a caller can decide how to proceed
// (e.g. truncate a torn tail).
//
// Honesty limit: only damage leaving a structural or cryptographic
// trace is detectable. Top-level keys are constrained to canonical
// lowercase [a-z0-9_] with no duplicates, so a case or Unicode variant of
// any top-level key is refused. Two limits remain: the scan reads DECODED
// keys, so an escaped spelling of a canonical key still reads as that key
// (a JSON reader agrees; only a raw-byte auditor would differ); and it is
// top-level only — a duplicate or variant key inside a nested object (an
// event body) is NOT rejected. Deleting whole records off the END of the file
// is INVISIBLE here — the truncated file is a valid, shorter chain.
// Catching that needs a caller-held expected Head; this package keeps
// none itself.
//
// LockMode lets callers request Locked coordination across processes.
// Locked uses flock(2) (via syscall.Flock) to coordinate real,
// independent OS processes sharing a ledger file: Open takes an
// exclusive lock (LOCK_EX) and ReadVerify takes a shared lock
// (LOCK_SH), both non-blocking with a bounded retry loop, and Close
// releases the lock before closing the file. Because it depends on
// syscall.Flock, Locked mode is unix-only by design: this package
// does not build a Windows-compatible locking path, and a Windows
// compile failure here is the intended, recorded outcome, not a bug.
// LockFile exposes the same flock on an arbitrary file for callers that
// need a cross-process critical section wider than one append.
package ledger

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// lockTimeout bounds how long Open(Locked) and ReadVerify(path, Locked)
// will retry a contended flock before giving up. Unexported so tests can
// override it to keep contention tests fast.
var lockTimeout = 5 * time.Second

// lockRetryInterval is the sleep between non-blocking flock attempts.
const lockRetryInterval = 50 * time.Millisecond

// ErrLockHeld is the pinned error returned (wrapped with the failed
// operation's context) when a Locked Open/Create/ReadVerify or LockFile
// cannot acquire the flock within lockTimeout. Exported so a caller can tell
// contention on a healthy file from damage with errors.Is.
var ErrLockHeld = errors.New("another agenthof process holds the ledger lock")

// flockRetry attempts a non-blocking flock(fd, how) in a loop, sleeping
// lockRetryInterval between attempts, retrying EINTR indefinitely (it
// never indicates real contention), and giving up once lockTimeout has
// elapsed since the first attempt. This mirrors the retry pattern used by
// Go's own cmd/go/internal/lockedfile for non-blocking flock attempts.
func flockRetry(fd int, how int) error {
	deadline := time.Now().Add(lockTimeout)
	for {
		err := syscall.Flock(fd, how)
		if err == nil {
			return nil
		}
		if err == syscall.EINTR {
			continue
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EAGAIN {
			return err
		}
		if time.Now().After(deadline) {
			return ErrLockHeld
		}
		time.Sleep(lockRetryInterval)
	}
}

// Start is where a chain begins: the prev its first record must carry and
// the number of records before it (Base). The zero Start — prev "", Base 0 —
// is a chain from nothing: today's genesis rule. A non-zero Start is a
// continuation of a chain whose earlier records live elsewhere; with Base > 0
// the chain is in seq mode by construction (its first record must carry
// seq == Base+1; one without seq is broken). Prev and Base are both set or
// both zero; anything else is a programming error that fails closed
// (ErrBadStart) and verifies nothing.
type Start struct {
	Prev string
	Base uint64
}

// ErrBadStart is the pinned error for a mixed Start.
var ErrBadStart = errors.New("ledger: invalid chain start: prev and base must both be set or both be zero")

func (s Start) validate() error {
	if (s.Prev == "") != (s.Base == 0) {
		return ErrBadStart
	}
	return nil
}

// LockMode selects how Open coordinates access to the ledger file.
type LockMode int

const (
	// Unlocked performs no cross-process coordination.
	Unlocked LockMode = iota
	// Locked takes a flock(2) on the ledger file to coordinate real,
	// independent OS processes: exclusive (LOCK_EX) for Open, shared
	// (LOCK_SH) for ReadVerify. See the package doc for details. Resume
	// reinterprets it: Locked there means the caller already holds the lock,
	// and Chain.Close releases it.
	Locked
)

// Head describes the tip of a verified chain. Hash is "" for an empty
// (zero-record) ledger.
type Head struct {
	Hash  string
	Count int
}

// TornError reports that the final record looks like the tail of an
// interrupted write. Offset is where the incomplete tail begins (the
// end of the last fully verified record).
type TornError struct{ Offset int64 }

func (e *TornError) Error() string {
	return fmt.Sprintf("ledger torn at byte %d: last record incomplete", e.Offset)
}

// ChainBrokenError reports that the record at the given 1-based line
// disagrees with the hash chain.
type ChainBrokenError struct{ Line int }

func (e *ChainBrokenError) Error() string {
	return fmt.Sprintf("ledger chain broken at line %d", e.Line)
}

// Record is one verified line, exactly as it appears on disk, without
// its trailing newline.
type Record struct{ Raw []byte }

// Chain is a writable handle on an open ledger file.
type Chain struct {
	f    *os.File
	mode LockMode
	link LinkVerifier
}

// lineFields is the minimal shape needed to verify the chain; every
// other field in a record is opaque to this package.
type lineFields struct {
	Prev *string `json:"prev"`
	Seq  *uint64 `json:"seq"`
}

// parseLineFields errors in three cases: a JSON syntax (or type) error; a
// syntactically valid object missing "prev" — both make the line unparseable
// for chain purposes (present-but-empty "prev" is fine; that is the genesis
// record); and a top-level key violation (errNonCanonicalKey), which takes
// precedence over a type error so a bad-key record is never mistaken for a
// torn write.
func parseLineFields(raw []byte) (lineFields, error) {
	var p lineFields
	if err := json.Unmarshal(raw, &p); err != nil {
		var syn *json.SyntaxError
		if !errors.As(err, &syn) && errors.Is(checkTopLevelKeys(raw), errNonCanonicalKey) {
			return p, errNonCanonicalKey
		}
		return p, err
	}
	if err := checkTopLevelKeys(raw); err != nil {
		// Unmarshal already validated the syntax, so a scan failure is not a
		// torn write; fail closed as a key violation.
		return p, errNonCanonicalKey
	}
	if p.Prev == nil {
		return p, fmt.Errorf(`missing "prev" field`)
	}
	return p, nil
}

// errNonCanonicalKey marks a complete record whose top-level keys read
// differently to this verifier than to a case-sensitive one: a duplicate key,
// or a key outside lowercase [a-z0-9_].
var errNonCanonicalKey = errors.New("ledger: non-canonical or duplicate top-level key")

// IsNonCanonicalKeyError reports whether err is (or wraps, via LinkError) the
// non-canonical-or-duplicate-key rejection. Such a record is a broken chain at
// any position — never a torn tail — so a reader that decides torn-vs-broken on
// the final line (loadChain, and the run-log follower) must keep treating it as
// broken even when it is last. The sentinel itself stays unexported; this
// predicate is the only supported way to ask.
func IsNonCanonicalKeyError(err error) bool { return errors.Is(err, errNonCanonicalKey) }

// canonicalKey reports whether k is non-empty and entirely [a-z0-9_].
func canonicalKey(k string) bool {
	if k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

// checkTopLevelKeys scans only the top-level keys of the JSON object raw (the
// caller has already syntax-checked it) and returns errNonCanonicalKey on a
// duplicate key, or on a key that is not lowercase
// [a-z0-9_]+ (every legitimate record's top-level tags are). Nested objects
// are skipped whole: only the top level carries chain fields.
func checkTopLevelKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil // not an object; Unmarshal into the struct already decided
	}
	seen := make(map[string]struct{})
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := tok.(string)
		if !ok {
			return errNonCanonicalKey // unreachable for an object; fail closed
		}
		if !canonicalKey(key) {
			return errNonCanonicalKey
		}
		if _, dup := seen[key]; dup {
			return errNonCanonicalKey
		}
		seen[key] = struct{}{}
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return err
		}
	}
	return nil
}

// Open opens (creating it if needed) the ledger at path and verifies
// it, resuming the chain from wherever it left off. If the file is
// torn or its chain is broken, Open returns the typed error and NO
// Chain. It is OpenFrom with the zero Start.
func Open(path string, mode LockMode) (*Chain, error) {
	return OpenFrom(path, mode, Start{})
}

// OpenFrom is Open for a chain that begins at s rather than from nothing: the
// file's first record must carry s.Prev (and seq s.Base+1 when s.Base > 0),
// and appends continue from there. A mixed Start is ErrBadStart and nothing
// is created.
func OpenFrom(path string, mode LockMode, s Start) (*Chain, error) {
	if err := s.validate(); err != nil {
		return nil, err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	_, statErr := os.Stat(path)
	existed := statErr == nil
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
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
	_, head, seqEstablished, seqMode, err := loadChain(f, s)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &Chain{
		f: f, mode: mode,
		link: resumeLink(s.Base, head, seqEstablished, seqMode),
	}, nil
}

// Create creates the ledger at path exclusively — the file must not exist
// — and returns an empty Chain on it. It is the fresh-ledger counterpart
// of Open, which is create-or-resume: a caller that owns a brand-new
// ledger (a run's log) uses Create so two writers given the same name can
// never both see an empty file and both write genesis. An existing file
// fails with an error satisfying errors.Is(err, fs.ErrExist). Open is
// untouched: the control ledger reopens its file on every write.
func Create(path string, mode LockMode) (*Chain, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	if d, derr := os.Open(dir); derr == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	if mode == Locked {
		if lerr := flockRetry(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); lerr != nil {
			_ = f.Close()
			return nil, fmt.Errorf("ledger: create %s: %w", path, lerr)
		}
	}
	return &Chain{f: f, mode: mode}, nil
}

// Prev returns the current chain head hash ("" for an empty chain).
func (c *Chain) Prev() string { return c.link.prevHash }

// Count returns the number of records verified/appended so far.
func (c *Chain) Count() int { return c.link.count }

// Base returns the number of records before the chain's Start (0 for a chain
// from nothing); the next seq-carrying record must be Base+Count+1.
func (c *Chain) Base() uint64 { return c.link.base }

// Append writes line (WITHOUT a trailing newline) to the ledger. It
// refuses (an anti-fork guard) if line's embedded "prev" does not
// match the current head, and, once the chain's seq mode is
// established, enforces contiguous "seq" values or their absence.
func (c *Chain) Append(line []byte) error {
	// Verify into a copy — a rejected call must never mutate chain state,
	// so the verifier state is only committed once the write has succeeded.
	next := c.link
	if _, err := next.Step(line); err != nil {
		// Step only ever returns a *LinkError.
		le, _ := err.(*LinkError) //nolint:errorlint // Step's concrete error type; never wrapped
		if le == nil {
			return fmt.Errorf("ledger: invalid record: %w", err)
		}
		// prev is checked first here: a forged/forked probe must never
		// reach the seq logic, and a call wrong on both counts is
		// reported as a fork.
		if le.Kind != LinkPrev && le.Kind != LinkParse && le.LinePrev != c.link.prevHash {
			le = &LinkError{Kind: LinkPrev, LinePrev: le.LinePrev, Head: c.link.prevHash}
		}
		switch le.Kind {
		case LinkParse:
			return fmt.Errorf("ledger: invalid record: %w", le.Err)
		case LinkPrev:
			return fmt.Errorf("ledger: refusing append: line prev %q != chain head %q", le.LinePrev, le.Head)
		case LinkSeqMode:
			if !le.ChainSeqMode {
				return fmt.Errorf("ledger: invalid record: chain is not in seq mode")
			}
			return fmt.Errorf("ledger: invalid record: seq must be %d", le.WantSeq)
		case LinkSeq:
			return fmt.Errorf("ledger: invalid record: seq must be %d", le.WantSeq)
		default:
			return fmt.Errorf("ledger: invalid record: %w", le)
		}
	}

	buf := make([]byte, len(line)+1)
	copy(buf, line)
	buf[len(line)] = '\n'
	if _, err := c.f.Write(buf); err != nil {
		return err
	}
	if err := c.f.Sync(); err != nil {
		return err
	}
	c.link = next
	return nil
}

// Close releases the flock (if this Chain was opened Locked) and closes
// the underlying file. The lock is released before the file is closed.
func (c *Chain) Close() error {
	if c.mode == Locked {
		_ = syscall.Flock(int(c.f.Fd()), syscall.LOCK_UN)
	}
	return c.f.Close()
}

// LockFile takes an exclusive flock(2) on the file at path, creating the
// file (0600) and its directory if needed, with the same bounded
// non-blocking retry Open uses; the returned unlock releases the lock and
// closes the file. It is this package's flock exported for its second
// caller — the installed-configuration writer lock beside a control ledger
// — and shares its honesty limits: flock is advisory, per open file
// description (two handles in one process contend like two processes),
// and only meaningful on a local filesystem. Contention past lockTimeout is
// an error satisfying errors.Is(err, ErrLockHeld); any other error is an
// I/O failure creating or opening the file.
func LockFile(path string) (unlock func(), err error) {
	return lockFile(path, syscall.LOCK_EX|syscall.LOCK_NB)
}

// LockFileShared is LockFile's shared twin: the same file, created the same
// way, the same bounded retry and the same ErrLockHeld on contention — but a
// LOCK_SH flock, so any number of shared holders coexist while an exclusive
// holder (LockFile) excludes them all and they exclude it. It exists for the
// readers that must observe the installed configuration — pointer, control
// ledger and signature — as the consistent set every writer publishes under
// LockFile (the execution read; the control commands that authorize without
// writing the pointer), and must wait (not fail) behind a writer in progress.
func LockFileShared(path string) (unlock func(), err error) {
	return lockFile(path, syscall.LOCK_SH|syscall.LOCK_NB)
}

// lockFile is the one body behind LockFile and LockFileShared; how is the
// flock(2) operation.
func lockFile(path string, how int) (unlock func(), err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if lerr := flockRetry(int(f.Fd()), how); lerr != nil {
		_ = f.Close()
		return nil, fmt.Errorf("ledger: lock %s: %w", path, lerr)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

// ReadVerify loads and verifies the ledger at path read-only. On
// failure it still returns the valid prefix and its Head alongside the
// typed error — never just the bare error. With mode Locked, it takes a
// shared flock (LOCK_SH) first, so it blocks (up to lockTimeout) while
// another process holds the exclusive lock via Open(path, Locked), and
// releases it before returning.
func ReadVerify(path string, mode LockMode) ([]Record, Head, error) {
	return ReadVerifyFrom(path, mode, Start{})
}

// ReadVerifyFrom is ReadVerify for a chain that begins at s. Head is per file:
// Count is the records in this file and Hash the head (s.Prev when the file
// is empty and s is non-zero). A mixed Start is ErrBadStart.
func ReadVerifyFrom(path string, mode LockMode, s Start) ([]Record, Head, error) {
	if err := s.validate(); err != nil {
		return nil, Head{}, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return nil, Head{}, err
	}
	defer func() { _ = f.Close() }()
	if mode == Locked {
		if lerr := flockRetry(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); lerr != nil {
			return nil, Head{}, fmt.Errorf("ledger: read %s: %w", path, lerr)
		}
		defer func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }()
	}
	records, head, _, _, err := loadChain(f, s)
	return records, head, err
}

// VerifyReader verifies r as a chain that begins at s and returns the valid
// prefix, its per-file Head and the typed error, exactly as ReadVerifyFrom
// does over a path. For a caller that already owns an open handle.
func VerifyReader(r io.Reader, s Start) ([]Record, Head, error) {
	if err := s.validate(); err != nil {
		return nil, Head{}, err
	}
	records, head, _, _, err := loadChain(r, s)
	return records, head, err
}

// Resume builds a writable Chain over a handle the CALLER already opened and
// locked: it never creates, never locks and reads the handle exactly once,
// returning the verified records beside the Chain. mode records what the
// caller took, so Close releases it. A torn or broken handle returns the
// valid prefix with the typed error and no Chain. It exists for a writer that
// must decide what a locked handle is before verifying it.
//
// Resume verifies from the handle's CURRENT offset (it does not Seek(0)), so
// the handle must not have been read from before it is passed in. On any error
// the caller still owns the handle and its lock: Resume never took them and,
// unlike OpenFrom, does not close the handle when verification fails.
func Resume(f *os.File, mode LockMode, s Start) (*Chain, []Record, error) {
	if err := s.validate(); err != nil {
		return nil, nil, err
	}
	records, head, seqEstablished, seqMode, err := loadChain(f, s)
	if err != nil {
		return nil, records, err
	}
	return &Chain{
		f: f, mode: mode,
		link: resumeLink(s.Base, head, seqEstablished, seqMode),
	}, records, nil
}

// LockExclusive and LockShared take the ledger's bounded, non-blocking flock
// on a handle the caller opened — LOCK_EX for a writer, LOCK_SH for a reader
// — with the same retry and the same ErrLockHeld as Open and ReadVerify, so
// a caller that opens by name (to inspect before it verifies) coordinates
// exactly as they do. Unlock releases either.
func LockExclusive(f *os.File) error { return flockRetry(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) }
func LockShared(f *os.File) error    { return flockRetry(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB) }
func Unlock(f *os.File)              { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }

// loadChain reads r as newline-delimited records and verifies the
// chain, beginning at s, per the torn/broken matrix documented above. It
// always returns the valid prefix found, that prefix's Head, and the
// resolved seq mode, even on error.
func loadChain(r io.Reader, s Start) (records []Record, head Head, seqEstablished, seqMode bool, err error) {
	type rawLine struct {
		raw        []byte
		terminated bool
	}
	var lines []rawLine
	br := bufio.NewReader(r)
	for {
		chunk, rerr := br.ReadBytes('\n')
		if len(chunk) == 0 && rerr != nil {
			// io.EOF is the clean end of the stream; any other read error
			// (the path is a directory, an I/O fault) is real and must not
			// be swallowed into an empty, apparently-clean chain — callers
			// decide who may act from this, so a read they could not make
			// is a fault to surface, never "nothing recorded".
			if !errors.Is(rerr, io.EOF) {
				return nil, Head{}, false, false, fmt.Errorf("read ledger: %w", rerr)
			}
			break
		}
		terminated := len(chunk) > 0 && chunk[len(chunk)-1] == '\n'
		raw := chunk
		if terminated {
			raw = chunk[:len(chunk)-1]
		}
		lines = append(lines, rawLine{raw: raw, terminated: terminated})
		if rerr != nil {
			break
		}
	}
	if len(lines) == 0 {
		return nil, Head{Hash: s.Prev}, s.Base > 0, s.Base > 0, nil
	}

	v, verr := NewLinkVerifierFrom(s)
	if verr != nil {
		return nil, Head{}, false, false, verr
	}
	var byteOffset int64
	fail := func(e error) ([]Record, Head, bool, bool, error) {
		return records, Head{Hash: v.prevHash, Count: v.count}, v.seqEstablished, v.seqMode, e
	}
	n := len(lines)
	for i, ln := range lines {
		isFinal := i == n-1
		// A torn write can only ever leave the tail short, so
		// structural damage is attributed only to the final record.
		if isFinal && (!ln.terminated || bytes.IndexByte(ln.raw, 0) >= 0) {
			return fail(&TornError{Offset: byteOffset})
		}
		if _, serr := v.Step(ln.raw); serr != nil {
			var le *LinkError
			if errors.As(serr, &le) && le.Kind == LinkParse {
				// A complete, newline-terminated record with bad keys is not a
				// truncated write, even as the final line.
				if errors.Is(le.Err, errNonCanonicalKey) {
					return fail(&ChainBrokenError{Line: i + 1})
				}
				if isFinal {
					return fail(&TornError{Offset: byteOffset})
				}
			}
			return fail(&ChainBrokenError{Line: i + 1})
		}
		byteOffset += int64(len(ln.raw)) + 1
		records = append(records, Record{Raw: ln.raw})
	}
	return records, Head{Hash: v.prevHash, Count: v.count}, v.seqEstablished, v.seqMode, nil
}

// TruncateTornTail cuts the file at path back to offset, removing the
// incomplete final fragment a *TornError reports (its Offset is the end of the
// last fully verified record), and syncs the file and its directory so the cut
// is durable. A negative offset, or one past the end of the file, is an error
// and the file is left unchanged. It takes no lock: the caller must already
// hold whatever excludes other writers of the file.
//
// The cut removes only bytes no complete record covers, so every record that
// verified before the cut verifies identically after it.
func TruncateTornTail(path string, offset int64) error {
	if offset < 0 {
		return fmt.Errorf("ledger: truncate %s: negative offset %d", path, offset)
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	if offset > st.Size() {
		_ = f.Close()
		return fmt.Errorf("ledger: truncate %s: offset %d is past the end (%d bytes)", path, offset, st.Size())
	}
	if err := f.Truncate(offset); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}
