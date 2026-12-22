package ledger

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// LinkVerifier applies the chain's per-record link rule to raw record lines
// fed one at a time: the line must parse (canonical keys), agree with the
// chain's seq mode and, in seq mode, carry exactly the next seq, and name the
// current head as its prev. A line that passes advances the head to the
// sha256 of its bytes. It carries the state a caller needs to resume
// verification across calls, and it knows nothing of files, torn writes or
// "final line" semantics — those belong to the caller.
//
// A LinkVerifier is not safe for concurrent use. Copying the value snapshots
// its state.
//
// A REJECTED line can still change state: the first line a fresh verifier
// sees fixes the chain's seq mode before the later checks run, even if one of
// them then rejects it. A caller must therefore either treat the first
// rejection as terminal, or Step a COPY and keep it only on success (as
// Chain.Append does). The head and count are never moved by a rejected line.
type LinkVerifier struct {
	base           uint64
	prevHash       string
	count          int
	seqEstablished bool
	seqMode        bool
}

// NewLinkVerifier returns a verifier for a chain from nothing: empty head, and
// seq mode decided by its first line.
func NewLinkVerifier() *LinkVerifier { return &LinkVerifier{} }

// NewLinkVerifierFrom returns a verifier beginning at s: head s.Prev, first
// seq s.Base+1 (a non-zero Base fixes seq mode). It returns ErrBadStart for a
// mixed Start, exactly as Open does.
func NewLinkVerifierFrom(s Start) (*LinkVerifier, error) {
	if err := s.validate(); err != nil {
		return nil, err
	}
	return &LinkVerifier{
		base:           s.Base,
		prevHash:       s.Prev,
		seqEstablished: s.Base > 0,
		seqMode:        s.Base > 0,
	}, nil
}

// resumeLink rebuilds a verifier from a verified head and its resolved seq mode.
func resumeLink(base uint64, head Head, seqEstablished, seqMode bool) LinkVerifier {
	return LinkVerifier{
		base: base, prevHash: head.Hash, count: head.Count,
		seqEstablished: seqEstablished, seqMode: seqMode,
	}
}

// Prev returns the current head hash ("" before the first record).
func (v *LinkVerifier) Prev() string { return v.prevHash }

// Count returns the number of lines verified so far.
func (v *LinkVerifier) Count() int { return v.count }

// LinkErrorKind says which link rule a rejected line broke.
type LinkErrorKind int

// The kinds, in the order Step checks them.
const (
	LinkParse   LinkErrorKind = iota // not a valid record, or non-canonical keys
	LinkSeqMode                      // seq presence disagrees with the chain's mode
	LinkSeq                          // seq is not the next value
	LinkPrev                         // prev is not the current head
)

// LinkError is the error Step returns for a rejected line.
type LinkError struct {
	Kind         LinkErrorKind
	Err          error  // LinkParse: the underlying parse error
	WantSeq      uint64 // the seq the line needed (seq-mode kinds)
	ChainSeqMode bool   // whether the chain is in seq mode (LinkSeqMode)
	LinePrev     string // the line's own prev, once it parsed
	Head         string // the head the line was checked against
}

func (e *LinkError) Error() string {
	switch e.Kind {
	case LinkParse:
		if e.Err == nil {
			return "invalid record"
		}
		return e.Err.Error()
	case LinkSeqMode:
		if !e.ChainSeqMode {
			return "chain is not in seq mode"
		}
		return fmt.Sprintf("seq must be %d", e.WantSeq)
	case LinkSeq:
		return fmt.Sprintf("seq must be %d", e.WantSeq)
	default:
		return fmt.Sprintf("line prev %q != chain head %q", e.LinePrev, e.Head)
	}
}

// Unwrap returns the underlying parse error, if any.
func (e *LinkError) Unwrap() error { return e.Err }

// Step verifies one raw record line (no trailing newline) against the chain
// so far. On success it advances and returns the new head hash. On failure it
// returns a *LinkError and leaves the head and count unchanged; the seq mode
// may already have been established by the line (see LinkVerifier), so step a
// copy if the verifier must survive a rejection.
func (v *LinkVerifier) Step(raw []byte) (string, error) {
	fields, perr := parseLineFields(raw)
	if perr != nil {
		return v.prevHash, &LinkError{Kind: LinkParse, Err: perr, Head: v.prevHash}
	}
	le := LinkError{
		WantSeq:  v.base + uint64(v.count+1),
		LinePrev: *fields.Prev,
		Head:     v.prevHash,
	}
	if !v.seqEstablished {
		v.seqMode = fields.Seq != nil
		v.seqEstablished = true
	} else if v.seqMode != (fields.Seq != nil) {
		le.Kind, le.ChainSeqMode = LinkSeqMode, v.seqMode
		return v.prevHash, &le
	}
	if v.seqMode && *fields.Seq != le.WantSeq {
		le.Kind = LinkSeq
		return v.prevHash, &le
	}
	if *fields.Prev != v.prevHash {
		le.Kind = LinkPrev
		return v.prevHash, &le
	}
	sum := sha256.Sum256(raw)
	v.prevHash = hex.EncodeToString(sum[:])
	v.count++
	return v.prevHash, nil
}
