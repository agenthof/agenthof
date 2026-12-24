// Package points holds the control-plane side of execution points: the checks
// applied to ledger lines an execution point reports.
package points

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

var (
	// ErrDuplicateKey: an object at some depth repeats a key.
	ErrDuplicateKey = errors.New("points: duplicate key in reported line")
	// ErrNonCanonicalKey: an identity-bearing object has a key outside [a-z0-9_]+.
	ErrNonCanonicalKey = errors.New("points: non-canonical key in identity object")
	// ErrMalformed: the line is not exactly one well-formed JSON object.
	ErrMalformed = errors.New("points: malformed reported line")
)

// objKind says which rules apply to an object's keys.
type objKind int

const (
	kindOther    objKind = iota // duplicate rule only
	kindTop                     // duplicate rule; picks out the identity children
	kindIdentity                // duplicate + canonical-form rules
	kindBinding                 // identity, and its "invoker" child is identity too
)

// canonicalKey mirrors the unexported ledger.canonicalKey: non-empty and
// entirely [a-z0-9_]. It is duplicated here (it is six lines) rather than
// exported from the ledger package, which keeps this package free of a
// dependency on the ledger and leaves the ledger's API unchanged.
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

// StrictParseReportedLine checks a reported ledger line (one JSON object) for
// the key-handling differentials the top-level ledger guard cannot see:
//
//   - no object at any depth may repeat a key (ErrDuplicateKey);
//   - inside the identity-bearing objects only — top-level "binding", its
//     nested "invoker", and top-level "approver" — every key must be
//     canonical [a-z0-9_]+ (ErrNonCanonicalKey). Canonical form is not
//     required elsewhere; in particular "child_artifact" is a free-form map
//     keyed by (hyphenated) agent name, so only the duplicate rule applies.
//
// A line that is not exactly one JSON object returns ErrMalformed.
//
// This enforces canonical form only inside the identity objects. A top-level
// key that differs only by case is caught by the ledger's own top-level
// canonical-key guard, which runs inside ledger.ReadVerify; any reuse of this
// function for ingest must run both.
func StrictParseReportedLine(line []byte) error {
	if !json.Valid(line) {
		return fmt.Errorf("%w: invalid JSON", ErrMalformed)
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return fmt.Errorf("%w: not an object", ErrMalformed)
	}
	if err := walkObject(dec, kindTop); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("%w: trailing data", ErrMalformed)
	}
	return nil
}

// walkObject consumes an object whose opening '{' is already read, through its
// closing '}'.
func walkObject(dec *json.Decoder, kind objKind) error {
	seen := make(map[string]struct{})
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrMalformed, err)
		}
		key, ok := tok.(string)
		if !ok {
			return fmt.Errorf("%w: non-string key", ErrMalformed)
		}
		if (kind == kindIdentity || kind == kindBinding) && !canonicalKey(key) {
			return fmt.Errorf("%w: %q", ErrNonCanonicalKey, key)
		}
		if _, dup := seen[key]; dup {
			return fmt.Errorf("%w: %q", ErrDuplicateKey, key)
		}
		seen[key] = struct{}{}
		if err := walkValue(dec, childKind(kind, key)); err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != nil { // closing '}'
		return fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	return nil
}

func childKind(parent objKind, key string) objKind {
	switch {
	case parent == kindTop && key == "binding":
		return kindBinding
	case parent == kindTop && key == "approver":
		return kindIdentity
	case parent == kindBinding && key == "invoker":
		return kindIdentity
	}
	return kindOther
}

func walkValue(dec *json.Decoder, kind objKind) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil // scalar
	}
	switch d {
	case '{':
		return walkObject(dec, kind)
	case '[':
		for dec.More() {
			if err := walkValue(dec, kindOther); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil { // closing ']'
			return fmt.Errorf("%w: %v", ErrMalformed, err)
		}
	}
	return nil
}
