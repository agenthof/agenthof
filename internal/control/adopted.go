package control

import (
	"errors"
	"fmt"
	"time"

	"github.com/agenthof/agenthof/internal/ledger"
)

// CodeConfigAdopted is the reason a refused writer's record (a refused apply,
// grant, and the like) carries when the installed configuration is adopted
// from a control plane, so it is not authored locally.
const CodeConfigAdopted = "config_adopted"

// Adopted is the payload of a successful action "adopted" record: the facts
// the control plane's signature binds; never the local ledger's identity or
// position. ControlLogID is the control plane's ledger identity, Version its
// version for the adopted snapshot, and InstalledAt when it installed it, in
// canonical UTC form (see Time).
type Adopted struct {
	ControlLogID string `json:"control_log_id"`
	Version      int    `json:"version"`
	InstalledAt  string `json:"installed_at"`
}

// ValidateAdopted reports whether a is a well-formed adopted payload. A nil
// payload is an error.
func ValidateAdopted(a *Adopted) error {
	if a == nil {
		return errors.New("control: an adopted record must carry its adopted payload")
	}
	if !genesisLogIDRE.MatchString(a.ControlLogID) {
		return fmt.Errorf("control: adopted control_log_id %q is not 32 lowercase hex", a.ControlLogID)
	}
	if a.Version < 1 {
		return fmt.Errorf("control: adopted version %d must be at least 1", a.Version)
	}
	if _, err := a.Time(); err != nil {
		return err
	}
	return nil
}

// Time parses InstalledAt, requiring its canonical form: RFC 3339 in UTC
// with no trailing zero in the fraction, so one instant has one spelling.
func (a *Adopted) Time() (time.Time, error) {
	t, err := time.Parse(time.RFC3339Nano, a.InstalledAt)
	if err != nil {
		return time.Time{}, fmt.Errorf("control: adopted installed_at %q: %w", a.InstalledAt, err)
	}
	if t.UTC().Format(time.RFC3339Nano) != a.InstalledAt {
		return time.Time{}, fmt.Errorf("control: adopted installed_at %q is not canonical UTC", a.InstalledAt)
	}
	return t.UTC(), nil
}

// checkAdoptedShape is Append's permit for an adopted record: the payload is
// present exactly when the action is "adopted" and the outcome "success", and
// that success names the adopted snapshot in config_hash. A refusal or error
// adopted nothing, so it carries no payload; it may carry the hash that was
// verified before the refusal.
func checkAdoptedShape(e Event) error {
	if e.Adopted != nil && e.Action != "adopted" {
		return fmt.Errorf("control: adopted payload on a %q record", e.Action)
	}
	if e.Action != "adopted" {
		return nil
	}
	if e.Outcome != "success" {
		if e.Adopted != nil {
			return errors.New("control: a refused or failed adoption adopted nothing and carries no payload")
		}
		return nil
	}
	if e.ConfigHash == "" {
		return errors.New("control: a successful adoption must name the adopted config_hash")
	}
	return ValidateAdopted(e.Adopted)
}

// InAdoptedLineage reports whether the configuration now installed descends
// from an adoption: the last record Installing accepts is, or follows without
// a bootstrap-era reset, an adopted record. Walking the decodable records in
// order, an adopted install enters the lineage, a bootstrap install leaves
// it, and any other install (a writer that missed the refusal) leaves it as
// it was. Undecodable records are skipped, as LastInstalling skips them.
func InAdoptedLineage(records []ledger.Record) bool {
	in := false
	for _, r := range records {
		d, err := Decode(r.Raw)
		if err != nil || !Installing(d) {
			continue
		}
		switch {
		case d.Action == "adopted":
			in = true
		case d.Bootstrap:
			in = false
		}
	}
	return in
}

// LastAdopted returns the last successful adopted record naming hash. It does
// not validate the payload: the caller does, so a record with a missing
// payload is found and refused rather than skipped in favour of an older one.
func LastAdopted(records []ledger.Record, hash string) (last DecodedEvent, ok bool) {
	for _, r := range records {
		d, err := Decode(r.Raw)
		if err != nil {
			continue
		}
		if d.Action == "adopted" && d.Outcome == "success" && d.ConfigHash == hash {
			last, ok = d, true
		}
	}
	return last, ok
}
