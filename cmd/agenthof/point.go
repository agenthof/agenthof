package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/agenthof/agenthof/internal/authz"
	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/ledger"
	"github.com/agenthof/agenthof/internal/origin"
)

// pointAppend records the success event; a variable so a test can fail it.
var pointAppend = control.Append

const pointUsage = "point: usage: agenthof point enroll --name <name> --issuer <iss> --subject <sub> --class org-operated|user-operated [--invoker-issuer <iss> --invoker-subject <sub>] | agenthof point revoke --name <name>  [--control-log <path>] [--as <user>] [--groups <a,b>] [--token <jwt>] | agenthof point report <run-id> [--control-plane <url>] [--log-dir <dir>]"

// cmdPoint is the `point` command family. `point enroll` and `point revoke`
// authorize the invoker against the installed roles and record the enrollment
// or revocation of one execution point in the control ledger; they install no
// configuration and write no file, and ask for no consent step because an
// enrollment grants no capability to disclose. `point report` is dispatched
// first to cmdPointReport: it carries a run's local ledger to the control
// plane and touches no control ledger of this host.
func cmdPoint(argv []string, stdout, stderr io.Writer) int {
	if len(argv) > 0 && argv[0] == "report" {
		return cmdPointReport(argv[1:], stdout, stderr)
	}
	if len(argv) < 1 || (argv[0] != "enroll" && argv[0] != "revoke") {
		_, _ = fmt.Fprintln(stderr, pointUsage)
		return 2
	}
	verb := argv[0]
	op := "point-" + verb
	fs := flag.NewFlagSet("point "+verb, flag.ContinueOnError)
	name := fs.String("name", "", "name of the execution point (required)")
	issuer := fs.String("issuer", "", "OIDC issuer of the point's client identity (enroll)")
	subject := fs.String("subject", "", "OIDC subject of the point's client identity (enroll)")
	class := fs.String("class", "", "org-operated or user-operated (enroll)")
	invIssuer := fs.String("invoker-issuer", "", "issuer of the single invoker of a user-operated point")
	invSubject := fs.String("invoker-subject", "", "subject of the single invoker of a user-operated point")
	controlLog := fs.String("control-log", ".agenthof/control.jsonl", "control-plane ledger path; the installed configuration is read from installed/ beside it")
	as := fs.String("as", "", "invoker identity (defaults to the OS user); ignored when --token is given")
	groups := fs.String("groups", "", "comma-separated groups asserted for the --as identity; DEV ONLY — self-asserted, not verified, ignored when --token is given")
	token := fs.String("token", "", "raw OIDC token to authenticate the invoker (env AGENTHOF_TOKEN fallback); when set, identity comes from the token, not --as/--groups; it must carry a verified email")
	fs.SetOutput(stderr)
	if err := fs.Parse(argv[1:]); err != nil {
		return 2
	}
	if fs.NArg() > 0 || *name == "" {
		_, _ = fmt.Fprintln(stderr, pointUsage)
		return 2
	}
	if verb == "enroll" && (*issuer == "" || *subject == "" || *class == "") {
		_, _ = fmt.Fprintln(stderr, pointUsage)
		return 2
	}
	if verb == "revoke" && (*issuer != "" || *subject != "" || *class != "" || *invIssuer != "" || *invSubject != "") {
		_, _ = fmt.Fprintln(stderr, "point revoke: names the point by --name only")
		return 2
	}
	inv, assertedAs, refused, usageErr, verifyErr := resolveInvoker(*as, *groups, *token)
	if usageErr {
		_, _ = fmt.Fprintf(stderr, "point %s: AGENTHOF_OIDC_ISSUER must be set in the environment to authenticate --token\n", verb)
		return 2
	}
	if !controlLedgerWritable("point "+verb, *controlLog, stderr) {
		return 1
	}

	// record appends one event and prints the head. The point payload is set
	// only on a success: a refusal carries a reason alone, so a malformed
	// payload can never make the refusal itself unrecordable.
	record := func(outcome string, reason *control.Reason, payload *control.EnrollPoint, code int) int {
		ev := control.Event{
			Action:     op,
			Outcome:    outcome,
			Reason:     reason,
			Invoker:    inv,
			AssertedAs: assertedAs,
			Witness:    control.CaptureWitness(),
			Point:      payload,
		}
		appendFn := control.Append
		if outcome == "success" {
			appendFn = pointAppend
		}
		head, err := appendFn(*controlLog, ev)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "control head: seq=%d sha256=%s\n", head.Count, head.Hash)
		return code
	}
	refuse := func(reason *control.Reason) int {
		_, _ = fmt.Fprintf(stderr, "point %s: %s\n", verb, reason.Message)
		return record("refused", reason, nil, 1)
	}

	if refused {
		// The recorded reason is fixed: the OIDC error can echo claim values.
		_, _ = fmt.Fprintf(stderr, "point %s: token authentication failed: %v\n", verb, verifyErr)
		return record("refused", &control.Reason{Code: control.CodeTokenVerificationFailed, Message: "token verification failed"}, nil, 1)
	}

	roots := rootsFor(*controlLog, "", "", "")
	store := installedStore(*controlLog)
	unlock, lockErr := ledger.LockFile(installedLock(*controlLog))
	if lockErr != nil {
		if errors.Is(lockErr, ledger.ErrLockHeld) {
			_, _ = fmt.Fprintf(stderr, "point %s: %s\n", verb, msgLockBusy)
			return 1
		}
		_, _ = fmt.Fprintln(stderr, lockErr)
		return record("error", &control.Reason{Code: control.CodeIOError, Message: roots.recordedReason(lockErr)}, nil, 1)
	}
	// The exclusive lock is held from the load through the append, so two
	// concurrent enrollments cannot both pass the duplicate checks.
	defer unlock()
	var (
		points  []control.EnrollPoint
		current func(string, string) (control.EnrollPoint, bool)
	)
	instCfg, installed, instErrs, vrefusal, adopted := func() (config.Config, bool, []error, *verifyRefusal, *control.Reason) {
		cfg, h, ok, errs := config.LoadInstalled(store)
		if len(errs) > 0 || !ok {
			return cfg, ok, errs, nil, nil
		}
		records, _, rf := vouchInstalled(*controlLog, h)
		if rf != nil {
			return cfg, ok, nil, rf, nil
		}
		points = control.EnrolledPoints(records)
		current = func(iss, sub string) (control.EnrollPoint, bool) {
			return control.LookupPointByClient(records, iss, sub)
		}
		return cfg, ok, nil, nil, refuseIfAdoptedLineage(records, ok)
	}()
	if len(instErrs) > 0 {
		for _, e := range instErrs {
			_, _ = fmt.Fprintln(stderr, e)
		}
		_, _ = fmt.Fprint(stderr, installedHatch("point "+verb, "point "+verb, store))
		return record("error", &control.Reason{Code: control.CodeIOError, Message: roots.recordedReason(instErrs[0])}, nil, 1)
	}
	if !installed {
		_, _ = fmt.Fprintf(stderr, "point %s: %s\n", verb, msgNothingInstalled)
		_, _ = fmt.Fprintf(stderr, "%s under %s; run: agenthof apply --config <dir> --control-log %s\n", msgNoConfigInstalled, store, *controlLog)
		return record("refused", &control.Reason{Code: control.CodeNotAuthorized, Message: msgNothingInstalled}, nil, 1)
	}
	if vrefusal != nil {
		switch {
		case vrefusal.Transient():
			_, _ = fmt.Fprintf(stderr, "point %s: %s\n", verb, msgLockBusy)
			return 1
		case vrefusal.Kind != verifyNotOnRecord:
			_, _ = fmt.Fprintf(stderr, "point %s: %s\n", verb, vrefusal.Error())
			return 1
		}
		_, _ = fmt.Fprintf(stderr, "point %s: %s\n", verb, vrefusal.Error())
		return record("refused", vouchRefused(vrefusal), nil, 1)
	}
	if adopted != nil {
		return refuse(adopted)
	}
	if !authz.ControlAllows(instCfg.Roles, inv, op) {
		return refuse(control.NotAuthorized(op))
	}

	// An identity field is recorded exactly as given or not at all: a value
	// that cleaning would alter (control characters, over-long) is refused,
	// never silently rewritten into a different identity. The recorded reason
	// is fixed so it cannot echo the value.
	for _, v := range []string{*name, *issuer, *subject, *invIssuer, *invSubject} {
		if origin.Clean(v) != v {
			return refuse(&control.Reason{Code: control.CodeValidationFailed, Message: "an identity field contains control characters or is too long"})
		}
	}

	var payload control.EnrollPoint
	switch verb {
	case "enroll":
		payload = control.EnrollPoint{
			Name:           *name,
			Issuer:         *issuer,
			Subject:        *subject,
			Class:          *class,
			InvokerIssuer:  *invIssuer,
			InvokerSubject: *invSubject,
		}
		if err := control.ValidateEnrollPoint(&payload, op); err != nil {
			return refuse(&control.Reason{Code: control.CodeValidationFailed, Message: roots.recordedReason(err)})
		}
		for _, p := range points {
			if p.Name == payload.Name {
				return refuse(&control.Reason{Code: control.CodeValidationFailed, Message: "an execution point of that name is already enrolled; revoke it first"})
			}
		}
		if _, dup := current(payload.Issuer, payload.Subject); dup {
			return refuse(&control.Reason{Code: control.CodeValidationFailed, Message: "that client identity is already enrolled as an execution point; revoke it first"})
		}
	case "revoke":
		found := false
		for _, p := range points {
			if p.Name == *name {
				// A revoke names the point and carries no invoker.
				payload = control.EnrollPoint{Name: p.Name, Issuer: p.Issuer, Subject: p.Subject, Class: p.Class}
				found = true
				break
			}
		}
		if !found {
			return refuse(&control.Reason{Code: control.CodePointNotFound, Message: "no execution point of that name is enrolled"})
		}
		if err := control.ValidateEnrollPoint(&payload, op); err != nil {
			return refuse(&control.Reason{Code: control.CodeValidationFailed, Message: roots.recordedReason(err)})
		}
	}

	if code := record("success", nil, &payload, 0); code != 0 {
		return code
	}
	if verb == "enroll" {
		_, _ = fmt.Fprintf(stdout, "enrolled execution point %q (declared %s)\n", payload.Name, payload.Class)
	} else {
		_, _ = fmt.Fprintf(stdout, "revoked execution point %q\n", payload.Name)
	}
	return 0
}
