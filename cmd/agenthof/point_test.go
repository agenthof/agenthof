package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/ledger"
)

const pointInvoker = "dana@example.com"

// pointEnv installs a configuration whose "ops" role may enroll and revoke
// execution points and whose "viewer" role may not, and returns the control log.
func pointEnv(t *testing.T) string {
	t.Helper()
	t.Setenv("AGENTHOF_TOKEN", "")
	cfgDir := t.TempDir()
	writeTree(t, cfgDir, map[string]string{
		"agents/orch.yaml":    "name: orch\nendpoint: http://localhost:9\n",
		"workflows/main.yaml": "name: main\nsteps:\n  - {name: s, agent: orch}\n",
		"roles/admin.yaml":    "name: admin\nworkflows: [main]\nallowed_groups: [ops]\ncontrol: [apply, point-enroll, point-revoke, seal]\n",
		"roles/viewer.yaml":   "name: viewer\nworkflows: [main]\nallowed_groups: [viewers]\ncontrol: [apply]\n",
		"roles/enroller.yaml": "name: enroller\nworkflows: [main]\nallowed_groups: [enrollers]\ncontrol: [apply, point-enroll]\n",
		"roles/revoker.yaml":  "name: revoker\nworkflows: [main]\nallowed_groups: [revokers]\ncontrol: [apply, point-revoke]\n",
		"gateway.yaml":        mcpGateway,
	})
	ctl := filepath.Join(t.TempDir(), "control.jsonl")
	var out bytes.Buffer
	if code := cmdApply([]string{"--config", cfgDir, "--control-log", ctl, "--as", pointInvoker, "--groups", "ops"}, &out); code != 0 {
		t.Fatalf("apply: %d\n%s", code, out.String())
	}
	return ctl
}

func runPoint(ctl, groups string, args ...string) (int, string, string) {
	full := append(append([]string{}, args...), "--control-log", ctl, "--as", pointInvoker, "--groups", groups)
	var out, errb bytes.Buffer
	code := cmdPoint(full, &out, &errb)
	return code, out.String(), errb.String()
}

func enrolledNow(t *testing.T, ctl string) []control.EnrollPoint {
	t.Helper()
	recs, _, err := ledger.ReadVerify(ctl, ledger.Locked)
	if err != nil {
		t.Fatal(err)
	}
	return control.EnrolledPoints(recs)
}

func ledgerLen(t *testing.T, ctl string) int {
	t.Helper()
	recs, _, err := ledger.ReadVerify(ctl, ledger.Locked)
	if err != nil {
		t.Fatal(err)
	}
	return len(recs)
}

func enrollArgs(name, sub string, extra ...string) []string {
	return append([]string{"enroll", "--name", name, "--issuer", "https://idp.example.test", "--subject", sub, "--class", "org-operated"}, extra...)
}

func TestPointEnrollOrgOperatedRecordsSuccess(t *testing.T) {
	ctl := pointEnv(t)
	code, stdout, stderr := runPoint(ctl, "ops", enrollArgs("p1", "s1")...)
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, `enrolled execution point "p1" (declared org-operated)`) {
		t.Fatalf("stdout = %q", stdout)
	}
	e := lastControlEvent(t, ctl)
	if e.Action != "point-enroll" || e.Outcome != "success" || e.Point == nil || e.Point.Name != "p1" || e.Point.Class != "org-operated" || e.Point.Subject != "s1" {
		t.Fatalf("recorded %+v / %+v", e, e.Point)
	}
	if got := enrolledNow(t, ctl); len(got) != 1 || got[0].Name != "p1" {
		t.Fatalf("enrolled = %+v", got)
	}
}

func TestPointEnrollUserOperatedNeedsInvoker(t *testing.T) {
	ctl := pointEnv(t)
	user := []string{"enroll", "--name", "u1", "--issuer", "https://idp.example.test", "--subject", "s1", "--class", "user-operated"}
	code, _, _ := runPoint(ctl, "ops", user...)
	if code != 1 {
		t.Fatalf("missing invoker: code=%d", code)
	}
	e := lastControlEvent(t, ctl)
	if e.Outcome != "refused" || e.Point != nil || e.Reason == nil || e.Reason.Code != control.CodeValidationFailed {
		t.Fatalf("recorded %+v", e)
	}
	if len(enrolledNow(t, ctl)) != 0 {
		t.Fatal("a refused enroll enrolled a point")
	}
	code, _, stderr := runPoint(ctl, "ops", append(user, "--invoker-issuer", "https://idp.example.test", "--invoker-subject", "dana")...)
	if code != 0 {
		t.Fatalf("with invoker: code=%d stderr=%s", code, stderr)
	}
	got := enrolledNow(t, ctl)
	if len(got) != 1 || got[0].InvokerSubject != "dana" {
		t.Fatalf("enrolled = %+v", got)
	}
}

func TestPointEnrollNotAuthorized(t *testing.T) {
	ctl := pointEnv(t)
	code, _, _ := runPoint(ctl, "viewers", enrollArgs("p1", "s1")...)
	if code != 1 {
		t.Fatalf("code=%d", code)
	}
	e := lastControlEvent(t, ctl)
	if e.Action != "point-enroll" || e.Outcome != "refused" || e.Point != nil || e.Reason == nil || e.Reason.Code != control.CodeNotAuthorized {
		t.Fatalf("recorded %+v", e)
	}
	if len(enrolledNow(t, ctl)) != 0 {
		t.Fatal("an unauthorized enroll enrolled a point")
	}
}

func TestPointRevoke(t *testing.T) {
	ctl := pointEnv(t)
	if code, _, e := runPoint(ctl, "ops", enrollArgs("p1", "s1")...); code != 0 {
		t.Fatalf("enroll: %s", e)
	}
	// Unauthorized revoke changes nothing.
	if code, _, _ := runPoint(ctl, "viewers", "revoke", "--name", "p1"); code != 1 {
		t.Fatalf("unauthorized revoke: code=%d", code)
	}
	if e := lastControlEvent(t, ctl); e.Action != "point-revoke" || e.Outcome != "refused" || e.Reason.Code != control.CodeNotAuthorized {
		t.Fatalf("recorded %+v", e)
	}
	if len(enrolledNow(t, ctl)) != 1 {
		t.Fatal("an unauthorized revoke removed the point")
	}
	if code, _, e := runPoint(ctl, "ops", "revoke", "--name", "p1"); code != 0 {
		t.Fatalf("revoke: %s", e)
	}
	if e := lastControlEvent(t, ctl); e.Action != "point-revoke" || e.Outcome != "success" || e.Point == nil || e.Point.Name != "p1" {
		t.Fatalf("recorded %+v", e)
	}
	if got := enrolledNow(t, ctl); len(got) != 0 {
		t.Fatalf("still enrolled: %+v", got)
	}
	// The identity is free again after the revoke.
	if code, _, e := runPoint(ctl, "ops", enrollArgs("p2", "s1")...); code != 0 {
		t.Fatalf("re-enroll: %s", e)
	}
}

func TestPointRevokeUnknownIsRecordedRefusal(t *testing.T) {
	ctl := pointEnv(t)
	code, _, _ := runPoint(ctl, "ops", "revoke", "--name", "ghost")
	if code != 1 {
		t.Fatalf("code=%d", code)
	}
	e := lastControlEvent(t, ctl)
	if e.Action != "point-revoke" || e.Outcome != "refused" || e.Point != nil || e.Reason == nil || e.Reason.Code != "point_not_found" {
		t.Fatalf("recorded %+v", e)
	}
}

func TestPointEnrollRefusesDuplicates(t *testing.T) {
	ctl := pointEnv(t)
	if code, _, e := runPoint(ctl, "ops", enrollArgs("p1", "s1")...); code != 0 {
		t.Fatalf("enroll: %s", e)
	}
	for name, args := range map[string][]string{
		"same name":            enrollArgs("p1", "s2"),
		"same client identity": enrollArgs("p2", "s1"),
	} {
		before := ledgerLen(t, ctl)
		if code, _, _ := runPoint(ctl, "ops", args...); code != 1 {
			t.Fatalf("%s: code=%d", name, code)
		}
		e := lastControlEvent(t, ctl)
		if e.Outcome != "refused" || e.Point != nil || e.Reason == nil || ledgerLen(t, ctl) != before+1 {
			t.Fatalf("%s: recorded %+v", name, e)
		}
		got := enrolledNow(t, ctl)
		if len(got) != 1 || got[0].Name != "p1" || got[0].Subject != "s1" {
			t.Fatalf("%s: set changed: %+v", name, got)
		}
	}
}

func TestPointEnrollRefusesNonCanonicalIdentityFields(t *testing.T) {
	ctl := pointEnv(t)
	cases := map[string][]string{
		"control char in name":         enrollArgs("p\x001", "s1"),
		"control char in subject":      enrollArgs("p1", "s\x1b[31m1"),
		"over 200 runes":               enrollArgs("p1", strings.Repeat("x", 250)),
		"over 256 bytes":               enrollArgs("p1", strings.Repeat("x", 500)),
		"control char in invoker iss":  append(enrollArgs("p1", "s1"), "--invoker-issuer", "i\x00x", "--invoker-subject", "u"),
		"control char in issuer":       {"enroll", "--name", "p1", "--issuer", "https://idp\x07.example.test", "--subject", "s1", "--class", "org-operated"},
		"control char in invoker subj": append(enrollArgs("p1", "s1"), "--invoker-issuer", "https://idp.example.test", "--invoker-subject", "u\x1b"),
	}
	for name, args := range cases {
		before := ledgerLen(t, ctl)
		code, _, stderr := runPoint(ctl, "ops", args...)
		if code != 1 {
			t.Fatalf("%s: code=%d stderr=%s", name, code, stderr)
		}
		e := lastControlEvent(t, ctl)
		if e.Outcome != "refused" || e.Point != nil || e.Reason == nil || e.Reason.Code != control.CodeValidationFailed || ledgerLen(t, ctl) != before+1 {
			t.Fatalf("%s: recorded %+v", name, e)
		}
		if len(enrolledNow(t, ctl)) != 0 {
			t.Fatalf("%s: a non-canonical field enrolled a point", name)
		}
	}
	// A clean legal value still enrolls, unchanged.
	if code, _, stderr := runPoint(ctl, "ops", enrollArgs("p1", "s1")...); code != 0 {
		t.Fatalf("clean enroll: code=%d stderr=%s", code, stderr)
	}
	if got := enrolledNow(t, ctl); len(got) != 1 || got[0].Name != "p1" || got[0].Subject != "s1" {
		t.Fatalf("enrolled = %+v", got)
	}
}

func TestPointEnrollBadInputRecordsRefusalWithoutPayload(t *testing.T) {
	ctl := pointEnv(t)
	args := []string{"enroll", "--name", "p1", "--issuer", "https://idp.example.test", "--subject", "s1", "--class", "not-a-class"}
	if code, _, _ := runPoint(ctl, "ops", args...); code != 1 {
		t.Fatalf("code=%d", code)
	}
	e := lastControlEvent(t, ctl)
	if e.Outcome != "refused" || e.Point != nil || e.Reason == nil {
		t.Fatalf("recorded %+v", e)
	}
	if e.Reason.Message != "point class is not org-operated or user-operated" {
		t.Fatalf("reason = %q", e.Reason.Message)
	}
	if strings.Contains(e.Reason.Message, ctl) || strings.Contains(e.Reason.Message, filepath.Dir(ctl)) {
		t.Fatalf("reason leaks a host path: %q", e.Reason.Message)
	}
}

func TestPointAppendFailureIsReported(t *testing.T) {
	ctl := pointEnv(t)
	orig := pointAppend
	t.Cleanup(func() { pointAppend = orig })
	pointAppend = func(string, control.Event) (ledger.Head, error) { return ledger.Head{}, errors.New("append refused") }
	code, _, stderr := runPoint(ctl, "ops", enrollArgs("p1", "s1")...)
	if code != 1 || !strings.Contains(stderr, "append refused") {
		t.Fatalf("code=%d stderr=%s", code, stderr)
	}
	if len(enrolledNow(t, ctl)) != 0 {
		t.Fatal("a failed append enrolled a point")
	}
}

func TestPointAdoptedLineageRefusedWithoutHostPath(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	h := adoptedRoot(t)
	var out, errb bytes.Buffer
	code := cmdPoint(append(enrollArgs("p1", "s1"), "--control-log", h.Ctl, "--as", pointInvoker, "--groups", "platform-eng"), &out, &errb)
	if code != 1 {
		t.Fatalf("code=%d %s", code, errb.String())
	}
	e := lastControlEvent(t, h.Ctl)
	if e.Action != "point-enroll" || e.Outcome != "refused" || e.Point != nil || e.Reason == nil || e.Reason.Code != control.CodeConfigAdopted {
		t.Fatalf("recorded %+v", e)
	}
	if strings.Contains(e.Reason.Message, filepath.Dir(h.Ctl)) {
		t.Fatalf("reason leaks a host path: %q", e.Reason.Message)
	}
}

func TestPointUnwritableLedgerAndUnresolvedInvoker(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	t.Setenv("AGENTHOF_OIDC_ISSUER", "")
	// A control log whose parent is a regular file cannot be written.
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(blocker, "control.jsonl")
	code, stdout, stderr := runPoint(bad, "ops", enrollArgs("p1", "s1")...)
	if code != 1 || stdout != "" || strings.TrimSpace(stderr) == "" {
		t.Fatalf("unwritable ledger: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if _, err := os.Stat(bad); err == nil {
		t.Fatal("a record was written to an unwritable ledger")
	}
	// A token with no configured issuer is a usage error and records nothing.
	ctl := pointEnv(t)
	before := ledgerLen(t, ctl)
	var out, errb bytes.Buffer
	code = cmdPoint(append(enrollArgs("p1", "s1"), "--control-log", ctl, "--token", "not-a-jwt"), &out, &errb)
	if code != 2 || ledgerLen(t, ctl) != before {
		t.Fatalf("unresolved invoker: code=%d recorded=%v", code, ledgerLen(t, ctl) != before)
	}
}

func TestPointUsage(t *testing.T) {
	var out, errb bytes.Buffer
	for _, argv := range [][]string{nil, {"bogus"}, {"enroll"}, {"enroll", "--name", "p1"}, {"revoke"}, {"revoke", "--name", "p1", "--class", "org-operated"},
		{"revoke", "--name", "p1", "--issuer", "i"}, {"revoke", "--name", "p1", "--subject", "s"},
		{"revoke", "--name", "p1", "--invoker-issuer", "i"}, {"revoke", "--name", "p1", "--invoker-subject", "s"}} {
		if code := cmdPoint(argv, &out, &errb); code != 2 {
			t.Fatalf("%v: code=%d", argv, code)
		}
	}
}

func TestPointAuthorizationIsPerVerb(t *testing.T) {
	ctl := pointEnv(t)
	// The revoke-only role cannot enroll.
	if code, _, _ := runPoint(ctl, "revokers", enrollArgs("p1", "s1")...); code != 1 {
		t.Fatalf("revoke-only role enrolled: code=%d", code)
	}
	if e := lastControlEvent(t, ctl); e.Action != "point-enroll" || e.Outcome != "refused" || e.Reason == nil || e.Reason.Code != control.CodeNotAuthorized {
		t.Fatalf("recorded %+v", e)
	}
	if len(enrolledNow(t, ctl)) != 0 {
		t.Fatal("a refused enroll enrolled a point")
	}
	// The enroll-only role enrolls but cannot revoke.
	if code, _, e := runPoint(ctl, "enrollers", enrollArgs("p1", "s1")...); code != 0 {
		t.Fatalf("enroll-only role could not enroll: %s", e)
	}
	if code, _, _ := runPoint(ctl, "enrollers", "revoke", "--name", "p1"); code != 1 {
		t.Fatalf("enroll-only role revoked: code=%d", code)
	}
	if e := lastControlEvent(t, ctl); e.Action != "point-revoke" || e.Outcome != "refused" || e.Reason == nil || e.Reason.Code != control.CodeNotAuthorized {
		t.Fatalf("recorded %+v", e)
	}
	if len(enrolledNow(t, ctl)) != 1 {
		t.Fatal("a refused revoke removed the point")
	}
	// The revoke-only role revokes.
	if code, _, e := runPoint(ctl, "revokers", "revoke", "--name", "p1"); code != 0 {
		t.Fatalf("revoke-only role could not revoke: %s", e)
	}
}

func TestPointRefusesWhileInstalledLockHeld(t *testing.T) {
	ctl := pointEnv(t)
	unlock, err := ledger.LockFile(installedLock(ctl))
	if err != nil {
		t.Fatal(err)
	}
	before := ledgerLen(t, ctl)
	code, _, stderr := runPoint(ctl, "ops", enrollArgs("p1", "s1")...)
	unlock()
	if code != 1 || !strings.Contains(stderr, msgLockBusy) {
		t.Fatalf("code=%d stderr=%s", code, stderr)
	}
	if ledgerLen(t, ctl) != before {
		t.Fatal("a lock-busy refusal wrote the ledger")
	}
	// Released: the same command now succeeds, so the lock is not leaked.
	if code, _, e := runPoint(ctl, "ops", enrollArgs("p1", "s1")...); code != 0 {
		t.Fatalf("after release: %s", e)
	}
}

// A real IO error that names the control directory is recorded with the
// directory scrubbed out of the reason.
func TestPointRecordedIOErrorReasonHasNoHostPath(t *testing.T) {
	ctl := pointEnv(t)
	store := installedStore(ctl)
	_, hash, _, _ := config.LoadInstalled(store)
	if err := os.RemoveAll(config.SnapshotDir(store, hash)); err != nil {
		t.Fatal(err)
	}
	// Non-vacuity: the raw error does name the control directory.
	_, _, _, errs := config.LoadInstalled(store)
	dirs := []string{filepath.Dir(ctl)}
	if r, err := filepath.EvalSymlinks(filepath.Dir(ctl)); err == nil && r != dirs[0] {
		dirs = append(dirs, r)
	}
	if len(errs) == 0 {
		t.Fatal("expected a load error for the missing snapshot")
	}
	raw := errs[0].Error()
	leaks := false
	for _, d := range dirs {
		leaks = leaks || strings.Contains(raw, d)
	}
	if !leaks {
		t.Fatalf("the raw error does not name the control directory, so this test proves nothing: %q", raw)
	}
	if code, _, _ := runPoint(ctl, "ops", enrollArgs("p1", "s1")...); code != 1 {
		t.Fatalf("code=%d", code)
	}
	e := lastControlEvent(t, ctl)
	if e.Action != "point-enroll" || e.Outcome != "error" || e.Reason == nil || e.Reason.Code != control.CodeIOError {
		t.Fatalf("recorded %+v", e)
	}
	for _, d := range dirs {
		if strings.Contains(e.Reason.Message, d) {
			t.Fatalf("recorded reason leaks %q: %q", d, e.Reason.Message)
		}
	}
}

// A token that cannot be verified is a recorded refusal with a fixed reason.
func TestPointTokenVerificationFailureIsRecordedFixed(t *testing.T) {
	ctl := pointEnv(t)
	t.Setenv("AGENTHOF_OIDC_ISSUER", "http://127.0.0.1:1")
	var out, errb bytes.Buffer
	code := cmdPoint(append(enrollArgs("p1", "s1"), "--control-log", ctl, "--token", "not-a-jwt"), &out, &errb)
	if code != 1 {
		t.Fatalf("code=%d stderr=%s", code, errb.String())
	}
	e := lastControlEvent(t, ctl)
	if e.Action != "point-enroll" || e.Outcome != "refused" || e.Point != nil || e.Reason == nil ||
		e.Reason.Code != control.CodeTokenVerificationFailed || e.Reason.Message != "token verification failed" {
		t.Fatalf("recorded %+v", e)
	}
}

// TestPointEnrolledSetSurvivesSeal: sealing the control ledger moves the
// enrollment into a sealed segment; the set read the way the command reads it
// still holds the point, so a duplicate is refused and a revoke still works.
func TestPointEnrolledSetSurvivesSeal(t *testing.T) {
	ctl := pointEnv(t)
	if code, _, e := runPoint(ctl, "ops", enrollArgs("p1", "s1")...); code != 0 {
		t.Fatalf("enroll: %s", e)
	}
	var out bytes.Buffer
	if code := cmdAudit([]string{"seal", "--control-log", ctl, "--as", pointInvoker, "--groups", "ops"}, &out); code != 0 {
		t.Fatalf("seal: %d\n%s", code, out.String())
	}
	v, err := control.Read(ctl, ledger.Locked)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Sealed) == 0 {
		t.Fatal("the ledger did not seal")
	}
	if got := control.EnrolledPoints(v.Records); len(got) != 1 || got[0].Name != "p1" {
		t.Fatalf("after seal enrolled = %+v", got)
	}
	if code, _, _ := runPoint(ctl, "ops", enrollArgs("p1", "s9")...); code != 1 {
		t.Fatalf("duplicate after seal: code=%d", code)
	}
	if code, _, e := runPoint(ctl, "ops", "revoke", "--name", "p1"); code != 0 {
		t.Fatalf("revoke after seal: %s", e)
	}
	v, err = control.Read(ctl, ledger.Locked)
	if err != nil {
		t.Fatal(err)
	}
	if got := control.EnrolledPoints(v.Records); len(got) != 0 {
		t.Fatalf("still enrolled: %+v", got)
	}
}
