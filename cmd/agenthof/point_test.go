package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
		"roles/admin.yaml":    "name: admin\nworkflows: [main]\nallowed_groups: [ops]\ncontrol: [apply, point-enroll, point-revoke]\n",
		"roles/viewer.yaml":   "name: viewer\nworkflows: [main]\nallowed_groups: [viewers]\ncontrol: [apply]\n",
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
	code, _, stderr := runPoint(ctl, "ops", enrollArgs("p1", "s1")...)
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, stderr)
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
	if e.Action != "point-revoke" || e.Outcome != "refused" || e.Point != nil || e.Reason == nil {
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

func TestPointEnrollCleansAndCapsFields(t *testing.T) {
	ctl := pointEnv(t)
	long := strings.Repeat("x", 500)
	code, _, stderr := runPoint(ctl, "ops", enrollArgs("p\x001", "s\x1b[31m"+long)...)
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, stderr)
	}
	got := enrolledNow(t, ctl)
	if len(got) != 1 || got[0].Name != "p1" {
		t.Fatalf("enrolled = %+v", got)
	}
	if strings.ContainsAny(got[0].Subject, "\x1b\x00") || len(got[0].Subject) > control.MaxPointFieldLen {
		t.Fatalf("subject not cleaned and capped: %q", got[0].Subject)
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
	if code, _, _ := runPoint(filepath.Join(blocker, "control.jsonl"), "ops", enrollArgs("p1", "s1")...); code != 1 {
		t.Fatalf("unwritable ledger: code=%d", code)
	}
	// A token with no configured issuer is a usage error and records nothing.
	ctl := pointEnv(t)
	before := ledgerLen(t, ctl)
	var out, errb bytes.Buffer
	code := cmdPoint(append(enrollArgs("p1", "s1"), "--control-log", ctl, "--token", "not-a-jwt"), &out, &errb)
	if code != 2 || ledgerLen(t, ctl) != before {
		t.Fatalf("unresolved invoker: code=%d recorded=%v", code, ledgerLen(t, ctl) != before)
	}
}

func TestPointUsage(t *testing.T) {
	var out, errb bytes.Buffer
	for _, argv := range [][]string{nil, {"bogus"}, {"enroll"}, {"enroll", "--name", "p1"}, {"revoke"}, {"revoke", "--name", "p1", "--class", "org-operated"}} {
		if code := cmdPoint(argv, &out, &errb); code != 2 {
			t.Fatalf("%v: code=%d", argv, code)
		}
	}
}
