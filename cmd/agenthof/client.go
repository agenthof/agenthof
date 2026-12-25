package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/investigate"
	"github.com/agenthof/agenthof/internal/ledger"
)

// loopbackHost reports whether host (no port) is loopback.
func loopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// warnInsecureServer warns when the bearer would travel in cleartext — a
// plain http:// base to a non-loopback host. The token is sent as a Bearer
// header, so that is a credential-in-the-clear risk; loopback and https are
// fine. It covers --server and --control-plane alike.
func warnInsecureServer(base string, w io.Writer) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "http" {
		return
	}
	if host := u.Hostname(); host != "" && !loopbackHost(host) {
		_, _ = fmt.Fprintln(w, "warning: --server/--control-plane uses plain HTTP to a non-loopback host; your token is sent in cleartext — use https")
	}
}

// serverBase resolves --server: the flag, else AGENTHOF_SERVER, else ""
// (the local path).
func serverBase(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	return os.Getenv("AGENTHOF_SERVER")
}

// serverToken resolves the bearer for --server: --token, else
// AGENTHOF_TOKEN. The server verifies it; nothing is verified here.
func serverToken(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	return os.Getenv("AGENTHOF_TOKEN")
}

// controlPlaneBase resolves --control-plane: the flag, else
// AGENTHOF_CONTROL_PLANE, else "" (the run is not admitted remotely). It is
// distinct from --server: the control plane admits the run, the host still
// executes it.
func controlPlaneBase(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	return os.Getenv("AGENTHOF_CONTROL_PLANE")
}

// usageError marks a refusal that is a mistake in how the command was
// invoked (exit 2), as opposed to a refusal of the host's state (exit 1).
type usageError struct{ msg string }

func (e *usageError) Error() string { return e.msg }

// controlPlaneStartupCheck is the pre-flight for a point that executes under a
// remote control plane. The run is admitted remotely, so the point must not
// also be pointed at a serve API, must not assert its own identity, must pin
// the key the control plane signs with, and must run an install it adopted
// from that control plane rather than one it applied locally. Nothing is
// recorded or sent before it passes. The reasons name no host paths.
func controlPlaneStartupCheck(serverSet, asSet, pinnedKey, adopted bool) error {
	switch {
	case serverSet:
		return &usageError{"--control-plane and --server are mutually exclusive"}
	case asSet:
		return &usageError{"--control-plane needs a verified token; --as/--groups are not accepted"}
	case !pinnedKey:
		return errors.New("--control-plane needs a pinned control-plane key (verify.pub beside the control log, or --verify-key)")
	case !adopted:
		return errors.New("--control-plane needs a configuration adopted from the control plane; this install was applied locally")
	}
	return nil
}

// controlPlaneHostState reads the two facts controlPlaneStartupCheck needs
// about this host: whether a control-plane key is pinned and whether the
// installed configuration descends from an adoption. An unreadable or busy
// control ledger fails closed, with a reason free of host paths.
func controlPlaneHostState(controlLog, verifyKey string) (pinned, adopted bool, err error) {
	pinned, _, err = pinnedKeyPath(controlLog, verifyKey)
	if err != nil {
		return false, false, errors.New("the pinned control-plane key cannot be read")
	}
	v, rerr := control.Read(controlLog, ledger.Locked)
	switch {
	case rerr == nil:
	case errors.Is(rerr, fs.ErrNotExist):
		return pinned, false, errors.New(msgNoConfigInstalled)
	case errors.Is(rerr, ledger.ErrLockHeld):
		return false, false, errors.New(msgLockBusy)
	default:
		return false, false, errors.New("the control ledger cannot be read")
	}
	return pinned, control.InAdoptedLineage(v.Records), nil
}

// admitRootViaControlPlane asks the control plane to admit a root run: it
// resolves the point's own machine token, then posts the request with the
// invoker's bearer. The answer is returned as is; deciding what a refusal
// means is the caller's. The point token is never fetched from, or confused
// with, the invoker's.
func admitRootViaControlPlane(ctx context.Context, base, invokerToken string, point func(context.Context) (string, error), req apiclient.AdmitRequest) (apiclient.AdmitResponse, error) {
	pt, err := point(ctx)
	if err != nil {
		return apiclient.AdmitResponse{}, err
	}
	return apiclient.New(base, invokerToken, nil).Admit(ctx, req, pt)
}

// reportAdmission prints a non-admitted answer from the control plane on w.
func reportAdmission(w io.Writer, cmd string, res apiclient.AdmitResponse) {
	reason := res.Reason
	if reason == "" {
		reason = res.Outcome
	}
	if res.Outcome == apiclient.AdmitOutcomeUnavailable {
		_, _ = fmt.Fprintf(w, "%s: control plane unavailable: %s\n", cmd, reason)
		return
	}
	_, _ = fmt.Fprintf(w, "%s: not admitted by the control plane (%s): %s\n", cmd, res.Outcome, reason)
}

// runViaServer is `run` over the API: the refusal line with the server's
// reason, or the finish line with the terminal status; exit 0 only on
// succeeded. It mirrors the local path closely but not byte-for-byte — an
// engine error shows as the terminal status rather than the raw error, and a
// 422's per-config-error lines are not echoed, because the server does not
// expose its own filesystem paths to a client.
func runViaServer(base, token, role, workflow, input string, out io.Writer) int {
	warnInsecureServer(base, os.Stderr)
	c := apiclient.New(base, token, nil)
	ctx := context.Background()
	acc, err := c.StartRun(ctx, apiclient.RunRequest{Role: role, Workflow: workflow, Input: input})
	if err != nil {
		_, _ = fmt.Fprintf(out, "run: %v\n", err)
		return 1
	}
	if acc.Status == apiclient.StatusRefused {
		_, _ = fmt.Fprintf(out, "run %s refused: %s\n", acc.RunID, acc.Reason)
		return 1
	}
	st, err := c.WaitRun(ctx, acc.RunID, 200*time.Millisecond)
	if err != nil {
		_, _ = fmt.Fprintf(out, "run %s error: %v\n", acc.RunID, err)
		return 1
	}
	_, _ = fmt.Fprintf(out, "run %s finished: %s\n", st.RunID, st.Status)
	if st.Status != "succeeded" {
		return 1
	}
	return 0
}

// askPollInterval is the pause between status polls of a serve-backed ask.
// A variable only so tests can shorten it.
var askPollInterval = 200 * time.Millisecond

// askViaServer is `ask` over the API: POST the prompt, poll the run, resolve
// a consent pause (client --approve match, else an interactive prompt, else a
// recorded deny), then print the answer to out and the server-rendered
// receipt to msg. Exit 0 only on succeeded. The poll ends at the first
// non-active status or when ctx is cancelled; a pause nobody resolves is
// ended by the server's own timeout, never by an unbounded client loop.
func askViaServer(ctx context.Context, base, token, prompt string, approve map[string]bool, in io.Reader, out, msg io.Writer, interactive, outTerminal bool) int {
	warnInsecureServer(base, msg)
	c := apiclient.New(base, token, nil)
	acc, err := c.Ask(ctx, apiclient.AskRequest{Prompt: prompt})
	if err != nil {
		_, _ = fmt.Fprintf(msg, "ask: %v\n", err)
		return 1
	}
	if acc.Status == apiclient.StatusRefused {
		_, _ = fmt.Fprintf(msg, "ask %s refused: %s\n", acc.RunID, acc.Reason)
		return 1
	}
	id := acc.RunID
	resolved := ""
	for {
		st, err := c.GetRun(ctx, id)
		if err != nil {
			_, _ = fmt.Fprintf(msg, "ask %s error: %v\n", id, err)
			return 1
		}
		if !apiclient.Active(st.Status) {
			return finishAskViaServer(ctx, c, st, out, msg, outTerminal)
		}
		if st.Status == apiclient.StatusApprovalRequired && st.Pending != nil && st.Pending.RequestID != resolved {
			p := st.Pending
			_, _ = fmt.Fprintf(msg, "ask %s: %s needs your consent: %s\n", id, p.Subject, p.Reason)
			// --approve names the pick (role/workflow); a gate that fired
			// through a spawn reports "<pick> via <role>/<workflow>", and
			// the local path matches on the pick alone.
			pick, _, _ := strings.Cut(p.Subject, " via ")
			decision := "deny"
			switch {
			case approve[pick]:
				decision = "grant"
			case interactive:
				ok, cerr := confirm(ctx, msg, in, "approve "+p.Subject+"?", p.Reason)
				if cerr == nil && ok {
					decision = "grant"
				}
			default:
				_, _ = fmt.Fprintf(msg, "ask %s: no terminal to confirm on; re-run with --approve %s\n", id, pick)
			}
			if err := c.Resume(ctx, id, apiclient.ResumeRequest{RequestID: p.RequestID, Decision: decision}); err != nil {
				_, _ = fmt.Fprintf(msg, "ask %s: resume: %v\n", id, err)
				return 1
			}
			resolved = p.RequestID
			if decision == "deny" {
				_, _ = fmt.Fprintf(msg, "ask %s: consent denied for %s\n", id, p.Subject)
				printAskAudit(ctx, c, id, msg)
				return 1
			}
		}
		select {
		case <-ctx.Done():
			_, _ = fmt.Fprintf(msg, "ask %s: %v\n", id, ctx.Err())
			return 1
		case <-time.After(askPollInterval):
		}
	}
}

// finishAskViaServer prints a finished serve-backed ask: the answer then the
// receipt on success, the reason otherwise.
func finishAskViaServer(ctx context.Context, c *apiclient.Client, st apiclient.RunStatus, out, msg io.Writer, outTerminal bool) int {
	if st.Status != "succeeded" {
		_, _ = fmt.Fprintf(msg, "ask %s %s", st.RunID, st.Status)
		if st.Reason != "" {
			_, _ = fmt.Fprintf(msg, ": %s", st.Reason)
		}
		_, _ = fmt.Fprintln(msg)
		return 1
	}
	ans, err := c.Answer(ctx, st.RunID)
	if err != nil {
		// A run that succeeded with no answer is the no-match end: the
		// classifier picked nothing on the menu, so no agent ran.
		var se *apiclient.StatusError
		if errors.As(err, &se) && se.Code == http.StatusConflict {
			_, _ = fmt.Fprintf(msg, "ask %s: no agent matched that request\n", st.RunID)
			printAskAudit(ctx, c, st.RunID, msg)
			return 0
		}
		_, _ = fmt.Fprintf(msg, "ask %s: answer: %v\n", st.RunID, err)
		return 1
	}
	if outTerminal {
		ans = sanitizeForTerminal(ans)
	}
	_, _ = fmt.Fprintln(out, ans)
	printAskReceipt(ctx, c, st.RunID, msg)
	return 0
}

// printAskReceipt prints the server-rendered ask receipt (grounding-aware) on
// the success path, over GET /v1/runs/{id}/receipt — the same receipt the local
// ask prints after an answered run.
func printAskReceipt(ctx context.Context, c *apiclient.Client, runID string, msg io.Writer) {
	res, err := c.Receipt(ctx, runID)
	if err != nil {
		_, _ = fmt.Fprintf(msg, "ask %s: receipt: %v\n", runID, err)
		return
	}
	_, _ = fmt.Fprint(msg, res.Text)
}

// printAskAudit prints the server-rendered audit text (with the consent pair)
// on the deny and no-match paths — where the local command shows no inline
// grounding receipt but the consent / no-match record lives on /audit.
func printAskAudit(ctx context.Context, c *apiclient.Client, runID string, msg io.Writer) {
	res, err := c.Audit(ctx, runID)
	if err != nil {
		_, _ = fmt.Fprintf(msg, "ask %s: receipt: %v\n", runID, err)
		return
	}
	_, _ = fmt.Fprint(msg, res.Text)
}

// receiptViaServer prints the server-rendered ask receipt — the same text the
// local command renders — from GET /v1/runs/{id}/receipt.
func receiptViaServer(base, token, runID string, out io.Writer) int {
	warnInsecureServer(base, os.Stderr)
	res, err := apiclient.New(base, token, nil).Receipt(context.Background(), runID)
	if err != nil {
		_, _ = fmt.Fprintf(out, "receipt: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprint(out, res.Text)
	return 0
}

// auditViaServer prints the server-rendered audit — the same text the
// local command renders, config-join and subtree lines included — and
// exits as it would: 1 on an integrity failure anywhere in the tree, 6 on an
// anchor mismatch, 11 on a completeness gap, 12 on an unterminated or
// in-flight run, 7 when the anchor cannot be decided, 0 otherwise. A server
// that sends no Agenthof-Anchor header reads as not anchored.
func auditViaServer(base, token, runID string, out io.Writer) int {
	warnInsecureServer(base, os.Stderr)
	return auditPlainViaServer(base, token, runID, out)
}

// auditPlainViaServer is auditViaServer without the plain-HTTP warning, for a
// caller that has already warned.
func auditPlainViaServer(base, token, runID string, out io.Writer) int {
	res, err := apiclient.New(base, token, nil).Audit(context.Background(), runID)
	if err != nil {
		_, _ = fmt.Fprintf(out, "audit: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprint(out, res.Text)
	if res.Integrity != apiclient.IntegrityVerified {
		return 1
	}
	if res.Anchor == apiclient.AnchorMismatch {
		return exitAnchorMismatch
	}
	switch res.Completeness {
	case apiclient.CompletenessGap:
		return exitGap
	case apiclient.CompletenessUnterminated, apiclient.CompletenessInFlight:
		return exitUnterminated // not finished either way: re-check later
	}
	if res.Anchor == apiclient.AnchorUnverifiable {
		return exitAnchorUnverifiable
	}
	return 0
}

// applyViaServer is `apply` over the API: the bundle (from --bundle, or
// --config read by the configFiles enumeration), its local hash, one POST
// with the precondition, and the local path's lines — plus "installed:
// <hash>", which the operator needs for the next --if-installed. Exit 0
// only on installed; 1 for every other answer and every transport error.
func applyViaServer(base, token, cfgDir, bundlePath string, pre apiclient.Precondition, out io.Writer) int {
	warnInsecureServer(base, os.Stderr)
	files, err := loadBundle(cfgDir, bundlePath, os.Stdin)
	if err != nil {
		_, _ = fmt.Fprintf(out, "apply: %v\n", err)
		return 1
	}
	local, err := config.HashFiles(files)
	if err != nil {
		_, _ = fmt.Fprintf(out, "apply: %v\n", err)
		return 1
	}
	req := apiclient.ApplyRequest{Files: make(map[string]string, len(files))}
	for rel, data := range files {
		req.Files[rel] = string(data)
	}
	// Enforce the server's caps here, before anything is sent, for BOTH
	// sources (--config and --bundle) and against the bytes actually sent:
	// json.Marshal HTML-escapes <, >, and &, so a file under the raw cap can
	// still encode above MaxApplyBody. loadBundle's checks cover only --bundle
	// and the raw size. Use the same encoder apiclient.do uses so the measured
	// length is the one that goes over the wire. The server's words, exactly.
	if len(req.Files) > apiclient.MaxBundleFiles {
		_, _ = fmt.Fprintf(out, "apply: %v\n", errors.New("too many files"))
		return 1
	}
	body, err := json.Marshal(req)
	if err != nil {
		_, _ = fmt.Fprintf(out, "apply: %v\n", err)
		return 1
	}
	if len(body) > apiclient.MaxApplyBody {
		_, _ = fmt.Fprintf(out, "apply: %v\n", errors.New("bundle exceeds 1 MiB"))
		return 1
	}
	res, err := apiclient.New(base, token, nil).Apply(context.Background(), req, pre)
	if err != nil {
		_, _ = fmt.Fprintf(out, "apply: %v\n", err)
		return 1
	}
	return printApplyResult(res, pre, local, out)
}

// loadBundle builds the proposal: --bundle (a file, or "-" for stdin) is
// the request-body JSON, decoded to fail fast on garbage and to enforce the
// server's caps with the server's own words; otherwise --config is read by
// config.ReadBundle. Either way every value must be valid UTF-8 — a JSON
// string is UTF-8 by construction and encoding/json would silently replace
// bad bytes, so the raw bundle is checked before decoding and a config file
// is refused with its path.
func loadBundle(cfgDir, bundlePath string, stdin io.Reader) (map[string][]byte, error) {
	if bundlePath == "" {
		files, err := config.ReadBundle(cfgDir)
		if err != nil {
			return nil, err
		}
		for rel, data := range files {
			if !utf8.Valid(data) {
				return nil, fmt.Errorf("%s: not valid UTF-8; a bundle carries text", rel)
			}
		}
		return files, nil
	}
	var raw []byte
	var err error
	if bundlePath == "-" {
		raw, err = io.ReadAll(io.LimitReader(stdin, apiclient.MaxApplyBody+1))
	} else {
		raw, err = os.ReadFile(bundlePath)
	}
	if err != nil {
		return nil, err
	}
	if len(raw) > apiclient.MaxApplyBody {
		return nil, errors.New("bundle exceeds 1 MiB")
	}
	if !utf8.Valid(raw) {
		return nil, errors.New("bundle is not valid UTF-8")
	}
	var req apiclient.ApplyRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, fmt.Errorf("malformed bundle: %w", err)
	}
	if len(req.Files) == 0 {
		return nil, errors.New("files is required")
	}
	if len(req.Files) > apiclient.MaxBundleFiles {
		return nil, errors.New("too many files")
	}
	keys := make([]string, 0, len(req.Files))
	for rel := range req.Files {
		keys = append(keys, rel)
	}
	sort.Strings(keys)
	files := make(map[string][]byte, len(keys))
	for _, rel := range keys {
		if !config.ValidBundlePath(rel) {
			return nil, fmt.Errorf("invalid config path: %q", rel)
		}
		files[rel] = []byte(req.Files[rel])
	}
	return files, nil
}

// printKillSwitchReverts renders the server's kill-switch advisory with the
// SAME helper the local apply uses, so an apply over --server warns in exactly
// the words a local apply would.
func printKillSwitchReverts(res apiclient.ApplyResult, out io.Writer) {
	if len(res.KillSwitchReverts) == 0 {
		return
	}
	changes := make([]enabledChange, len(res.KillSwitchReverts))
	for i, c := range res.KillSwitchReverts {
		changes[i] = enabledChange{Agent: c.Agent, WasEnabled: c.InstalledEnabled, NowEnabled: c.SourceEnabled}
	}
	renderKillSwitchWarning(out, changes)
}

// printPausedWorkflows renders the server's paused-workflows advisory with the
// SAME helper the local apply uses, so an apply over --server advises in
// exactly the words a local apply would.
func printPausedWorkflows(res apiclient.ApplyResult, out io.Writer) {
	if len(res.PausedWorkflows) == 0 {
		return
	}
	paused := make([]pausedWorkflow, len(res.PausedWorkflows))
	for i, p := range res.PausedWorkflows {
		paused[i] = pausedWorkflow{Workflow: p.Workflow, DisabledAgents: p.DisabledAgents}
	}
	renderPausedWorkflows(out, paused)
}

// printApplyResult renders the server's answer as the local path prints
// its own, one row per status.
func printApplyResult(res apiclient.ApplyResult, pre apiclient.Precondition, localHash string, out io.Writer) int {
	head := func() {
		if res.Head != nil {
			_, _ = fmt.Fprintf(out, "control head: seq=%d sha256=%s\n", res.Head.Count, res.Head.Hash)
		}
	}
	switch res.Status {
	case apiclient.ApplyInstalled:
		_, _ = fmt.Fprintf(out, "registry ok: %d agents, %d workflows, %d roles\n", res.Agents, res.Workflows, res.Roles)
		printKillSwitchReverts(res, out)
		printPausedWorkflows(res, out)
		head()
		if res.KeyID != "" {
			_, _ = fmt.Fprintf(out, "signed: key_id %s\n", res.KeyID)
		}
		_, _ = fmt.Fprintf(out, "installed: %s\n", res.ConfigHash)
		return 0
	case apiclient.ApplyRefused:
		_, _ = fmt.Fprintf(out, "apply: %s\n", res.Reason)
		head()
	case apiclient.ApplyPreconditionFailed:
		expected := pre.ExpectInstalled
		if pre.ExpectNone {
			expected = "none"
		}
		if res.CurrentHash == "" {
			_, _ = fmt.Fprintf(out, "apply: precondition failed: nothing is installed, not %s; retry with --if-installed none\n", expected)
			return 1
		}
		hint := ""
		if res.CurrentHash == localHash {
			hint = " — these bytes are already installed"
		}
		_, _ = fmt.Fprintf(out, "apply: precondition failed: installed configuration is %s, not %s; retry with --if-installed %s%s\n", res.CurrentHash, expected, res.CurrentHash, hint)
	case apiclient.ApplyRejected:
		if res.ReasonCode != "" {
			_, _ = fmt.Fprintf(out, "apply: %s\n", res.Reason)
		}
		for _, e := range res.Errors {
			_, _ = fmt.Fprintln(out, e)
		}
		head()
	case apiclient.ApplyBusy:
		_, _ = fmt.Fprintln(out, "apply: another apply is in progress; retry")
	case apiclient.ApplyError:
		_, _ = fmt.Fprintf(out, "apply: %s\n", res.Reason)
		head()
	case apiclient.ApplyLedgerDamaged:
		_, _ = fmt.Fprintln(out, "apply: control ledger damaged; an operator must run audit repair control on the server")
	case apiclient.ApplyRotationIncomplete:
		_, _ = fmt.Fprintln(out, "apply: control ledger rotation incomplete; an operator must run audit seal on the server")
	case apiclient.ApplyInstalledNotRecorded:
		_, _ = fmt.Fprintf(out, "registry ok: %d agents, %d workflows, %d roles\n", res.Agents, res.Workflows, res.Roles)
		printKillSwitchReverts(res, out)
		printPausedWorkflows(res, out)
		_, _ = fmt.Fprintln(out, msgInstalledNotRecorded)
	case apiclient.ApplyInstalledNotSigned:
		_, _ = fmt.Fprintf(out, "registry ok: %d agents, %d workflows, %d roles\n", res.Agents, res.Workflows, res.Roles)
		printKillSwitchReverts(res, out)
		printPausedWorkflows(res, out)
		head()
		_, _ = fmt.Fprintf(out, "%s; an operator must run config sign on the server\n", msgInstalledNotSigned)
	default:
		_, _ = fmt.Fprintf(out, "apply: server answered with an unknown status %q\n", res.Status)
	}
	return 1
}

// investigateViaServer prints the server's investigate/1 document as-is
// (--json) or rendered as text, with the same exit code the local path
// derives.
func investigateViaServer(base, token string, q apiclient.InvestigateQuery, jsonOut bool, out io.Writer) int {
	warnInsecureServer(base, os.Stderr)
	doc, err := apiclient.New(base, token, nil).Investigate(context.Background(), q)
	if err != nil {
		_, _ = fmt.Fprintf(out, "investigate: %v\n", err)
		return 1
	}
	// Decode first even for --json: the exit code comes from the document's
	// per-source integrity, and --json changes only the rendering.
	res, err := investigate.DecodeJSON(doc)
	if err != nil {
		_, _ = fmt.Fprintf(out, "investigate: %v\n", err)
		return 1
	}
	if jsonOut {
		_, _ = out.Write(doc)
	} else {
		_, _ = fmt.Fprint(out, investigate.RenderText(res))
	}
	return investigate.ExitCode(res)
}
