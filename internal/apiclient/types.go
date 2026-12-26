// Package apiclient is the wire contract of the agenthof serve API and the
// thin client the CLI uses to speak it. The Go types here ARE the
// contract: internal/serve encodes them and this client decodes them, so a
// field added on one side is visible to the other at compile time, and
// the round-trip tests pin the JSON keys. Additive only (Article VI): new
// fields are omitempty, nothing is renamed.
package apiclient

import (
	"encoding/json"
	"net/url"
	"time"

	"github.com/agenthof/agenthof/internal/engine"
)

// RunRequest is the body of POST /v1/runs.
type RunRequest struct {
	Role     string `json:"role"`
	Workflow string `json:"workflow"`
	Input    string `json:"input"`
}

// Run statuses beyond engine.Result.Status: a run in flight, and a run
// whose ledger has no terminal event (the process ended before it did).
const (
	StatusRunning    = "running"
	StatusIncomplete = "incomplete"
	StatusRefused    = "refused"
	// StatusApprovalRequired is a run in flight that is waiting on a person's
	// decision. It is non-terminal: the run resumes to StatusRunning once the
	// request is resolved (a resume, a timeout or a cancel).
	StatusApprovalRequired = "approval_required"
)

// Active reports whether status is a run still in flight — running, or
// paused waiting on an approval. Every place that treats a run as live asks
// this, so a new live status is added once.
func Active(status string) bool {
	return status == StatusRunning || status == StatusApprovalRequired
}

// PendingApproval is the consent request a paused run is waiting on.
type PendingApproval struct {
	Subject   string `json:"subject"`
	Reason    string `json:"reason"`
	RequestID string `json:"request_id"`
}

// AskRequest is the body of POST /v1/ask. The server's key is "prompt".
type AskRequest struct {
	Prompt string `json:"prompt"`
}

// ResumeRequest is the body of POST /v1/runs/{id}/resume: the pending
// request id and "grant" or "deny".
type ResumeRequest struct {
	RequestID string `json:"request_id"`
	Decision  string `json:"decision"`
}

// RunAccepted answers POST /v1/runs: 202 with StatusRunning, or 403/422
// with StatusRefused and the reason the client prints.
type RunAccepted struct {
	RunID  string `json:"run_id"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

// RunStatus answers GET /v1/runs/{id}. Status is engine.Result.Status or
// StatusRunning/StatusApprovalRequired/StatusIncomplete. OutputSHA/OutputPreview are set only on
// a succeeded run — the artifact body never travels (Article III).
type RunStatus struct {
	RunID         string     `json:"run_id"`
	Status        string     `json:"status"`
	Reason        string     `json:"reason,omitempty"`
	Started       time.Time  `json:"started"`
	Finished      *time.Time `json:"finished,omitempty"`
	OutputSHA     string     `json:"output_sha,omitempty"`
	OutputPreview string     `json:"output_preview,omitempty"`
	// Pending is set only while Status is StatusApprovalRequired.
	Pending *PendingApproval `json:"pending,omitempty"`
}

// RunSummary is one row of GET /v1/runs.
type RunSummary struct {
	RunID  string `json:"run_id"`
	Status string `json:"status"`
}

// RunList answers GET /v1/runs: the hosted runs and every run log on disk.
type RunList struct {
	Runs []RunSummary `json:"runs"`
}

// Head is a ledger head: the hash of the last verified record and how
// many records that prefix holds.
type Head struct {
	Hash  string `json:"hash"`
	Count int    `json:"count"`
}

// FollowClose is the data of the closing frame of a followed run-event
// stream (GET .../events?follow=1, text/event-stream). The stream carries
// three named SSE events:
//
//   - "done": the stream ended normally; data is a FollowClose.
//   - "end": the stream ended without the run finishing; data is a
//     FollowClose.
//   - "integrity": the followed chain failed verification; data is
//     {"broken_line":N}, the 1-based line of the first bad record.
//
// Reason is one of terminal, unterminated, broken or aborted. Head is the
// last verified head, and Integrity and Completeness are the verdicts at
// close, read from the whole ledger: the follower stops at the first terminal
// record, so a chain broken after it still closes as "end" with Reason broken
// (preceded by an "integrity" frame). BrokenLine is set whenever the closing
// read finds the chain broken.
//
// An EMPTY Integrity means NO verdict was reached — the closing whole-ledger
// read itself failed or the ledger vanished — NOT a clean result. A consumer
// must treat Integrity != "verified" (empty included) as "not known clean",
// never read a missing verdict as success.
//
// The per-record frames before the close carry each event's bytes on a
// "data:" line, CR/LF-sanitized for SSE framing (a bare CR or LF in the record
// becomes a space). So for a record that held a bare CR the delivered bytes are
// NOT byte-identical to the on-disk ledger line; a consumer must not assume a
// record frame round-trips to the stored bytes for a client-side hash check.
// (The engine's own json.Marshal output never contains a bare CR, so this bites
// only a non-engine writer — but the wire contract must state it.)
type FollowClose struct {
	Reason       string `json:"reason"`
	Head         Head   `json:"head"`
	Integrity    string `json:"integrity"`
	Completeness string `json:"completeness"`
	BrokenLine   int    `json:"broken_line,omitempty"`
}

// Integrity verdicts for a run ledger as the API reads it. IntegrityInFlight
// is a torn tail on a run this process is still writing — a record caught
// mid-write, not damage; it becomes torn or verified once the run ends.
const (
	IntegrityVerified = "verified"
	IntegrityInFlight = "in_flight"
	IntegrityTorn     = "torn"
	IntegrityBroken   = "broken"
)

// RunEvents answers GET /v1/runs/{id}/events: the verified prefix, its
// head, the verdict, and — when broken — the 1-based line that broke it.
// Completeness and CompletenessDetail carry the run's own completeness
// verdict and, for a gap, where; absent when integrity failed.
type RunEvents struct {
	Events             []engine.Event `json:"events"`
	Head               Head           `json:"head"`
	Integrity          string         `json:"integrity"`
	BrokenLine         int            `json:"broken_line,omitempty"`
	Completeness       string         `json:"completeness,omitempty"`
	CompletenessDetail string         `json:"completeness_detail,omitempty"`
	// Anchor is the run's anchor state as the server reads it, offline under
	// its own pin — one of the four Anchor* words; AnchorDetail is the first
	// cause it is not verified, when it is not. Both absent when integrity
	// failed (nothing to check a sidecar against). The server never anchors
	// and never asks the log, so as-served (a networked state) is not a value.
	Anchor       string `json:"anchor,omitempty"`
	AnchorDetail string `json:"anchor_detail,omitempty"`
}

// IntegrityHeader carries GET /v1/runs/{id}/audit's verdict beside its
// text body, so a client can exit the way the local audit command does.
const IntegrityHeader = "Agenthof-Integrity"

// Completeness verdicts for a run ledger as the API reads them — a second
// axis beside Integrity, never one of its values. CompletenessInFlight is
// the server's refinement of unterminated for a run it is still running:
// no final event yet because the run is not over, not because a tail was
// lost. The local command cannot tell the two apart and says so.
const (
	CompletenessComplete     = "complete"
	CompletenessGap          = "gap"
	CompletenessUnterminated = "unterminated"
	CompletenessInFlight     = "in_flight"
	CompletenessNoClaim      = "no-claim"
)

// CompletenessHeader carries GET /v1/runs/{id}/audit's completeness verdict
// beside Agenthof-Integrity: the verdict the local command exits on — the
// worst in the run's delegation tree, with the run's own unterminated
// refined to in_flight while the server runs it.
const CompletenessHeader = "Agenthof-Completeness"

// AnchorHeader carries GET /v1/runs/{id}/audit's anchor state beside the other
// two: the worst across the run and its verified descendants (mismatch, then
// unverifiable, then the run's own word). A header an older server does not
// send reads as not anchored — absence is never a mismatch.
const AnchorHeader = "Agenthof-Anchor"

// Anchor states for a run as the API reads them: a closed enum of four. The
// server reads offline under its own pin, so an anchored run it cannot decide
// is unverifiable — never tampering. as-served belongs to `audit verify`.
const (
	AnchorNotAnchored  = "not-anchored"
	AnchorVerified     = "verified"
	AnchorMismatch     = "mismatch"
	AnchorUnverifiable = "unverifiable"
)

// AuditResult is GET /v1/runs/{id}/audit: the rendered text and the three
// header verdicts a client exits on. Anchor is "" when the server sent none.
type AuditResult struct {
	Text, Integrity, Completeness, Anchor string
}

// ReceiptResult is GET /v1/runs/{id}/receipt: the honest ask receipt. Text is
// the server-rendered human form (what a CLI client prints, byte-for-byte with
// the local receipt); Receipt is the structured form (receipt/1) a TUI
// consumes, carried as raw JSON so this contract does not depend on the
// receipt package's types.
type ReceiptResult struct {
	Receipt json.RawMessage `json:"receipt"`
	Text    string          `json:"text"`
}

// InvestigateQuery is GET /v1/investigate's query string. Since and Until
// are RFC3339; a client resolves durations before sending.
type InvestigateQuery struct {
	Since, Until, Invoker, Agent, Outcome, Run, ConfigHash string
}

// Values encodes q, omitting empty fields.
func (q InvestigateQuery) Values() url.Values {
	v := url.Values{}
	for k, s := range map[string]string{
		"since": q.Since, "until": q.Until, "invoker": q.Invoker, "agent": q.Agent,
		"outcome": q.Outcome, "run": q.Run, "config_hash": q.ConfigHash,
	} {
		if s != "" {
			v.Set(k, s)
		}
	}
	return v
}

// InvestigateQueryFrom decodes v; unknown parameters are ignored.
func InvestigateQueryFrom(v url.Values) InvestigateQuery {
	return InvestigateQuery{
		Since: v.Get("since"), Until: v.Get("until"), Invoker: v.Get("invoker"), Agent: v.Get("agent"),
		Outcome: v.Get("outcome"), Run: v.Get("run"), ConfigHash: v.Get("config_hash"),
	}
}

// MaxApplyBody caps POST /v1/config/apply's body (1 MiB — the same value
// as the run body, a separate constant because it is a separate contract);
// MaxBundleFiles caps the entries in a bundle. The server enforces both;
// the CLI client checks them before sending.
const (
	MaxApplyBody   = 1 << 20
	MaxBundleFiles = 1000
)

// ApplyRequest is the body of POST /v1/config/apply: the configuration's
// files by their config-relative path (agents/, workflows/, roles/,
// gateway.yaml), as text. It is also the `apply --bundle` file format.
type ApplyRequest struct {
	Files map[string]string `json:"files"`
}

// Precondition is the client's declared view of the installed
// configuration: If-Match: sha256:<hex> (ExpectInstalled) or If-None-Match:
// * (ExpectNone — install only if nothing is installed). Exactly one is
// always sent; an apply with no precondition is not offered over the API.
type Precondition struct {
	ExpectInstalled string
	ExpectNone      bool
}

// ApplyResult answers POST /v1/config/apply. Status is one of the Apply*
// constants; the HTTP code follows from it.
type ApplyResult struct {
	Status      string   `json:"status"`
	ConfigHash  string   `json:"config_hash,omitempty"`  // installed / rejected / refused / installed_not_recorded / installed_not_signed
	CurrentHash string   `json:"current_hash,omitempty"` // precondition_failed, when something is installed
	Bootstrap   bool     `json:"bootstrap,omitempty"`    // installed: nothing was installed before
	Reason      string   `json:"reason,omitempty"`       // refused / rejected / error: the recorded reason message
	Errors      []string `json:"errors,omitempty"`       // rejected: every load and validation error, as apply prints them
	ReasonCode  string   `json:"reason_code,omitempty"`  // rejected: the recorded reason's code, when the rejection names one (config_adopted)
	Head        *Head    `json:"head,omitempty"`         // the control head after the recorded event
	Agents      int      `json:"agents,omitempty"`
	Workflows   int      `json:"workflows,omitempty"`
	Roles       int      `json:"roles,omitempty"`
	KeyID       string   `json:"key_id,omitempty"` // installed: the operator's signing key id, when the server signs
	// KillSwitchReverts: on an install over an existing snapshot, the agents
	// whose enabled bit this apply overwrote relative to the installed snapshot
	// — the signature of a kill-switch (registry enable|disable) flip being
	// overwritten (a declared enabled change produces the same diff). Additive
	// (Article VI): an older client ignores it; the current client renders the
	// same warning the local apply prints.
	KillSwitchReverts []ApplyEnabledChange `json:"kill_switch_reverts,omitempty"`
	// PausedWorkflows: after a successful install, the workflows whose steps
	// reference a disabled agent — installed and valid, but paused at admission
	// until the named agent is enabled. Additive (Article VI): an older client
	// ignores it; the current client renders the same advisory the local apply
	// prints.
	PausedWorkflows []ApplyPausedWorkflow `json:"paused_workflows,omitempty"`
}

// ApplyEnabledChange is one agent whose enabled bit an apply overwrote
// relative to the installed snapshot — what a kill-switch flip being
// overwritten, or a declared enabled change, looks like.
type ApplyEnabledChange struct {
	Agent            string `json:"agent"`
	InstalledEnabled bool   `json:"installed_enabled"` // the state the installed snapshot carried
	SourceEnabled    bool   `json:"source_enabled"`    // the state the source installed
}

// ApplyPausedWorkflow is one workflow the installed configuration leaves paused
// because one or more of its steps reference a disabled agent.
type ApplyPausedWorkflow struct {
	Workflow       string   `json:"workflow"`
	DisabledAgents []string `json:"disabled_agents"`
}

// Apply statuses.
const (
	ApplyInstalled            = "installed"
	ApplyRefused              = "refused"
	ApplyRejected             = "rejected"
	ApplyPreconditionFailed   = "precondition_failed"
	ApplyError                = "error"
	ApplyLedgerDamaged        = "ledger_damaged"
	ApplyRotationIncomplete   = "rotation_incomplete"
	ApplyBusy                 = "busy"
	ApplyInstalledNotRecorded = "installed_not_recorded"
	ApplyInstalledNotSigned   = "installed_not_signed"
)

// Fixed reasons on a 500 answer: the server never returns the recorded OS
// text (it can name store paths); the operator who has the host reads it in
// the control ledger and the server log.
const (
	ReasonStoreUnusable = "store unusable"
	ReasonLedgerDamaged = "control ledger damaged"
	// ReasonRotationIncomplete is the 500 body when the control ledger's
	// active segment is sealed and its rotation did not complete: a client
	// cannot fix it, and the remedy is an operator's audit seal on the host.
	ReasonRotationIncomplete = "control ledger rotation incomplete; an operator must run audit seal on the host"
	ReasonNotRecorded        = "control event could not be recorded"
	// ReasonNotOnRecord is the 403 body when the installed configuration is
	// not the control ledger's last recorded install: a client cannot fix it,
	// and the body names no hash and no path.
	ReasonNotOnRecord = "installed configuration is not on record; an operator must vouch for or re-apply it on the host"
)

// ConfigSnapshot answers GET /v1/config (with Files) and GET /v1/config/hash
// (without). Hash is the installed pointer; Version is the control-ledger
// sequence number of the event that installed it (an apply, or a kill-switch
// flip against an installed snapshot) and InstalledAt that event's time;
// Files is the configuration by config-relative path, the exact body
// POST /v1/config/apply accepts. A 200 always carries all three of Hash,
// Version and InstalledAt — the server answers 503 rather than a snapshot
// the ledger does not vouch for — and on GET /v1/config Files is never
// empty (every installed snapshot passed the no-apply-floor, so it holds
// at least one roles file); omitempty exists only for the hash route.
// Signature is the operator's Ed25519 signature over this install (format
// agenthof-config-signature/v1 — hash, log_id, version, installed_at and
// key_id are the signed payload), present iff the server signs and the
// signature verifies under its configured public key; absent on an
// unsigned server. Additive (Article VI).
type ConfigSnapshot struct {
	Hash        string            `json:"hash"`
	Version     int               `json:"version"`
	InstalledAt time.Time         `json:"installed_at"`
	Files       map[string]string `json:"files,omitempty"`
	Signature   *ConfigSignature  `json:"signature,omitempty"`
}

// ConfigSignature is the detached signature as served: the payload format
// it was made under, the control ledger's identity and the signing key's id
// (both inside the signed payload), and the signature itself. An object,
// not a bare string, so a future format can be announced additively; a
// second signature or algorithm is a new format, never a new field.
type ConfigSignature struct {
	Format string `json:"format"` // "agenthof-config-signature/v1"
	LogID  string `json:"log_id"` // the control ledger's genesis log_id, 32 lowercase hex
	KeyID  string `json:"key_id"` // lowercase hex SHA-256 of the raw public key
	Sig    string `json:"sig"`    // standard base64 with padding, 64 bytes decoded
}

// Fixed text bodies on the configuration pull's non-200 answers. The
// server writes them with http.Error and the local pull prints the same
// words, so one condition reads the same from either side. The 404 body is
// serve.ErrNoConfigInstalled's text; the 500 store and ledger bodies are
// ReasonStoreUnusable and ReasonLedgerDamaged; the not-yet-signed 503 is
// PullBodyNotSigned.
const (
	PullBodyRefused       = "not authorized: no role grants pull or apply to the invoker"
	PullBodyNotBundleable = "snapshot cannot be distributed as a bundle"
	PullBodyNotRecorded   = "installed configuration is not yet on record; retry"
	PullBodyBusy          = "control ledger busy; retry"
	PullBodyNotSigned     = "installed configuration is not yet signed; retry"
	PullBodyAdopted       = "this host runs an adopted configuration and does not serve it"
)

// GrantRequest is the body of a registry grant/revoke request. The verb
// (grant or revoke) is not a field: over HTTP it is the path, and the CLI
// already holds it. Kind selects which of the remaining fields apply:
// "tool" (Resource, Tools, Mode), "model" or "embedding" (Model), "exec"
// (ExecExe, ExecArgs) or "spawn" (SpawnRole, SpawnWorkflow).
//
// Mode is a pointer so "absent" (nil) stays distinct from an explicit value
// (including "read-only") across the wire; omitempty on a pointer drops only
// nil, never a set value. Tools and ExecArgs carry no omitempty so a
// nil/empty list round-trips as written rather than being erased.
type GrantRequest struct {
	Kind          string   `json:"kind"`
	Agent         string   `json:"agent"`
	Resource      string   `json:"resource,omitempty"`
	Tools         []string `json:"tools"`
	Mode          *string  `json:"mode,omitempty"`
	Model         string   `json:"model,omitempty"`
	ExecExe       string   `json:"exec_exe,omitempty"`
	ExecArgs      []string `json:"exec_args"`
	SpawnRole     string   `json:"spawn_role,omitempty"`
	SpawnWorkflow string   `json:"spawn_workflow,omitempty"`
}

// Grant outcomes: the discriminator of GrantResult. The server names them in
// the body; the client fills one in from the HTTP status when the body does not
// carry it (a 412 or 409 body may be empty), and a non-200 status always wins
// over the body, with the one exception of a 500 body that says
// installed_not_recorded.
const (
	GrantDisclosure         = "disclosure"          // dry run: what would change
	GrantNoop               = "noop"                // nothing to change
	GrantInstalled          = "installed"           // committed and recorded
	GrantRefused            = "refused"             // 403 not authorized, 422 would not validate
	GrantPreconditionFailed = "precondition_failed" // 412: the installed hash moved
	GrantBusy               = "busy"                // 409: another change in flight
	GrantBadRequest         = "bad_request"         // 400: malformed
	// Server-side outcomes the host reports and the door maps to a 5xx. A 500
	// is read as error unless its body says installed_not_recorded.
	GrantError                = "error"                  // 500: nothing was changed; the host logged the cause
	GrantInstalledNotRecorded = "installed_not_recorded" // 500: installed, but the grant/revoke event is NOT on record
)

// GrantResult answers POST /v1/config/grant and /v1/config/revoke. Before and
// After are the rendered disclosure text; Change carries the same facts as
// structured fields so a GUI can render its own. Digest is sha256:<hex> of
// the proposed agent file: the value a commit sends back as its accept.
type GrantResult struct {
	Outcome       string       `json:"outcome"`
	HTTPStatus    int          `json:"-"` // set by the client from the response
	Change        *GrantChange `json:"change,omitempty"`
	Before        string       `json:"before,omitempty"`
	After         string       `json:"after,omitempty"`
	Digest        string       `json:"digest,omitempty"`
	InstalledHash string       `json:"installed_hash,omitempty"`
	CurrentHash   string       `json:"current_hash,omitempty"` // 412: the ETag; the hash now installed
	RetryAfter    int          `json:"-"`                      // 409: Retry-After seconds, from the header
	Reason        string       `json:"reason,omitempty"`       // refused: machine code
	Message       string       `json:"message,omitempty"`      // refused / error: human text
	Errors        []string     `json:"errors,omitempty"`       // 422: validation errors
	ConfigHash    string       `json:"config_hash,omitempty"`  // installed: hash now installed
	Head          *Head        `json:"head,omitempty"`         // installed: control head after the record
}

// GrantChange is the structured form of one grant/revoke edit: the verb, the
// kind (as GrantRequest.Kind), the agent, and the added or removed entries.
type GrantChange struct {
	Verb   string   `json:"verb"`
	Kind   string   `json:"kind"`
	Agent  string   `json:"agent"`
	Target string   `json:"target,omitempty"` // resource, model, exec exe or spawn role/workflow
	Tools  []string `json:"tools,omitempty"`  // tool kind: tools affected
	Mode   string   `json:"mode,omitempty"`   // tool kind: resulting mode
	Args   []string `json:"args,omitempty"`   // exec kind: argument list
	Effect string   `json:"effect,omitempty"` // "added", "removed", "widened", "narrowed", "unchanged"
}

// grantBody is the wire body of a grant/revoke POST: the request plus, on a
// commit, the digest the caller accepted.
type grantBody struct {
	GrantRequest
	Accept string `json:"accept,omitempty"`
}

// AdmitRequest is the body of POST /v1/admit: the role and workflow an
// execution point asks to run, and the configuration hash it says it holds.
type AdmitRequest struct {
	Role       string `json:"role"`
	Workflow   string `json:"workflow"`
	ConfigHash string `json:"config_hash"`
	// IsAsk admits an ask root: the host ignores Role and Workflow and applies
	// the orchestrator gate under its own fixed ask role and workflow.
	IsAsk bool `json:"is_ask,omitempty"`
}

// AdmitResult is the 202 body of POST /v1/admit: the admitted run, the
// binding it runs under (the same shape every ledger event carries), the
// configuration hash the host vouches for, the point admitted, and when the
// admission expires.
type AdmitResult struct {
	RunID      string         `json:"run_id"`
	Binding    engine.Binding `json:"binding"`
	ConfigHash string         `json:"config_hash"`
	Point      string         `json:"point"`
	ExpiresAt  time.Time      `json:"expires_at"`
}

// Admission outcomes: the fixed values of AdmitResponse.Outcome.
const (
	AdmitOutcomeAdmitted     = "admitted"
	AdmitOutcomeRefused      = "refused"
	AdmitOutcomeUnauthorized = "unauthorized"
	AdmitOutcomeUnavailable  = "unavailable"
)

// AdmitResponse is the JSON body of every POST /v1/admit and POST
// /v1/admit/child answer that reaches an admission handler. Outcome says which of four things happened: admitted
// (the run fields are set), refused (policy said no; Reason and, when the
// refusal was recorded, RecordedRunID), unauthorized (the caller or point is
// not allowed), or unavailable (try again later). Reason is a fixed string,
// never operator-log detail.
type AdmitResponse struct {
	Outcome       string         `json:"outcome"`
	RunID         string         `json:"run_id,omitempty"`
	Binding       engine.Binding `json:"binding,omitzero"`
	ConfigHash    string         `json:"config_hash,omitempty"`
	Point         string         `json:"point,omitempty"`
	ExpiresAt     time.Time      `json:"expires_at,omitzero"`
	Reason        string         `json:"reason,omitempty"`
	RecordedRunID string         `json:"recorded_run_id,omitempty"`
	// Depth and InstallHash are set on an admitted child only: its depth in
	// the delegation tree, and the hash of the install that supplied the
	// enabled-state for the decision.
	Depth       int    `json:"depth,omitempty"`
	InstallHash string `json:"install_hash,omitempty"`
	// RetryAfter is the server's Retry-After hint on a 503, zero when absent.
	// It is read from the response header, never from the body.
	RetryAfter time.Duration `json:"-"`
}

// AdmitChildRequest is the JSON body of POST /v1/admit/child: the parent run
// (one of the calling point's own admitted runs) and the child asked for.
// There is no invoker or configuration hash; the host takes both from the
// parent's admission.
type AdmitChildRequest struct {
	ParentRunID string `json:"parent_run_id"`
	Role        string `json:"role"`
	Workflow    string `json:"workflow"`
}

// Reported-class statuses in a PointRunView. A run whose point has not
// reported is "not yet reported": an absence, never an error and never a
// clean bill.
const (
	PointReportedNotYet  = "not yet reported"
	PointReportedPresent = "reported"
	PointReportedMissing = "missing"
)

// PointRunView answers GET /v1/points/runs/{id}: one point run, shown to the
// invoker it was admitted for. The two evidence classes stay apart: the
// witnessed class is the control plane's own account, the reported class is
// only what the point said.
type PointRunView struct {
	Point     string               `json:"point"`
	RunID     string               `json:"run_id"`
	Witnessed PointWitnessedView   `json:"witnessed"`
	Reported  PointReportedRunView `json:"reported"`
}

// PointWitnessedView is the control plane's first-hand account of the run.
type PointWitnessedView struct {
	Label               string `json:"label"`
	Integrity           string `json:"integrity"`
	Verdict             string `json:"verdict,omitempty"`
	VerdictDetail       string `json:"verdict_detail,omitempty"`
	Role                string `json:"role"`
	Workflow            string `json:"workflow"`
	Class               string `json:"class,omitempty"`
	ConfigHash          string `json:"config_hash,omitempty"`
	AdmittedAt          string `json:"admitted_at,omitempty"`
	Receipts            int    `json:"receipts"`
	Refusals            int    `json:"refusals"`
	SuppressionRecorded bool   `json:"suppression_recorded"`
	ChildRefusals       int    `json:"child_refusals"`
	Closed              bool   `json:"closed"`
	TerminalStatus      string `json:"terminal_status,omitempty"`
}

// PointReportedRunView is what the point said about itself; never what is
// true. Status is one of the PointReported* constants.
type PointReportedRunView struct {
	Label         string `json:"label"`
	Status        string `json:"status"`
	State         string `json:"state,omitempty"`
	Integrity     string `json:"integrity,omitempty"`
	Verdict       string `json:"verdict,omitempty"`
	VerdictDetail string `json:"verdict_detail,omitempty"`
	HeldLines     int    `json:"held_lines"`
	Reason        string `json:"reason,omitempty"`
}

// Receipt is the control plane's answer to a report: the receipt it recorded
// (a zero ThroughIndex when the request added nothing new to receipt, which is
// a success: every line posted was already held and receipted), how many lines
// the request newly added or found already held, and whether it closed the run.
type Receipt struct {
	ThroughIndex    int    `json:"through_index"`
	HeadAfter       string `json:"head_after,omitempty"`
	Late            bool   `json:"late,omitempty"`
	AfterRevocation bool   `json:"after_revocation,omitempty"`
	Accepted        int    `json:"accepted,omitempty"`
	AlreadyHeld     int    `json:"already_held,omitempty"`
	Closed          bool   `json:"closed,omitempty"`
}

// CursorState is where the control plane stands on a run's reported ledger:
// the held line count and chain head, the highest line it has receipted, and
// whether it has closed the run.
type CursorState struct {
	Index     int    `json:"index"`
	Head      string `json:"head"`
	Receipted int    `json:"receipted,omitempty"`
	Closed    bool   `json:"closed,omitempty"`
}
