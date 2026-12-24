package engine

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"sync"
	"time"

	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/ledger"
)

type Binding struct {
	Invoker  identity.Invoker `json:"invoker"`
	Role     string           `json:"role"`
	Workflow string           `json:"workflow"`
	RunID    string           `json:"run_id"`
	// ParentRunID and Depth link a spawned child run to the run that asked
	// for it: the parent's run id, and how deep in the delegation tree this
	// run sits (a root run is 0; its children are 1). Both are absent on a
	// root run's events. Additive (Article VI). The binding is forwarded to
	// the agent as request headers and recorded on every event; it is not
	// signed.
	ParentRunID string `json:"parent_run_id,omitempty"`
	Depth       int    `json:"depth,omitempty"`
}

// linkedTo returns b linked under parent: parent's run id as ParentRunID and
// parent's depth + 1 as Depth. A nil parent leaves b a root. Run and Refuse
// both apply it, so a refused child records its linkage exactly like a run
// one.
func (b Binding) linkedTo(parent *Binding) Binding {
	if parent == nil {
		return b
	}
	b.ParentRunID = parent.RunID
	b.Depth = parent.Depth + 1
	return b
}

// ChildArtifactRef is the artifact a child agent's compartment was measured to
// run: a kind and its values (for example an image-digest set or a program
// hash), exactly as the runtime reported them. The engine does not interpret
// them; they are recorded verbatim.
type ChildArtifactRef struct {
	Kind   string   `json:"kind"`
	Values []string `json:"values"`
}

// RuntimeAttestation is a trusted operator runtime's first-hand account of
// one call it served: refbridge's, on a tool_call, or refexec's, on an exec.
// Names, ids and argv only — never a credential value, never a result or
// output body (Article III).
type RuntimeAttestation struct {
	Runtime         string   `json:"runtime"`         // "refbridge" | "refexec"
	Session         string   `json:"session"`         // refbridge: its MCP session id; refexec: the per-request id, also the compartment's name — the key into the runtime's own log
	Command         []string `json:"command"`         // the argv the runtime was asked to run
	PID             int      `json:"pid"`             // the host pid the runtime held first-hand — never a pid inside a compartment
	Spawn           int      `json:"spawn"`           // refbridge: children spawned in this session so far (increments on a rotation respawn); refexec: always 1
	CredentialEnv   string   `json:"credential_env"`  // refbridge: the NAME of the variable the credential was materialized into; refexec: empty (credential-less)
	EnvNames        []string `json:"env_names"`       // the variable NAMES the runtime set on the process, sorted; refbridge: the child's whole environment; refexec: what it injected — an image's own ENV layer is not seen by refexec
	Materialization string   `json:"materialization"` // refbridge: env-at-spawn | respawn-on-rotation; refexec: empty
	// Confiner is the isolation tier the runtime applied, as it names it
	// (podman | seatbelt | a value this reader does not know — recorded
	// verbatim, never rejected); absent for refbridge. Additive (Article VI).
	Confiner string `json:"confiner,omitempty"`
	// ConfinerOpts are the per-deployment loosenings the backend applied, as
	// tokens; recorded verbatim. Additive.
	ConfinerOpts []string `json:"confiner_opts,omitempty"`
}

// DoorAccountingAdmission is the door_accounting value the engine stamps on
// workflow_started: door calls are counted where the gateway admits them.
const DoorAccountingAdmission = "admission"

// declaredGroundingToken maps an agent's operator-declared grounding
// (config AgentDef.Grounding, one of "", "generated", "grounded", "mixed") to
// the positive token recorded on step_started's DeclaredGrounding. Empty
// config grounding becomes "none" so an ABSENT field on a step_started event
// unambiguously means a pre-feature run, never "the operator declared nothing".
func declaredGroundingToken(g string) string {
	if g == "" {
		return "none"
	}
	return g
}

type Event struct {
	Time        time.Time `json:"time"`
	Type        string    `json:"type"`
	Step        string    `json:"step,omitempty"`
	Agent       string    `json:"agent,omitempty"`
	Status      string    `json:"status,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	Artifact    string    `json:"artifact,omitempty"`     // for tool_call, reused to carry a short preview of the tool result
	ArtifactSHA string    `json:"artifact_sha,omitempty"` // for tool_call, reused to carry the sha256 of the tool result
	Execution   string    `json:"execution,omitempty"`
	// DeclaredGrounding is set by step_started to the agent's OPERATOR-DECLARED
	// grounding (config AgentDef.Grounding), as a positive token: "none" |
	// "generated" | "grounded" | "mixed" ("none" is the recorded form of "the
	// operator declared nothing"). It is a declaration, NOT a measurement.
	// Absent on a record written before receipt recording existed, and on a
	// step_started the engine does not stamp (the ask orchestrator writes its
	// own "orchestrate" step directly, not through the step loop); the receipt
	// reads only the leaf's step_started, where the engine stamps it. An absent
	// field is never "declared nothing". Additive (Article VI).
	DeclaredGrounding string   `json:"declared_grounding,omitempty"`
	ConfigHash        string   `json:"config_hash,omitempty"`
	AuthMode          string   `json:"auth_mode,omitempty"`         // set by tool_call to the resource's credential mode, e.g. "static_env"
	ResourcesTouched  []string `json:"resources_touched,omitempty"` // set by tool_call to the touched tool resource's id; still reserved for a future multi-resource call
	Tool              string   `json:"tool,omitempty"`              // set by tool_call: the tool name invoked (or attempted)
	// ToolClass is set by tool_call to the OPERATOR-DECLARED read/write class of
	// the tool on its resource: "read_only" (the tool is in the resource's
	// read_only_tools) or "write". It is the operator's configuration, NOT a
	// measurement. Absent on a record written before receipt recording existed,
	// and on a refused call with no resource to classify. Additive (Article VI).
	ToolClass         string   `json:"tool_class,omitempty"`
	ArgsSHA           string   `json:"args_sha,omitempty"`            // set by tool_call: sha256 of the raw call arguments (never the args themselves)
	Command           []string `json:"command,omitempty"`             // set by exec: the reported argv
	ExitCode          *int     `json:"exit_code,omitempty"`           // set by exec: pointer so 0 (success) is distinct from absent
	OutputSHA         string   `json:"output_sha,omitempty"`          // set by exec: the runtime's sha256 of the output it returned (on a historical attested event, the hash the agent reported); set by spawn: sha256 of the child's final artifact; never the output or the artifact
	Mode              string   `json:"mode,omitempty"`                // set by exec: "runtime" (a declared runtime ran it first-hand; see RuntimeAttestation). Ledgers written before exec became first-hand only carry "attested" (the agent's own report); the field is read and rendered verbatim
	CallKind          string   `json:"call_kind,omitempty"`           // set by model_call: which model-door route made the call ("chat" or "embeddings"); absent on records written before it existed. Readers render an unknown value verbatim. Additive (Article VI)
	Point             string   `json:"point,omitempty"`               // set by run_refused when an execution point's admission request was refused: the enrolled point's name, a structured value never taken from request text. Absent on every other record. Readers render an unknown value verbatim. Additive (Article VI)
	Model             string   `json:"model,omitempty"`               // set by model_call: the logical model requested, on a chat or an embeddings call
	PromptTokens      *int     `json:"prompt_tokens,omitempty"`       // set by model_call: usage, for a non-streaming chat call and for an embeddings call
	CompletionTokens  *int     `json:"completion_tokens,omitempty"`   // set by model_call: usage, for a non-streaming chat call only; never set for an embeddings call
	ChildRunID        string   `json:"child_run_id,omitempty"`        // set by spawn: the child run this event links to, whenever one was started (absent when the door refused before starting one)
	ChildRole         string   `json:"child_role,omitempty"`          // set by spawn: the role the child ran, or was asked to run, as
	ChildWorkflow     string   `json:"child_workflow,omitempty"`      // set by spawn: the child's workflow
	Depth             int      `json:"depth,omitempty"`               // set by spawn: the child's depth in the delegation tree (this run's depth + 1)
	ChildConfiner     string   `json:"child_confiner,omitempty"`      // set by spawn: the isolation tier the child's runtime applied, as it names it; recorded verbatim
	ChildConfinerOpts []string `json:"child_confiner_opts,omitempty"` // set by spawn: the per-deployment loosenings the child's backend applied, as tokens; recorded verbatim
	// ChildArtifact is set by spawn: per child agent, the artifact its
	// compartment was measured to run, as the runtime reported it and
	// recorded verbatim (see ChildArtifactRef). Absent for an agent whose
	// compartment measured none.
	ChildArtifact map[string]ChildArtifactRef `json:"child_artifact,omitempty"`
	// DoorCalls is set by step_succeeded and step_failed: how many door
	// calls the step's gateway ADMITTED — the count the recorded door events
	// inside this step's window are checked against. A pointer, like
	// ExitCode: 0 (a fronted step that opened no door, or a step with no
	// gateway) is distinct from absent (a ledger written before door
	// accounting existed). Additive (Article VI).
	DoorCalls *int `json:"door_calls,omitempty"`
	// DoorAccounting is set by workflow_started to DoorAccountingAdmission
	// and promises that every step terminal of this run carries DoorCalls.
	// Absent on a ledger written before door accounting existed. Additive.
	DoorAccounting string `json:"door_accounting,omitempty"`
	// RuntimeAttestation is set by tool_call when the resource declares a
	// trusted runtime (runtime: refbridge) and by exec, whose door is
	// first-hand (served by refexec): that runtime's FIRST-HAND account of
	// the call — which command it ran, which process it held, with which
	// environment variable NAMES. It is the runtime's word, not the agent's
	// (a historical exec event with Mode "attested" is the agent's, and
	// carries none), and never a value.
	RuntimeAttestation *RuntimeAttestation `json:"runtime_attestation,omitempty"`
	Actor              string              `json:"actor,omitempty"`     // reserved: delegation — the acting agent
	Principal          string              `json:"principal,omitempty"` // reserved: delegation — the initiating human/system
	// Origin is set by workflow_started and run_refused when the run arrived
	// over the API: the request channel's provenance (never a witness;
	// forwarded_for is unverified). Absent on every CLI run.
	Origin *Origin `json:"origin,omitempty"`
	// The consent-gate fields below are set by approval_requested and
	// approval_resolved; all are additive (Article VI) and absent on every
	// other record and on ledgers written before the gate was recorded.
	// ConsentKind is set by approval_requested: the policy source of the
	// gate ("computed_risk"; "declared" is reserved).
	ConsentKind string `json:"consent_kind,omitempty"`
	// ConsentSubject is set by approval_requested and approval_resolved:
	// what consent is asked for (for ask, the pick "<role>/<workflow>", or
	// "<role>/<workflow> via <hopRole>/<hopWorkflow>" when the gate fires on
	// an agent the pick can spawn). Display-only: the text is for reading,
	// not for parsing or matching.
	ConsentSubject string `json:"consent_subject,omitempty"`
	// Decision is set by approval_resolved: "granted" or "denied".
	Decision string `json:"decision,omitempty"`
	// DecisionMode is set by approval_resolved: how it was resolved
	// ("interactive", "pre_consented", "no_consent" when no consent was
	// given, "declined" for an explicit no, "cancelled" when the prompt was
	// interrupted or could not be read, "timeout" when a served ask's pause
	// expired, "resume" when a person resolved it over the API). Readers render
	// an unknown value verbatim.
	DecisionMode string `json:"decision_mode,omitempty"`
	// RequestID is set by approval_resolved: the ledger hash of the
	// approval_requested record it resolves. Empty for a synchronous
	// resolution that does not yet key on it.
	RequestID string `json:"request_id,omitempty"`
	// Approver is set by approval_resolved only when an identity actually
	// decided (interactive, pre_consented, declined, resume, or a serve
	// invoker cancelling their own paused run): the invoker identity that
	// resolved the request (one of the three identities, Article II). It is
	// absent on no_consent, timeout, shutdown and a terminal-interrupt
	// cancelled, where nobody decided.
	Approver *identity.Invoker `json:"approver,omitempty"`
	Binding  Binding           `json:"binding"`
	Prev     string            `json:"prev"`
}

// NewRunID mints an opaque run id: "r-" plus 16 hex characters (8 random
// bytes). Ids are matched as literal strings everywhere; nothing depends on
// their length.
func NewRunID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand failing means the host is broken
	}
	return "r-" + hex.EncodeToString(b)
}

// ErrRunExists marks an OpenLog failure because a log for that run id is
// already on disk: another writer — this process or another — got there
// first. A caller that mints ids checks errors.Is(err, ErrRunExists) and
// fails closed rather than chaining onto the other run's log.
var ErrRunExists = errors.New("run log already exists")

type Log struct {
	mu sync.Mutex
	c  *ledger.Chain
}

// OpenLog creates the run's log file — exclusively, so a run id that
// already has a file on disk fails with ErrRunExists instead of resuming
// it — and opens it for writing. Without the exclusive create, two writers
// given the same id would both see an empty file, both write genesis, and
// leave one run's events chained onto the other's, which audit would then
// misattribute. A Log is opened exactly once per fresh run file; run logs
// are Unlocked because each has one writer process. Concurrent in-process
// appenders (the engine and the run gateway) are serialized by Log.mu.
func OpenLog(dir, runID string) (*Log, error) {
	c, err := ledger.Create(filepath.Join(dir, runID+".jsonl"), ledger.Unlocked)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("run %s: %w", runID, ErrRunExists)
		}
		return nil, err
	}
	return &Log{c: c}, nil
}

func (l *Log) Append(e Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	e.Prev = l.c.Prev()
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	return l.c.Append(data)
}

// Head returns the chain hash of the last appended record (the genesis hash
// before any append): a stable id for "the record just written".
func (l *Log) Head() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.c.Prev()
}

func (l *Log) Close() error { return l.c.Close() }

// ReadLog loads and verifies the run's ledger. On a torn or broken chain
// it still returns the parsed valid prefix of events alongside that
// prefix's Head and the typed ledger error (*ledger.TornError or
// *ledger.ChainBrokenError), never just a bare error — a caller can
// decide how to proceed. On an open/IO failure it returns
// (nil, ledger.Head{}, err) wrapped as today.
func ReadLog(dir, runID string) ([]Event, ledger.Head, error) {
	recs, head, verr := ledger.ReadVerify(filepath.Join(dir, runID+".jsonl"), ledger.Unlocked)
	if recs == nil && verr != nil {
		var te *ledger.TornError
		var be *ledger.ChainBrokenError
		if !errors.As(verr, &te) && !errors.As(verr, &be) {
			return nil, ledger.Head{}, fmt.Errorf("run %s: %w", runID, verr) // open/IO failure, as today
		}
	}
	out := make([]Event, 0, len(recs))
	for i, r := range recs {
		var e Event
		if err := json.Unmarshal(r.Raw, &e); err != nil {
			// head (from ledger.ReadVerify) counts every ledger-valid raw
			// record, which can run past i when a later record is
			// chain-valid but not Event-decodable; every other return
			// path holds head.Count == len(events), so Count is
			// corrected to len(out) here too. Hash is set to "" rather
			// than the full verified chain's head hash, since
			// ledger.ReadVerify never computed one scoped to just the
			// decoded prefix and a Hash/Count pair that disagree would
			// be self-inconsistent.
			return out, ledger.Head{Hash: "", Count: len(out)}, &ledger.ChainBrokenError{Line: i + 1} // parseable-for-chain but not an Event
		}
		out = append(out, e)
	}
	return out, head, verr
}
