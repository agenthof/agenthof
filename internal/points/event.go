package points

import (
	"time"

	"github.com/agenthof/agenthof/internal/engine"
)

// Witness event kinds. The set is additive: a reader that meets a kind it does
// not know keeps the record and ignores the kind.
const (
	KindRunAdmitted    = "run_admitted"
	KindReportReceived = "report_received"
	KindChildRefused   = "child_refused"
	KindReportRefused  = "report_refused"
	KindRunClosed      = "run_closed"
)

// Fixed-text reasons. A refusal never echoes caller text into its reason.
const (
	ReasonChildAgentDisabled      = "child agent disabled or absent"
	ReasonChildNotAllowed         = "child spawn not allowed"
	ReasonChildDeadline           = "child admission deadline passed"
	ReasonChildParentClosed       = "parent run is closed"
	ReasonChildDepth              = "child spawn depth exceeded"
	ReasonChildSnapshotGone       = "root configuration snapshot unavailable"
	ReasonChildTotalSpawns        = "child spawn total exceeded"
	ReasonChildRefusalsSuppressed = "further child refusals suppressed"
	ReasonReportMalformed         = "reported line malformed"
	ReasonReportChain             = "reported chain did not verify"
	ReasonReportSuppressed        = "further report refusals suppressed"
	ReasonPointRefused            = "report from point refused"
	ReasonPointSuppressed         = "further point refusals suppressed"
)

// WitnessEvent is one record of a run's witness ledger: the control plane's
// own account of what it admitted, received and refused for that run. One
// struct with a Kind discriminator and omitempty fields (the engine.Event
// style) keeps the shape additive: a new kind adds fields, never reshapes
// old ones. Binding is the run's delegation binding, carried on every event.
type WitnessEvent struct {
	Prev    string         `json:"prev"`
	Kind    string         `json:"kind"`
	Time    time.Time      `json:"time"`
	Binding engine.Binding `json:"binding"`

	// run_admitted
	ConfigHash    string    `json:"config_hash,omitempty"`
	Point         string    `json:"point,omitempty"`
	Class         string    `json:"class,omitempty"`
	ExpiresAt     time.Time `json:"expires_at,omitzero"`
	ChildDeadline time.Time `json:"child_deadline,omitzero"`
	IsAsk         bool      `json:"is_ask,omitempty"`
	// InstallHash is the hash of the install that supplied the enabled-state
	// for the decision: equal to ConfigHash for a root, possibly different
	// for a child. Also set on child_refused.
	InstallHash string `json:"install_hash,omitempty"`

	// report_received
	ThroughIndex    int       `json:"through_index,omitempty"`
	HeadAfter       string    `json:"head_after,omitempty"`
	ArrivedAt       time.Time `json:"arrived_at,omitzero"`
	Late            bool      `json:"late,omitempty"`
	AfterRevocation bool      `json:"after_revocation,omitempty"`

	// child_refused (Role/Workflow/Agent are capped before they are recorded)
	AskedRole     string `json:"asked_role,omitempty"`
	AskedWorkflow string `json:"asked_workflow,omitempty"`
	Agent         string `json:"agent,omitempty"`

	// child_refused, report_refused
	Reason string `json:"reason,omitempty"`
	// Suppressed counts report_refused or child_refused records withheld once
	// the per-run bound was hit; set only on the one record that says so.
	Suppressed int `json:"suppressed,omitempty"`

	// run_closed: the reported ledger's end as received, and its terminal
	// status as the point reported it (not verified by the control plane).
	FinalIndex     int    `json:"final_index,omitempty"`
	FinalHead      string `json:"final_head,omitempty"`
	TerminalStatus string `json:"terminal_status,omitempty"`
}

// PointEvent is one record of a per-point ledger. It is binding-less: it
// records something about a point where no run exists to bind it to.
type PointEvent struct {
	Prev       string    `json:"prev"`
	Kind       string    `json:"kind"`
	Time       time.Time `json:"time"`
	Point      string    `json:"point"`
	Reason     string    `json:"reason"`
	Suppressed int       `json:"suppressed,omitempty"`
}

// KindPointRefused is the per-point ledger's one event kind.
const KindPointRefused = "point_refused"
