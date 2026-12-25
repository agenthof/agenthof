package points

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/ledger"
	"github.com/agenthof/agenthof/internal/origin"
)

// Bounds on what an unauthenticated or misbehaving point can make the control
// plane write.
const (
	// MaxReportRefusalsPerRun caps report_refused records per run; the next
	// refusal writes one record that says so and counts the rest.
	MaxReportRefusalsPerRun = 16
	// MaxChildRefusalsPerRun caps child_refused records per run, the same way.
	MaxChildRefusalsPerRun = 16
	// MaxPointRefusalsPerWindow caps per-point ledger records per window.
	MaxPointRefusalsPerWindow = 16
	// PointRefusalWindow is that window.
	PointRefusalWindow = time.Minute

	// maxLedgerLineBytes bounds one serialized witness or per-point record. Both
	// record kinds are small, fixed-shape events, so 1 MiB is far above any
	// honest record; it keeps what reaches the ledger's line buffer bounded.
	maxLedgerLineBytes = 1 << 20
)

var (
	// ErrWitnessExists: a witness ledger for this run already exists.
	ErrWitnessExists = errors.New("points: witness ledger already exists")
	// ErrWitnessMissing: no witness ledger exists for this run.
	ErrWitnessMissing = errors.New("points: witness ledger does not exist")
	// ErrBadName: a point name or run id is not a safe path component.
	ErrBadName = errors.New("points: invalid point name or run id")
	// ErrRecordTooLarge: a serialized record exceeds the line-size bound and
	// was not written.
	ErrRecordTooLarge = errors.New("points: record too large")

	nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

func checkName(s string) error {
	if !nameRE.MatchString(s) {
		return ErrBadName
	}
	return nil
}

// PointDir is <root>/points/<point>.
func PointDir(root, point string) string { return filepath.Join(root, "points", point) }

// PointLedgerPath is the per-point ledger: control-written, hash-chained,
// binding-less. It does not end in .jsonl, so no run-ledger walker sees it.
func PointLedgerPath(root, point string) string {
	return filepath.Join(PointDir(root, point), "point.ledger")
}

// WitnessPath is the run's witness ledger (control-written, carries the
// run's delegation binding).
func WitnessPath(root, point, runID string) string {
	return filepath.Join(PointDir(root, point), "witness", runID+".jsonl")
}

// ReportedPath is where the point's own bytes for the run are kept.
func ReportedPath(root, point, runID string) string {
	return filepath.Join(PointDir(root, point), "reported", runID+".jsonl")
}

// AnchorPath is where an anchor proof for the run would sit; it is not a
// hash-chained ledger, so it does not end in .jsonl.
func AnchorPath(root, point, runID string) string {
	return filepath.Join(PointDir(root, point), runID+".anchor")
}

// WitnessLog appends to one run's witness ledger. Safe for concurrent use.
type WitnessLog struct {
	mu         sync.Mutex
	c          *ledger.Chain
	binding    engine.Binding
	point      string
	now        func() time.Time
	refused    int
	suppressed int
	// childRefused counts child_refused records on this ledger, including the
	// suppression record; childSuppressed counts those withheld.
	childRefused    int
	childSuppressed int
}

// OpenWitness creates the witness ledger for (point, runID) exclusively and
// binds every event appended through it to b. An existing ledger fails with
// ErrWitnessExists.
func OpenWitness(root, point string, b engine.Binding) (*WitnessLog, error) {
	if err := checkName(point); err != nil {
		return nil, err
	}
	if err := checkName(b.RunID); err != nil {
		return nil, err
	}
	c, err := ledger.Create(WitnessPath(root, point, b.RunID), ledger.Unlocked)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("run %s: %w", b.RunID, ErrWitnessExists)
		}
		return nil, err
	}
	return &WitnessLog{c: c, binding: b, point: point, now: time.Now}, nil
}

// OpenWitnessExisting reopens the run's existing witness ledger to append,
// where OpenWitness only creates. A missing ledger is ErrWitnessMissing. The
// open holds an exclusive file lock until Close, so concurrent reopens of the
// same witness serialize; contention beyond the lock timeout surfaces as
// ledger.ErrLockHeld. The binding is taken from the run_admitted record, and
// the report-refusal count is rebuilt from the records so the per-run bound
// holds across reopens. The withheld-report count is not recoverable from the
// ledger and restarts at zero.
func OpenWitnessExisting(root, point, runID string) (*WitnessLog, error) {
	if err := checkName(point); err != nil {
		return nil, err
	}
	if err := checkName(runID); err != nil {
		return nil, err
	}
	path := WitnessPath(root, point, runID)
	// ledger.Open creates a missing file, so tell missing from reopened first.
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("run %s: %w", runID, ErrWitnessMissing)
		}
		return nil, err
	}
	c, err := ledger.Open(path, ledger.Locked)
	if err != nil {
		return nil, err
	}
	// Read after taking the lock so the records are the ones appended to.
	evs, _, err := ReadWitness(root, point, runID)
	if err == nil && (len(evs) == 0 || evs[0].Kind != KindRunAdmitted) {
		err = fmt.Errorf("run %s: first witness record is not %s", runID, KindRunAdmitted)
	}
	if err == nil && evs[0].Binding.RunID != runID {
		err = fmt.Errorf("run %s: witness admission is bound to a different run", runID)
	}
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	refused, childRefused := 0, 0
	for _, e := range evs {
		switch e.Kind {
		case KindReportRefused:
			refused++
		case KindChildRefused:
			childRefused++
		}
	}
	return &WitnessLog{
		c: c, binding: evs[0].Binding, point: point, now: time.Now,
		refused: refused, childRefused: childRefused,
	}, nil
}

func (w *WitnessLog) append(e WitnessEvent) error {
	e.Prev = w.c.Prev()
	e.Binding = w.binding
	if e.Time.IsZero() {
		e.Time = w.now().UTC()
	}
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if len(data) > maxLedgerLineBytes {
		return fmt.Errorf("%w: %d bytes (max %d)", ErrRecordTooLarge, len(data), maxLedgerLineBytes)
	}
	return w.c.Append(data)
}

// Append writes e (Kind and kind fields set by the caller).
func (w *WitnessLog) Append(e WitnessEvent) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.append(e)
}

// AppendAdmitted records run_admitted. The point is the one the log was opened
// for. class (one of the two operator-class literals, validated at admission)
// and configHash/installHash (hex hashes) are caller-validated structured
// values, not raw point text; they are not sanitized here.
func (w *WitnessLog) AppendAdmitted(configHash, class, installHash string, expiresAt, childDeadline time.Time, isAsk bool) error {
	return w.Append(WitnessEvent{
		Kind: KindRunAdmitted, ConfigHash: configHash, Point: w.point, Class: class,
		ExpiresAt: expiresAt, ChildDeadline: childDeadline, IsAsk: isAsk, InstallHash: installHash,
	})
}

// AppendReportReceived records report_received. headAfter is a caller-validated
// hex chain value, not raw point text.
func (w *WitnessLog) AppendReportReceived(throughIndex int, headAfter string, arrivedAt time.Time, late, afterRevocation bool) error {
	return w.Append(WitnessEvent{
		Kind: KindReportReceived, ThroughIndex: throughIndex, HeadAfter: headAfter,
		ArrivedAt: arrivedAt, Late: late, AfterRevocation: afterRevocation,
	})
}

// AppendChildRefused records child_refused. role, workflow and agent come
// from the caller's request and are capped here; reason must be one of the
// fixed-text constants. agent is recorded only for ReasonChildAgentDisabled.
// written reports whether a record reached the ledger: false when the
// refusal was dropped past the per-run bound (and err is nil).
//
// It is bounded per run like AppendReportRefused: after MaxChildRefusalsPerRun
// records, one record says refusals are being suppressed and later ones are
// dropped without a write. Dropping is not an error. The bound survives a
// reopen (OpenWitnessExisting rebuilds the count).
func (w *WitnessLog) AppendChildRefused(role, workflow, reason, installHash, agent string) (written bool, err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.childRefused >= MaxChildRefusalsPerRun {
		w.childSuppressed++
		if w.childRefused == MaxChildRefusalsPerRun {
			w.childRefused++
			err := w.append(WitnessEvent{
				Kind: KindChildRefused, Point: w.point, Reason: ReasonChildRefusalsSuppressed,
				InstallHash: installHash, Suppressed: w.childSuppressed,
			})
			return err == nil, err
		}
		return false, nil
	}
	w.childRefused++
	e := WitnessEvent{
		Kind: KindChildRefused, Point: w.point, AskedRole: origin.Clean(role), AskedWorkflow: origin.Clean(workflow),
		Reason: reason, InstallHash: installHash,
	}
	if reason == ReasonChildAgentDisabled {
		e.Agent = origin.Clean(agent)
	}
	err = w.append(e)
	return err == nil, err
}

// SuppressedChildRefusals is how many child_refused records were withheld.
func (w *WitnessLog) SuppressedChildRefusals() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.childSuppressed
}

// AppendReportRefused records report_refused, bounded per run: after
// MaxReportRefusalsPerRun records, one record says refusals are being
// suppressed and later ones are dropped without a write. That record's
// Suppressed field is a best-effort, in-process count at the moment it is
// written; it is not authoritative and the withheld total is not recoverable
// from the ledger. The running number withheld is available from
// SuppressedReports.
func (w *WitnessLog) AppendReportRefused(reason string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.refused < MaxReportRefusalsPerRun {
		w.refused++
		return w.append(WitnessEvent{Kind: KindReportRefused, Reason: reason})
	}
	w.suppressed++
	if w.refused == MaxReportRefusalsPerRun {
		w.refused++
		return w.append(WitnessEvent{Kind: KindReportRefused, Reason: ReasonReportSuppressed, Suppressed: w.suppressed})
	}
	return nil
}

// SuppressedReports is how many report_refused records were withheld.
func (w *WitnessLog) SuppressedReports() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.suppressed
}

// AppendClosed records run_closed. finalHead is a caller-validated hex chain
// value; terminalStatus is point-reported text and is capped here.
func (w *WitnessLog) AppendClosed(finalIndex int, finalHead, terminalStatus string) error {
	return w.Append(WitnessEvent{
		Kind: KindRunClosed, FinalIndex: finalIndex, FinalHead: finalHead,
		TerminalStatus: origin.Clean(terminalStatus),
	})
}

// Head is the chain hash of the last appended record.
func (w *WitnessLog) Head() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.c.Prev()
}

// Close closes the ledger.
func (w *WitnessLog) Close() error { return w.c.Close() }

// ReadWitness chain-verifies and decodes the run's witness ledger. Like
// engine.ReadLog, on a torn or broken chain it returns the decodable valid
// prefix with that prefix's head and the typed ledger error.
func ReadWitness(root, point, runID string) ([]WitnessEvent, ledger.Head, error) {
	if err := checkName(point); err != nil {
		return nil, ledger.Head{}, err
	}
	if err := checkName(runID); err != nil {
		return nil, ledger.Head{}, err
	}
	return readDecode[WitnessEvent](WitnessPath(root, point, runID), runID)
}

// ReadPointLedger chain-verifies and decodes a point's per-point ledger.
func ReadPointLedger(root, point string) ([]PointEvent, ledger.Head, error) {
	if err := checkName(point); err != nil {
		return nil, ledger.Head{}, err
	}
	return readDecode[PointEvent](PointLedgerPath(root, point), point)
}

func readDecode[T any](path, label string) ([]T, ledger.Head, error) {
	recs, head, verr := ledger.ReadVerify(path, ledger.Unlocked)
	if recs == nil && verr != nil {
		var te *ledger.TornError
		var be *ledger.ChainBrokenError
		if !errors.As(verr, &te) && !errors.As(verr, &be) {
			return nil, ledger.Head{}, fmt.Errorf("%s: %w", label, verr)
		}
	}
	out := make([]T, 0, len(recs))
	for i, r := range recs {
		var e T
		if err := json.Unmarshal(r.Raw, &e); err != nil {
			return out, ledger.Head{Count: len(out)}, &ledger.ChainBrokenError{Line: i + 1}
		}
		out = append(out, e)
	}
	return out, head, verr
}

// AdmissionLink is one witness ledger's place in a run tree, read from its
// run_admitted record. Known is false when the first record could not be read
// as that run's admission; the link then says nothing about the tree.
type AdmissionLink struct {
	RunID       string
	ParentRunID string // empty for a tree root
	Known       bool
}

// AdmissionLinks lists every witness ledger under the point with the parent its
// run_admitted record names. It reads only each ledger's first record and does
// not chain-verify the rest, and skips zero-length files: the control plane wrote these files, and one
// ledger's later records say nothing about where its run sits. A ledger whose
// first record is missing, torn, not run_admitted, or bound to another run is
// returned with Known false rather than skipped, so a caller counting runs
// cannot miss one. A point with no witness directory has no links.
func AdmissionLinks(root, point string) ([]AdmissionLink, error) {
	if err := checkName(point); err != nil {
		return nil, err
	}
	dir := filepath.Dir(WitnessPath(root, point, "x"))
	ents, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []AdmissionLink
	for _, ent := range ents {
		name := ent.Name()
		runID, ok := strings.CutSuffix(name, ".jsonl")
		if !ok || ent.IsDir() || checkName(runID) != nil {
			continue
		}
		// A zero-length file is not an admission: every real one has had
		// run_admitted appended, so it is never empty. Skipping it cannot
		// under-count an admission, and it removes both the window between a
		// root's witness being created and its first record being written and
		// an empty file a crash left behind, either of which would otherwise
		// count against every parent. A non-empty file with an unreadable first
		// record is still returned: it could be a torn admission.
		// A file whose size cannot be read is kept, the safe direction.
		if info, err := ent.Info(); err == nil && info.Size() == 0 {
			continue
		}
		l := AdmissionLink{RunID: runID}
		if e, ok := firstWitnessRecord(filepath.Join(dir, name)); ok &&
			e.Kind == KindRunAdmitted && e.Binding.RunID == runID {
			l.ParentRunID, l.Known = e.Binding.ParentRunID, true
		}
		out = append(out, l)
	}
	return out, nil
}

// firstWitnessRecord decodes the first line of a witness file, which must fit
// the read buffer. ok is false if the file cannot be opened or the line is
// absent, over-long or not a witness record.
func firstWitnessRecord(path string) (WitnessEvent, bool) {
	f, err := os.Open(path)
	if err != nil {
		return WitnessEvent{}, false
	}
	defer func() { _ = f.Close() }()
	line, err := bufio.NewReaderSize(f, 64<<10).ReadSlice('\n')
	if err != nil && (!errors.Is(err, io.EOF) || len(line) == 0) {
		return WitnessEvent{}, false
	}
	var e WitnessEvent
	if json.Unmarshal(line, &e) != nil {
		return WitnessEvent{}, false
	}
	return e, true
}

// pointState serializes appends to one per-point ledger and holds its
// suppression window.
type pointState struct {
	mu          sync.Mutex
	windowStart time.Time
	inWindow    int
	suppressed  int
}

var (
	pointsMu sync.Mutex
	pointReg = map[string]*pointState{}
)

func pointStateFor(path string) *pointState {
	pointsMu.Lock()
	defer pointsMu.Unlock()
	s := pointReg[path]
	if s == nil {
		s = &pointState{}
		pointReg[path] = s
	}
	return s
}

// AppendPointRefusal appends a binding-less refusal to the point's ledger
// (created on first use), serialized per point and bounded per window: past
// MaxPointRefusalsPerWindow in one PointRefusalWindow, one record says refusals
// are being suppressed and the rest of the window is dropped without a write.
// reason must be a fixed-text constant.
//
// The caller MUST restrict this to ENROLLED points: it creates points/<name>/
// and a process-lifetime registry entry for any name that passes the path-safety
// check, so the directories and the registry are bounded only by the enrolled
// set. The Suppressed field on the suppression record is a best-effort marker
// (an in-process count that resets on restart, not authoritative). A name failing the check yields an error and no record.
func AppendPointRefusal(root, point, reason string, now time.Time) error {
	if err := checkName(point); err != nil {
		return err
	}
	path := PointLedgerPath(root, point)
	st := pointStateFor(path)
	st.mu.Lock()
	defer st.mu.Unlock()

	if st.windowStart.IsZero() || now.Sub(st.windowStart) >= PointRefusalWindow {
		st.windowStart, st.inWindow, st.suppressed = now, 0, 0
	}
	e := PointEvent{Kind: KindPointRefused, Time: now.UTC(), Point: point, Reason: reason}
	switch {
	case st.inWindow < MaxPointRefusalsPerWindow:
		st.inWindow++
	case st.inWindow == MaxPointRefusalsPerWindow:
		st.inWindow++
		st.suppressed++
		e.Reason, e.Suppressed = ReasonPointSuppressed, st.suppressed
	default:
		st.suppressed++
		return nil
	}
	c, err := ledger.Open(path, ledger.Locked)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	e.Prev = c.Prev()
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if len(data) > maxLedgerLineBytes {
		return fmt.Errorf("%w: %d bytes (max %d)", ErrRecordTooLarge, len(data), maxLedgerLineBytes)
	}
	return c.Append(data)
}
