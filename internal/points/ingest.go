package points

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"time"

	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/ledger"
)

// IngestResult is the outcome of one ingest request. Every decision is a
// result; only an infrastructure failure is an error.
type IngestResult struct {
	// Receipt is the report_received record just written (zero when none).
	Receipt Receipt
	// Accepted counts lines newly appended; AlreadyHeld counts lines that
	// were byte-identical to lines already held.
	Accepted    int
	AlreadyHeld int
	// Refused is true when a line ended the batch; Reason is a fixed text
	// naming the rule, never the point's own words.
	Refused bool
	Reason  string
	// Closed is true when this request wrote run_closed.
	Closed bool
	// NoWitness is true when the run has no witness ledger under this point;
	// a per-point refusal was recorded and nothing else was written.
	NoWitness bool
	// TornCutBytes and TornCutSHA256 report a crash-torn fragment this call
	// removed from the reported ledger before appending (0 and "" when none),
	// so the caller can log exactly what was deleted. The fragment was never
	// receipted.
	TornCutBytes  int64
	TornCutSHA256 string
}

// Ingest takes raw lines of one admitted run's reported ledger, starting at
// the 1-based fromIndex, verifies each against the control plane's witnessed
// admission, appends the exact bytes it accepts to the reported ledger, and
// chains a report_received receipt on the witness ledger. The batch is
// all-or-nothing per line: the valid prefix is kept and receipted, the first
// bad line is refused and recorded, and nothing after it is read.
//
// A line at an already-held index must be byte-identical (counted, not
// written) or it is a fork and is refused with the held bytes untouched. A
// resend that adds nothing to what is already receipted writes no receipt.
//
// The witness ledger's exclusive lock is held for the whole call, which
// serialises concurrent requests for one run; contention surfaces as
// ledger.ErrLockHeld in the returned error.
//
// When the held reported ledger ends in a crash-torn fragment (see
// healTornTail), Ingest first cuts that fragment, under the same lock, and
// reports what it cut on the result.
func Ingest(root, point string, revoked bool, runID string, fromIndex int, lines [][]byte, now time.Time) (IngestResult, error) {
	var res IngestResult
	if fromIndex < 1 {
		return res, fmt.Errorf("points: ingest from index %d: must be at least 1", fromIndex)
	}
	w, err := OpenWitnessExisting(root, point, runID)
	if err != nil {
		if errors.Is(err, ErrWitnessMissing) {
			res.NoWitness = true
			return res, AppendPointRefusal(root, point, ReasonPointRefused, now)
		}
		return res, err
	}
	defer func() { _ = w.Close() }()

	// The witness lock is held, so no writer can interpose between this read
	// and the appends below.
	wevs, _, err := ReadWitness(root, point, runID)
	if err != nil {
		return res, fmt.Errorf("reading witness ledger: %w", err)
	}
	adm := wevs[0]
	if adm.Point != point {
		return res, fmt.Errorf("run %s: admission names point %q, not %q", runID, adm.Point, point)
	}
	var last Receipt
	closed := false
	for _, e := range wevs[1:] {
		switch e.Kind {
		case KindReportReceived:
			if e.ThroughIndex >= last.ThroughIndex {
				last = Receipt{ThroughIndex: e.ThroughIndex, HeadAfter: e.HeadAfter}
			}
		case KindRunClosed:
			closed = true
		}
	}

	path := ReportedPath(root, point, runID)
	heldCount, err := countLines(path)
	if err != nil {
		return res, err
	}
	if heldCount < last.ThroughIndex {
		return res, fmt.Errorf("reported ledger holds %d lines but the witness recorded receiving %d", heldCount, last.ThroughIndex)
	}

	st, err := openReported(path, last, heldCount, fromIndex)
	var torn *ledger.TornError
	if errors.As(err, &torn) {
		// Only a torn open pays for the heal's full read; a clean open never does.
		cut, sum, herr := healTornTail(path, last)
		if herr != nil {
			return res, herr
		}
		if cut > 0 {
			res.TornCutBytes, res.TornCutSHA256 = cut, sum
			if heldCount, err = countLines(path); err != nil {
				return res, err
			}
			st, err = openReported(path, last, heldCount, fromIndex)
		}
	}
	if err != nil {
		return res, err
	}
	defer st.close()
	held := len(st.recs)

	prior := st.prior
	// covered is the highest index this request vouches for (held-identical or
	// newly appended), with the chain head at it.
	covered, coveredHead := 0, ""
	terminal, termStatus := false, ""
	mark := func(idx int, raw []byte, e engine.Event) {
		sum := sha256.Sum256(raw)
		covered, coveredHead = idx, hex.EncodeToString(sum[:])
		terminal = e.Type == "workflow_finished" || (idx == 1 && e.Type == "run_refused")
		termStatus = e.Status
		if termStatus == "" {
			termStatus = e.Type
		}
	}
	// The held bytes, not the witness's stored state, say where the ledger
	// stands: lines held past the last receipt (a crash between append and
	// receipt) and a terminal at the held tail are healed by whichever
	// request comes next, even one that carries no lines.
	if heldCount > 0 && len(prior) > 0 {
		mark(heldCount, st.lastRaw, prior[len(prior)-1])
	}
	refuse := func(reason string) {
		res.Refused, res.Reason = true, reason
	}

	if fromIndex > heldCount+1 {
		refuse(ReasonReportChain) // a gap: the lines between are not held
	}
	for i := 0; i < len(lines) && !res.Refused; i++ {
		idx := fromIndex + i
		line := lines[i]
		if idx <= held {
			if !bytes.Equal(line, st.recs[idx-1].Raw) {
				refuse(ReasonReportChain) // a fork at a held index
				break
			}
			res.AlreadyHeld++ // the held tail is already accounted for above
			continue
		}
		e, why := judgeIncoming(adm, prior, line, st.prev())
		if why != "" {
			refuse(why)
			break
		}
		if err := st.append(line); err != nil {
			var pe *fs.PathError
			if errors.As(err, &pe) {
				return res, fmt.Errorf("appending to reported ledger: %w", err)
			}
			refuse(ReasonReportChain)
			break
		}
		res.Accepted++
		prior = append(prior, e)
		mark(idx, line, e)
	}

	if covered > last.ThroughIndex {
		late := now.After(adm.ExpiresAt)
		if err := w.AppendReportReceived(covered, coveredHead, now, late, revoked); err != nil {
			return res, fmt.Errorf("recording receipt: %w", err)
		}
		res.Receipt = Receipt{ThroughIndex: covered, HeadAfter: coveredHead, Late: late, AfterRevocation: revoked}
	}
	if res.Refused {
		if err := w.AppendReportRefused(res.Reason); err != nil {
			return res, fmt.Errorf("recording refusal: %w", err)
		}
	}
	if terminal && !closed {
		if err := w.AppendClosed(covered, coveredHead, termStatus); err != nil {
			return res, fmt.Errorf("recording close: %w", err)
		}
		res.Closed = true
	}
	return res, nil
}

// reportedState is the reported ledger opened for append, with what the
// request needs to judge against it.
type reportedState struct {
	path string
	// chain is nil while the file does not exist: it is created by the first
	// accepted append, so a request that accepts nothing leaves no file.
	chain *ledger.Chain
	// lastRaw is the last held line (nil when none are held).
	lastRaw []byte
	// recs and events hold the held lines when the ledger was read from
	// genesis (nil on a forward resume, which reads none of them).
	recs   []ledger.Record
	events []engine.Event
	// prior is the accepted events so far: every held event, or on a forward
	// resume just the last one, which is all the rules look at.
	prior []engine.Event
}

func (st *reportedState) prev() string {
	if st.chain == nil {
		return ""
	}
	return st.chain.Prev()
}

func (st *reportedState) append(line []byte) error {
	if st.chain == nil {
		c, err := ledger.Open(st.path, ledger.Locked)
		if err != nil {
			return &fs.PathError{Op: "open", Path: st.path, Err: err}
		}
		st.chain = c
	}
	return st.chain.Append(line)
}

func (st *reportedState) close() {
	if st.chain != nil {
		_ = st.chain.Close()
	}
}

// healTornTail cuts a crash-torn fragment off the reported ledger so the next
// append continues from the last whole record. The caller holds the run's
// witness lock and calls this only after opening the ledger reported a torn
// tail. It returns the bytes cut and their sha256 (0 and "" when it did not
// cut).
//
// Why this removes no witnessed evidence: a crash leaves the final write
// partial, so no receipt can cover it and the control plane never acknowledged
// those bytes. Every whole record before the fragment keeps its exact bytes,
// including whole records not yet receipted.
//
// It cuts only when all of these hold, checked before anything is touched:
//   - the run already has a receipt, and the whole records before the fragment
//     reproduce that receipt's head at its index (a ledger shorter than, or
//     disagreeing with, a receipt is acknowledged data missing or changed);
//   - the fragment has the crash signature: it does not end in a newline, or it
//     contains a NUL byte. A complete newline-terminated line that fails to
//     parse is not a crash fragment and is left for an operator.
//
// Otherwise the file stays byte-for-byte as it was and the open path's error
// stands. A chain broken before the final record is not a torn tail and is
// never healed.
func healTornTail(path string, last Receipt) (int64, string, error) {
	if last.ThroughIndex == 0 {
		return 0, "", nil
	}
	recs, _, err := ledger.ReadVerify(path, ledger.Unlocked)
	var te *ledger.TornError
	if !errors.As(err, &te) || len(recs) < last.ThroughIndex {
		return 0, "", nil
	}
	sum := sha256.Sum256(recs[last.ThroughIndex-1].Raw)
	if hex.EncodeToString(sum[:]) != last.HeadAfter {
		return 0, "", nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, "", err
	}
	if te.Offset < 0 || te.Offset >= int64(len(data)) {
		return 0, "", nil
	}
	frag := data[te.Offset:]
	if frag[len(frag)-1] == '\n' && bytes.IndexByte(frag, 0) < 0 {
		return 0, "", nil
	}
	cut := sha256.Sum256(frag)
	if err := ledger.TruncateTornTail(path, te.Offset); err != nil {
		return 0, "", fmt.Errorf("healing torn reported ledger: %w", err)
	}
	return int64(len(frag)), hex.EncodeToString(cut[:]), nil
}

// openReported opens the reported ledger for append. A pure forward append
// after a receipt resumes at the receipted head without re-reading the prefix;
// anything else (no receipt, an overlap with held lines, or a held tail no
// receipt covers) is read and verified from genesis, which also yields the
// held bytes to compare against.
func openReported(path string, last Receipt, heldCount, fromIndex int) (*reportedState, error) {
	if last.ThroughIndex > 0 && heldCount == last.ThroughIndex && fromIndex == heldCount+1 {
		c, err := ledger.OpenResume(path, ledger.Locked, ledger.Head{Hash: last.HeadAfter, Count: last.ThroughIndex})
		if err == nil {
			raw, lerr := lastLine(path)
			if lerr == nil {
				var e engine.Event
				if lerr = json.Unmarshal(raw, &e); lerr == nil {
					return &reportedState{path: path, chain: c, lastRaw: raw, prior: []engine.Event{e}}, nil
				}
			}
			_ = c.Close()
			return nil, fmt.Errorf("reading reported ledger tail: %w", lerr)
		}
		if !errors.Is(err, ledger.ErrResumeMismatch) {
			return nil, err
		}
	}
	if heldCount == 0 {
		if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
			return &reportedState{path: path}, nil
		}
	}
	c, err := ledger.Open(path, ledger.Locked)
	if err != nil {
		return nil, fmt.Errorf("opening reported ledger: %w", err)
	}
	recs, _, err := ledger.ReadVerify(path, ledger.Unlocked)
	if err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("reading reported ledger: %w", err)
	}
	// The held ledger must reproduce the head the witness recorded at its
	// last receipt; a self-consistent chain that disagrees is a fork at rest.
	if k := last.ThroughIndex; k > 0 {
		sum := sha256.Sum256(recs[k-1].Raw)
		if hex.EncodeToString(sum[:]) != last.HeadAfter {
			_ = c.Close()
			return nil, fmt.Errorf("reported ledger does not reproduce the head recorded at line %d", k)
		}
	}
	events := make([]engine.Event, len(recs))
	for i, r := range recs {
		if err := json.Unmarshal(r.Raw, &events[i]); err != nil {
			_ = c.Close()
			return nil, fmt.Errorf("reported ledger line %d is not an event: %w", i+1, err)
		}
	}
	var lastRaw []byte
	if len(recs) > 0 {
		lastRaw = recs[len(recs)-1].Raw
	}
	return &reportedState{path: path, chain: c, recs: recs, events: events, lastRaw: lastRaw, prior: append([]engine.Event(nil), events...)}, nil
}

// judgeIncoming applies the line-level rules to one new line: size, strict
// parse, shape, the admission rules, and the chain link to head. It returns
// the decoded event, or a fixed reason when the line is refused.
func judgeIncoming(adm WitnessEvent, prior []engine.Event, line []byte, head string) (engine.Event, string) {
	var e engine.Event
	// A line is one physical line: Append writes it as given, so an embedded
	// newline would split it into two records and break the chain.
	if len(line) > maxLedgerLineBytes || bytes.IndexByte(line, '\n') >= 0 {
		return e, ReasonReportMalformed
	}
	if err := StrictParseReportedLine(line); err != nil {
		return e, ReasonReportMalformed
	}
	if err := json.Unmarshal(line, &e); err != nil {
		return e, ReasonReportMalformed
	}
	// The ledger's own key and shape guard (non-canonical top-level keys, no
	// "prev"), dry-run so a line it would reject never creates the file.
	// Only a parse failure counts here; the link to the head is checked below.
	var le *ledger.LinkError
	if _, err := ledger.NewLinkVerifier().Step(line); errors.As(err, &le) && le.Kind == ledger.LinkParse {
		return e, ReasonReportMalformed
	}
	if why := judgeLine(adm, prior, e); why != "" {
		return e, why
	}
	var link struct {
		Prev *string         `json:"prev"`
		Seq  json.RawMessage `json:"seq"`
	}
	if err := json.Unmarshal(line, &link); err != nil || link.Prev == nil || *link.Prev != head || link.Seq != nil {
		return e, ReasonReportChain
	}
	return e, ""
}

// Cursor is where a point resuming a stream should continue: the reported
// ledger's held line count and chain head (0 and "" when nothing is held),
// derived from the held bytes. A torn tail is not counted.
func Cursor(root, point, runID string) (held int, head string, err error) {
	if err := checkName(point); err != nil {
		return 0, "", err
	}
	if err := checkName(runID); err != nil {
		return 0, "", err
	}
	recs, h, verr := ledger.ReadVerify(ReportedPath(root, point, runID), ledger.Unlocked)
	if verr != nil {
		var te *ledger.TornError
		switch {
		case errors.Is(verr, fs.ErrNotExist):
			return 0, "", nil
		case errors.As(verr, &te):
			return len(recs), h.Hash, nil
		}
		return 0, "", fmt.Errorf("reading reported ledger: %w", verr)
	}
	return len(recs), h.Hash, nil
}

// RunStatus is where the control plane stands on a run, read from its witness
// ledger: the highest line index it has receipted and whether it has closed the
// run. A torn witness tail is a write in flight and is not counted.
func RunStatus(root, point, runID string) (receipted int, closed bool, err error) {
	wevs, _, rerr := ReadWitness(root, point, runID)
	if rerr != nil {
		var te *ledger.TornError
		if !errors.As(rerr, &te) {
			return 0, false, fmt.Errorf("reading witness ledger: %w", rerr)
		}
	}
	for _, e := range wevs {
		switch e.Kind {
		case KindReportReceived:
			receipted = max(receipted, e.ThroughIndex)
		case KindRunClosed:
			closed = true
		}
	}
	return receipted, closed, nil
}

// countLines counts the newline-terminated lines in path (0 when absent).
func countLines(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, 64<<10)
	n := 0
	for {
		k, err := f.Read(buf)
		n += bytes.Count(buf[:k], []byte{'\n'})
		if errors.Is(err, io.EOF) {
			return n, nil
		}
		if err != nil {
			return 0, err
		}
	}
}

// lastLine returns the final newline-terminated line of path, reading
// backward so the cost is the last record's size, not the file's.
func lastLine(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := st.Size()
	if size == 0 {
		return nil, errors.New("reported ledger is empty")
	}
	end := size - 1 // exclude the final newline
	start := end
	var tail []byte
	for chunk := int64(4096); ; chunk *= 2 {
		n := min(chunk, start)
		start -= n
		buf := make([]byte, n, n+int64(len(tail)))
		if _, err := f.ReadAt(buf, start); err != nil {
			return nil, err
		}
		tail = append(buf, tail...)
		if i := bytes.LastIndexByte(tail, '\n'); i >= 0 {
			return tail[i+1:], nil
		}
		if start == 0 {
			return tail, nil
		}
	}
}
