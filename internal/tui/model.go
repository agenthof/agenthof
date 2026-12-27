package tui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/list"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/clientenv"
)

type screen int

const (
	screenList screen = iota
	screenDetail
)

type viewMode int

const (
	modeEvents viewMode = iota
	modeAudit
	modeReceipt
	modeAnswer
)

func (v viewMode) String() string {
	switch v {
	case modeAudit:
		return "audit"
	case modeReceipt:
		return "receipt"
	case modeAnswer:
		return "answer"
	}
	return "events"
}

// Styles. Only the verdict region uses green, and only for a verified and
// complete run; nothing in the event viewport is coloured.
var (
	titleStyle    = lipgloss.NewStyle().Bold(true)
	dimStyle      = lipgloss.NewStyle().Faint(true)
	cleanStyle    = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("2"))
	notCleanStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("1"))
	pendingStyle  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("3"))
)

// Messages. Every message from a detail load carries the generation it was
// started in, so a late reply from a view the user has left is dropped.
type (
	runListMsg struct {
		runs []apiclient.RunSummary
		err  error
	}
	runStatusMsg struct {
		gen     int
		st      apiclient.RunStatus
		err     error
		refresh bool // only update the status word, after a live close
	}
	snapshotMsg struct {
		gen int
		re  apiclient.RunEvents
		err error
	}
	eventMsg struct {
		gen            int
		line           string
		role, workflow string
	}
	retryMsg struct {
		gen int
		err error
	}
	openMsg   struct{ gen int }
	closedMsg struct {
		gen int
		out CloseOutcome
	}
	subViewMsg struct {
		gen  int
		mode viewMode
		text string
		err  error
	}
)

type runItem struct{ id, status string }

func (i runItem) Title() string       { return oneLine(i.id) }
func (i runItem) Description() string { return oneLine(i.status) }
func (i runItem) FilterValue() string { return oneLine(i.id) }

// Model is the interactive run viewer: a list of runs and a detail view that
// follows a run live or reads it as a snapshot. It only reads.
type Model struct {
	ctx    context.Context
	client *apiclient.Client

	width, height int
	screen        screen

	list      list.Model
	listLoad  bool
	listErr   string
	listEmpty bool

	// Detail state.
	gen      int
	runID    string
	status   string
	role, wf string
	mode     viewMode
	vp       viewport.Model
	lines    []string // rendered event lines, gutter-led
	sub      []string // body of the audit/receipt/answer view
	subNote  string   // mapped not-available state for that view
	outcome  *CloseOutcome
	unterm   bool
	// statusOK: the run's status was read after its verdict and is not
	// incomplete. statusBad: that read failed. Green needs statusOK.
	statusOK, statusBad bool
	live                bool
	retryErr            error
	retrying            bool
	loadErr             string
	loading             bool
	cancel              context.CancelFunc
	liveEvents          <-chan tea.Msg
}

// New returns the viewer. With a runID it opens that run's detail view first;
// with "" it opens the run list. ctx bounds every request the viewer makes.
func New(ctx context.Context, client *apiclient.Client, runID string) Model {
	l := list.New(nil, list.NewDefaultDelegate(), 80, 20)
	l.Title = "Runs"
	l.DisableQuitKeybindings()
	l.SetShowStatusBar(false)
	m := Model{ctx: ctx, client: client, width: 80, height: 24, list: l, listLoad: true}
	m.vp = viewport.New(80, 10)
	if runID != "" {
		m.beginDetail(runID)
	}
	m.relayout()
	return m
}

// Init starts the first loads.
func (m Model) Init() tea.Cmd {
	cmds := []tea.Cmd{m.loadList()}
	if m.screen == screenDetail {
		cmds = append(cmds, m.loadStatus(false))
	}
	return tea.Batch(cmds...)
}

func (m Model) loadList() tea.Cmd {
	ctx, client := m.ctx, m.client
	return func() tea.Msg {
		rl, err := client.ListRuns(ctx)
		return runListMsg{runs: rl.Runs, err: err}
	}
}

func (m Model) loadStatus(refresh bool) tea.Cmd {
	ctx, client, gen, id := m.ctx, m.client, m.gen, m.runID
	return func() tea.Msg {
		st, err := client.GetRun(ctx, id)
		return runStatusMsg{gen: gen, st: st, err: err, refresh: refresh}
	}
}

func (m Model) loadSnapshot() tea.Cmd {
	ctx, client, gen, id := m.ctx, m.client, m.gen, m.runID
	return func() tea.Msg {
		re, err := client.Events(ctx, id)
		return snapshotMsg{gen: gen, re: re, err: err}
	}
}

func (m Model) loadSub(mode viewMode) tea.Cmd {
	ctx, client, gen, id := m.ctx, m.client, m.gen, m.runID
	return func() tea.Msg {
		var text string
		var err error
		switch mode {
		case modeAudit:
			var ar apiclient.AuditResult
			ar, err = client.Audit(ctx, id)
			text = ar.Text
		case modeReceipt:
			var rr apiclient.ReceiptResult
			rr, err = client.Receipt(ctx, id)
			text = rr.Text
		case modeAnswer:
			text, err = client.Answer(ctx, id)
		}
		return subViewMsg{gen: gen, mode: mode, text: text, err: err}
	}
}

// beginDetail resets the detail state for a new run and bumps the generation.
func (m *Model) beginDetail(runID string) {
	m.stopFollow()
	m.gen++
	m.screen = screenDetail
	m.runID, m.status, m.role, m.wf = runID, "", "", ""
	m.mode = modeEvents
	m.lines, m.sub, m.subNote = nil, nil, ""
	m.outcome, m.unterm = nil, false
	m.statusOK, m.statusBad = false, false
	m.live, m.retrying, m.retryErr = false, false, nil
	m.loadErr, m.loading = "", true
	m.vp.SetContent("")
	m.vp.GotoTop()
}

// stopFollow cancels the live follow's request context, which also ends its
// waits, so an idle stream is closed and its goroutine returns.
func (m *Model) stopFollow() {
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	m.liveEvents = nil
	m.live = false
}

// startFollow runs follow in a goroutine and returns a command that delivers
// its output one message at a time. The model never waits on the network.
func (m *Model) startFollow() tea.Cmd {
	ctx, cancel := context.WithCancel(m.ctx)
	m.cancel = cancel
	m.live = true
	ch := make(chan tea.Msg, 64)
	m.liveEvents = ch
	client, gen, id := m.client, m.gen, m.runID
	send := func(msg tea.Msg) bool {
		select {
		case ch <- msg:
			return true
		case <-ctx.Done():
			return false
		}
	}
	go func() {
		defer close(ch)
		out := followRaw(ctx, ctx, client, id, 0, func(raw []byte) {
			line, role, wf := describeEvent(raw)
			send(eventMsg{gen: gen, line: line, role: role, workflow: wf})
		}, func(err error) {
			send(retryMsg{gen: gen, err: err})
		}, func() {
			send(openMsg{gen: gen})
		})
		send(closedMsg{gen: gen, out: out})
	}()
	return waitLive(ch)
}

func waitLive(ch <-chan tea.Msg) tea.Cmd {
	return func() tea.Msg {
		msg, ok := <-ch
		if !ok {
			return nil
		}
		return msg
	}
}

// describeEvent renders one raw event, and returns the role and workflow if
// it is the workflow_started event.
func describeEvent(raw []byte) (line, role, wf string) {
	line = renderEvent(raw)
	var h struct {
		Type    string `json:"type"`
		Binding struct {
			Role     string `json:"role"`
			Workflow string `json:"workflow"`
		} `json:"binding"`
	}
	if json.Unmarshal(raw, &h) == nil && h.Type == "workflow_started" {
		role, wf = oneLine(h.Binding.Role), oneLine(h.Binding.Workflow)
	}
	return line, role, wf
}

// Update handles input and results. Nothing here does I/O.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.relayout()
		return m, nil

	case tea.KeyMsg:
		return m.updateKey(msg)

	case runListMsg:
		m.listLoad = false
		m.listErr, m.listEmpty = "", false
		if msg.err != nil {
			m.listErr = describeLoadError(msg.err)
			m.list.SetItems(nil)
			return m, nil
		}
		items := make([]list.Item, len(msg.runs))
		for i, r := range msg.runs {
			items[i] = runItem{id: r.RunID, status: r.Status}
		}
		m.listEmpty = len(items) == 0
		return m, m.list.SetItems(items)

	case runStatusMsg:
		if msg.gen != m.gen {
			return m, nil
		}
		if msg.err != nil {
			if msg.refresh {
				// The verdict stands, but the run's status was not confirmed.
				m.statusBad = true
			} else {
				m.loading = false
				m.loadErr = describeLoadError(msg.err)
			}
			m.relayout()
			return m, nil
		}
		m.status = msg.st.Status
		if msg.refresh {
			m.statusOK, m.statusBad = true, false
			// A run whose ledger has no terminal event is never clean,
			// whatever the closing frame said.
			if m.status == apiclient.StatusIncomplete {
				m.unterm = true
				if m.outcome != nil {
					m.outcome.Completeness = apiclient.CompletenessUnterminated
				}
			}
			m.relayout()
			return m, nil
		}
		m.loading = false
		if apiclient.Active(msg.st.Status) {
			cmd := m.startFollow()
			m.relayout() // after live is set: the status region gains a line
			return m, cmd
		}
		m.relayout()
		return m, m.loadSnapshot()

	case snapshotMsg:
		if msg.gen != m.gen {
			return m, nil
		}
		if msg.err != nil {
			m.loadErr = describeLoadError(msg.err)
			m.relayout()
			return m, nil
		}
		for _, ev := range msg.re.Events {
			raw, err := json.Marshal(ev)
			if err != nil {
				m.lines = append(m.lines, eventGutter+"? (event could not be rendered)")
				continue
			}
			line, role, wf := describeEvent(raw)
			m.lines = append(m.lines, line)
			m.noteRoleWorkflow(role, wf)
		}
		o := snapshotOutcome(msg.re, m.status)
		m.outcome = &o
		m.statusOK = true // the status was read before the snapshot
		m.unterm = m.status == apiclient.StatusIncomplete
		m.relayout()
		return m, nil

	case eventMsg:
		if msg.gen != m.gen {
			return m, nil
		}
		m.retrying = false
		m.lines = append(m.lines, msg.line)
		m.noteRoleWorkflow(msg.role, msg.workflow)
		m.refreshBody(true)
		return m, waitLive(m.liveEvents)

	case openMsg:
		if msg.gen != m.gen {
			return m, nil
		}
		m.retrying = false
		m.relayout()
		return m, waitLive(m.liveEvents)

	case retryMsg:
		if msg.gen != m.gen {
			return m, nil
		}
		m.retrying, m.retryErr = true, msg.err
		m.relayout()
		return m, waitLive(m.liveEvents)

	case closedMsg:
		if msg.gen != m.gen {
			return m, nil
		}
		m.stopFollow()
		m.retrying, m.loading = false, false
		o := msg.out
		m.outcome = &o
		m.statusOK, m.statusBad = false, false
		m.relayout()
		if o.Kind == KindClosed || o.Kind == KindNoVerdict {
			return m, m.loadStatus(true)
		}
		return m, nil

	case subViewMsg:
		if msg.gen != m.gen || msg.mode != m.mode {
			return m, nil
		}
		m.sub, m.subNote = nil, ""
		if msg.err != nil {
			m.subNote = describeSubError(msg.mode, msg.err)
		} else {
			m.sub = bodyLines(msg.text)
		}
		m.refreshBody(false)
		return m, nil
	}
	return m, nil
}

func (m *Model) noteRoleWorkflow(role, wf string) {
	if m.role == "" && role != "" {
		m.role = role
	}
	if m.wf == "" && wf != "" {
		m.wf = wf
	}
}

func (m Model) updateKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	if key == "ctrl+c" {
		m.stopFollow()
		return m, tea.Quit
	}
	if m.screen == screenList {
		if m.list.FilterState() == list.Filtering {
			var cmd tea.Cmd
			m.list, cmd = m.list.Update(msg)
			return m, cmd
		}
		switch key {
		case "q":
			return m, tea.Quit
		case "r":
			m.listLoad = true
			return m, m.loadList()
		case "enter":
			it, ok := m.list.SelectedItem().(runItem)
			if !ok {
				return m, nil
			}
			m.beginDetail(it.id)
			m.relayout()
			return m, m.loadStatus(false)
		}
		var cmd tea.Cmd
		m.list, cmd = m.list.Update(msg)
		return m, cmd
	}

	switch key {
	case "q":
		m.stopFollow()
		return m, tea.Quit
	case "esc", "backspace":
		m.stopFollow()
		m.gen++ // late replies for this run are dropped
		m.screen = screenList
		m.relayout()
		return m, nil
	case "e":
		m.mode = modeEvents
		m.refreshBody(false)
		return m, nil
	case "a", "r", "n":
		mode := map[string]viewMode{"a": modeAudit, "r": modeReceipt, "n": modeAnswer}[key]
		m.mode = mode
		m.sub, m.subNote = nil, "loading…"
		m.refreshBody(false)
		return m, m.loadSub(mode)
	}
	var cmd tea.Cmd
	m.vp, cmd = m.vp.Update(msg)
	return m, cmd
}

// bodyLines splits server text into lines, sanitized. They are wrapped and
// gutter-led when drawn.
func bodyLines(text string) []string {
	text = clientenv.SanitizeForTerminal(text)
	text = strings.ReplaceAll(text, "\t", "    ")
	text = strings.ReplaceAll(text, "\r", "")
	return strings.Split(strings.TrimRight(text, "\n"), "\n")
}

// describeLoadError maps a read failure to a state the user can act on.
func describeLoadError(err error) string {
	var se *apiclient.StatusError
	switch {
	case errors.Is(err, apiclient.ErrUnauthorized):
		return "token rejected - restart with a current token"
	case errors.As(err, &se) && se.Code == 404:
		return "not found on this server"
	case errors.Is(err, context.Canceled):
		return "stopped"
	}
	return "could not read from the server: " + oneLine(err.Error())
}

// describeSubError maps an Answer/Receipt/Audit failure to an explicit state.
func describeSubError(mode viewMode, err error) string {
	var se *apiclient.StatusError
	if errors.Is(err, apiclient.ErrUnauthorized) {
		return describeLoadError(err)
	}
	if errors.As(err, &se) {
		switch mode {
		case modeAnswer:
			switch se.Code {
			case 404:
				return "answer not available: this run is not hosted on this server (404)"
			case 403:
				return "answer not available: this run belongs to another invoker (403)"
			case 409:
				return "answer not available: the run is still active or has no answer (409)"
			case 410:
				return "answer not available: the answer has been pruned (410)"
			}
		case modeReceipt:
			switch se.Code {
			case 400:
				return "receipt not available: this is not an ask run (400)"
			case 404:
				return "receipt not available: this run is not hosted on this server (404)"
			}
		case modeAudit:
			if se.Code == 404 {
				return "audit not available: this run is not hosted on this server (404)"
			}
		}
		return fmt.Sprintf("%s not available: the server answered %d", mode, se.Code)
	}
	return describeLoadError(err)
}

// fit truncates a line to the given display width, so the terminal can never
// wrap one row's content onto a fresh row. Wrapped text is the one way an
// event row could end up looking like a line of the verdict region.
func fit(s string, w int) string {
	if w < 1 {
		w = 1
	}
	return truncateCells(s, w, "…")
}

// refreshBody rebuilds the viewport content for the current mode. follow
// keeps the view pinned to the newest line when it was already at the end.
func (m *Model) refreshBody(follow bool) {
	atEnd := m.vp.AtBottom()
	src := m.lines
	if m.mode != modeEvents {
		src = m.sub
	}
	rows := make([]string, 0, len(src)+1)
	for _, l := range src {
		if m.mode == modeEvents {
			// An event row is cut to the width, never wrapped.
			rows = append(rows, fit(l, m.vp.Width))
			continue
		}
		// Prose is wrapped, with the gutter on every continuation row so no
		// wrapped row can start the way the verdict line does.
		for _, part := range wrapCells(l, m.vp.Width-len(eventGutter)) {
			rows = append(rows, fit(eventGutter+part, m.vp.Width))
		}
	}
	if m.mode != modeEvents && m.subNote != "" {
		rows = append(rows, fit("-- "+m.subNote, m.vp.Width))
	}
	m.vp.SetContent(strings.Join(rows, "\n"))
	if follow && atEnd {
		m.vp.GotoBottom()
	}
}

// relayout sizes the viewport between the header and the status region.
func (m *Model) relayout() {
	m.list.SetSize(m.width, max(m.height-1, 1))
	m.vp.Width = max(m.width, 1)
	h := m.height - len(m.headerLines()) - len(m.statusLines())
	m.vp.Height = max(h, 1)
	m.refreshBody(false)
}

func (m Model) headerLines() []string {
	st := m.status
	if st == "" {
		st = "loading"
	}
	h := []string{titleStyle.Render(fit("run "+oneLine(m.runID), m.width))}
	meta := "status: " + oneLine(st) + "   view: " + m.mode.String()
	if m.role != "" || m.wf != "" {
		meta += "   role: " + fit(m.role, 40) + "   workflow: " + fit(m.wf, 40)
	}
	return append(h, dimStyle.Render(fit(meta, m.width)))
}

// statusLines is the verdict region. Its text comes from the close outcome
// and from constants, never from an event row.
func (m Model) statusLines() []string {
	var out []string
	add := func(st lipgloss.Style, s string) { out = append(out, st.Render(fit(s, m.width))) }
	switch {
	case m.loadErr != "":
		add(notCleanStyle, "NOT VERIFIED - "+m.loadErr)
	case m.loading:
		add(pendingStyle, "loading…")
	case m.outcome != nil:
		o := *m.outcome
		switch {
		case isClean(o) && m.statusOK:
			add(cleanStyle, "VERIFIED ("+verdictScope+")")
		case isClean(o) && m.statusBad:
			add(notCleanStyle, "NOT VERIFIED - the run's status could not be confirmed")
		case isClean(o):
			add(pendingStyle, "confirming run status… not yet verified")
		default:
			add(notCleanStyle, "NOT VERIFIED")
		}
		if m.unterm {
			add(notCleanStyle, "UNTERMINATED: the run's ledger has no terminal event")
		}
		out = append(out, fit(closingLine(o), m.width))
	case m.retrying:
		add(pendingStyle, "reconnecting… not yet verified; last error: "+oneLine(fmt.Sprint(m.retryErr)))
	case m.live:
		add(pendingStyle, "following live - not yet verified")
	}
	return append(out, dimStyle.Render(fit("e events  a audit  r receipt  n answer  esc runs  q quit", m.width)))
}

// bodyRows is the viewport's rows with the viewport's own right padding
// removed. The viewport pads each row to the width by its grapheme-cluster
// width, which can undercount a row of wide runes and push the padding past
// the edge, so a padded row could wrap; the rows themselves are already cut to
// the width by cell count.
func (m Model) bodyRows() []string {
	rows := strings.Split(m.vp.View(), "\n")
	for i, r := range rows {
		rows[i] = strings.TrimRight(r, " ")
	}
	return rows
}

// View renders the current screen.
func (m Model) View() string {
	if m.screen == screenList {
		return m.listView()
	}
	parts := append([]string{}, m.headerLines()...)
	parts = append(parts, m.bodyRows()...)
	parts = append(parts, m.statusLines()...)
	return strings.Join(parts, "\n")
}

func (m Model) listView() string {
	switch {
	case m.listLoad:
		return titleStyle.Render("Runs") + "\n\nloading…"
	case m.listErr != "":
		return titleStyle.Render("Runs") + "\n\n" + notCleanStyle.Render(fit(m.listErr, m.width)) + "\n\n" + dimStyle.Render("r retry  q quit")
	case m.listEmpty:
		return titleStyle.Render("Runs") + "\n\nno runs on this server yet\n\n" + dimStyle.Render("r reload  q quit")
	}
	return m.list.View()
}
