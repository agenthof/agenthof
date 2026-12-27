package tui

import (
	"context"
	"io"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/agenthof/agenthof/internal/apiclient"
)

// Terminal autowrap (DECAWM) off and on.
const (
	autowrapOff = "\x1b[?7l"
	autowrapOn  = "\x1b[?7h"
)

// Run drives the interactive viewer on the terminal behind out until the user
// quits or ctx ends. in is the key input; nil reads the terminal.
//
// Run turns the terminal's autowrap off for the session and back on when it
// returns. The viewer cuts every row to the terminal width by its own estimate
// of how many cells each rune takes, but the terminal draws by its own width
// table, which no estimate can be sure to match. With autowrap on, a row the
// terminal draws wider than estimated continues on the next row at column 0,
// which is where the closing line starts; with it off the same row is clipped
// at the right edge. So whether untrusted text can reach column 0 does not
// depend on the estimate. Autowrap is switched before the alternate screen is
// entered and restored after it is left, so a terminal that saves the mode
// with the cursor still ends with it on.
//
// What this does not cover: a terminal that ignores the autowrap mode falls
// back to the estimate alone; a process killed before Run returns leaves
// autowrap off (the shell's `reset` or `tput smam` turns it back on); and the
// order of cells is the order of the text, so a terminal that reorders
// right-to-left text for display is outside it. Plain mode (RunPlain) writes
// no terminal control at all and is not covered either: its lines are as long
// as their events, a terminal or pager wraps them as it likes, and what it
// offers instead is the closing line as the last line of output, the verdict
// on the error stream, and the exit code.
func Run(ctx context.Context, client *apiclient.Client, runID string, in io.Reader, out io.Writer) error {
	opts := []tea.ProgramOption{tea.WithContext(ctx), tea.WithAltScreen(), tea.WithOutput(out)}
	if in != nil {
		opts = append(opts, tea.WithInput(in))
	}
	_, _ = io.WriteString(out, autowrapOff)
	defer func() { _, _ = io.WriteString(out, autowrapOn) }()
	_, err := tea.NewProgram(New(ctx, client, runID), opts...).Run()
	return err
}
