// Command agenthof-tui is the read-first terminal viewer for a running
// `agenthof serve`. It lives in its own binary so the engine binary does not
// link the terminal UI stack.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"

	tea "github.com/charmbracelet/bubbletea"
	"golang.org/x/term"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/clientenv"
	"github.com/agenthof/agenthof/internal/tui"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run is the testable core of main: it returns the process exit code.
func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("agenthof-tui", flag.ContinueOnError)
	fs.SetOutput(stderr)
	server := fs.String("server", "", "agenthof serve base URL (env AGENTHOF_SERVER)")
	token := fs.String("token", "", "bearer token for the server (env AGENTHOF_TOKEN)")
	plain := fs.Bool("plain", false, "print a run's events and verdict as plain text (requires --run)")
	runID := fs.String("run", "", "open this run directly; omit to list runs")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	base := clientenv.ServerBase(*server)
	if base == "" {
		_, _ = fmt.Fprintln(stderr, "agenthof-tui: --server (or AGENTHOF_SERVER) is required")
		return 2
	}
	tok := clientenv.ServerToken(*token)
	clientenv.WarnInsecureServer(base, stderr)
	client := apiclient.New(base, tok, nil)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	stdoutFile, isFile := stdout.(*os.File)
	interactive := isFile && term.IsTerminal(int(stdoutFile.Fd()))

	if *plain || !interactive {
		if *runID == "" {
			_, _ = fmt.Fprintln(stderr, "agenthof-tui: plain output needs a specific run: pass --run <id>")
			return 2
		}
		return tui.RunPlain(ctx, client, *runID, stdout, stderr)
	}

	if _, err := tea.NewProgram(tui.New(ctx, client, *runID), tea.WithContext(ctx), tea.WithAltScreen()).Run(); err != nil {
		_, _ = fmt.Fprintf(stderr, "agenthof-tui: %v\n", err)
		return 1
	}
	return 0
}
