package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/agenthof/agenthof/internal/completeness"
	"github.com/agenthof/agenthof/internal/points"
	"github.com/agenthof/agenthof/internal/sidecar"
)

// cmdAuditReport implements `audit report --point <p> --run <id>`: verify the
// point's reported ledger against the control plane's witnessed admission and
// print the two evidence classes, witnessed and reported, separately. It reads
// local ledgers only; the same points.VerifyReport core is what a serve
// handler would call. Exit: 0 shown without contradiction (including silent
// and incomplete), 1 a refused line, fork or broken chain, 2 usage, bad name or no
// witnessed admission, 6 the point run's anchor proof does not match its
// reported ledger, 7 the anchor could not be verified.
func cmdAuditReport(args []string, out io.Writer) int {
	fs := flag.NewFlagSet("audit report", flag.ContinueOnError)
	point := fs.String("point", "", "execution point name")
	runID := fs.String("run", "", "run id")
	root := fs.String("control-root", ".agenthof", "control root directory (holds points/)")
	asJSON := fs.Bool("json", false, "print the structured result as JSON")
	fs.SetOutput(out)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *point == "" || *runID == "" {
		_, _ = fmt.Fprintln(out, "audit report needs --point and --run")
		return 2
	}
	res, err := points.VerifyReport(*root, *point, *runID)
	if err != nil {
		_, _ = fmt.Fprintf(out, "audit report: %v\n", err)
		if errors.Is(err, points.ErrNotVerifiable) || errors.Is(err, points.ErrBadName) {
			return 2
		}
		return 1
	}
	if res.Witnessed.Integrity != points.IntegrityBroken {
		if wevs, _, werr := points.ReadWitness(*root, *point, *runID); werr == nil || wevs != nil {
			rep := completeness.CheckWitness(wevs)
			res.SetWitnessVerdict(rep.Verdict, rep.Detail)
		}
	}
	if res.Reported.Present && res.Reported.State != points.StateBroken {
		rep := completeness.Check(res.Reported.Events)
		res.SetCompleteness(rep.Verdict, rep.Detail)
	}
	// A point run's anchor proof, when there is one, is checked as a run's is:
	// offline, and worded no stronger than the evidence.
	anchorExit := 0
	anchorLine := ""
	if av, pinned := verifyPointAnchor(*root, *point, *runID, true, 0); av.Found {
		anchorLine = sidecar.Lines(av, sidecar.RenderOptions{Pinned: pinned, Offline: true, OfflineOnly: true, RunID: *runID}) +
			"ledger anchor covers: the reported ledger only; the witnessed record is not anchored\n"
		anchorExit = sidecar.Exit(av)
	}
	if *asJSON {
		b, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			_, _ = fmt.Fprintf(out, "audit report: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintln(out, string(b))
	} else {
		res.Render(out)
		_, _ = fmt.Fprint(out, anchorLine)
	}
	if res.Failed() {
		return 1
	}
	return anchorExit
}
