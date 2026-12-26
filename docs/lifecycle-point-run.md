# The life of a run at an execution point

One run, from `agenthof run --control-plane` on an execution point, through
the control plane admitting it, the run executing locally, its ledger
streaming back with receipts, and the two-class record you read afterwards.
A run that spawns children, and `ask`, do this for every run in the tree.
This is the journey of a run whose *record* lives in two places. For the run
itself, see [`lifecycle.md`](lifecycle.md). For the control plane that admits
and adopts configuration, see [`control-plane-lifecycle.md`](control-plane-lifecycle.md).
For the rules behind it, see Articles I, III and VI of
[`constitution.md`](constitution.md).

Everything below describes what ships **today**. Where something is reserved
for later, it says so; only shipped behavior is a guarantee.

## Two machines, two records

An *execution point* is a host that runs agents. The *control plane* is the
host that decides what may run there (`agenthof serve`, with the point
enrolled). With `--control-plane`, the point does not authorize its own run.
It asks, runs, and reports.

```
   execution point                                  control plane (serve)
   ───────────────                                  ─────────────────────
   agenthof run --control-plane <url>
     │  1. POST /v1/admit  ───────────────────────►  authenticate invoker + point,
     │                                               check the role, mint the run id
     │  ◄─────────────────────────── run id          witness ledger: run_admitted
     │
     │  2. engine runs the workflow locally
     │     under that run id; the run's own
     │     ledger grows on the point's disk
     │            │
     │            │  3. every ~2s, new lines:
     │            └── POST /v1/points/runs/{id}/report ─►  check each line against the
     │               (GET .../cursor first: "where        admission, keep the bytes
     │                are you up to?")                    exactly as received
     │               ◄─────────────────── receipt          reported ledger  (the point's)
     │                                                     witness ledger: report_received
     │  4. the run ends; one last
     │     bounded pass sends the rest ─────────────────►  terminal line seen:
     │                                                     witness ledger: run_closed
     ▼
                          audit <run-id> --server  ──────►  two classes, shown separately:
                                                            WITNESSED  and  REPORTED
```

The two records, kept apart on purpose:

| | Written by | Holds | Evidence it is |
|---|---|---|---|
| **Witness ledger** | the control plane, alone | that it admitted the run, for whom, at which point, under which configuration; each report it accepted (up to which line, with which chain head, when it arrived); each report it refused, and why; that the run closed | **witnessed**: the control plane's own first-hand account |
| **Reported ledger** | the point (the control plane stores its bytes, never edits them) | the run's own ledger: every step, door call and refusal the point recorded | **reported**: what the point said happened |

Both are hash-chained files under the control root (`points/<point>/witness/`
and `points/<point>/reported/`), one pair per run. The control plane never
writes into the reported ledger except to append the point's lines exactly as
received, and the run's ledger keeps its single-writer rule.

## 1. Admission

`run --control-plane <url>` (or `AGENTHOF_CONTROL_PLANE`) first calls the
control plane's admission door. The point authenticates with its own machine
credential, separate from the invoker's token, and the invoker must be a
verified identity, never a self-asserted `--as`. The control plane authorizes
the invoker against the roles it holds, checks the point is enrolled and not
revoked, records the admission in the run's witness ledger, and returns the run
id. A refusal or an unreachable control plane **fails closed**: nothing
executes. The point must also hold an adopted, pinned configuration, so what
runs is what the control plane's operator signed.

## 2. Local execution

The engine then runs the workflow on the point under the minted run id, with
all the doors and confinement the point has. Nothing about execution changes:
the run's ledger is written locally, by the point, first. That local ledger is
the **forward buffer**. Anything not yet sent is safe on disk.

## 3. Streaming the ledger, with receipts

While the run executes, a reporter drains the local ledger to the control
plane on a short cadence (about every two seconds). Each pass:

1. **Ask for the cursor** (`GET /v1/points/runs/{id}/cursor`): how many lines
   the control plane holds and the chain head at that line. The point resumes
   from the control plane's answer, never from a local guess.
2. **Check itself.** The point re-verifies its local chain and refuses to send
   if it does not reproduce the head the control plane holds. That would mean
   the control plane holds something this point did not write.
3. **Post the next lines** (`POST /v1/points/runs/{id}/report`) in bounded
   batches, starting at a stated line number.

For every line it receives, the control plane checks, before keeping anything:

- it is one well-formed ledger record (a strict parse, nothing odd);
- its delegation binding is the one the control plane recorded at admission;
- the first line is the run's start under the admitted configuration (or a
  lone refusal), and nothing follows a terminal line;
- it links to the previous line's hash, so the chain holds.

The valid prefix of a batch is kept, byte for byte, and **receipted**: the
witness ledger gains a `report_received` record naming the line number reached,
the chain head there, and when it arrived (flagged if it arrived after the
admission's deadline, or after the point was revoked; late and post-revocation
reports are still accepted, and labelled). The first bad line is refused, a
fixed-text `report_refused` is recorded, and nothing after it is read. A line
sent again must be byte-identical to the held one; a different line at a held
position is a fork and is refused, with the held bytes untouched. The reason is
always fixed text, never the point's own words.

The control plane's acknowledgement is not signed. A receipt is the control
plane's record that it received those lines; it is not something the point can
later hold up to a third party.

## 4. Close

When the control plane sees the run's terminal line (a finished workflow, or a
lone refusal), it records `run_closed` in the witness ledger, with the final
line number, the chain head there, and the terminal status **as the point
reported it**; the control plane does not verify that status. `run_closed` is
not the end of the witness ledger: a late or refused report after it is still
recorded.

When the run ends, the point makes one last bounded pass. If the control plane
cannot be reached, the run's own outcome and exit status are **unchanged**. The
point prints a single warning naming the recovery command, and the lines wait in
the local ledger.

## Recovery

A reporting outage, a crash or an expired credential never loses the record,
because the local ledger holds it:

```
agenthof point report <run-id> [--control-plane <url>]
```

This does the same drain as the live reporter: ask the cursor, verify, send
the rest. It resumes from where the control plane stopped, so it is safe to run
again, and a refusal or a mismatch is reported rather than retried forever.
If the control plane already holds every line but was interrupted before it
receipted the last of them and closed the run, the command asks it to finish
that, so a run is not left open once its whole ledger is held.

If a crash left the control plane's copy of the reported ledger ending in a
partial line, the report door cuts that fragment off, under the run's own
lock, before appending. It does this only when the fragment shows the crash
signature, every whole line before it still reproduces the last receipted head,
and the fragment was never receipted. The cut is logged by the control plane,
not hidden. Anything else stays untouched and is left for an operator.

## A run tree reports

A run that spawns children, and an `ask` (an orchestrator, its classification
step and the agents it picks), is a *tree* of runs, each with its own local
ledger. With `--control-plane`, every run in the tree is admitted by the control
plane first-hand and every run's ledger is reported back. Each run id is its own
journey through sections 1 to 4: its own witness ledger, its own reported
ledger, its own cursor and receipts, and its own `run_closed`.

```
   execution point                                  control plane (serve)
   ───────────────                                  ─────────────────────
   root run   ── admit ─────────────────────────►   witness(root): run_admitted
     │
     │ spawns a child
     ▼
   child run  ── admit child (parent's witness) ►   witness(child): run_admitted
     │
   both ledgers are drained, each under its own id:
   root  ── report ─────────────────────────────►   reported(root),  receipts, run_closed
   child ── report ─────────────────────────────►   reported(child), receipts, run_closed
```

- **Live.** The reporter starts with the root. Each time the control plane
  admits a child, that child's run id joins the set being reported, so a child
  streams while it runs, not only afterwards. A run whose ledger does not exist
  yet is simply tried again on the next pass.
- **Independent runs.** A definite answer about one run (a refusal, a closed
  run) does not stop its siblings from reporting. An unreachable control plane or
  a failed point credential cuts the pass short and every run is retried on the
  next one. The last pass at the end of the tree is bounded as for a single run,
  and if it could not finish, the one warning names the recovery command.
- **Recovery.** `agenthof point report <root-run-id>` finds the tree from the
  local ledgers (each child's ledger names its parent) and drains the root and
  then every descendant, resuming each from the control plane's own cursor. It is
  safe to run again. It reads only host-minted run ids from the ledgers, so a
  malformed id in a ledger is skipped rather than turned into a path.
- **Evidence classes per run.** Each run id has its own **witnessed** record
  (the control plane's account of admitting it and receiving its lines) and its
  own **reported** record (the point's ledger as sent). The classes are never
  merged, across the tree or within a run.
- **Known limit.** A child the control plane admitted but that never created a
  ledger on the point, for example because the point crashed between admission
  and creating it, has nothing to report. It is not reported and its witness
  ledger stays open with no `run_closed`. That reads as an admitted run that was
  never reported: incomplete, and not told apart from a crash. This is a
  current limitation, not a guarantee.

## Reading it back

```
agenthof audit <run-id> --server <url> --token <token>
```

The control plane answers only the invoker the run was admitted for. The view
shows the two classes under their own names and never merges them:

- **Witnessed**: the witness ledger's integrity, the admission, each receipt,
  each refusal, and whether the run closed. The exit code follows this class
  alone (intact and complete is `0`; a broken chain is `1`; the others use the
  codes `audit` documents).
- **Reported**: the point's ledger as the control plane holds it, with the
  usual completeness verdict. It never drives the exit code, because it is the
  point's own claim, not a finding of the control plane.

On the control plane's host, `audit report --point <p> --run <id>` prints the
same two classes from the local files.

## Anchoring and pruning

Two operator commands on the control plane's host reach a point run's files.
Neither runs at the point, and neither is available over `serve`.

**Anchoring.** With `anchor_runs: on-demand` beside `anchor: tlog`,
`agenthof audit anchor --pending` also considers the runs in the points
namespace. A run is anchored only when the control plane has itself witnessed
it closing: its reported ledger must be a whole, intact chain ending at the
run's final event, and the witness ledger's `run_closed` must name exactly that
line count and chain head. A run the control plane has not closed is not a
candidate and is passed over without a word; a closed run whose held copy
differs from what it closed is reported as not anchorable and left alone. Only
`--pending` considers point runs: `audit anchor --run` does not take one. The proof is written beside the run's files as `<run-id>.anchor`, the
same shape as for a local run, and the act is recorded on the control ledger
under the same `anchor` grant. `audit report --point <p> --run <id>` shows the
proof's verdict. What is anchored is the **reported** ledger. The **witness**
ledger is never anchored: it is never final, because a late or refused report
can still be recorded after `run_closed`. Anchoring pins a fingerprint of what
the point reported; it does not turn a report into a witnessed fact.

**Pruning.** `agenthof runs prune --older-than <duration>` also sweeps the
points namespace. It is a control-host operator command, authorized against the
installed roles' `prune` grant like the rest of `runs prune` (Article IV:
retention is free in core). A point run's whole set (witness ledger, reported
ledger, and any anchor proof) is removed together, never one file at a time. A
run is eligible only when **both** hold: the control plane witnessed its
admission longer ago than the window, and the run can no longer admit
children. The age is the control plane's recorded admission time, not file
modification time, so an ingest, a copy or an anchor does not make a run look
young. A run that spawns is removed with its children, the root last, and only
once the root's child deadline has passed; a child's witness counts against the
parent's spawn cap and never gives a slot back, so a run that could still admit
a child keeps every witness it has. A witness whose first record cannot be
read as an admission has no recorded time and is aged by file modification
time, and is also kept while any run at that point can still admit a child. A
point or run that is busy (an admission or a report in progress) is left for
the next pass. Pruning removes the evidence: after it, a receipt can no longer
be checked against what the control plane held.

## What this does and does not tell you

The ledgers are hash-chained and give **limited, not-tamper-proof evidence**.

- A report is evidence of what the point *said*, not of what it *did*. An
  action the point never reported, a ledger composed without acting, anything
  changed before it was sent, and anything done outside the doors are not
  detected. The timestamps inside reported lines are the point's; only
  *arrival* is the control plane's.
- From the moment a receipt is recorded, a change to a received line, a
  shortened ledger, or a second ledger for the same run is detectable against
  what the control plane holds, for as long as it retains those bytes.
- A run admitted and never reported, or reported in part, reads as
  **incomplete**; a point the control plane does not hear from is **silent**.
  Neither can be told apart from a point that crashed or lost its connection,
  and neither is called tampering.
- Refusals past a documented bound per run are withheld, and one record marks that some were; how many were withheld is not recoverable once the run's ledger is reopened.
- Both ledgers are ordinary files on the control plane's host: a consistent
  rewrite of them there is not detected by the chain alone.
- The control plane writes no secret or artifact body into its own record, and
  does not vouch that a reported line contains none.

## Shipped today, and reserved

Shipped:

- A `run --control-plane` is admitted centrally, executes locally, and streams
  its own ledger back with receipts, closing on its terminal line. For a run
  that spawns, and for `ask --control-plane`, every run in the tree is
  reported, children live as the control plane admits them.
- `point report <root-run-id>` recovers the whole tree, not only the root.
- A reporting outage is non-fatal; the local ledger is the forward buffer.
- A crash-torn reported tail is healed on the next report, once the run has at
  least one receipt.
- `audit <run-id> --server` reads back the witnessed and reported classes.
- `audit anchor --pending` anchors a reported run the control plane witnessed
  closing (proof `<run-id>.anchor`); the witness ledger is never anchored.
- `runs prune` removes a point run's whole set once it is old enough and can
  admit no more children.

Reserved, not yet a guarantee:

- **Admitted children that never wrote a ledger.** Such a child is not
  reported and its witness ledger stays open (see "A run tree reports").
- A crash-torn tail on the *witness* ledger is not healed by this path.
