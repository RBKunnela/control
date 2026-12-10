package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"syscall"
	"time"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/approvals"
	"github.com/guardana/control/internal/findinglog"
	"github.com/guardana/control/internal/policy"
	"github.com/guardana/control/internal/reaction"
	"github.com/guardana/control/internal/reaction/stopwrite"
	"github.com/guardana/control/internal/runs"
)

const (
	reactName = "react"
	reactForm = "--findings <dir> --runs <dir> --route <file>\n" +
		"      (--public-key <f> | --roster <f> --root-key <f> --approvals <dir>) --stops <dir>\n" +
		"      [--tenant <t> --project <p>]"
)

type reactArgs struct {
	routeFlags
	read                  runsReadFlags
	findings, runs, stops string
	// approvals is the plane's approvals directory, whose owner is the
	// plane's account, which react under the signed authority is not.
	approvals string
	// lockWait bounds each wait for another writer's lock on --stops, and
	// nothing else.
	lockWait time.Duration
}

func reactFlags(command string, out io.Writer) (*flag.FlagSet, *reactArgs) {
	flags := commandFlags(command, out)
	a := &reactArgs{lockWait: stopsLockWait}
	a.declare(flags)
	a.read.declareScope(flags)
	flags.StringVar(&a.findings, "findings", "", "the findings log directory supervise writes; a detector findings log is refused")
	flags.StringVar(&a.runs, "runs", "", "the runs directory, read and never written")
	flags.StringVar(&a.stops, "stops", "", "the stops directory stops init started")
	flags.StringVar(&a.approvals, "approvals", "", "the plane's approvals.dir, for a v1alpha3 route: a guard, react will not run as the account that owns it")
	return flags, a
}

func reactFlagSet(command string, out io.Writer) *flag.FlagSet {
	flags, _ := reactFlags(command, out)
	return flags
}

// reactCommand exits 0 when every finding the route allows is on the list,
// 1 on any refusal, a finding it could not write among them, or a findings
// log some of whose segments were pruned, and 2 on a usage error.
func reactCommand(args []string, stdout, stderr io.Writer) int {
	flags, a := reactFlags(reactName, io.Discard)
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !a.set() ||
		a.findings == "" || a.runs == "" || a.stops == "" || (a.approvals != "") != a.signed() {
		return usageError(stderr, reactName,
			"takes --findings, --runs, --route, --public-key or --roster, --root-key and --approvals, and --stops, and no argument")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return react(ctx, *a, time.Now, stdout, stderr)
}

// beforeStopsLock runs as a pass is about to wait for the lock on --stops.
// A test signals the command from it.
var beforeStopsLock = func() {}

// react appends to the list in --stops a stop or a covered line for each
// finding of the log the route allows to stop a run and the list does not
// name yet. A route naming a rule that may not stop a run is refused whole
// before the list or a finding is read. It holds no key and never lifts.
// When ctx ends, or a lock wait runs out, the pass stops with the lines it
// wrote and its summary.
func react(ctx context.Context, a reactArgs, clock func() time.Time, stdout, stderr io.Writer) int {
	now := clock().UTC().Truncate(time.Second)
	if a.signed() {
		if err := reactPlaneAccount(a.approvals); err != nil {
			return fail(stderr, reactName, err)
		}
	}
	note := &rosterNote{w: stderr, command: reactName}
	route, err := a.verified(a.stops, note)
	if err != nil {
		return fail(stderr, reactName, err)
	}
	list, _, err := judgedList(a.stops, route, now)
	if err != nil {
		return fail(stderr, reactName, err)
	}
	findings, err := findinglog.ReadDir(a.findings)
	if err != nil {
		return fail(stderr, reactName, refusedInput("findings", logName(a.findings), err))
	}
	read := a.read
	read.routeRoster, read.routeRootKey, read.note = a.roster, a.rootKey, note
	lookup, closeRuns, err := openRunsLookup(a.runs, read)
	if err != nil {
		return fail(stderr, reactName, fmt.Errorf("--runs %s: %w", a.runs, err))
	}
	r := newReactor(ctx, route, list, lookup, a.stops, clock)
	r.lockWait = a.lockWait
	err = r.each(findings.Records)
	if cerr := closeRuns(); cerr != nil {
		err = errors.Join(err, fmt.Errorf("--runs %s: %w", a.runs, cerr))
	}
	lines := slices.Concat(r.written, r.unwritten, prunedFindings(findings.Pruned), []string{fmt.Sprintf(
		"stops %d, covered %d, already named %d, not stopping %d, not written %d",
		r.stops, r.covered, r.alreadyNamed, r.skipped, len(r.unwritten))})
	if werr := emit(stdout, stderr, reactName, lines, a.stops); werr != exitOK {
		return werr
	}
	return reactStatus(stderr, err, len(r.unwritten), findings.Pruned)
}

// reactStatus is the exit of a pass that ended in err, with unwritten
// findings the route allows not written, over a log with pruned segments.
func reactStatus(stderr io.Writer, err error, unwritten, pruned int) int {
	switch {
	case err != nil:
		return fail(stderr, reactName, err)
	case unwritten > 0:
		return fail(stderr, reactName, fmt.Errorf("%d finding(s) the route allows were not written", unwritten))
	case pruned > 0:
		return exitFail
	}
	return exitOK
}

// prunedFindings says that pruned segments of the findings log were not
// read. A pass still acts on the segments left: refusing them would stop no
// run the pruned findings named and leave the others running too. It keeps
// no state that says a pruned segment was read before, so such a pass exits
// 1 all the same.
func prunedFindings(pruned int) []string {
	if pruned == 0 {
		return nil
	}
	return []string{fmt.Sprintf("findings log: %d segment(s) pruned, their findings not read", pruned)}
}

// lookupRun is runs.Plane's Lookup, or runs.Admin's on a signed layout.
type lookupRun func(ctx context.Context, id string) (runs.Record, error)

// reactor is one pass over a findings log.
type reactor struct {
	ctx      context.Context
	lockWait time.Duration
	route    reaction.Route
	list     reaction.List
	lookup   lookupRun
	dir      string
	// clock is read for each finding before the lock, to skip one that may
	// not stop, and again once the lock is held, so a stop is created and
	// expires by the time it reaches the list, however long the pass has run
	// and the lock was waited for.
	clock func() time.Time

	runFacts map[string]reaction.RunFacts
	// named is the finding ids this pass wrote.
	named map[string]bool
	// full is the list's refusal of a line for its bounds, as text. The list
	// only grows, so every later line is refused without taking the lock,
	// which would otherwise shut other writers out for the rest of the pass.
	full string

	written, unwritten                    []string
	stops, covered, alreadyNamed, skipped int
}

func newReactor(ctx context.Context, route reaction.Route, list reaction.List, lookup lookupRun, dir string, clock func() time.Time) *reactor {
	return &reactor{ctx: ctx, lockWait: stopsLockWait, route: route, list: list, lookup: lookup, dir: dir, clock: clock,
		runFacts: map[string]reaction.RunFacts{}, named: map[string]bool{}}
}

// each takes the findings of records in file order. A run it cannot look up
// for a reason other than there being no such run stops it, as does a write
// refused for a reason other than the list's bound or the judge, and so does
// the end of the pass's context.
func (r *reactor) each(records []*findingv1alpha1.Record) error {
	for _, rec := range records {
		if fr := rec.GetFindingRecord(); fr != nil {
			if err := r.ctx.Err(); err != nil {
				return fmt.Errorf("stopped before finding %s: %w", oneLine(fr.GetFinding().GetFindingId()), err)
			}
			if err := r.finding(fr); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *reactor) finding(fr *findingv1alpha1.FindingRecord) error {
	f := fr.GetFinding()
	id := f.GetFindingId()
	if r.list.Names(id) || r.named[id] {
		r.alreadyNamed++
		return nil
	}
	// Only a deterministic, confirmed finding of the built-in detector is
	// worth a lookup; Eligible judges it whole below. A detector outside the
	// product stops nothing, whatever its finding names.
	if id := fr.GetDetector().GetDetectorId(); id != "" && id != reaction.BuiltinDetector {
		r.skipped++
		return nil
	}
	if f.GetSource() != controlv1.FindingSource_FINDING_SOURCE_DETERMINISTIC ||
		f.GetVerdict() != controlv1.FindingVerdict_FINDING_VERDICT_CONFIRMED {
		r.skipped++
		return nil
	}
	run, err := r.run(f.GetRunId())
	if err != nil {
		return err
	}
	if _, ok := r.stopping(fr, run, r.now()); !ok {
		r.skipped++
		return nil
	}
	return r.write(fr)
}

// now is the clock in whole seconds, which is what a line spells.
func (r *reactor) now() time.Time { return r.clock().UTC().Truncate(time.Second) }

// errNotStopping is a finding that no longer stops at the reading taken
// under the lock, such as one whose run expired while the pass waited.
var errNotStopping = errors.New("the finding does not stop at the clock read under the lock")

// errUnbuilt is a stop the pass could not build under the lock: its run
// could not be read again, or names no subject of its rule's scope. The
// writer wraps whatever the stop's build returns as its own refusal, so this
// mark is what keeps either from being counted as a refused write.
var errUnbuilt = errors.New("the stop could not be built under the lock")

// stopping is the stop fr would be at now, when Eligible takes it with run's
// facts and the route permits it.
func (r *reactor) stopping(fr *findingv1alpha1.FindingRecord, run reaction.RunFacts, now time.Time) (reaction.StopClaim, bool) {
	f := fr.GetFinding()
	facts := reaction.FindingFacts{DetectorID: fr.GetDetector().GetDetectorId(), Source: f.GetSource(), Verdict: f.GetVerdict(),
		TenantID: fr.GetTenantId(), ProjectID: fr.GetProjectId(), RunID: f.GetRunId()}
	if reaction.Eligible(facts, run, now) != nil {
		return reaction.StopClaim{}, false
	}
	claim, ok := r.claim(fr, run, now)
	return claim, ok && r.route.Permits(claim) == nil
}

// run is the facts of the run id names. No record, and an id no record can
// have, are the zero facts, which no finding is eligible under.
func (r *reactor) run(id string) (reaction.RunFacts, error) {
	if facts, ok := r.runFacts[id]; ok {
		return facts, nil
	}
	return r.lookupFacts(r.ctx, id)
}

// lookupFacts reads the facts of the run id names from the runs directory
// and keeps them for the findings after.
func (r *reactor) lookupFacts(ctx context.Context, id string) (reaction.RunFacts, error) {
	rec, err := r.lookup(ctx, id)
	switch {
	case errors.Is(err, runs.ErrNoRun), errors.Is(err, runs.ErrRunID):
		rec = runs.Record{}
	case err != nil:
		return reaction.RunFacts{}, fmt.Errorf("--runs: run %s: %w", oneLine(id), err)
	}
	facts := reaction.RunFacts{RunID: rec.ID, TenantID: rec.Who.TenantID, ProjectID: rec.Who.ProjectID,
		AgentID: rec.Who.AgentID, PrincipalID: rec.Who.PrincipalID, Open: rec.ID != "" && !rec.Closed(), ExpiresAt: rec.ExpiresAt}
	r.runFacts[id] = facts
	return facts, nil
}

// claim is the stop the finding would be, created at now and expiring as
// its rule's ExpiresAt says. A finding no rule of the route names makes no
// claim.
func (r *reactor) claim(fr *findingv1alpha1.FindingRecord, run reaction.RunFacts, now time.Time) (reaction.StopClaim, bool) {
	proc, f := fr.GetProcedure(), fr.GetFinding()
	c := reaction.StopClaim{
		TenantID: fr.GetTenantId(), ProjectID: fr.GetProjectId(), ProcedureID: proc.GetProcedureId(), ProcedureVersion: proc.GetVersion(),
		ProcedureDigest: proc.GetDigest(), RuleID: f.GetRuleId(), RuleVersion: f.GetRuleVersion(), CreatedAt: now,
	}
	for _, rule := range r.route.Rules() {
		if rule.ProcedureID == c.ProcedureID && rule.ProcedureVersion == c.ProcedureVersion &&
			rule.ProcedureDigest == c.ProcedureDigest && rule.RuleID == c.RuleID && rule.RuleVersion == c.RuleVersion {
			c.Scope, c.ExpiresAt = rule.Scope, rule.ExpiresAt(now, run.ExpiresAt)
			return c, true
		}
	}
	return reaction.StopClaim{}, false
}

// write appends a stop for a subject with no active stop of its scope and a
// covered line for one with, the writer choosing under its lock over the
// list as it stands, so a react running beside this one cannot give the
// subject a second stop. The stop is the finding's claim at the clock read
// under the lock, over the run as it stands then. A write the list's bound or
// the judge refuses is named and the pass goes on; any other refusal stops
// it.
func (r *reactor) write(fr *findingv1alpha1.FindingRecord) error {
	id, runID := fr.GetFinding().GetFindingId(), fr.GetFinding().GetRunId()
	stopAt := func(now time.Time) (reaction.Stop, error) {
		// The run is read again under the lock: an operator may have closed
		// it while the pass waited. An interrupt ends the pass after the
		// write it is in, so this read is not cut short by one.
		run, err := r.lookupFacts(context.WithoutCancel(r.ctx), runID)
		if err != nil {
			return reaction.Stop{}, fmt.Errorf("%w: %w", errUnbuilt, err)
		}
		c, ok := r.stopping(fr, run, now)
		if !ok {
			return reaction.Stop{}, errNotStopping
		}
		subject, err := reaction.SubjectOf(c.Scope, run)
		if err != nil {
			return reaction.Stop{}, fmt.Errorf("%w: %w", errUnbuilt, err)
		}
		return reaction.Stop{EntryID: reaction.EntryID(id), TenantID: c.TenantID, ProjectID: c.ProjectID, Scope: c.Scope,
			Subject: subject, RunID: runID, FindingID: id,
			ProcedureID: c.ProcedureID, ProcedureVersion: c.ProcedureVersion, ProcedureDigest: c.ProcedureDigest,
			RuleID: c.RuleID, RuleVersion: c.RuleVersion, CreatedAt: c.CreatedAt, ExpiresAt: c.ExpiresAt}, nil
	}
	if r.full != "" {
		r.unwritten = append(r.unwritten, fmt.Sprintf("not written: finding %s run %s: %s", oneLine(id), oneLine(runID), r.full))
		return nil
	}
	// The wait is the lock's alone: reading and judging a list near its bound
	// is work, and a pass over many findings must not spend one budget on it.
	ctx, cancel := context.WithTimeout(r.ctx, r.lockWait)
	beforeStopsLock()
	n, s, covered, err := stopwrite.AppendFinding(ctx, r.dir, r.route, r.now, stopAt)
	cancel()
	switch {
	case errors.Is(err, errNotStopping):
		r.skipped++
		return nil
	case errors.Is(err, stopwrite.ErrNamed):
		// Another writer named it after this pass read the list.
		r.alreadyNamed++
		return nil
	case errors.Is(err, errUnbuilt):
		return fmt.Errorf("finding %s run %s: %w", oneLine(id), oneLine(runID), err)
	case errors.Is(err, stopwrite.ErrFull), errors.Is(err, stopwrite.ErrRefused):
		if errors.Is(err, stopwrite.ErrFull) {
			r.full = oneLine(err.Error())
		}
		r.unwritten = append(r.unwritten, fmt.Sprintf("not written: finding %s run %s: %s", oneLine(id), oneLine(runID), oneLine(err.Error())))
		return nil
	case err != nil:
		return fmt.Errorf("finding %s run %s: %w", oneLine(id), oneLine(runID), err)
	}
	r.named[id] = true
	whom := whomOf(s)
	if covered {
		r.covered++
		r.written = append(r.written, fmt.Sprintf("covered line %d %srun %s finding %s", n, whom, oneLine(runID), oneLine(id)))
		return nil
	}
	r.stops++
	r.written = append(r.written, fmt.Sprintf("stop line %d %srun %s finding %s rule %s expires_at %s",
		n, whom, oneLine(runID), oneLine(id), oneLine(s.RuleID), policy.FormatIssuedAt(s.ExpiresAt)))
	return nil
}

// reactPlaneAccount is react's guard against running as the plane's account,
// a variable so a test on one account reaches what follows it.
var reactPlaneAccount = notPlaneAccount

// notPlaneAccount refuses this process when it owns the approvals directory
// at dir, which makes it the plane's account: the signal the console takes.
func notPlaneAccount(dir string) error {
	r, err := approvals.OpenReader(dir)
	if err != nil {
		return fmt.Errorf("--approvals %s: %w", dir, err)
	}
	plane := r.PlaneAccount()
	if err := r.Close(); err != nil {
		return fmt.Errorf("--approvals %s: %w", dir, err)
	}
	if plane {
		return errPlaneAccount
	}
	return nil
}
