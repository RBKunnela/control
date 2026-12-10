package notify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	"github.com/guardana/control/internal/approvals"
	"github.com/guardana/control/internal/files"
	"github.com/guardana/control/internal/findinglog"
)

// Format is what each delivery carries.
type Format int

const (
	// FormatRecord hands a program the finding record line the log carries.
	FormatRecord Format = iota
	// FormatNotice hands it, or a webhook, one notifier/v1alpha1 notice.
	FormatNotice
)

// Options name one run.
type Options struct {
	// FindingsDir holds the findings log: a log of segments, or the
	// single file findinglog.FileName.
	FindingsDir string
	// StateDir is the state, a directory only this account may enter.
	StateDir string
	// Init starts a state in a directory without a marker, with an empty
	// delivered list, so every alert is delivered again. Over a started state
	// it is ErrInitialised.
	Init bool
	// Format is what each delivery carries; FormatRecord, the zero value,
	// is the finding record line.
	Format Format
	// HeldDir, when set, adds the calls the approvals directory holds as a
	// second source of notices, with a delivered list of its own. Run
	// refuses it before anything is sent when this account may write the
	// directory or a record in it.
	HeldDir string
	// Webhook, when set, posts each notice to a URL in place of running a
	// program.
	Webhook *Webhook
	// Now reads the clock, for a hold's expiry and a signature's timestamp;
	// HeldDir and Webhook require it.
	Now func() time.Time
	// Program and Args are run without a shell, once per delivery, in this
	// process's working directory, with only PATH, HOME, LANG, LC_ALL, TMPDIR,
	// USER and the variables Env names of its environment, each where set.
	Program string
	Args    []string
	// Env names the variables of this process's environment the program
	// also receives; each must be set here.
	Env []string
	// Timeout bounds one delivery; at it the program's group is killed.
	Timeout time.Duration
	// Stdout and Stderr take the program's output; a nil one discards it.
	Stdout, Stderr io.Writer
}

// Summary counts what one run did with each finding record it read. A
// caller exits 1 when Failed, Unclosed or PrunedUnread is not zero.
type Summary struct {
	Delivered, AlreadyDelivered, Failed, Inform int
	// Answered, Expired and Gone count the held calls left alone: an
	// approver answered them, they expired, or their record left the
	// directory between the listing and the read before the notice.
	Answered, Expired, Gone int
	// HeldRead is whether the held calls were judged, so a caller reports
	// them even when the findings source stopped with an error.
	HeldRead bool
	// Unclosed counts the bytes past the log's last write a report closed
	// when no writer held the log: a write that will never be closed.
	Unclosed int64
	// Pruned counts the segments of the log an operator pruned, whose
	// alerts the run did not read: those not delivered before are lost.
	Pruned int
	// PrunedUnread counts those of Pruned past the last segment the state
	// had read through before the run, all of them when it had read none:
	// alerts of theirs may never have been delivered.
	PrunedUnread int
	// Failures name each failed delivery by its key, in log order.
	Failures []Failure
}

// Failure is one delivery not marked: its key and why.
type Failure struct {
	Key string
	Err error
}

// fileOps are the calls a mark makes on the delivered list, so a test can
// make either fail between a program's exit and the mark, and the read of
// the log, so a test can change what it returns.
type fileOps struct {
	write   func(*os.File, []byte) (int, error)
	sync    func(*os.File) error
	readLog func(dir string) (findinglog.Committed, error)
}

var osOps = fileOps{write: (*os.File).Write, sync: (*os.File).Sync, readLog: findinglog.ReadAnyDir}

// Run hands each alert of the findings log that the state has not marked, in
// log order, to the program: the record on its standard input as the one
// line the log carries, which the program must exit 0 on within the timeout
// for the key, the finding id and verdict, to be marked and synced. A program
// that exits otherwise, cannot start or times out is a Failure, and the run
// moves on to the next alert; the next run retries it. An inform finding is
// counted and left alone. Under FormatNotice the program, or the webhook,
// is handed the alert's notice instead, and a finding no notice can carry is
// a Failure. With HeldDir set, each pending, unexpired held call the held
// list has not marked is then delivered as a notice the same way, once its
// record, read again right before, is still pending and unexpired; a record
// that cannot be read and a held call no notice can carry are each a
// Failure. A directory no plane held when it was listed, or holds when the
// held calls start or before a notice is sent, is one Failure
// (ErrPlaneStopped), after which no held call is announced.
//
// An error stops the run where it stands: a state or a log refused, a log
// that is not the one the state recorded (ErrOtherLog), a state that read
// past the log's last sealed segment (ErrState), a log line that is not the
// record read for it (ErrChanged), a state another run holds (ErrLocked),
// ctx done, or a mark that did not reach the disk (ErrMark), whose record
// the next run delivers again. Only ctx done and ErrMark stop the held calls
// too: after any other error of the findings source they are still judged,
// and the error is returned joined with whatever they end in.
//
// A run with no error and no Failure records in the state the last sealed
// segment of a log of segments it read through, so a later run counts as
// PrunedUnread only the segments pruned past it.
func Run(ctx context.Context, o Options) (Summary, error) { return run(ctx, o, osOps) }

func run(ctx context.Context, o Options, ops fileOps) (Summary, error) {
	if err := o.check(); err != nil {
		return Summary{}, err
	}
	if !supported || !files.PermissionBits {
		return Summary{}, ErrUnsupported
	}
	d, held, err := prepare(ctx, o)
	if err != nil {
		return Summary{}, err
	}
	s, err := openStates(o.StateDir, o.Init, o.HeldDir != "", ops)
	if err != nil {
		return Summary{}, errors.Join(err, d.closeReader())
	}
	d.s = s
	err = d.all(ctx)
	if err == nil && d.sum.Failed == 0 {
		err = s.readThrough(d.through)
	}
	if o.HeldDir != "" && (err == nil || (ctx.Err() == nil && !errors.Is(err, ErrMark))) {
		err = errors.Join(err, d.heldCalls(ctx, held))
	}
	return d.sum, errors.Join(err, s.close(), d.closeReader())
}

// prepare builds what a run delivers through and reads the held calls,
// before any state is opened, so a refusal here leaves nothing behind.
func prepare(ctx context.Context, o Options) (*deliveries, approvals.Listing, error) {
	d := &deliveries{o: o}
	if o.Webhook != nil {
		var err error
		if d.web, err = newPoster(*o.Webhook, o.Timeout, o.Now); err != nil {
			return nil, approvals.Listing{}, err
		}
	}
	if o.HeldDir == "" {
		return d, approvals.Listing{}, nil
	}
	var held approvals.Listing
	var err error
	d.reader, held, err = readHeld(ctx, o.HeldDir)
	return d, held, err
}

func (d *deliveries) closeReader() error {
	if d.reader == nil {
		return nil
	}
	return d.reader.Close()
}

func (o Options) check() error {
	switch {
	case o.FindingsDir == "":
		return fmt.Errorf("%w: no findings directory", ErrOptions)
	case o.StateDir == "":
		return fmt.Errorf("%w: no state directory", ErrOptions)
	case o.Timeout <= 0:
		return fmt.Errorf("%w: a timeout of %s", ErrOptions, o.Timeout)
	}
	if err := o.checkSink(); err != nil {
		return err
	}
	for _, name := range o.Env {
		if err := envName(name); err != nil {
			return err
		}
	}
	return nil
}

// checkSink refuses a format this package does not write, neither or both
// of a program and a webhook, and a webhook or held calls without notices
// or a clock.
func (o Options) checkSink() error {
	switch {
	case o.Format != FormatRecord && o.Format != FormatNotice:
		return fmt.Errorf("%w: format %d", ErrOptions, o.Format)
	case o.Webhook == nil && o.Program == "":
		return fmt.Errorf("%w: no program", ErrOptions)
	case o.Webhook != nil && (o.Program != "" || len(o.Args) != 0 || len(o.Env) != 0):
		return fmt.Errorf("%w: a webhook and a program", ErrOptions)
	}
	return o.checkNotices()
}

func (o Options) checkNotices() error {
	switch {
	case o.Webhook == nil && o.HeldDir == "":
		return nil
	case o.Format != FormatNotice:
		return fmt.Errorf("%w: a webhook and held calls carry notices only", ErrOptions)
	case o.Now == nil:
		return fmt.Errorf("%w: no clock", ErrOptions)
	}
	return nil
}

// envName refuses a name no variable can have, or one this process does not
// set. A name holding '=' may hold a value, so that refusal does not quote it.
func envName(name string) error {
	if name == "" || strings.ContainsAny(name, "=\x00") {
		return fmt.Errorf("%w: a variable to pass is named with no name, an '=' or a NUL", ErrOptions)
	}
	if _, ok := os.LookupEnv(name); !ok {
		return fmt.Errorf("%w: the variable %q to pass is not set", ErrOptions, name)
	}
	return nil
}

// deliveries is one run over one log.
type deliveries struct {
	o       Options
	s       *state
	web     *poster
	reader  *approvals.Reader
	sum     Summary
	through int
}

// all reads the log once through findinglog, which judges it and returns
// the records its reports close with their lines. Bytes past the last
// committed write that no writer holds are counted as Unclosed, the
// segments pruned as Pruned, and those past the state's mark as
// PrunedUnread. The log is held to the state's, as sameLog holds it, and
// the mark to the log, before anything is counted against the mark, records
// or none.
func (d *deliveries) all(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c, err := d.s.ops.readLog(d.o.FindingsDir)
	if err != nil {
		return err
	}
	if !c.Tail.Held {
		d.sum.Unclosed = c.Tail.Bytes
	}
	if err := d.sameLog(c); err != nil {
		return err
	}
	if err := d.s.notAhead(c.Through); err != nil {
		return err
	}
	d.sum.Pruned, d.sum.PrunedUnread, d.through = c.Pruned, max(c.Pruned-d.s.through, 0), c.Through
	if len(c.Records) == 0 {
		return nil
	}
	return d.each(ctx, identity(c), c.Records, c.Lines)
}

// sameLog refuses c unless it is the log the state recorded, or the state
// recorded none. A log of segments is held to it by its id. Only a log of
// segments leaves a mark, so a single-file log under a marked state is
// another log, and one holding no line has none to name it, so it is another
// log to a state that recorded one.
func (d *deliveries) sameLog(c findinglog.Committed) error {
	switch {
	case c.LogID != "":
		return d.s.checkLog(identity(c))
	case d.s.through > 0:
		return fmt.Errorf("%w: it is a single-file log, and the state marks a log of segments read through segment %d", ErrOtherLog, d.s.through)
	case d.s.digest != "" && len(c.Records) == 0:
		return fmt.Errorf("%w: it is a single-file log holding no line, and the state names the log it delivered from", ErrOtherLog)
	}
	return nil
}

// identity is what names the log to the state: a log of segments' id, which
// a prune keeps, or a single-file log's first line, newline included.
func identity(c findinglog.Committed) []byte {
	if c.LogID != "" {
		return []byte(c.LogID)
	}
	return c.Lines[0]
}

// each handles records, each with its line, in a log named by id. Every
// line must be its record, delivered or not, report or finding, before
// anything is decided on it: a line that is not was changed since it was
// judged.
func (d *deliveries) each(ctx context.Context, id []byte, records []*findingv1alpha1.Record, lines [][]byte) error {
	for i, rec := range records {
		if err := ctx.Err(); err != nil {
			return err
		}
		if i >= len(lines) {
			return fmt.Errorf("%w: line %d of %d is missing", ErrChanged, i+1, len(records))
		}
		if err := sameRecord(lines[i], rec); err != nil {
			return fmt.Errorf("line %d of %d: %w", i+1, len(records), err)
		}
		if i == 0 {
			if err := d.s.checkLog(id); err != nil {
				return err
			}
		}
		if err := d.one(ctx, rec, lines[i]); err != nil {
			return err
		}
	}
	return nil
}

// one handles one record whose log line, line, sameRecord has held to it.
func (d *deliveries) one(ctx context.Context, rec *findingv1alpha1.Record, line []byte) error {
	f := rec.GetFindingRecord()
	switch {
	case f == nil:
		return nil
	case f.GetEscalation() == findingv1alpha1.Escalation_ESCALATION_INFORM:
		d.sum.Inform++
		return nil
	case f.GetEscalation() != findingv1alpha1.Escalation_ESCALATION_ALERT:
		return fmt.Errorf("%w: a finding with escalation %s", ErrChanged, f.GetEscalation())
	}
	k := key(f.GetFinding().GetFindingId(), f.GetFinding().GetVerdict())
	if d.s.findings.keys[k] {
		d.sum.AlreadyDelivered++
		return nil
	}
	if d.o.Format == FormatNotice {
		var err error
		if line, err = findingNotice(f); err != nil {
			d.failed(k, err)
			return nil
		}
	}
	return d.send(ctx, d.s.findings, k, line)
}

// send makes one delivery of body under k from list l and marks it once it
// was taken. A delivery not taken is a Failure and the run goes on.
func (d *deliveries) send(ctx context.Context, l *delivered, k string, body []byte) error {
	if err := errors.Join(l.room(k), ctx.Err()); err != nil {
		return err
	}
	var err error
	if d.web != nil {
		err = d.web.post(ctx, body)
	} else {
		err = deliver(ctx, d.o, body)
	}
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		d.failed(k, err)
		return nil
	}
	if err := d.s.mark(l, k); err != nil {
		return err
	}
	d.sum.Delivered++
	return nil
}

func (d *deliveries) failed(k string, err error) {
	d.sum.Failed++
	d.sum.Failures = append(d.sum.Failures, Failure{Key: k, Err: err})
}

// findingNotice is the notice of one alert finding.
func findingNotice(f *findingv1alpha1.FindingRecord) ([]byte, error) {
	return MarshalNotice(Notice{
		Source: SourceFinding, TenantID: f.GetTenantId(), ProjectID: f.GetProjectId(),
		FindingID: f.GetFinding().GetFindingId(), Verdict: f.GetFinding().GetVerdict().String(),
		RuleID: f.GetFinding().GetRuleId(), RuleVersion: f.GetFinding().GetRuleVersion(), RunID: f.GetFinding().GetRunId(),
		ProcedureID: f.GetProcedure().GetProcedureId(), ProcedureVersion: f.GetProcedure().GetVersion(),
	})
}

// sameRecord refuses a line that is not, byte for byte, the line the writer
// writes for the record findinglog read for it, so the program is never
// handed bytes the run did not judge: a line re-spelled to the same record
// is a log changed as much as one carrying another.
func sameRecord(line []byte, rec *findingv1alpha1.Record) error {
	want, err := findinglog.Line(rec)
	if err != nil {
		return fmt.Errorf("%w: the record read for a line has no line of its own: %w", ErrChanged, err)
	}
	if !bytes.Equal(line, append(want, '\n')) {
		return fmt.Errorf("%w: a line is not the record read for it", ErrChanged)
	}
	return nil
}
