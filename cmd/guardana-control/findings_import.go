package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"time"

	findingv1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1"
	"github.com/guardana/control/internal/brand"
	"github.com/guardana/control/internal/detector"
	ondisk "github.com/guardana/control/internal/files"
	"github.com/guardana/control/internal/findinglog"
	"github.com/guardana/control/internal/policykey"
	"github.com/guardana/control/internal/policystate"
	"github.com/guardana/control/internal/segmentlog"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	findingsImportName = "findings import"
	findingsImportForm = "--batch <file> --descriptor <file> --findings <dir> --state <dir>\n" +
		"      (--public-key <f> | --roster <f> --root-key <f> --roster-floor <dir>)"
)

// The bounds an import holds a batch to, each stated in the flags' help.
const (
	importMaxBatchBytes = detector.MaxBatchFileBytes
	importMaxFindings   = detector.MaxBatchFindings
	importMaxLineBytes  = findinglog.MaxLineBytes
)

type findingsImportArgs struct {
	batch, descriptor, findings, state string
	publicKey, roster, rootKey, floor  string
}

func findingsImportFlags(command string, out io.Writer) (*flag.FlagSet, *findingsImportArgs) {
	flags := commandFlags(command, out)
	a := &findingsImportArgs{}
	flags.StringVar(&a.batch, "batch", "", fmt.Sprintf("the batch `file` the detector signed: at most %d bytes, at most %d findings, "+
		"each finding's log line at most %d bytes", importMaxBatchBytes, importMaxFindings, importMaxLineBytes))
	flags.StringVar(&a.descriptor, "descriptor", "", fmt.Sprintf("the signed descriptor `file` that admits the detector, at most %d bytes",
		detector.MaxDescriptorFileBytes))
	flags.StringVar(&a.findings, "findings", "", "the detector findings log `dir` of the state's tenant and project, made on the first import; "+
		"a batch at or below the last one it holds of the detector is a replay, so it is trusted as far as whoever may write it, "+
		"and never raises the floor")
	flags.StringVar(&a.state, "state", "", "the detector floor `dir` policy state init --kind detector made, naming the detector, tenant and project, "+
		"held locked from its read to its raise")
	flags.StringVar(&a.publicKey, "public-key", "", "the public key file of the route key, which signs descriptors outside approvals.authority signed")
	flags.StringVar(&a.roster, "roster", "", "the plane's trust.roster, naming the operator who signed the descriptor")
	flags.StringVar(&a.rootKey, "root-key", "", "the plane's trust.root_public_key, which the roster has to verify under")
	flags.StringVar(&a.floor, "roster-floor", "", "an authority floor `dir` of the import's own, operators floor init made for the roster's id")
	return flags, a
}

func findingsImportFlagSet(command string, out io.Writer) *flag.FlagSet {
	flags, _ := findingsImportFlags(command, out)
	return flags
}

// usable reports whether the flags name every input and exactly one way to
// judge the descriptor.
func (a findingsImportArgs) usable() bool {
	keyed, rostered := a.publicKey != "", a.roster != "" || a.rootKey != "" || a.floor != ""
	return a.batch != "" && a.descriptor != "" && a.findings != "" && a.state != "" && keyed != rostered &&
		(keyed || (a.roster != "" && a.rootKey != "" && a.floor != ""))
}

// findingsImportCommand imports one batch whole or refuses it whole: it
// exits 0 when every finding was appended, 1 on any refusal or failure,
// which writes nothing, and 2 on a usage error.
func findingsImportCommand(args []string, stdout, stderr io.Writer) int {
	flags, a := findingsImportFlags(findingsImportName, io.Discard)
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !a.usable() {
		return usageError(stderr, findingsImportName, "takes --batch, --descriptor, --findings and --state, "+
			"with --public-key, or with --roster, --root-key and --roster-floor, and no argument")
	}
	ctx, cancel := context.WithTimeout(context.Background(), importWait)
	defer cancel()
	return findingsImport(ctx, *a, time.Now, stdout, stderr)
}

// importWait bounds an import's waits on the floor's lock and the roster.
var importWait = 30 * time.Second

// refusal is why an import wrote nothing: the input it judged, a stage of
// descriptor, batch, bound, state or log, and the cause, as a count names
// it, with what the cause alone does not say.
type refusal struct {
	stage, cause, detail string
}

func (r *refusal) Error() string {
	s := "refused " + r.stage + " " + r.cause + ", nothing written"
	if r.detail != "" {
		s += ": " + r.detail
	}
	return s
}

func refuse(stage, cause, detail string) error {
	return &refusal{stage: stage, cause: cause, detail: detail}
}

// findingsImport holds the floor locked from its read to its raise, so two
// imports under one floor, into one log or two, judge in turn. It judges the
// batch against the descriptor, the floor and the log's last batch of the
// detector, then appends every finding and the import report closing them,
// then raises the floor to the descriptor just admitted and the batch.
// Nothing is written before the batch is accepted, and a log not made yet
// is made only for a batch that was.
func findingsImport(ctx context.Context, a findingsImportArgs, clock func() time.Time, stdout, stderr io.Writer) int {
	hold, err := policystate.HoldDetector(ctx, a.state)
	if err != nil {
		return fail(stderr, findingsImportName, fmt.Errorf("--state %s: %w", a.state, err))
	}
	status := holding(ctx, a, hold, clock, stdout, stderr)
	if err := hold.Close(); err != nil && status == exitOK {
		return fail(stderr, findingsImportName, fmt.Errorf("--state %s: %w; the batch was imported", a.state, err))
	}
	return status
}

// holding is the import while it holds the floor.
func holding(ctx context.Context, a findingsImportArgs, hold *policystate.DetectorHold, clock func() time.Time, stdout, stderr io.Writer) int {
	descRaw, err := readImportInput("--descriptor", a.descriptor, detector.MaxDescriptorFileBytes)
	if err != nil {
		return fail(stderr, findingsImportName, err)
	}
	batchRaw, err := readImportInput("--batch", a.batch, importMaxBatchBytes)
	if err != nil {
		return fail(stderr, findingsImportName, err)
	}
	if err := countFindings(batchRaw); err != nil {
		return fail(stderr, findingsImportName, err)
	}
	imp := &importer{a: a, hold: hold, floor: hold.Floor(), clock: clock, stdout: stdout, stderr: stderr}
	status := imp.run(ctx, descRaw, batchRaw)
	if imp.log != nil {
		if err := imp.log.Close(); err != nil && status == exitOK {
			return fail(stderr, findingsImportName, fmt.Errorf("--findings %s: %w", logName(a.findings), err))
		}
	}
	return status
}

// readImportInput reads the regular file at path, refusing one past limit bytes
// as over its bound.
func readImportInput(flagName, path string, limit int) ([]byte, error) {
	raw, err := ondisk.ReadRegular(path, int64(limit), 0)
	if errors.Is(err, ondisk.ErrTooLarge) {
		return nil, refuse("bound", "envelope_size", fmt.Sprintf("%s %s is over %d bytes", flagName, path, limit))
	}
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", flagName, path, err)
	}
	return raw, nil
}

// countFindings refuses a batch envelope whose payload lists more findings
// than an import takes. Nothing of it is trusted yet: this reads only the
// length of its findings, so the bound is named before the signature is
// judged.
func countFindings(raw []byte) error {
	var body struct {
		Findings []json.RawMessage `json:"findings"`
	}
	// An envelope or payload that does not parse is left to
	// detector.VerifyBatch, which refuses it as malformed.
	if env, err := policykey.ParseEnvelope(raw, importMaxBatchBytes); err == nil && json.Unmarshal(env.Payload, &body) == nil &&
		len(body.Findings) > importMaxFindings {
		return refuse("bound", "findings", fmt.Sprintf("%d findings, at most %d", len(body.Findings), importMaxFindings))
	}
	return nil
}

// importer is one import into a detector findings log, which it holds
// from the first time it opens it, under the floor it holds throughout.
type importer struct {
	a              findingsImportArgs
	log            *findinglog.Log
	hold           *policystate.DetectorHold
	floor          policystate.DetectorFloor
	clock          func() time.Time
	stdout, stderr io.Writer
}

// open opens the detector findings log of the floor's tenant and project,
// making it when the directory holds none.
func (imp *importer) open() error {
	l, err := findinglog.OpenDetector(findinglog.Config{Dir: imp.a.findings, Tenant: imp.floor.Tenant, Project: imp.floor.Project})
	if err != nil {
		return fmt.Errorf("--findings %s: %w", logName(imp.a.findings), err)
	}
	imp.log = l
	return nil
}

// logMade reports whether the findings directory holds a log of segments.
func (imp *importer) logMade() (bool, error) {
	dir, err := segmentlog.DirOf(imp.a.findings)
	if err != nil {
		return false, fmt.Errorf("--findings %s: %w", imp.a.findings, err)
	}
	_, err = os.Lstat(filepath.Join(dir, segmentlog.ManifestName))
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	}
	return false, fmt.Errorf("--findings %s: %w", logName(imp.a.findings), err)
}

func (imp *importer) run(ctx context.Context, descRaw, batchRaw []byte) int {
	made, err := imp.logMade()
	if err == nil && made {
		err = imp.open()
	}
	if err != nil {
		return fail(imp.stderr, findingsImportName, err)
	}
	now := imp.clock().UTC()
	d, verdict, err := imp.judge(ctx, descRaw, batchRaw, imp.judgedSequence(), now)
	if err == nil && imp.log == nil {
		err = imp.open()
	}
	if err != nil {
		return fail(imp.stderr, findingsImportName, err)
	}
	return imp.commit(ctx, d, verdict, batchRaw, now)
}

// judge admits the descriptor under the floor and judges the batch under it
// and the sequence, refusing a finding whose log line would be past its
// bound.
func (imp *importer) judge(ctx context.Context, descRaw, batchRaw []byte, sequence int64, now time.Time) (detector.Descriptor, detector.BatchVerdict, error) {
	adm, err := imp.admit(ctx, descRaw, now)
	if err != nil {
		return detector.Descriptor{}, detector.BatchVerdict{}, err
	}
	verdict := detector.VerifyBatch(batchRaw, adm, sequence, now, findinglog.CheckFinding)
	if err := batchRefusal(verdict); err != nil {
		return detector.Descriptor{}, detector.BatchVerdict{}, err
	}
	if err := linesFit(verdict.Findings()); err != nil {
		return detector.Descriptor{}, detector.BatchVerdict{}, err
	}
	return adm.Descriptor(), verdict, nil
}

// asWritten is each finding as this build writes it: judged under the
// version the detector wrote, then stamped SchemaVersion10, which holds the
// members of every older minor.
func asWritten(findings []*findingv1.FindingRecord) []*findingv1.FindingRecord {
	out := make([]*findingv1.FindingRecord, len(findings))
	for i, f := range findings {
		out[i] = proto.CloneOf(f)
		out[i].SchemaVersion = findinglog.SchemaVersion10
	}
	return out
}

// commit appends the accepted batch and its import report, then raises the
// floors, then prints the batch sequence and the time of the import.
func (imp *importer) commit(ctx context.Context, d detector.Descriptor, verdict detector.BatchVerdict, batchRaw []byte, now time.Time) int {
	sum := sha256.Sum256(batchRaw)
	report := &findingv1.ImportReport{SchemaVersion: findinglog.SchemaVersion10, TenantId: d.Tenant(), ProjectId: d.Project(),
		DetectorId: d.DetectorID(), DescriptorDigest: d.Digest(), DescriptorSerial: d.Serial(), BatchSequence: verdict.Sequence(),
		BatchDigest: "sha256:" + hex.EncodeToString(sum[:]), ImportedAt: timestamppb.New(now.Truncate(time.Second))}
	got, err := imp.log.Import(ctx, asWritten(verdict.Findings()), report)
	switch {
	case errors.Is(err, findinglog.ErrHeld):
		return fail(imp.stderr, findingsImportName, refuse("log", "held",
			fmt.Sprintf("%d finding(s) the log holds already, %d under other content", got.Duplicates, len(got.Conflicts))))
	case err != nil:
		return fail(imp.stderr, findingsImportName, fmt.Errorf("--findings %s: %w; nothing written", logName(imp.a.findings), err))
	}
	beforeFloorRaised()
	next := policystate.DetectorFloor{DetectorScope: imp.floor.DetectorScope, Serial: d.Serial(), Digest: d.Digest(), Sequence: verdict.Sequence()}
	if _, err := imp.hold.Raise(next); err != nil {
		return fail(imp.stderr, findingsImportName, imp.notRaised(next, err))
	}
	lines := []string{
		fmt.Sprintf("imported batch %d of detector %s: %d finding(s) appended", verdict.Sequence(), d.DetectorID(), got.Written),
		"descriptor: serial " + strconv.FormatInt(d.Serial(), 10) + " digest " + d.Digest() + " expires " + d.ExpiresAt().UTC().Format(time.RFC3339),
		"batch_sequence: " + strconv.FormatInt(verdict.Sequence(), 10) + ", the floor before " + strconv.FormatInt(imp.floor.Sequence, 10),
		"imported_at: " + report.GetImportedAt().AsTime().Format(time.RFC3339),
	}
	if err := writeLines(imp.stdout, lines); err != nil {
		return fail(imp.stderr, findingsImportName, fmt.Errorf("writing to standard output: %w; the batch was imported", err))
	}
	return exitOK
}

// beforeFloorRaised runs once the log holds a batch and before its floor is
// raised. A test stops an import there.
var beforeFloorRaised = func() {}

// notRaised is the failure of a raise after the batch went into the log:
// what the log and the floor hold, and what to do. Only a raise that failed
// on I/O names a reset, from the floor the file still holds, because a floor
// that moved or would not read was written by someone else, whose floor a
// reset could lower.
func (imp *importer) notRaised(next policystate.DetectorFloor, err error) error {
	held := fmt.Sprintf("batch %d of detector %s is in the log %s", next.Sequence, next.Detector, logName(imp.a.findings))
	if !ioFailure(err) {
		cause := "the floor refused the raise"
		if errors.Is(err, policystate.ErrDetectorMoved) {
			cause = "the floor moved while the import held it"
		}
		return fmt.Errorf("--state %s: %s: %w; %s and this import did not raise the floor; "+
			"run the import again, so it is judged against the floor as it now stands", imp.a.state, cause, err, held)
	}
	current := detectorFloorText(imp.hold.Floor())
	return fmt.Errorf("--state %s: raising the floor failed: %w; %s and the floor %s still holds %s; "+
		"an import into that log judges against the batch, one into another log under this floor does not, so while the floor still holds %s, "+
		"and never once another import has raised it past that, raise it with "+
		"%s policy state reset --kind detector --detector-id %s --tenant %s --project %s --serial %d --digest %s --sequence %d --reason <why> %s",
		imp.a.state, err, held, imp.a.state, current, current,
		brand.CLI, next.Detector, next.Tenant, next.Project, next.Serial, next.Digest, next.Sequence, imp.a.state)
}

// ioFailure reports whether err is the file system's own failure rather
// than the floor's refusal of what it read.
func ioFailure(err error) bool {
	var path *fs.PathError
	var link *os.LinkError
	var call *os.SyscallError
	return errors.As(err, &path) || errors.As(err, &link) || errors.As(err, &call)
}

// judgedSequence is the batch sequence a batch has to be above: the floor's,
// or the log's last batch of the detector when that is higher, as an import
// stopped between its append and its raise leaves it, which it says. A
// report in the log is trusted as far as whoever may write the findings
// directory: it counts as a batch the log holds and never raises the floor.
func (imp *importer) judgedSequence() int64 {
	if imp.log == nil {
		return imp.floor.Sequence
	}
	last, ok := imp.log.LastImport(imp.floor.Detector)
	if !ok || last.GetBatchSequence() <= imp.floor.Sequence {
		return imp.floor.Sequence
	}
	writeLine(imp.stderr, fmt.Sprintf("%s: %s: the floor is behind the log: the log holds batch %d of detector %s and the floor %d, "+
		"as an import stopped before its raise, or another writer of the findings directory, leaves it; "+
		"the batch is judged against the log's, and only a batch accepted raises the floor",
		brand.CLI, findingsImportName, last.GetBatchSequence(), imp.floor.Detector, imp.floor.Sequence))
	return last.GetBatchSequence()
}

// batchRefusal is the refusal a batch verdict other than accepted names.
func batchRefusal(v detector.BatchVerdict) error {
	switch v.State() {
	case detector.BatchAccepted:
		return nil
	case detector.BatchFindingRefused:
		i, cause := v.Refused()
		return refuse("batch", "finding_refused."+cause.String(), "finding "+strconv.Itoa(i))
	}
	return refuse("batch", v.State().String(), "")
}

// linesFit refuses a finding whose log line would be longer than a log line
// may be.
func linesFit(findings []*findingv1.FindingRecord) error {
	for i, f := range findings {
		_, err := findinglog.Line(&findingv1.Record{Record: &findingv1.Record_FindingRecord{FindingRecord: f}})
		if errors.Is(err, findinglog.ErrLineTooLong) {
			return refuse("bound", "line_size", fmt.Sprintf("finding %d is over %d bytes as a log line", i, importMaxLineBytes))
		}
		if err != nil {
			return refuse("batch", "finding_refused.refused", "finding "+strconv.Itoa(i))
		}
	}
	return nil
}
