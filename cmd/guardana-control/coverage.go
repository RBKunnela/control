package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"time"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1"
	"github.com/guardana/control/internal/brand"
	"github.com/guardana/control/internal/channel"
	"github.com/guardana/control/internal/coverage"
	ondisk "github.com/guardana/control/internal/files"
	"github.com/guardana/control/internal/gatewayconfig"
	"github.com/guardana/control/internal/ingest"
	"github.com/guardana/control/internal/observe"
	"github.com/guardana/control/internal/observelog"
	"github.com/guardana/control/internal/segmentlog"
)

const (
	coverageName = "coverage"
	coverageForm = "--inventory <file> [--plane <config> [--evidence <export>]]...\n" +
		"      [--source <descriptor> --log <dir>]...\n" +
		"      [--runs <dir> [" + runsReadHint + "]]\n" +
		"      [--format text|jsonl]"
	coverageUsage = "takes --inventory once, any --plane each followed by at most one --evidence, " +
		"each --source with its --log, in order, --runs at most once, and for a signed --runs " +
		"--roster, --root-key, --tenant and --project once each, and --format text or jsonl"
)

const (
	// maxInventoryFileBytes is coverage.ReadInventory's own bound.
	maxInventoryFileBytes = 1 << 20
	// maxExportFileBytes bounds one evidence export, which is read whole.
	maxExportFileBytes = 256 << 20
)

// valueList is a flag given once per value.
type valueList []string

func (l *valueList) String() string { return strings.Join(*l, " ") }

func (l *valueList) Set(v string) error {
	*l = append(*l, v)
	return nil
}

type coverageArgs struct {
	inventory, planes, sources, logs, runs valueList
	read                                   runsReadFlags
	format                                 string
	// evidence is the export given for each plane, by its index in planes.
	evidence map[int]string
}

// planeEvidence is --evidence, the export of the --plane given before it:
// an export says nothing of a plane whose trail it is not.
type planeEvidence struct{ a *coverageArgs }

func (e *planeEvidence) String() string { return "" }

func (e *planeEvidence) Set(v string) error {
	i := len(e.a.planes) - 1
	if i < 0 {
		return errors.New("an --evidence is the export of the --plane before it, and none is")
	}
	if _, ok := e.a.evidence[i]; ok {
		return fmt.Errorf("--plane %s has an --evidence already", strconv.Quote(e.a.planes[i]))
	}
	e.a.evidence[i] = v
	return nil
}

func coverageFlags(command string, out io.Writer) (*flag.FlagSet, *coverageArgs) {
	flags := commandFlags(command, out)
	a := &coverageArgs{evidence: map[int]string{}}
	flags.Var(&a.inventory, "inventory", "the inventory of declared paths, a JSON `file` of this account that no other account may write; given once")
	flags.Var(&a.planes, "plane", "a plane's configuration `file`, read without this shell's environment; repeatable")
	flags.Var(&a.sources, "source", "a source descriptor `file`, paired in order with --log; one that does not exist covers nothing, "+
		"and one is refused when its log holds an egress or process source's records that no --source of that kind given with that log names; repeatable")
	flags.Var(&a.logs, "log", "the observation log `dir` of the --source in the same place; one with no log yet was never heard; repeatable")
	flags.Var(&planeEvidence{a}, "evidence", "the evidence `export` of the --plane before it, as the gateway's trail export wrote it, "+
		"to join observations with; at most one per plane")
	flags.Var(&a.runs, "runs", "the runs `dir` to join each connection of an egress source to the run its caller names, "+
		"when the source authenticates its callers, the agent cannot write it and it maps the proxy's status; given once")
	flags.StringVar(&a.format, "format", coverageText, "how the map is printed: text, or jsonl, one JSON line per row of the text and a summary line")
	a.read.declare(flags)
	return flags, a
}

func coverageFlagSet(command string, out io.Writer) *flag.FlagSet {
	flags, _ := coverageFlags(command, out)
	return flags
}

// coverageCommand prints, for each declared path, what covers it and on what
// basis, then a row for each egress host and each executable a source
// observed and no path declares, a row for each egress or process source
// whose import refused a line, then a row for each egress or process source
// that is not live, and the standing row for undeclared paths. It exits 0
// when every declared path is at least observed, no call went around a plane,
// no host or executable is undeclared, no egress or process line was refused
// and every egress and process source is live; 1 when a path is weaker, a
// call did, a walk down a trace was cut at its bound, a host or executable is
// undeclared, printed or cut from the rows, an egress or process line was
// refused, an egress or process source is not live or the map could not be
// written; and 2 when an input was refused, with no map printed. With
// --runs it then prints a row for each run and egress source it joins, a row
// counting those cut, and a row for each egress source, and exits 1 also when
// a joined connection is of unknown run or names no run, or a run row was cut.
func coverageCommand(args []string, stdout, stderr io.Writer) int {
	flags, a := coverageFlags(coverageName, io.Discard)
	err := flags.Parse(args)
	switch {
	case err != nil:
		return refuseCoverage(stderr, err.Error()+"; "+coverageUsage)
	case flags.NArg() != 0 || !a.shaped():
		return refuseCoverage(stderr, coverageUsage)
	}
	a.read.note = &rosterNote{w: stderr, command: coverageName}
	in, err := readCoverageInput(a)
	if err != nil {
		return refuseCoverage(stderr, err.Error())
	}
	// Read after every log, so no import report the command read was
	// received after the time liveness is measured to.
	in.Now = time.Now()
	report, err := coverage.Map(in)
	if err != nil {
		return refuseCoverage(stderr, err.Error())
	}
	out, err := coverageOutput(report, a.format)
	if err != nil {
		return fail(stderr, coverageName, err)
	}
	if _, err := stdout.Write(out); err != nil {
		return fail(stderr, coverageName, fmt.Errorf("writing to standard output: %w", err))
	}
	return coverage.ExitStatus(report, nil)
}

// shaped reports --inventory given once, each --source with its --log, and
// --runs at most once, with the flags that judge a signed one only beside it.
func (a *coverageArgs) shaped() bool {
	formatted := a.format == coverageText || a.format == coverageJSONL
	return formatted && len(a.inventory) == 1 && len(a.sources) == len(a.logs) && len(a.runs) <= 1 && (len(a.runs) == 1 || !a.read.any())
}

// The forms --format names.
const (
	coverageText  = "text"
	coverageJSONL = "jsonl"
)

// coverageOutput is the map in the form format names.
func coverageOutput(report *coverage.Report, format string) ([]byte, error) {
	if format == coverageJSONL {
		return report.JSONLines()
	}
	return []byte(strings.Join(report.Lines(), "\n") + "\n"), nil
}

func refuseCoverage(stderr io.Writer, message string) int {
	writeLine(stderr, brand.CLI+": "+coverageName+": "+oneLine(message))
	return coverage.ExitRefused
}

func readCoverageInput(a *coverageArgs) (coverage.Input, error) {
	var in coverage.Input
	inv, err := readInventoryFile(a.inventory[0])
	if err != nil {
		return in, err
	}
	in.Inventory = inv
	for i, path := range a.planes {
		p, err := readPlane(path)
		if err != nil {
			return in, err
		}
		if x, ok := a.evidence[i]; ok {
			if p.Export, err = readEvidence(x); err != nil {
				return in, err
			}
		}
		in.Planes = append(in.Planes, p)
	}
	var given []givenLog
	for i := range a.sources {
		l, present, err := readSource(a.sources[i], a.logs[i])
		if err != nil {
			return in, err
		}
		if !present {
			in.AbsentDescriptors = append(in.AbsentDescriptors, a.sources[i])
			continue
		}
		if l.newer > 0 {
			return in, refusedInput("log", a.logs[i], fmt.Errorf("%w: %d line(s) of a later minor; the map would not show what they hold", observelog.ErrVersion, l.newer))
		}
		in.Sources = append(in.Sources, l.source)
		given = append(given, l)
	}
	if err := sensorClaimed(given); err != nil || len(a.runs) == 0 {
		return in, err
	}
	in.Runs, err = coverageRuns(a.runs[0], a.read, in.Sources)
	return in, err
}

// coverageRuns looks up in the runs directory dir the run each connection a
// joined egress source holds names as its caller, as supervise looks up its
// callers; a caller its line was not imported to authenticate is not looked
// up, so it takes no place under the bound.
func coverageRuns(dir string, read runsReadFlags, sources []coverage.Source) (*coverage.Runs, error) {
	var obs []*observev1.Observation
	for _, s := range sources {
		for _, o := range coverage.JoinedConnections(s) {
			if observe.NamedRun(o) != "" {
				obs = append(obs, o)
			}
		}
	}
	w, err := callerWindows(dir, read, connectionCallers(obs, nil))
	if err != nil {
		return nil, err
	}
	return &coverage.Runs{Windows: w}, nil
}

// givenLog is a present --source and the --log directory read with it, as
// segmentlog.DirOf names it.
type givenLog struct {
	descriptor string
	dir        fs.FileInfo
	source     coverage.Source
	// newer counts the log's lines of a later minor this build does not
	// read.
	newer int
}

// sensorKinds are the kinds whose records make rows of their own beyond any
// path: per kind, how a refusal names its sources and what the rows show.
var sensorKinds = map[string]struct{ word, shows string }{
	observe.KindEgressAccessLog:   {"egress", "hosts and refused lines"},
	observe.KindHostProcessEvents: {"process", "executables and refused lines"},
}

// sensorKey names the source a sensor-kind record is of.
type sensorKey struct{ kind, tenant, project, source string }

// sensorRecordKey is the source r is of; ok is false for a record of a kind
// sensorKinds does not hold.
func sensorRecordKey(r *observev1.Record) (sensorKey, bool) {
	k := sensorKey{tenant: r.GetImportReport().GetTenantId(), project: r.GetImportReport().GetProjectId()}
	src := r.GetImportReport().GetSource()
	if o := r.GetObservation(); o != nil {
		k.tenant, k.project, src = o.GetTenantId(), o.GetProjectId(), o.GetSource()
	}
	k.kind, k.source = observe.RecordKind(src), src.GetSourceId()
	_, ok := sensorKinds[k.kind]
	return k, ok
}

// sensorClaimed refuses a --source whose log holds an egress or process
// source's records that no descriptor of that kind given with the same
// directory names: a descriptor replaced by another kind or renamed, or
// another source's log shared with it, would leave the hosts or executables
// they saw and the lines refused out of the map, as an absent descriptor
// would. It is a refusal rather than a row, since the pairing of descriptors
// and logs is the operator's to fix.
func sensorClaimed(given []givenLog) error {
	for _, l := range given {
		claimed := map[sensorKey]bool{}
		for _, other := range given {
			d := other.source.Descriptor
			if _, ok := sensorKinds[d.GetKind()]; ok && os.SameFile(l.dir, other.dir) {
				claimed[sensorKey{d.GetKind(), d.GetTenantId(), d.GetProjectId(), d.GetSourceId()}] = true
			}
		}
		for _, r := range l.source.Records {
			if k, sensor := sensorRecordKey(r); sensor && !claimed[k] {
				s := sensorKinds[k.kind]
				return refusedInput("source", l.descriptor, fmt.Errorf("its log holds records of kind %q of source %s, tenant %s, project %s, "+
					"that no %s --source given with that --log names, whose %s the map would not show; "+
					"give that source's descriptor with the same --log, or leave out the --source and its --log",
					k.kind, strconv.Quote(k.source), strconv.Quote(k.tenant), strconv.Quote(k.project), s.word, s.shows))
			}
		}
	}
	return nil
}

func refusedInput(flagName, path string, err error) error {
	return fmt.Errorf("--%s %s: %w", flagName, strconv.Quote(path), err)
}

// logName is the log directory dir as segmentlog.DirOf names it, which every
// writer and reader of it opens; dir as given when DirOf refuses it, as the
// library's own refusal of dir then says.
func logName(dir string) string {
	if name, err := segmentlog.DirOf(dir); err == nil {
		return name
	}
	return dir
}

// readInventoryFile reads the inventory as the descriptor is read: it states
// what the map is judged against, so only its owner may write it.
func readInventoryFile(path string) (*coverage.Inventory, error) {
	raw, err := ondisk.ReadOwned(path, maxInventoryFileBytes, descriptorForbidden, os.Geteuid())
	if err != nil {
		return nil, refusedInput("inventory", path, err)
	}
	inv, err := coverage.ReadInventory(raw)
	if err != nil {
		return nil, refusedInput("inventory", path, err)
	}
	return inv, nil
}

// readPlane loads a plane's configuration with no environment: the shell
// running this command is not the plane's, so its variables say nothing of
// how the plane runs. Its strength is its listener's protocol's, and the tool
// table of a plane serving the enforcement API names the tools it decides.
func readPlane(path string) (coverage.Plane, error) {
	cfg, err := gatewayconfig.Load(path, nil)
	if err != nil {
		return coverage.Plane{}, refusedInput("plane", path, err)
	}
	mode, err := cfg.Mode()
	if err != nil {
		return coverage.Plane{}, refusedInput("plane", path, err)
	}
	protocol, err := gatewayconfig.ProtocolOf(cfg.Listener.Kind)
	if err != nil {
		return coverage.Plane{}, refusedInput("plane", path, err)
	}
	p := coverage.Plane{Name: path, Mode: mode, FailOpenRead: cfg.Policy.FailOpenRead, Strength: channel.StrengthOf(protocol)}
	for i := range cfg.Tools {
		c, err := cfg.Tools[i].Classification()
		if err != nil {
			return coverage.Plane{}, refusedInput("plane", path, fmt.Errorf("tools.%d.%w", i, err))
		}
		p.Tools = append(p.Tools, coverage.Tool{Name: cfg.Tools[i].Name, Effect: c.Effect})
	}
	for _, u := range cfg.Upstreams {
		p.Upstreams = append(p.Upstreams, u.Name)
	}
	for i := range cfg.Overrides {
		o := &cfg.Overrides[i]
		c, err := o.Classification()
		if err != nil {
			return coverage.Plane{}, refusedInput("plane", path, fmt.Errorf("overrides.%d.%w", i, err))
		}
		p.Overrides = append(p.Overrides, coverage.Override{Upstream: o.Upstream, Tool: o.Tool, Fingerprint: o.Fingerprint, Effect: c.Effect})
	}
	return p, nil
}

// readSource reads one source's descriptor as observe import does, and its
// log, the directory segmentlog.DirOf names by log, which every check of it
// judges. A descriptor that does not exist is a removed source: it is not
// passed, so the paths naming it are not covered by it, unless its log holds
// records of a kind no path names, an egress source's, whose hosts the map
// could then never show. A log directory that holds no log yet gives no
// records, which is never heard.
func readSource(descriptor, log string) (givenLog, bool, error) {
	logDir, err := segmentlog.DirOf(log)
	if err != nil {
		return givenLog{}, false, refusedInput("log", log, err)
	}
	raw, err := ondisk.ReadOwned(descriptor, maxDescriptorBytes, descriptorForbidden, os.Geteuid())
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return givenLog{}, false, absentSource(descriptor, logDir)
	case err != nil:
		return givenLog{}, false, refusedInput("source", descriptor, err)
	}
	desc, err := ingest.ReadDescriptor(raw)
	if err != nil {
		return givenLog{}, false, refusedInput("source", descriptor, err)
	}
	read, err := readSourceLog(logDir)
	if err != nil {
		return givenLog{}, false, err
	}
	dir, err := os.Stat(logDir)
	if err != nil {
		return givenLog{}, false, refusedInput("log", logDir, err)
	}
	src := coverage.Source{Descriptor: desc, Records: read.Records, Unclosed: read.Unclosed, Pruned: read.Pruned}
	return givenLog{descriptor: descriptor, dir: dir, source: src, newer: read.Newer}, true, nil
}

// readSourceLog reads the observation log in logDir, of either form, as the
// reader reads it. A log some of whose segments were pruned is read for what
// is left and counted in Pruned, which the map names not whole.
func readSourceLog(logDir string) (observelog.Committed, error) {
	if err := ondisk.CheckDir(logDir, 0); err != nil {
		return observelog.Committed{}, refusedInput("log", logDir, err)
	}
	log, err := observelog.ReadDir(logDir)
	switch {
	case errors.Is(err, observelog.ErrNoLog):
		return observelog.Committed{}, nil
	case err != nil:
		return observelog.Committed{}, refusedInput("log", logDir, err)
	}
	return log, nil
}

// absentSource refuses a removed descriptor whose log holds an egress or
// process source's records: the map would print none of the hosts or
// executables they saw and none of the lines refused, and exit as if there
// were none. A log that
// cannot be read, or some of whose segments were pruned, is refused too,
// since what it held is then unknown.
func absentSource(descriptor, logDir string) error {
	if _, err := os.Lstat(logDir); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	log, err := readSourceLog(logDir)
	if err != nil {
		return err
	}
	if log.Newer > 0 {
		return refusedInput("source", descriptor, fmt.Errorf("absent, and its log holds %d line(s) of a version this build does not read, "+
			"so whether they held records whose hosts the map would not show is unknown; restore its descriptor, "+
			"or leave out the --source and its --log", log.Newer))
	}
	if log.Pruned > 0 {
		return refusedInput("source", descriptor, fmt.Errorf("absent, and %d segment(s) of its log were pruned, "+
			"so whether they held records whose hosts the map would not show is unknown; restore its descriptor, "+
			"or leave out the --source and its --log", log.Pruned))
	}
	for _, r := range log.Records {
		if k, sensor := sensorRecordKey(r); sensor {
			return refusedInput("source", descriptor, fmt.Errorf("absent, and its log holds records of kind %q, "+
				"whose %s the map would not show; restore its descriptor, or leave out the --source and its --log",
				k.kind, sensorKinds[k.kind].shows))
		}
	}
	return nil
}

// readExportFile reads an export as the descriptor is read: what it holds is
// taken as the plane's evidence, so only its owner may write it, and as a
// regular file, so a pipe or a device put at its name cannot hold the command.
func readExportFile(path string) ([]byte, error) {
	raw, err := ondisk.ReadOwned(path, maxExportFileBytes, descriptorForbidden, os.Geteuid())
	if err != nil {
		return nil, refusedInput("evidence", path, err)
	}
	return raw, nil
}

func readEvidence(path string) (*coverage.Export, error) {
	raw, err := readExportFile(path)
	if err != nil {
		return nil, err
	}
	x, err := coverage.ReadExport(bytes.NewReader(raw))
	if err != nil {
		return nil, refusedInput("evidence", path, err)
	}
	return x, nil
}
