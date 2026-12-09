package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	ondisk "github.com/guardana/control/internal/files"
	"github.com/guardana/control/internal/ingest"
	"github.com/guardana/control/internal/ingest/egresslog"
	"github.com/guardana/control/internal/observe"
	"github.com/guardana/control/internal/observelog"
	"github.com/guardana/control/internal/recordlog"
)

const (
	observeImportName = "observe import"
	observeExportName = "observe export"
	observeImportForm = "--source <file> --log <dir> <file>"
	observeExportForm = "[--after] [--limit] [--max-bytes] <log>"
)

// maxDescriptorBytes bounds the descriptor read; ingest.ReadDescriptor
// refuses more than this anyway.
const maxDescriptorBytes = 64 << 10

// The descriptor states the trust a later finding rests on, so only its
// owner may write it.
const descriptorForbidden = 0o022

func observeImportFlags(command string, out io.Writer) (*flag.FlagSet, *string, *string) {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(out)
	source := flags.String("source", "", "the source descriptor, a JSON file of this account that no other account may write")
	logDir := flags.String("log", "", "the observation log's `dir`, a log of segments of this account and reachable by no other, "+
		"made bound to the source's tenant and project when absent")
	return flags, source, logDir
}

func observeImportFlagSet(command string, out io.Writer) *flag.FlagSet {
	flags, _, _ := observeImportFlags(command, out)
	return flags
}

func observeExportFlags(command string, out io.Writer) (*flag.FlagSet, *observelog.Query) {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(out)
	q := &observelog.Query{}
	flags.StringVar(&q.After, "after", "", "start after the line this `cursor`, from an earlier export, names")
	flags.IntVar(&q.Limit, "limit", observelog.DefaultExportLimit, "the most records to write, every type counted; at most 100000")
	flags.Int64Var(&q.MaxBytes, "max-bytes", 0, "the most bytes of whole lines to read; 0 is no bound")
	return flags, q
}

func observeExportFlagSet(command string, out io.Writer) *flag.FlagSet {
	flags, _ := observeExportFlags(command, out)
	return flags
}

// observeImportCommand imports one input file of a source into an
// observation log, through the importer of the descriptor's kind: OTLP/JSON
// trace lines for otel-genai-traces, an access log's JSON lines for
// egress-access-log, a host's process events as JSON lines for
// host-process-events, an outside sensor's observation records as JSON lines
// for observation-records. It exits 0 when everything read was imported,
// skipped or already in the log, 1 when a line or a span was refused or an
// observation conflicted with the log, and 2 when the import did not
// complete; the error says whether it was written.
func observeImportCommand(args []string, stdout, stderr io.Writer) int {
	flags, source, logDir := observeImportFlags(observeImportName, io.Discard)
	if err := flags.Parse(args); err != nil || flags.NArg() != 1 || *source == "" || *logDir == "" {
		return usageError(stderr, observeImportName, "takes --source and --log, and one input file of the source's kind")
	}
	raw, err := ondisk.ReadOwned(*source, maxDescriptorBytes, descriptorForbidden, os.Geteuid())
	if err != nil {
		return usageError(stderr, observeImportName, "--source: "+err.Error())
	}
	desc, err := ingest.ReadDescriptor(raw)
	if err != nil {
		return usageError(stderr, observeImportName, "--source: "+err.Error())
	}
	kind, ok := ingest.Lookup(desc.GetKind())
	if !ok {
		return usageError(stderr, observeImportName, "--source: kind "+strconv.Quote(desc.GetKind())+" has no importer in this build")
	}
	batch, err := importFile(flags.Arg(0), kind, desc, observe.DescriptorSHA256(raw))
	if err != nil {
		return usageError(stderr, observeImportName, err.Error())
	}
	log, err := openImportLog(*logDir, desc.GetTenantId(), desc.GetProjectId())
	if err != nil {
		return usageError(stderr, observeImportName, "--log: "+err.Error())
	}
	written, err := log.Write(context.Background(), batch.Observations, batch.Report)
	closeErr := log.Close()
	switch {
	case err != nil:
		return usageError(stderr, observeImportName, "--log: "+errors.Join(err, closeErr).Error())
	case closeErr != nil:
		return usageError(stderr, observeImportName, "--log: the import was written; closing the log failed: "+closeErr.Error())
	}
	return printImport(kind.Labels, batch.Report.GetCounts(), written, stdout, stderr)
}

// openImportLog opens the observation log in dir bound to the descriptor's
// tenant and project, saying what replaces a refused one.
func openImportLog(dir, tenant, project string) (*observelog.Log, error) {
	log, err := observelog.Open(observelog.Config{Dir: dir, Tenant: tenant, Project: project})
	switch {
	case errors.Is(err, observelog.ErrSingleFile):
		return nil, fmt.Errorf("%w; give --log a new directory, which the import makes a log of segments", err)
	case errors.Is(err, recordlog.ErrBinding):
		return nil, fmt.Errorf("%w; the source's descriptor names tenant %s and project %s; give each project's sources a log of their own",
			err, strconv.Quote(tenant), strconv.Quote(project))
	}
	return log, err
}

// maxInputBytes bounds one import's input, which is read whole.
const maxInputBytes = 256 << 20

// inputBound is the bound importFile reads under: maxInputBytes, which a test
// lowers rather than writing an input of that size.
var inputBound int64 = maxInputBytes

// importFile reads the input as a regular file, so a pipe or a device put at
// its name cannot hold the command, and maps it with the kind's importer at
// this moment's clock. Under independent trust, which states that the agent
// cannot write the input, it may not be writable by group or others, be a
// symbolic link, or stand in a directory they may write that is not sticky.
func importFile(path string, kind ingest.Kind, desc *observev1.SourceDescriptor, descriptorSHA256 string) (ingest.Batch, error) {
	read, forbidden := ondisk.ReadRegular, egresslog.InputForbidden(desc)
	if forbidden != 0 {
		read = ondisk.ReadUnswappable
	}
	raw, err := read(path, inputBound, forbidden)
	if err != nil {
		return ingest.Batch{}, fmt.Errorf("input %s: %w", strconv.Quote(path), err)
	}
	return kind.Import(bytes.NewReader(raw), desc, descriptorSHA256, time.Now().UTC())
}

// printImport writes one line per count, under the kind's labels, and
// returns the exit status the counts call for.
func printImport(labels ingest.Labels, c *observev1.ImportCounts, w observelog.Written, stdout, stderr io.Writer) int {
	u := func(n uint64) string { return strconv.FormatUint(n, 10) }
	lines := [][2]string{
		{labels.Read, u(c.GetRead())}, {"observed", u(c.GetObserved())}, {"written", strconv.Itoa(w.Observations)},
		{"duplicate", strconv.Itoa(w.Duplicates)}, {"conflict", strconv.Itoa(w.Conflicts)},
	}
	for _, n := range labels.Counts {
		lines = append(lines, [2]string{n.Label, u(n.Of(c))})
	}
	out := ""
	for _, l := range lines {
		out += l[0] + ": " + l[1] + "\n"
	}
	if _, err := io.WriteString(stdout, out); err != nil {
		return fail(stderr, observeImportName, fmt.Errorf("writing to standard output: %w; the import was written", err))
	}
	if c.GetRefused() > 0 || w.Conflicts > 0 {
		return fail(stderr, observeImportName, fmt.Errorf("%d span(s) or line(s) refused and %d observation(s) conflicting with the log; the import report holds the counts", c.GetRefused(), w.Conflicts))
	}
	return exitOK
}

// observeExportCommand writes the observation export of one log: a log of
// segments, a segment at a time, or the single-file log. It exits 0 when the
// export holds no gap, 1 when it is whole and holds one, and 2 when it was
// refused or cut short.
func observeExportCommand(args []string, stdout, stderr io.Writer) int {
	flags, q := observeExportFlags(observeExportName, io.Discard)
	if err := flags.Parse(args); err != nil || flags.NArg() != 1 {
		return usageError(stderr, observeExportName, "takes one observation log: its directory, or the single file "+observelog.FileName)
	}
	tr, err := observelog.ExportPath(flags.Arg(0), *q, stdout)
	if err != nil {
		return usageError(stderr, observeExportName, err.Error())
	}
	if gaps := tr.Counts["gap"]; gaps > 0 {
		return fail(stderr, observeExportName, fmt.Errorf("%s: the export holds %d gap(s): lines that are not observation records this build reads, "+
			"an observation id with two contents, or a partial line no writer is writing", strconv.Quote(flags.Arg(0)), gaps))
	}
	return exitOK
}
