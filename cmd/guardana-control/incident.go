package main

import (
	"flag"
	"fmt"
	"io"

	"github.com/guardana/control/internal/brand"
	"github.com/guardana/control/internal/incident"
)

const (
	incidentExportName = "incident export"
	incidentExportForm = "--tenant <t> --project <p>\n" +
		"      (--finding <id> | --group <id> | --run <id>) [--findings <dir>]...\n" +
		"      [--reviews <dir>] [--evidence <export>] [--coverage <lines>]\n" +
		"      [--stops <dir>] [--preset <file>]"
	// maxIncidentFindings bounds the findings logs one export reads.
	maxIncidentFindings = 4
)

type incidentExportArgs struct {
	tenant, project     string
	finding, group, run string
	findings            valueList
	reviews, evidence   string
	coverage, stops     string
	preset              string
}

func incidentExportFlags(command string, out io.Writer) (*flag.FlagSet, *incidentExportArgs) {
	flags := commandFlags(command, out)
	a := &incidentExportArgs{}
	flags.StringVar(&a.tenant, "tenant", "", "the `tenant` of the scope; an input holding a record of another is refused")
	flags.StringVar(&a.project, "project", "", "the `project` of the scope; an input holding a record of another is refused")
	flags.StringVar(&a.finding, "finding", "", "the scope is the finding of this `id`, which a findings log given holds")
	flags.StringVar(&a.group, "group", "", "the scope is the group of this `id` as findings review forms it from the findings logs given")
	flags.StringVar(&a.run, "run", "", "the scope is the run of this `id`")
	flags.Var(&a.findings, "findings", fmt.Sprintf("a findings log `dir`, supervise's or a detector's; at most %d", maxIncidentFindings))
	flags.Var(&onceString{dst: &a.reviews}, "reviews", "the reviews log `dir` of the tenant and project")
	flags.Var(&onceString{dst: &a.evidence}, "evidence", "a trail `export` as the gateway's trail export wrote it")
	flags.Var(&onceString{dst: &a.coverage}, "coverage", "the `lines` coverage --format jsonl printed")
	flags.Var(&onceString{dst: &a.stops}, "stops", "the stops `dir` holding the plane's stop list, read as it is and judged against no route")
	flags.Var(&onceString{dst: &a.preset}, "preset", "an evidence preset `file` mapping named requirements to the records that bear on them")
	return flags, a
}

func incidentExportFlagSet(command string, out io.Writer) *flag.FlagSet {
	flags, _ := incidentExportFlags(command, out)
	return flags
}

// usable reports a tenant, a project, exactly one target and at most
// maxIncidentFindings findings logs.
func (a *incidentExportArgs) usable() bool {
	targets := 0
	for _, v := range []string{a.finding, a.group, a.run} {
		if v != "" {
			targets++
		}
	}
	return a.tenant != "" && a.project != "" && targets == 1 && len(a.findings) <= maxIncidentFindings
}

// incidentExportCommand writes the incident package of one scope to
// standard output and its digest to standard error, which names the bytes
// and is no tamper evidence. It exits 0 when the package was written, with
// every input it names complete, gapped or missing inside it; 1 when an
// input, the scope or a bound refused it, writing nothing; and 2 on a usage
// error.
func incidentExportCommand(args []string, stdout, stderr io.Writer) int {
	flags, a := incidentExportFlags(incidentExportName, io.Discard)
	usage := fmt.Sprintf("takes --tenant, --project, one of --finding, --group and --run, "+
		"at most %d --findings, and the other inputs at most once each, and no argument", maxIncidentFindings)
	if err := flags.Parse(args); err != nil {
		return usageError(stderr, incidentExportName, err.Error()+"; "+usage)
	}
	if flags.NArg() != 0 || !a.usable() {
		return usageError(stderr, incidentExportName, usage)
	}
	in, err := readIncidentInput(a)
	if err != nil {
		return fail(stderr, incidentExportName, err)
	}
	out, err := incident.Export(in, incident.Limits{})
	if err != nil {
		return fail(stderr, incidentExportName, err)
	}
	if _, err := stdout.Write(out); err != nil {
		return fail(stderr, incidentExportName, fmt.Errorf("writing to standard output: %w", err))
	}
	writeLine(stderr, brand.CLI+": "+incidentExportName+": package digest "+incident.Digest(out)+
		"; a digest names these bytes and is no tamper evidence: whoever can change the package can change its digest")
	return exitOK
}
