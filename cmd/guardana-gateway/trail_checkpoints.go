package main

import (
	"flag"
	"fmt"
	"io"
	"slices"
	"strconv"

	"github.com/guardana/control/internal/brand"
	"github.com/guardana/control/internal/checkpointlog"
)

// trailCheckpointsForm is how trail checkpoints is called.
const trailCheckpointsForm = "checkpoints [--after <cursor>] [--limit <n>] <dir>"

// trailCheckpointsFlags are the flags trail checkpoints takes.
var trailCheckpointsFlags = []string{"after", "limit"}

// trailCheckpointsCommand parses trail checkpoints' flags on either side of
// its one directory and writes the checkpoint export.
func trailCheckpointsCommand(flags *flag.FlagSet, args []string, after *string, limit *int, stdout, stderr io.Writer) int {
	dir, ok := oneDir(flags, args, stderr)
	if !ok {
		return exitUsage
	}
	stray := ""
	flags.Visit(func(f *flag.Flag) {
		if stray == "" && !slices.Contains(trailCheckpointsFlags, f.Name) {
			stray = f.Name
		}
	})
	if stray != "" {
		writeLine(stderr, flags.Name()+" checkpoints: --"+stray+" is not one of its flags: "+flags.Name()+" "+trailCheckpointsForm)
		return exitUsage
	}
	from := uint64(0)
	if *after != "" {
		n, err := strconv.ParseUint(*after, 10, 64)
		if err != nil {
			writeLine(stderr, flags.Name()+" checkpoints: --after is a count of checkpoints, a decimal from 0")
			return exitUsage
		}
		from = n
	}
	n := checkpointlog.DefaultExportLimit
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "limit" {
			n = *limit
		}
	})
	return trailCheckpoints(dir, from, n, stdout, stderr)
}

// oneDir parses flags on either side of the one directory args name.
func oneDir(flags *flag.FlagSet, args []string, stderr io.Writer) (string, bool) {
	if err := flags.Parse(args); err != nil {
		return "", false
	}
	if flags.NArg() == 0 {
		writeLine(stderr, flags.Name()+" checkpoints: name the plane's evidence.dir or a collector's directory")
		return "", false
	}
	dir := flags.Arg(0)
	if err := flags.Parse(flags.Args()[1:]); err != nil {
		return "", false
	}
	if flags.NArg() > 0 {
		writeLine(stderr, flags.Name()+" checkpoints: name one directory, not "+oneLine(flags.Arg(0))+" as well")
		return "", false
	}
	return dir, true
}

// trailCheckpoints writes the checkpoint export of the log beside the spool
// or the trail in dir, a plane's evidence.dir or a collector's directory: at
// most limit checkpoints after the first after the log took, pruned ones
// counted. Its trailer says whether it reached the log's end and the cursor
// the next export starts after. It exits 0 when the export holds every
// checkpoint after the cursor, 1 when more follow, naming that cursor and
// the bound on a whole export, and 2 when it was refused or its output
// could not be written.
func trailCheckpoints(dir string, after uint64, limit int, stdout, stderr io.Writer) int {
	next, more, err := checkpointlog.Export(stdout, dir, after, limit)
	if err != nil {
		writeLine(stderr, brand.Gateway+": trail checkpoints: "+oneLine(err.Error()))
		return exitUsage
	}
	if more {
		return fail(stderr, "trail checkpoints", fmt.Errorf("%s: more checkpoints follow; export them with --after %d. "+
			"This export is not whole, and trail verify takes only a whole one, from the log's start to its end, of at most "+
			"%d checkpoints: a log holding more cannot be verified whole", strconv.Quote(dir), next, checkpointlog.MaxExportLimit))
	}
	return exitOK
}
