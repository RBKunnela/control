package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/guardana/control/internal/recordlog"
	"github.com/guardana/control/internal/segmentlog"
)

const logForm = "{backup <dir> <dest>|restore <src> <dir>}"

// declareLog is the log command, whose two actions copy a log of segments of
// any kind, a trail, an observation, a findings, a detector findings or a
// reviews log, out of its directory and back into a new one.
func declareLog(flags *flag.FlagSet) commandFunc {
	return func(_ context.Context, args []string, stdout, stderr io.Writer) int {
		if len(args) != 3 || args[0] != "backup" && args[0] != "restore" {
			writeLine(stderr, flags.Name()+": back a log of segments up or restore it: "+flags.Name()+" "+logForm)
			return exitUsage
		}
		copyLog := segmentlog.Backup
		if args[0] == "restore" {
			copyLog = func(from, to string, maxLine int) (recordlog.Manifest, error) {
				return segmentlog.Restore(from, to, maxLine, time.Now)
			}
		}
		return logCopy(args[0], args[1], args[2], copyLog, stdout, stderr)
	}
}

// logCopy runs a backup or a restore, by action, of the log in from into the
// new directory to, and says what it copied. Each directory is named once as
// segmentlog.DirOf names it, and that name is the one copied, judged and
// reported.
func logCopy(action, from, to string, copyLog func(from, to string, maxLine int) (recordlog.Manifest, error),
	stdout, stderr io.Writer,
) int {
	command := "log " + action
	from, err := segmentlog.DirOf(from)
	if err != nil {
		return fail(stderr, command, err)
	}
	to, err = segmentlog.DirOf(to)
	if err != nil {
		return fail(stderr, command, err)
	}
	m, err := copyLog(from, to, namedLineBound)
	if err != nil {
		return fail(stderr, command, err)
	}
	sealed, pruned := m.Counts()
	logID := m.LogID
	if logID == "" {
		logID = "none"
	}
	if _, err := fmt.Fprintf(stdout, "%s: %s copied into %s: tenant=%s project=%s log_id=%s sealed=%d pruned=%d dropped=%d live_lines=%d\n",
		command, oneLine(strconv.Quote(from)), oneLine(strconv.Quote(to)), shown(m.Tenant), shown(m.Project), shown(logID),
		sealed, pruned, m.Dropped, m.Live.Lines); err != nil {
		return fail(stderr, command, fmt.Errorf("writing to standard output: %w; the log was copied as asked", err))
	}
	return exitOK
}
