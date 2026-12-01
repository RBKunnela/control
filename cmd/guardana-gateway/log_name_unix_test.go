//go:build unix

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/guardana/control/internal/segmentlog"
)

// TestACollectorOfARelativeDirectoryNamesItsAbsolutePath: collect --dir
// ../log, with the working directory entered through b/link, appends to
// b/log and says so by its absolute path; trail of ../log, the log holding
// no trail, is refused naming it so, and so is a collect the directory
// refuses.
func TestACollectorOfARelativeDirectoryNamesItsAbsolutePath(t *testing.T) {
	base, _ := linkedLogs(t)
	b := filepath.Join(base, "b", "log")
	if err := os.Mkdir(filepath.Join(base, "a", "log"), 0o700); err != nil {
		t.Fatal(err)
	}
	chdirLink(t, base)
	c := startCollect(t, "../log")
	c.stop(t)
	if out := c.stdout.String(); !strings.Contains(out, "collect: appending to "+b+" for tenant") {
		t.Errorf("collect --dir ../log printed %q, want b/log named %q", out, b)
	}
	if status, stdout, stderr := trailCommand(t, "../log"); status != exitFail || !strings.Contains(stderr, strconv.Quote(b)+" holds no trail") {
		t.Errorf("trail of ../log holding none: %d, stdout %q, stderr %q; want 1 naming %q", status, stdout, stderr, b)
	}
	if err := os.Chmod(b, 0o750); err != nil { //nolint:gosec // G302: the mode a collector must refuse
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	status := run(context.Background(), collectArgs(t, "unix://"+exportSocket(t), "../log"), &stdout, &stderr)
	if status == exitOK || !strings.Contains(stderr.String(), strconv.Quote(b)+": ") {
		t.Errorf("collect --dir ../log the group may enter: %d, stderr %q; want refused naming %q", status, stderr.String(), b)
	}
}

// TestATrailOfARelativeDirectoryEndingInAPartialLineNamesItsAbsolutePath:
// trail of ../log, b/log's live segment ending in a partial line no
// collector holds, is refused naming b/log by its absolute path.
func TestATrailOfARelativeDirectoryEndingInAPartialLineNamesItsAbsolutePath(t *testing.T) {
	base, _ := linkedLogs(t)
	twoTrails(t, base)
	b := filepath.Join(base, "b", "log")
	f, err := os.OpenFile(filepath.Join(b, segmentlog.LiveName), os.O_WRONLY|os.O_APPEND, 0) //nolint:gosec // G304: the test's own file
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"eventId":`); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	chdirLink(t, base)
	status, stdout, stderr := trailCommand(t, "../log")
	if status != exitFail || !strings.Contains(stdout, "request=request-b") || !strings.Contains(stderr, strconv.Quote(b)+" ends in 11 byte(s)") {
		t.Errorf("trail of ../log ending in a partial line: %d, stdout %q, stderr %q; want 1 naming %q", status, stdout, stderr, b)
	}
}
