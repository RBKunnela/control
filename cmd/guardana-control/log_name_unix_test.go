//go:build unix

package main

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/guardana/control/internal/findinglog"
	"github.com/guardana/control/internal/segmentlog"
)

// TestFindingsExportNamesTheLogByItsAbsolutePath: findings export of a log
// given by a relative path names it by its absolute path when the export
// holds a gap.
func TestFindingsExportNamesTheLogByItsAbsolutePath(t *testing.T) {
	dir := findingsLog(t)
	appendBytes(t, filepath.Join(dir, findinglog.FileName), `{"findingRecord":{`)
	chdirAs(t, filepath.Dir(dir))
	status, _, errOut := runFindingsExport("--findings", filepath.Base(dir))
	if status != exitFail || !strings.Contains(errOut, strconv.Quote(dir)+": the export holds 1 gap(s)") {
		t.Errorf("findings export of %s: status %d, stderr %q; want 1 naming %q", filepath.Base(dir), status, errOut, dir)
	}
}

// TestReactNamesTheFindingsLogByItsAbsolutePath: react refusing a findings
// log given by a relative path names it by its absolute path.
func TestReactNamesTheFindingsLogByItsAbsolutePath(t *testing.T) {
	tr := newStopTree(t)
	log := tr.findingsDir(t, "log")
	writeFixture(t, filepath.Join(log, segmentlog.ManifestName), "")
	chdirAs(t, tr.dir)
	code, stdout, stderr := tr.react(t, "log", time.Now())
	if code == exitOK || stdout != "" || !strings.Contains(stderr, "--findings "+strconv.Quote(log)+": ") {
		t.Errorf("react of log: %d, stdout %q, stderr %q; want refused naming %q", code, stdout, stderr, log)
	}
}
