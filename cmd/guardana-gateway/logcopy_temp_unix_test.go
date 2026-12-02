//go:build unix

package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/guardana/control/internal/observelog"
)

// tempShaped is a name of the shape a writer gives a temporary file.
const tempShaped = ".tmp-AAAAAAAAAAAAAAAAAAAAAAAAAA"

// TestLogCopyIntoATempShapedDirectoryOfItsSourceIsRefused: a directory in a
// log, or in a backup, whose name has the shape of a writer's temporary file
// is no file a crash left, so log backup and log restore refuse the source,
// a copy into that directory is never made, and the log's writer still opens
// it afterwards.
func TestLogCopyIntoATempShapedDirectoryOfItsSourceIsRefused(t *testing.T) {
	for _, action := range []string{"backup", "restore"} {
		t.Run(action, func(t *testing.T) {
			src := closedObservationLog(t, t.TempDir())
			if action == "restore" {
				src = backupOfAClosedLog(t)
			}
			sub := filepath.Join(src, tempShaped)
			if err := os.Mkdir(sub, 0o700); err != nil {
				t.Fatal(err)
			}
			status, stdout, stderr := logCommand(t, action, src, filepath.Join(sub, "copy"))
			if status != exitFail || stdout != "" || !strings.Contains(stderr, tempShaped+" is not a regular file") {
				t.Errorf("log %s into a temp-shaped directory of its source: %d, stdout %q, stderr %q; want refused for that directory",
					action, status, stdout, stderr)
			}
			if names := namesIn(t, sub); len(names) != 0 {
				t.Errorf("the temp-shaped directory holds %q after the refused copy, want nothing", names)
			}
			expectWriterOpens(t, src)
		})
	}
}

// TestLogCopyPassesOverATempFileOfItsSource: a regular file of this account
// whose name has the shape of a writer's temporary file, as a crash leaves
// one, is passed over: log backup and log restore copy the log without it
// and leave it in the source.
func TestLogCopyPassesOverATempFileOfItsSource(t *testing.T) {
	for _, action := range []string{"backup", "restore"} {
		t.Run(action, func(t *testing.T) {
			src := closedObservationLog(t, t.TempDir())
			if action == "restore" {
				src = backupOfAClosedLog(t)
			}
			if err := os.WriteFile(filepath.Join(src, tempShaped), []byte("{\"part"), 0o600); err != nil {
				t.Fatal(err)
			}
			out := filepath.Join(t.TempDir(), "copy")
			if status, _, stderr := logCommand(t, action, src, out); status != exitOK {
				t.Fatalf("log %s of a source holding a temp file: %d, %q", action, status, stderr)
			}
			if names := namesIn(t, out); slices.Contains(names, tempShaped) {
				t.Errorf("the copy holds %q, want it without the temp file", names)
			}
			if names := namesIn(t, src); !slices.Contains(names, tempShaped) {
				t.Errorf("the source holds %q after the copy, want its temp file left", names)
			}
		})
	}
}

// TestLogCopyTwoLevelsInsideItsSourceIsRefused: a copy named two directories
// below its source is refused, and nothing is made there.
func TestLogCopyTwoLevelsInsideItsSourceIsRefused(t *testing.T) {
	for _, action := range []string{"backup", "restore"} {
		t.Run(action, func(t *testing.T) {
			src := closedObservationLog(t, t.TempDir())
			if action == "restore" {
				src = backupOfAClosedLog(t)
			}
			deep := filepath.Join(src, "a", "b")
			if err := os.MkdirAll(deep, 0o700); err != nil {
				t.Fatal(err)
			}
			if status, stdout, stderr := logCommand(t, action, src, filepath.Join(deep, "copy")); status != exitFail || stdout != "" {
				t.Errorf("log %s two levels inside its source: %d, stdout %q, stderr %q; want refused", action, status, stdout, stderr)
			}
			if names := namesIn(t, deep); len(names) != 0 {
				t.Errorf("%s holds %q after the refused copy, want nothing", deep, names)
			}
		})
	}
}

// expectWriterOpens fails the test unless the observation log in dir opens
// for writing.
func expectWriterOpens(t *testing.T, dir string) {
	t.Helper()
	l, err := observelog.Open(observelog.Config{Dir: dir, Tenant: "tenant-a", Project: "project-a"})
	if err != nil {
		t.Errorf("the source's writer after the refused copy: %v", err)
		return
	}
	if err := l.Close(); err != nil {
		t.Error(err)
	}
}
