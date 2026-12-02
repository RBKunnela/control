//go:build unix

package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestLogCopyOfASourceOthersMayWriteIsRefused: a log, or a backup, whose
// directory or files the group or others may write is refused by log backup
// and by log restore as its writer refuses it, and nothing is made.
func TestLogCopyOfASourceOthersMayWriteIsRefused(t *testing.T) {
	for _, tc := range []struct {
		name          string
		dirs, regular fs.FileMode
	}{
		{"the directory and its files", 0o777, 0o666},
		{"the directory", 0o777, 0o600},
		{"its files", 0o700, 0o666},
	} {
		for _, action := range []string{"backup", "restore"} {
			t.Run(tc.name+"/"+action, func(t *testing.T) {
				src := closedObservationLog(t, t.TempDir())
				if action == "restore" {
					src = backupOfAClosedLog(t)
				}
				chmodTree(t, src, tc.dirs, tc.regular)
				out := filepath.Join(t.TempDir(), "copy")
				status, stdout, stderr := logCommand(t, action, src, out)
				if status != exitFail || stdout != "" || !strings.Contains(stderr, "the mode gives access the caller forbids") {
					t.Errorf("log %s of a source at %04o/%04o: %d, stdout %q, stderr %q; want refused for its mode",
						action, tc.dirs, tc.regular, status, stdout, stderr)
				}
				expectAbsent(t, out, "the refused copy")
			})
		}
	}
}

// TestLogCopyOfASourceAnotherAccountCouldReplaceIsRefused: a log, or a
// backup, in a parent the group and others may write and that is not sticky
// is refused by log backup and by log restore, as its writer refuses it.
func TestLogCopyOfASourceAnotherAccountCouldReplaceIsRefused(t *testing.T) {
	for _, action := range []string{"backup", "restore"} {
		t.Run(action, func(t *testing.T) {
			src := closedObservationLog(t, t.TempDir())
			if action == "restore" {
				src = backupOfAClosedLog(t)
			}
			if err := os.Chmod(filepath.Dir(src), 0o777); err != nil { //nolint:gosec // G302: the mode the commands must refuse
				t.Fatal(err)
			}
			out := filepath.Join(t.TempDir(), "copy")
			status, stdout, stderr := logCommand(t, action, src, out)
			if status != exitFail || stdout != "" || !strings.Contains(stderr, "mode 0777 and not sticky") {
				t.Errorf("log %s of a source in a parent others may write: %d, stdout %q, stderr %q; want refused for the parent",
					action, status, stdout, stderr)
			}
			expectAbsent(t, out, "the refused copy")
		})
	}
}

// TestLogCopyIntoASubdirectoryOfItsSourceIsRefused: a directory in a log, or
// in a backup, is a name no writer of a log leaves, so a copy into it, as
// into anything else in the source, is refused and the source keeps it
// empty.
func TestLogCopyIntoASubdirectoryOfItsSourceIsRefused(t *testing.T) {
	for _, action := range []string{"backup", "restore"} {
		t.Run(action, func(t *testing.T) {
			src := closedObservationLog(t, t.TempDir())
			if action == "restore" {
				src = backupOfAClosedLog(t)
			}
			sub := filepath.Join(src, "sub")
			if err := os.Mkdir(sub, 0o700); err != nil {
				t.Fatal(err)
			}
			status, stdout, stderr := logCommand(t, action, src, filepath.Join(sub, "copy"))
			if status != exitFail || stdout != "" || !strings.Contains(stderr, `"sub" is no name a writer of this log leaves`) {
				t.Errorf("log %s into a subdirectory of its source: %d, stdout %q, stderr %q; want refused for the foreign name",
					action, status, stdout, stderr)
			}
			if names := namesIn(t, sub); len(names) != 0 {
				t.Errorf("the subdirectory holds %q after the refused copy, want nothing", names)
			}
		})
	}
}

// chmodTree sets the directory dir to dirs and each file in it to regular.
func chmodTree(t *testing.T, dir string, dirs, regular fs.FileMode) {
	t.Helper()
	for _, name := range namesIn(t, dir) {
		if err := os.Chmod(filepath.Join(dir, name), regular); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, dirs); err != nil {
		t.Fatal(err)
	}
}
