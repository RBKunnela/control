//go:build unix

package main

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	"github.com/guardana/control/internal/observelog"
	"github.com/guardana/control/internal/segmentlog"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func logCommand(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	status := run(context.Background(), append([]string{"log"}, args...), &stdout, &stderr)
	return status, stdout.String(), stderr.String()
}

// closedObservationLog is a closed observation log in base/log of three
// writes, two sealed segments and a live one, each one report line.
func closedObservationLog(t *testing.T, base string) string {
	t.Helper()
	dir := filepath.Join(base, "log")
	if err := threeSegmentObservationLog(t, dir).Close(); err != nil {
		t.Fatal(err)
	}
	return dir
}

// writeReports writes n import reports of tenant into l, each a write and a
// line of its own.
func writeReports(t *testing.T, l *observelog.Log, tenant string, n int) {
	t.Helper()
	for range n {
		if _, err := l.Write(context.Background(), nil, &observev1.ImportReport{SchemaVersion: "0.1", TenantId: tenant,
			ProjectId: "project-a", Source: &observev1.SourceRef{SourceId: "agent-runtime", DescriptorSha256: "d1"},
			ReceivedTime: timestamppb.New(time.Unix(1_800_000_000, 0)), Counts: &observev1.ImportCounts{}}); err != nil {
			t.Fatal(err)
		}
	}
}

func fileBytes(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path) //nolint:gosec // G304: a file under the test's temp dir
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func expectAbsent(t *testing.T, path, what string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("%s: %s is there (%v), want it absent", what, path, err)
	}
}

func namesIn(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// TestLogBackupCopiesWholeLinesAndLeavesTheLogAsItWas: a backup of a log
// whose live segment ends in part of a line copies the sealed segments, the
// live segment's whole lines and the manifest into a new directory of mode
// 0700 that reads as the log did, and leaves every name of the log with its
// bytes, mode and times.
func TestLogBackupCopiesWholeLinesAndLeavesTheLogAsItWas(t *testing.T) {
	base := t.TempDir()
	dir := closedObservationLog(t, base)
	live := filepath.Join(dir, segmentlog.LiveName)
	whole := fileBytes(t, live)
	appendTail(t, live, `{"observ`)
	dest := filepath.Join(t.TempDir(), "backup")
	pinTree(t, base)
	before := treeState(t, base)

	status, stdout, stderr := logCommand(t, "backup", dir, dest)
	if status != exitOK || !strings.HasPrefix(stdout, "log backup: "+strconv.Quote(dir)+" copied into "+strconv.Quote(dest)+
		": tenant=tenant-a project=project-a log_id=log-") || !strings.HasSuffix(stdout, " sealed=2 pruned=0 dropped=0 live_lines=1\n") {
		t.Fatalf("log backup: %d, stdout %q, stderr %q", status, stdout, stderr)
	}
	if moved := treeChanges(before, treeState(t, base)); len(moved) > 0 {
		t.Errorf("the backup changed the log:\n  %s", strings.Join(moved, "\n  "))
	}
	expectBackupOf(t, dir, dest, whole)
}

// expectBackupOf fails the test unless dest, a backup of the observation log
// in dir, holds the log's sealed segments and manifest as they are, its live
// segment as the whole lines whole, and an empty lock file, in a directory of
// mode 0700 that reads as the log's three records.
func expectBackupOf(t *testing.T, dir, dest string, whole []byte) {
	t.Helper()
	want := []string{"live.jsonl", "segment-00000001.jsonl", "segment-00000002.jsonl", "segments.json", "segments.lock"}
	if got := namesIn(t, dest); !slices.Equal(got, want) {
		t.Errorf("the backup holds %q, want %q", got, want)
	}
	if got := fileBytes(t, filepath.Join(dest, segmentlog.LiveName)); !bytes.Equal(got, whole) {
		t.Errorf("the backup's live segment is %q, want the whole lines %q", got, whole)
	}
	for _, name := range []string{segmentlog.ManifestName, "segment-00000001.jsonl", "segment-00000002.jsonl"} {
		if !bytes.Equal(fileBytes(t, filepath.Join(dest, name)), fileBytes(t, filepath.Join(dir, name))) {
			t.Errorf("the backup's %s differs from the log's", name)
		}
	}
	if info, err := os.Stat(dest); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("the backup's directory: %v, %v; want mode 0700", info, err)
	}
	if read, err := observelog.ReadDir(dest); err != nil || len(read.Records) != 3 {
		t.Errorf("the backup read as an observation log: %d records, %v; want 3", len(read.Records), err)
	}
}

// TestLogBackupIsRefusedWhileAWriterHoldsTheLog: a writer found through any
// one of the three locks, the directory's, the lock file's and the live
// file's, refuses the backup, and so does a log whose lock file is gone, as
// whether a writer holds it is then unknown; each refusal makes nothing and
// leaves the log as it was. With no lock held the same backup is made.
func TestLogBackupIsRefusedWhileAWriterHoldsTheLog(t *testing.T) {
	hold := func(name string) func(*testing.T, string) {
		return func(t *testing.T, dir string) {
			f, err := os.Open(filepath.Join(dir, name)) //nolint:gosec // G304: a file under the test's temp dir
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = f.Close() })
			if err := segmentlog.Lock(f); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, tc := range []struct {
		name  string
		setUp func(*testing.T, string)
		want  string
	}{
		{"the directory's lock", hold("."), "a writer holds the log"},
		{"the lock file's lock", hold(segmentlog.LockName), "a writer holds the log"},
		{"the live file's lock", hold(segmentlog.LiveName), "a writer holds the log"},
		{"a writer", func(t *testing.T, dir string) {
			l, err := observelog.Open(observelog.Config{Dir: dir, Tenant: "tenant-a", Project: "project-a"})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = l.Close() })
		}, "a writer holds the log"},
		{"no lock file", func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, segmentlog.LockName)); err != nil {
				t.Fatal(err)
			}
		}, "whether a writer holds the log is unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			dir := closedObservationLog(t, base)
			tc.setUp(t, dir)
			dest := filepath.Join(t.TempDir(), "backup")
			pinTree(t, base)
			before := treeState(t, base)
			status, stdout, stderr := logCommand(t, "backup", dir, dest)
			if status != exitFail || stdout != "" || !strings.Contains(stderr, tc.want) || !strings.Contains(stderr, strconv.Quote(dir)) {
				t.Errorf("log backup: %d, stdout %q, stderr %q; want refused saying %q of %q", status, stdout, stderr, tc.want, dir)
			}
			expectAbsent(t, dest, "a refused backup")
			if moved := treeChanges(before, treeState(t, base)); len(moved) > 0 {
				t.Errorf("the refused backup changed the log:\n  %s", strings.Join(moved, "\n  "))
			}
		})
	}
	dir := closedObservationLog(t, t.TempDir())
	if status, _, stderr := logCommand(t, "backup", dir, filepath.Join(t.TempDir(), "backup")); status != exitOK {
		t.Errorf("log backup with no lock held: %d, %q", status, stderr)
	}
}

// TestLogCopyIntoADirectoryThatExistsIsRefused: a backup or a restore
// pointed at a directory that exists, even an empty one, is refused and
// leaves it as it was, with nothing beside it.
func TestLogCopyIntoADirectoryThatExistsIsRefused(t *testing.T) {
	dir := closedObservationLog(t, t.TempDir())
	backup := filepath.Join(t.TempDir(), "backup")
	if status, _, stderr := logCommand(t, "backup", dir, backup); status != exitOK {
		t.Fatalf("log backup: %d, %q", status, stderr)
	}
	for _, action := range []string{"backup", "restore"} {
		t.Run(action, func(t *testing.T) {
			parent := t.TempDir()
			existing := filepath.Join(parent, "existing")
			if err := os.Mkdir(existing, 0o700); err != nil {
				t.Fatal(err)
			}
			was, err := os.Stat(existing)
			if err != nil {
				t.Fatal(err)
			}
			from := map[string]string{"backup": dir, "restore": backup}[action]
			status, stdout, stderr := logCommand(t, action, from, existing)
			if status != exitFail || stdout != "" || !strings.Contains(stderr, strconv.Quote(existing)+" exists") {
				t.Errorf("log %s into an existing directory: %d, stdout %q, stderr %q", action, status, stdout, stderr)
			}
			now, err := os.Stat(existing)
			if err != nil || !os.SameFile(was, now) {
				t.Errorf("the existing directory after a refused %s: %v; want the one that was there", action, err)
			}
			if names := namesIn(t, existing); len(names) != 0 {
				t.Errorf("the existing directory holds %q after a refused %s, want nothing", names, action)
			}
			if names := namesIn(t, parent); !slices.Equal(names, []string{"existing"}) {
				t.Errorf("the parent holds %q after a refused %s, want the existing directory alone", names, action)
			}
		})
	}
}

// TestLogRestoreOfABackupThatDoesNotVerifyIsRefused: a backup with one byte
// changed in a sealed segment, or holding the manifest of another log, one
// naming a segment more or less than the backup holds or one of another
// tenant over segments other than the backup's, is refused and the directory
// stays absent with nothing beside it; the backup as made is restored, its
// live segment sealed, and reads as the log did.
func TestLogRestoreOfABackupThatDoesNotVerifyIsRefused(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*testing.T, string)
		want   string
	}{
		{"a byte in a sealed segment", changeASealedByte, "segment-00000001.jsonl does not hold what the manifest names it with"},
		{"the manifest of another log naming a segment more", manifestOfAnother("tenant-a", 4), "segment-00000003.jsonl"},
		{"the manifest of another log naming a segment less", manifestOfAnother("tenant-a", 2), "holds segment-00000002.jsonl, which it does not name"},
		{"the manifest of another tenant's log, whose segments differ", manifestOfAnother("tenant-b", 3), "segment-00000001.jsonl does not hold what the manifest names it with"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backup := backupOfAClosedLog(t)
			tc.change(t, backup)
			parent := t.TempDir()
			status, stdout, stderr := logCommand(t, "restore", backup, filepath.Join(parent, "restored"))
			if status != exitFail || stdout != "" || !strings.Contains(stderr, "log restore: ") || !strings.Contains(stderr, tc.want) {
				t.Errorf("log restore of a changed backup: %d, stdout %q, stderr %q; want refused saying %q", status, stdout, stderr, tc.want)
			}
			if names := namesIn(t, parent); len(names) != 0 {
				t.Errorf("the parent holds %q after a refused restore, want nothing", names)
			}
		})
	}
	backup := backupOfAClosedLog(t)
	dir := filepath.Join(t.TempDir(), "restored")
	status, stdout, stderr := logCommand(t, "restore", backup, dir)
	if status != exitOK || !strings.HasPrefix(stdout, "log restore: "+strconv.Quote(backup)+" copied into "+strconv.Quote(dir)+": ") ||
		!strings.HasSuffix(stdout, " sealed=3 pruned=0 dropped=0 live_lines=0\n") {
		t.Fatalf("log restore: %d, stdout %q, stderr %q", status, stdout, stderr)
	}
	expectRestoredSealed(t, backup, dir)
}

// expectRestoredSealed fails the test unless dir, restored from the backup
// of a closed observation log of three writes, reads as the log's three
// records with the backup's sealed segments as they are and its live segment
// sealed as segment 3, leaving the live segment empty.
func expectRestoredSealed(t *testing.T, backup, dir string) {
	t.Helper()
	if read, err := observelog.ReadDir(dir); err != nil || len(read.Records) != 3 {
		t.Errorf("the restored log read: %d records, %v; want 3", len(read.Records), err)
	}
	for restored, backedUp := range map[string]string{"segment-00000001.jsonl": "segment-00000001.jsonl",
		"segment-00000002.jsonl": "segment-00000002.jsonl", "segment-00000003.jsonl": segmentlog.LiveName} {
		if !bytes.Equal(fileBytes(t, filepath.Join(dir, restored)), fileBytes(t, filepath.Join(backup, backedUp))) {
			t.Errorf("the restored %s differs from the backup's %s", restored, backedUp)
		}
	}
	if live := fileBytes(t, filepath.Join(dir, segmentlog.LiveName)); len(live) != 0 {
		t.Errorf("the restored live segment holds %q, want nothing: the restore seals the one it copied", live)
	}
}

// backupOfAClosedLog is a backup, made by log backup, of a closed
// observation log of three writes.
func backupOfAClosedLog(t *testing.T) string {
	t.Helper()
	backup := filepath.Join(t.TempDir(), "backup")
	if status, _, stderr := logCommand(t, "backup", closedObservationLog(t, t.TempDir()), backup); status != exitOK {
		t.Fatalf("log backup: %d, %q", status, stderr)
	}
	return backup
}

// changeASealedByte changes project-a to project-b in the first sealed
// segment of the backup.
func changeASealedByte(t *testing.T, backup string) {
	t.Helper()
	path := filepath.Join(backup, "segment-00000001.jsonl")
	raw := fileBytes(t, path)
	if err := os.WriteFile(path, bytes.Replace(raw, []byte("project-a"), []byte("project-b"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
}

// manifestOfAnother puts into a backup the manifest of another observation
// log of tenant, one segment per write.
func manifestOfAnother(tenant string, writes int) func(*testing.T, string) {
	return func(t *testing.T, backup string) {
		t.Helper()
		dir := filepath.Join(t.TempDir(), "other")
		l, err := observelog.Open(observelog.Config{Dir: dir, Tenant: tenant, Project: "project-a", SegmentBytes: 1, MaxBytes: 1 << 20})
		if err != nil {
			t.Fatal(err)
		}
		writeReports(t, l, tenant, writes)
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(backup, segmentlog.ManifestName), fileBytes(t, filepath.Join(dir, segmentlog.ManifestName)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestLogCopyPastALinkCopiesTheDirectoriesItsTextNames: with the working
// directory entered through b/link, a link to a/log, log backup ../log
// ../backup copies b/log, a findings log, into b/backup, and log restore
// ../backup ../restored restores b/backup into b/restored, though the
// kernel's ".." reaches a/log, an observation log, and a/backup, a backup of
// it. Nothing is made under a.
func TestLogCopyPastALinkCopiesTheDirectoriesItsTextNames(t *testing.T) {
	base, _ := linkedLogs(t)
	a, b := filepath.Join(base, "a"), filepath.Join(base, "b")
	if err := threeSegmentObservationLog(t, filepath.Join(a, "log")).Close(); err != nil {
		t.Fatal(err)
	}
	if err := threeSegmentFindingsLog(t, filepath.Join(b, "log")).Close(); err != nil {
		t.Fatal(err)
	}
	if status, _, stderr := logCommand(t, "backup", filepath.Join(a, "log"), filepath.Join(a, "backup")); status != exitOK {
		t.Fatalf("log backup of a/log: %d, %q", status, stderr)
	}
	chdirLink(t, base)
	status, stdout, stderr := logCommand(t, "backup", "../log", "../backup")
	if status != exitOK || !strings.HasPrefix(stdout, "log backup: "+strconv.Quote(filepath.Join(b, "log"))+" copied into "+
		strconv.Quote(filepath.Join(b, "backup"))+": ") {
		t.Fatalf("log backup ../log ../backup: %d, stdout %q, stderr %q", status, stdout, stderr)
	}
	status, stdout, stderr = logCommand(t, "restore", "../backup", "../restored")
	if status != exitOK || !strings.HasPrefix(stdout, "log restore: "+strconv.Quote(filepath.Join(b, "backup"))+" copied into "+
		strconv.Quote(filepath.Join(b, "restored"))+": ") {
		t.Fatalf("log restore ../backup ../restored: %d, stdout %q, stderr %q", status, stdout, stderr)
	}
	if manifest := fileBytes(t, filepath.Join(b, "restored", segmentlog.ManifestName)); !bytes.Contains(manifest, []byte(`"kind":"findings"`)) {
		t.Errorf("b/restored holds %s, want b/log's findings log", manifest)
	}
	if names := namesIn(t, a); !slices.Equal(names, []string{"backup", "log"}) {
		t.Errorf("a holds %q, want its backup and its log alone", names)
	}
}

// TestLogCopyOfNoPathIsRefused: an empty directory, source or destination,
// is refused before anything is read or made, though the working directory
// is a log.
func TestLogCopyOfNoPathIsRefused(t *testing.T) {
	base := t.TempDir()
	dir := closedObservationLog(t, base)
	t.Chdir(dir)
	pinTree(t, base)
	before := treeState(t, base)
	for _, args := range [][]string{{"backup", "", "../backup"}, {"backup", ".", ""}, {"restore", "", "../restored"}, {"restore", ".", ""}} {
		status, stdout, stderr := logCommand(t, args...)
		if status != exitFail || stdout != "" || !strings.Contains(stderr, "no directory") {
			t.Errorf("log %q: %d, stdout %q, stderr %q; want refused naming no directory", args, status, stdout, stderr)
		}
	}
	if moved := treeChanges(before, treeState(t, base)); len(moved) > 0 {
		t.Errorf("a refused copy of no path changed the tree:\n  %s", strings.Join(moved, "\n  "))
	}
}
