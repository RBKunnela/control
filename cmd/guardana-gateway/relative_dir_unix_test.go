//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/guardana/control/internal/evidence/evidencetest"
	"github.com/guardana/control/internal/recordlog"
	"github.com/guardana/control/internal/segmentlog"
	"github.com/guardana/control/internal/trailfile"
)

// chdirLink makes <base>/b/link the working directory as a shell's cd does:
// the kernel's is a/log, the link's target, and PWD names b/link, so "../log"
// reaches a/log by the kernel while a writer given it names b/log.
func chdirLink(t *testing.T, base string) {
	t.Helper()
	logical := filepath.Join(base, "b", "link")
	t.Chdir(logical)
	t.Setenv("PWD", logical)
}

// twoTrails writes a trail log of one request into a/log and b/log under
// base, each request named after its directory.
func twoTrails(t *testing.T, base string) {
	t.Helper()
	for _, request := range []string{"a", "b"} {
		l, err := trailfile.OpenLog(trailfile.LogConfig{Dir: filepath.Join(base, request, "log"), Tenant: "t1", Project: "p1",
			SegmentBytes: 1 << 20, MaxBytes: 1 << 21})
		if err != nil {
			t.Fatal(err)
		}
		if err := l.Append(context.Background(), evidencetest.LinesOf(t, trailOf("request-"+request, kProposed, kDecided))); err != nil {
			t.Fatal(err)
		}
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// TestARelativePrunePastALinkPrunesTheDirectoryItsTextNames: with the
// working directory entered through b/link and a/log a findings log, prune
// of ../log is refused while b/log does not exist, and makes nothing there;
// with b/log an observation log, it prunes b/log under b/log's own id, and
// a refusal names b/log by its absolute path. a/log keeps its first segment
// either way.
func TestARelativePrunePastALinkPrunesTheDirectoryItsTextNames(t *testing.T) {
	base, _ := linkedLogs(t)
	a, b := filepath.Join(base, "a", "log"), filepath.Join(base, "b", "log")
	if err := threeSegmentFindingsLog(t, a).Close(); err != nil {
		t.Fatal(err)
	}
	chdirLink(t, base)
	var stdout, stderr bytes.Buffer
	if status := run(context.Background(), []string{"prune", "--through", "1", "../log"}, &stdout, &stderr); status == exitOK || stdout.Len() != 0 {
		t.Errorf("prune of ../log with no b/log: %d, stdout %q, stderr %q; want refused", status, stdout.String(), stderr.String())
	}
	if _, err := os.Lstat(b); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("b/log after the refused prune: %v, want it absent", err)
	}
	if err := threeSegmentObservationLog(t, b).Close(); err != nil {
		t.Fatal(err)
	}
	stderr.Reset()
	if status := run(context.Background(), []string{"prune", "--through", "1", "../log"}, &stdout, &stderr); status != exitOK {
		t.Fatalf("prune of ../log: %d, %q", status, stderr.String())
	}
	firstPruned(t, b)
	stderr.Reset()
	if status := run(context.Background(), []string{"prune", "--through", "9", "../log"}, &stdout, &stderr); status == exitOK || !strings.Contains(stderr.String(), strconv.Quote(b)+": ") {
		t.Errorf("prune of ../log through a segment it lacks: %d, %q; want refused naming %q", status, stderr.String(), b)
	}
	v, err := segmentlog.Inspect(recordlog.Config{Kind: recordlog.KindSegments, Location: a, AnyKind: true,
		Bounds: recordlog.Bounds{MaxLineBytes: 1 << 20}})
	if err != nil {
		t.Fatal(err)
	}
	if s := v.Manifest().Segments; len(s) != 2 || s[0].State != recordlog.StateSealed {
		t.Errorf("a/log after a prune of ../log names %+v, want its first segment sealed", s)
	}
}

// TestARelativeTrailExportPastALinkReadsTheDirectoryItsTextNames: with the
// working directory entered through b/link, trail export of ../log exports
// b/log's events and names b/log's live segment by its absolute path.
func TestARelativeTrailExportPastALinkReadsTheDirectoryItsTextNames(t *testing.T) {
	base, _ := linkedLogs(t)
	twoTrails(t, base)
	chdirLink(t, base)
	status, stdout, stderr := trailCommand(t, "export", "../log")
	if status != exitOK || !strings.Contains(stdout, `"requestId":"request-b"`) || strings.Contains(stdout, `"requestId":"request-a"`) {
		t.Fatalf("trail export of ../log: %d, %q\n%s\nwant b/log's events alone", status, stderr, stdout)
	}
	first, _, _ := strings.Cut(stdout, "\n")
	var header struct {
		File string `json:"file"`
	}
	if err := json.Unmarshal([]byte(first), &header); err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(base, "b", "log", segmentlog.LiveName); header.File != want {
		t.Errorf("trail export of ../log: the header names %q, want %q", header.File, want)
	}
}

// TestATrailOfNoPathIsRefused: trail export "" and trail "" are refused,
// writing nothing, though the working directory is a trail log.
func TestATrailOfNoPathIsRefused(t *testing.T) {
	base, _ := linkedLogs(t)
	twoTrails(t, base)
	t.Chdir(filepath.Join(base, "a", "log"))
	if status, stdout, stderr := trailCommand(t, "export", ""); status != exitUsage || stdout != "" || !strings.Contains(stderr, "no directory") {
		t.Errorf(`trail export "": %d, stdout %q, stderr %q; want 2 naming no directory`, status, stdout, stderr)
	}
	if status, stdout, stderr := trailCommand(t, ""); status == exitOK || stdout != "" || !strings.Contains(stderr, "no directory") {
		t.Errorf(`trail "": %d, stdout %q, stderr %q; want refused naming no directory`, status, stdout, stderr)
	}
}

// TestAScenarioTrailPastALinkIsTheDirectoryItsTextNames: a scenario's trail
// spelled past a link and "..", where the kernel reaches nothing and the
// text names a trail log, is read as that log, never as a trail not yet
// written.
func TestAScenarioTrailPastALinkIsTheDirectoryItsTextNames(t *testing.T) {
	base, past := linkedLogs(t)
	twoTrails(t, base)
	if err := os.RemoveAll(filepath.Join(base, "a", "log")); err != nil {
		t.Fatal(err)
	}
	read, err := readTrail(past, true)
	if reqs := read.requests(); err != nil || read.events != 2 || len(reqs) != 1 || !reqs["request-b"] {
		t.Errorf("readTrail past a dangling b/link = %d events of %v, %v; want b/log's 2 events of request-b", read.events, read.requests(), err)
	}
}
