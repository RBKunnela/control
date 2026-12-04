//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/guardana/control/internal/evidence/evidencetest"
	"github.com/guardana/control/internal/recordlog"
	"github.com/guardana/control/internal/segmentlog"
	"github.com/guardana/control/internal/trailfile"
)

// linkedLogs makes the directories a and b in a new directory, and the link
// b/link naming a/log. It returns the directory and <dir>/b/link/../log,
// which the kernel follows to a/log while its text, cleaned, names b/log.
func linkedLogs(t *testing.T) (base, past string) {
	t.Helper()
	base = t.TempDir()
	for _, d := range []string{"a", "b"} {
		if err := os.Mkdir(filepath.Join(base, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(base, "a", "log"), filepath.Join(base, "b", "link")); err != nil {
		t.Fatal(err)
	}
	return base, base + "/b/link/../log"
}

// TestPrunePastALinkPrunesTheDirectoryItsTextNames: prune of
// <dir>/b/link/../log prunes b/log, an observation log, as its writer holds
// it, and leaves a/log, a findings log the kernel reaches, as it was.
func TestPrunePastALinkPrunesTheDirectoryItsTextNames(t *testing.T) {
	base, past := linkedLogs(t)
	a, b := filepath.Join(base, "a", "log"), filepath.Join(base, "b", "log")
	if err := threeSegmentFindingsLog(t, a).Close(); err != nil {
		t.Fatal(err)
	}
	if err := threeSegmentObservationLog(t, b).Close(); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if status := run(context.Background(), []string{"prune", "--through", "1", past}, &stdout, &stderr); status != exitOK {
		t.Fatalf("prune past b/link: %d, %q", status, stderr.String())
	}
	firstPruned(t, b)
	v, err := segmentlog.Inspect(recordlog.Config{Kind: recordlog.KindSegments, Location: a, AnyKind: true,
		Bounds: recordlog.Bounds{MaxLineBytes: 1 << 20}})
	if err != nil {
		t.Fatal(err)
	}
	if s := v.Manifest().Segments; len(s) != 2 || s[0].State != recordlog.StateSealed {
		t.Errorf("a/log after a prune past b/link names %+v, want its first segment sealed", s)
	}
}

// TestTrailExportPastALinkReadsTheDirectoryItsTextNames: trail export of
// <dir>/b/link/../log exports b/log's events and names b/log's segment in
// its header, never a/log's, which the kernel reaches.
func TestTrailExportPastALinkReadsTheDirectoryItsTextNames(t *testing.T) {
	base, past := linkedLogs(t)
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
	status, stdout, stderr := trailCommand(t, "export", past)
	if status != exitOK || !strings.Contains(stdout, `"requestId":"request-b"`) || strings.Contains(stdout, `"requestId":"request-a"`) {
		t.Fatalf("trail export past b/link: %d, %q\n%s\nwant b/log's events alone", status, stderr, stdout)
	}
	first, _, _ := strings.Cut(stdout, "\n")
	var header struct {
		File string `json:"file"`
	}
	if err := json.Unmarshal([]byte(first), &header); err != nil {
		t.Fatal(err)
	}
	if want := base + "/b/log/" + segmentlog.LiveName; header.File != want {
		t.Errorf("trail export past b/link: the header names %q, want %q", header.File, want)
	}
}
