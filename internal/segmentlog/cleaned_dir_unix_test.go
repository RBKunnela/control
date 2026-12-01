//go:build unix

package segmentlog

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/guardana/control/internal/recordlog"
)

// twoLogsPastALink makes <base>/a/log, a log named log-a of project p2
// holding "line of a", and <base>/b/log, a log named log-b of project p1
// holding "line of b", both closed, and the link b/link naming a/log. It
// returns <base>/b/link/../log, which the kernel follows to a/log while its
// text, cleaned, names b/log, the directory a writer given it opens.
func twoLogsPastALink(t *testing.T) (past, a, b string) {
	t.Helper()
	base := t.TempDir()
	for _, d := range []string{"a", "b"} {
		if err := os.Mkdir(filepath.Join(base, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	a, b = filepath.Join(base, "a", "log"), filepath.Join(base, "b", "log")
	for _, l := range []struct{ dir, id, project, line string }{{a, "log-a", "p2", "line of a"}, {b, "log-b", "p1", "line of b"}} {
		cfg := config(l.dir, 1<<10, 1<<20)
		cfg.LogID, cfg.LogKind, cfg.Project = l.id, "notes", l.project
		w, err := openKind(cfg)
		if err != nil {
			t.Fatal(err)
		}
		mustAppend(t, w, l.line)
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(a, filepath.Join(base, "b", "link")); err != nil {
		t.Fatal(err)
	}
	return base + "/b/link/../log", a, b
}

func inspectAny(t *testing.T, dir string) recordlog.Reader {
	t.Helper()
	v, err := Inspect(recordlog.Config{Kind: recordlog.KindSegments, Location: dir, AnyKind: true,
		Bounds: recordlog.Bounds{MaxLineBytes: 1 << 10}})
	if err != nil {
		t.Fatalf("Inspect(%s) = %v", dir, err)
	}
	return v
}

// TestAReaderPastALinkReadsTheDirectoryItsTextNames: a reader given
// <base>/b/link/../log reads b/log, the directory a writer given that path
// opens: its manifest, its live segment's bytes, and whether a writer holds
// it, never a/log, which the kernel reaches by the path as spelled.
func TestAReaderPastALinkReadsTheDirectoryItsTextNames(t *testing.T) {
	past, _, b := twoLogsPastALink(t)
	v := inspectAny(t, past)
	m := v.Manifest()
	if m.LogID != "log-b" || m.Project != "p1" {
		t.Fatalf("Inspect past b/link reads log %q of project %q, want log-b of p1", m.LogID, m.Project)
	}
	c, err := v.Open(m.Live)
	if err != nil {
		t.Fatalf("opening the live segment past b/link: %v", err)
	}
	raw, err := io.ReadAll(io.NewSectionReader(c, 0, c.Size()))
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err != nil || string(raw) != "line of b\n" {
		t.Errorf("the live segment past b/link holds %q, %v; want %q", raw, err, "line of b\n")
	}
	if got := v.Holding(); got != recordlog.HoldingFree {
		t.Errorf("b/log, closed, read past b/link is %v, want free", got)
	}
	cfg := config(b, 1<<10, 1<<20)
	cfg.LogID, cfg.LogKind = "log-b", "notes"
	w, err := openKind(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()
	if got := inspectAny(t, past).Holding(); got != recordlog.HoldingHeld {
		t.Errorf("b/log, held by its writer, read past b/link is %v, want held", got)
	}
}

// TestAPrunePastALinkPrunesTheDirectoryItsTextNames: Prune given
// <base>/b/link/../log prunes b/log, held as its own manifest binds it, and
// leaves a/log, of another project, as it was.
func TestAPrunePastALinkPrunesTheDirectoryItsTextNames(t *testing.T) {
	past, a, b := twoLogsPastALink(t)
	for dir, project := range map[string]string{a: "p2", b: "p1"} {
		cfg := config(dir, 1, 1<<20)
		cfg.LogID, cfg.LogKind, cfg.Project = "log-x", "notes", project
		w, err := openKind(cfg)
		if err != nil {
			t.Fatal(err)
		}
		mustAppend(t, w, "a second line")
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}
	p, err := Prune(past, 1, 1<<10, clockAt(1_800_000_100))
	if err != nil || p.After.LogID != "log-b" || len(p.After.Segments) != 1 || p.After.Segments[0].State != recordlog.StatePruned {
		t.Fatalf("Prune past b/link = %+v, %v; want log-b with segment 1 pruned", p.After, err)
	}
	if got := inspectAny(t, a).Manifest().Segments; len(got) != 1 || got[0].State != recordlog.StateSealed {
		t.Errorf("a/log after a prune past b/link names %+v, want its segment 1 sealed", got)
	}
}
