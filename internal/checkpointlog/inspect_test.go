package checkpointlog

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/guardana/control/internal/segmentlog"
)

// twoKept is plane-a's own log of its first two checkpoints, closed; it
// returns the spool directory and the two lines.
func twoKept(t *testing.T) (string, [][]byte) {
	t.Helper()
	dir := spoolDir(t)
	lines := chain(t, planeA, 2)
	l := openAt(t, dir, planeA)
	appendAll(t, l, lines)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return dir, lines
}

// TestInspectRefusesTheDirectoryOpenRefuses: Inspect refuses each log
// directory a writer's Open refuses.
func TestInspectRefusesTheDirectoryOpenRefuses(t *testing.T) {
	cases := map[string]func(t *testing.T, dir string){
		"a stray file":                               strayFile,
		"side.json with a second name":               sideOfTwoNames,
		"the log directory at mode 0777":             func(t *testing.T, dir string) { chmod(t, DirOf(dir), 0o777) },
		"the log directory a link out of its parent": func(t *testing.T, dir string) { logDirALink(t, dir, filepath.Join(dir, "real")) },
		"the log directory a link inside its parent": func(t *testing.T, dir string) { logDirALink(t, dir, "real") },
		"an empty log directory at mode 0777":        emptyLogDirOpenWide,
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			dir, _ := twoKept(t)
			edit(t, dir)
			_, inspErr := Inspect(dir, planeA)
			l, openErr := Open(Config{Dir: dir, Binding: planeA, Now: func() time.Time { return t0 }})
			if l != nil {
				_ = l.Close()
			}
			if inspErr == nil || openErr == nil {
				t.Errorf("Inspect = %v, Open = %v; want both refused", inspErr, openErr)
			}
		})
	}
}

// TestInspectNamesWhatTheLogHolds: Inspect of a log Open takes names its
// highest checkpoint and the digest of each sequence it holds.
func TestInspectNamesWhatTheLogHolds(t *testing.T) {
	dir, lines := twoKept(t)
	got, err := Inspect(dir, planeA)
	if err != nil {
		t.Fatalf("Inspect of a log Open takes = %v", err)
	}
	second, err := Parse(lines[1])
	if err != nil {
		t.Fatal(err)
	}
	if h, ok := got.Highest(); !ok || h != second {
		t.Errorf("Highest = %+v, %v; want the second", h, ok)
	}
	if d, ok := got.DigestAt(planeA.Plane, 2); !ok || d != second.Digest {
		t.Errorf("DigestAt 2 = %q, %v; want %q", d, ok, second.Digest)
	}
	if d, ok := got.DigestAt(planeA.Plane, 3); ok {
		t.Errorf("DigestAt 3 = %q; want none", d)
	}
}

func strayFile(t *testing.T, dir string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(DirOf(dir), "stray"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

func sideOfTwoNames(t *testing.T, dir string) {
	t.Helper()
	if err := writePruned(DirOf(dir), map[string]uint64{}); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(DirOf(dir), segmentlog.SideFile), filepath.Join(dir, "other-name")); err != nil {
		t.Fatal(err)
	}
}

// logDirALink moves the log directory beside dir to dir/real and puts a
// link to target at its name.
func logDirALink(t *testing.T, dir, target string) {
	t.Helper()
	if err := os.Rename(DirOf(dir), filepath.Join(dir, "real")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, DirOf(dir)); err != nil {
		t.Fatal(err)
	}
}

func emptyLogDirOpenWide(t *testing.T, dir string) {
	t.Helper()
	if err := os.RemoveAll(DirOf(dir)); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(DirOf(dir), 0o700); err != nil {
		t.Fatal(err)
	}
	chmod(t, DirOf(dir), 0o777)
}

func chmod(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// TestInspectReadsAPrunedLog: Inspect passes over pruned segments, naming
// the highest checkpoint of the rest, and none in a log pruned to nothing.
func TestInspectReadsAPrunedLog(t *testing.T) {
	dir, _ := ownPrunedLog(t)
	got, err := Inspect(dir, planeA)
	if err != nil {
		t.Fatalf("Inspect of a pruned log = %v", err)
	}
	if h, ok := got.Highest(); !ok || h.Sequence != 3 {
		t.Errorf("Highest = %+v, %v; want sequence 3", h, ok)
	}
	if d, ok := got.DigestAt(planeA.Plane, 1); ok {
		t.Errorf("DigestAt of a pruned sequence = %q; want none", d)
	}
	empty, _ := ownLogPrunedPastItsBound(t)
	got, err = Inspect(empty, planeA)
	if err != nil {
		t.Fatalf("Inspect of a log pruned to nothing = %v", err)
	}
	if h, ok := got.Highest(); ok {
		t.Errorf("Highest = %+v; want none", h)
	}
}
