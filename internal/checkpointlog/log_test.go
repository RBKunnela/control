package checkpointlog

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	evidencev1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/evidence/v1alpha1"
	"github.com/guardana/control/internal/checkpointfile"
	"github.com/guardana/control/internal/segmentlog"
)

var (
	testKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	planeA  = Binding{Plane: "plane-a", Tenant: "acme", Project: "orders"}
	t0      = time.Date(2026, time.March, 1, 12, 0, 0, 0, time.UTC)
)

// chain signs n checkpoints of b, in sequence from 1, each naming the one
// before it.
func chain(t *testing.T, b Binding, n int) [][]byte {
	t.Helper()
	var out [][]byte
	prev := ""
	for i := range n {
		cp := &evidencev1alpha1.Checkpoint{PlaneId: b.Plane, TenantId: b.Tenant, ProjectId: b.Project,
			Sequence: uint64(i + 1), PrevCheckpointDigest: prev,
			IssuedAt: timestamppb.New(t0.Add(time.Duration(i) * time.Minute))}
		line, digest, err := checkpointfile.Sign(cp, testKey)
		if err != nil {
			t.Fatal(err)
		}
		out, prev = append(out, line), digest
	}
	return out
}

func spoolDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "spool")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func openAt(t *testing.T, dir string, b Binding) *Log {
	t.Helper()
	l, err := Open(Config{Dir: dir, Binding: b, Now: func() time.Time { return t0 }})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return l
}

func appendAll(t *testing.T, l *Log, lines [][]byte) {
	t.Helper()
	for i, line := range lines {
		if wrote, err := l.Append(t.Context(), line); err != nil || !wrote {
			t.Fatalf("Append %d = %v, %v", i+1, wrote, err)
		}
	}
}

// TestALogKeepsEachCheckpointOnceAndReadsItsLastAgain: a line is kept as
// sent, a line sent again is not written twice, and a log opened again
// names the last checkpoint it holds.
func TestALogKeepsEachCheckpointOnceAndReadsItsLastAgain(t *testing.T) {
	dir := spoolDir(t)
	lines := chain(t, planeA, 3)
	l := openAt(t, dir, planeA)
	if _, ok := l.Highest(); ok {
		t.Fatal("a new log names a highest checkpoint")
	}
	appendAll(t, l, lines)
	if wrote, err := l.Append(t.Context(), lines[1]); err != nil || wrote {
		t.Errorf("a line sent again: wrote %v, %v", wrote, err)
	}
	if got := l.Manifest().Live.Lines; got != 3 {
		t.Errorf("the log holds %d lines, want 3", got)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	again := openAt(t, dir, planeA)
	defer func() { _ = again.Close() }()
	last, ok := again.Highest()
	want, _ := Parse(lines[2])
	if !ok || last != want || last.Sequence != 3 {
		t.Errorf("Highest = %+v, %v; want sequence 3 %+v", last, ok, want)
	}
	if wrote, err := again.Append(t.Context(), lines[0]); err != nil || wrote {
		t.Errorf("a line held before the open: wrote %v, %v", wrote, err)
	}
	wantLines(t, dir, lines)
}

// wantLines holds the log beside dir to lines, in order.
func wantLines(t *testing.T, dir string, lines [][]byte) {
	t.Helper()
	p, err := ReadAfter(dir, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	for i := range lines {
		if i >= len(p.Lines) || !bytes.Equal(p.Lines[i], lines[i]) {
			t.Fatalf("line %d is not the one appended", i+1)
		}
	}
}

// TestALogRefusesWhatIsNoCheckpointOfItsBinding: a line of another plane,
// tenant or project, and a line no envelope, are refused and not written.
func TestALogRefusesWhatIsNoCheckpointOfItsBinding(t *testing.T) {
	dir := spoolDir(t)
	l := openAt(t, dir, planeA)
	defer func() { _ = l.Close() }()
	cases := map[string]struct {
		line []byte
		want error
	}{
		"another plane":   {chain(t, Binding{Plane: "plane-b", Tenant: "acme", Project: "orders"}, 1)[0], ErrBinding},
		"another tenant":  {chain(t, Binding{Plane: "plane-a", Tenant: "other", Project: "orders"}, 1)[0], ErrBinding},
		"another project": {chain(t, Binding{Plane: "plane-a", Tenant: "acme", Project: "other"}, 1)[0], ErrBinding},
		"no envelope":     {[]byte(`{"event_id":"e1"}`), ErrLine},
		"another type":    {bytes.Replace(chain(t, planeA, 1)[0], []byte("agent-checkpoint"), []byte("agent-checkpoinx"), 1), ErrLine},
	}
	for name, c := range cases {
		if _, err := l.Append(t.Context(), c.line); !errors.Is(err, c.want) {
			t.Errorf("%s: Append = %v, want %v", name, err, c.want)
		}
	}
	if got := l.Manifest().Live.Lines; got != 0 {
		t.Errorf("the log holds %d lines after refusals", got)
	}
	collector := openAt(t, spoolDir(t), Binding{Tenant: "acme", Project: "orders"})
	defer func() { _ = collector.Close() }()
	if _, err := collector.Append(t.Context(), cases["another plane"].line); err != nil {
		t.Errorf("a collector's log, bound to no plane, refused one: %v", err)
	}
}

// appendRaw writes tail at the end of the file at path, as a crash leaves
// part of an append.
func appendRaw(t *testing.T, path, tail string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0) //nolint:gosec // G304: a file this test made
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteString(tail)
	if err = errors.Join(err, f.Close()); err != nil {
		t.Fatal(err)
	}
}

// TestALogOpensPastATornLineAndRefusesADamagedOne: what a crash leaves of an
// append is cut at the open; bytes that cannot start an envelope refuse it.
func TestALogOpensPastATornLineAndRefusesADamagedOne(t *testing.T) {
	for name, c := range map[string]struct {
		tail  string
		opens bool
	}{"a torn envelope": {`{"payloadType":"app`, true}, "not an envelope": {"garbage", false}} {
		t.Run(name, func(t *testing.T) {
			dir := spoolDir(t)
			lines := chain(t, planeA, 2)
			l := openAt(t, dir, planeA)
			appendAll(t, l, lines[:1])
			if err := l.Close(); err != nil {
				t.Fatal(err)
			}
			appendRaw(t, filepath.Join(DirOf(dir), segmentlog.LiveName), c.tail)
			again, err := Open(Config{Dir: dir, Binding: planeA})
			if !c.opens {
				if err == nil {
					_ = again.Close()
					t.Fatal("a damaged live segment opened")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = again.Close() }()
			appendAll(t, again, lines[1:])
			if p, err := ReadAfter(dir, 0, 10); err != nil || len(p.Lines) != 2 || !bytes.Equal(p.Lines[1], lines[1]) {
				t.Errorf("after the cut: %d lines, %v", len(p.Lines), err)
			}
		})
	}
}

// TestTheLogIsNoEntryOfTheDirectoryItSitsIn: the log's directory is created
// inside the one named, mode 0700.
func TestTheLogIsNoEntryOfTheDirectoryItSitsIn(t *testing.T) {
	dir := spoolDir(t)
	l := openAt(t, dir, planeA)
	defer func() { _ = l.Close() }()
	info, err := os.Stat(filepath.Join(dir, NestedDir))
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatalf("the log's directory = %v, %v", info, err)
	}
}
