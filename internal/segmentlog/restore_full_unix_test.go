//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package segmentlog

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// TestARestoreOfAFullLogWithNothingPrunedIsRefused: a backup whose manifest
// names as many segments as one may, the oldest sealed, cannot seal its live
// segment, so the restore is refused with ErrFull and leaves nothing in the
// parent.
func TestARestoreOfAFullLogWithNothingPrunedIsRefused(t *testing.T) {
	src := fullLog(t, 0)
	parent := t.TempDir()
	if _, err := restoreOf(src, filepath.Join(parent, "restored")); !errors.Is(err, ErrFull) {
		t.Errorf("Restore of a full log whose oldest segment is sealed: %v, want ErrFull", err)
	}
	if names := dirNames(t, parent); len(names) != 0 {
		t.Errorf("the refused restore left %q in the parent", names)
	}
}

// TestARestoreOfAFullLogDropsItsPrunedOldest: a backup whose manifest names
// as many segments as one may, the oldest pruned, restores with that oldest
// dropped and the live segment sealed, as its writer seals the same log.
func TestARestoreOfAFullLogDropsItsPrunedOldest(t *testing.T) {
	m, err := restoreOf(fullLog(t, MaxSegments-2), filepath.Join(t.TempDir(), "restored"))
	if err != nil {
		t.Fatalf("Restore of a full log whose oldest segment is pruned: %v", err)
	}
	if got, want := shapeOf(m), "dropped 1, segments 2 to 10001, the last sealed of 1 line(s), live 10002 of 0 line(s)"; got != want {
		t.Errorf("the restored log is %s, want %s", got, want)
	}
	if want := sealedByItsWriter(t, fullLog(t, MaxSegments-2)); m.Dropped != want.Dropped ||
		!slices.Equal(m.Segments, want.Segments) || m.Live != want.Live {
		t.Errorf("the restored log is not the one its writer seals: restored %s, writer %s", shapeOf(m), shapeOf(want))
	}
}

// shapeOf is what m drops, the segments it names, its last one and its live
// one.
func shapeOf(m Manifest) string {
	if len(m.Segments) == 0 {
		return fmt.Sprintf("dropped %d, no segments, live %d of %d line(s)", m.Dropped, m.Live.Seq, m.Live.Lines)
	}
	last := m.Segments[len(m.Segments)-1]
	return fmt.Sprintf("dropped %d, segments %d to %d, the last %v of %d line(s), live %d of %d line(s)", m.Dropped,
		m.Segments[0].Seq, last.Seq, last.State, last.Lines, m.Live.Seq, m.Live.Lines)
}

// sealedByItsWriter is the manifest of the log in dir once its writer sealed
// it at the restore's clock.
func sealedByItsWriter(t *testing.T, dir string) Manifest {
	t.Helper()
	cfg := fullConfig(dir)
	cfg.Now = restoredAt
	l := openLog(t, cfg)
	if err := errors.Join(l.Seal(), l.Close()); err != nil {
		t.Fatal(err)
	}
	sealed, err := inspect(settings{Kind: cfg.Kind, Dir: cfg.Dir, AnyKind: true, MaxLineBytes: 1 << 10})
	if err != nil {
		t.Fatal(err)
	}
	return sealed.Manifest()
}

// fullLog is a closed log of a log id whose manifest names MaxSegments
// segments of one line each, the first pruned ones of them pruned and the
// rest sealed, and one line live.
func fullLog(t *testing.T, pruned int) string {
	t.Helper()
	cfg := fullConfig(filepath.Join(t.TempDir(), "log"))
	l := openLog(t, cfg)
	mustAppend(t, l, "live")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1_800_000_000, 0).UTC()
	segs := make([]Segment, 0, MaxSegments)
	for seq := 1; seq <= MaxSegments; seq++ {
		s := Segment{Seq: seq, State: StateSealed, Lines: 1, Bytes: 2, First: sum("x"), Last: sum("x"), SealedAt: at,
			File: segmentFile(seq)}
		if seq <= pruned {
			s.State, s.PrunedAt, s.File = StatePruned, at, ""
		} else if err := os.WriteFile(filepath.Join(cfg.Dir, s.File), []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		segs = append(segs, s)
	}
	body, err := encodeManifest(cfg.Tenant, cfg.Project, cfg.LogID, cfg.LogKind, 0, segs)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.Dir, ManifestName), body, 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg.Dir
}

func fullConfig(dir string) settings {
	cfg := config(dir, 1<<20, 1<<30)
	cfg.LogID, cfg.LogKind = "log-a", "observations"
	return cfg
}

// TestARestoreKeepsTheBoundItsWriterKeeps: with the kind's bound lowered to
// three, a log holding three sealed segments and lines live refuses its
// writer's next seal, backs up whole, and a restore of it or of its backup is
// refused as full; once its oldest is pruned it restores as its writer seals
// it.
func TestARestoreKeepsTheBoundItsWriterKeeps(t *testing.T) {
	lowerSegmentBound(t, 3)
	cfg := fullAtThree(t)
	backup := filepath.Join(t.TempDir(), "backup")
	if m, err := Backup(cfg.Dir, backup, 1<<10); err != nil || len(m.Segments) != 3 || m.Live.Lines != 2 {
		t.Fatalf("Backup of a full log: %s, %v", shapeOf(m), err)
	}
	for _, src := range []string{cfg.Dir, backup} {
		parent := t.TempDir()
		if m, err := restoreOf(src, filepath.Join(parent, "restored")); !errors.Is(err, ErrFull) {
			t.Errorf("Restore of %s, full with nothing pruned: %s, %v, want ErrFull", src, shapeOf(m), err)
		}
		if names := dirNames(t, parent); len(names) != 0 {
			t.Errorf("the refused restore left %q in the parent", names)
		}
	}
	l := openLog(t, cfg)
	if err := errors.Join(l.Prune(1), l.Close()); err != nil {
		t.Fatal(err)
	}
	m, err := restoreOf(cfg.Dir, filepath.Join(t.TempDir(), "restored"))
	if got, want := shapeOf(m), "dropped 1, segments 2 to 4, the last sealed of 2 line(s), live 5 of 0 line(s)"; err != nil ||
		got != want {
		t.Fatalf("Restore of a full log whose oldest is pruned: %s, %v, want %s", got, err, want)
	}
	if want := sealedByItsWriter(t, cfg.Dir); !sealedAlike(m, want) {
		t.Errorf("the restored log is not the one its writer seals: restored %s, writer %s", shapeOf(m), shapeOf(want))
	}
}

// sealedAlike reports whether a and b drop, seal and keep live alike.
func sealedAlike(a, b Manifest) bool {
	return a.Dropped == b.Dropped && slices.Equal(a.Segments, b.Segments) && a.Live == b.Live
}

// fullAtThree is the settings of a closed log of a log id holding three
// sealed segments and two lines live, whose writer refused a fourth seal.
func fullAtThree(t *testing.T) settings {
	t.Helper()
	cfg := config(filepath.Join(t.TempDir(), "log"), 8, 64)
	cfg.LogID, cfg.LogKind = "log-a", "observations"
	l := openLog(t, cfg)
	mustAppend(t, l, "aaa", "bbb")
	mustAppend(t, l, "ccc", "ddd")
	mustAppend(t, l, "eee", "fff")
	mustAppend(t, l, "ggg", "hhh")
	if err := l.Seal(); !errors.Is(err, ErrFull) {
		t.Fatalf("the writer's seal at three sealed segments of three: %v, want ErrFull", err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return cfg
}
