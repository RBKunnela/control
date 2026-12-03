package segmentlog

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/guardana/control/internal/files"
	"github.com/guardana/control/internal/recordlog"
)

// readConfig is what a reader of the log in dir opens with.
func readConfig(dir string) recordlog.Config {
	return recordlog.Config{Kind: recordlog.KindSegments, Location: dir, Bounds: recordlog.Bounds{MaxLineBytes: 1 << 10}}
}

// TestInspectTakesOnlyAKnownKind: a reader opens on the default kind alone;
// the zero Kind and every other name are ErrKind.
func TestInspectTakesOnlyAKnownKind(t *testing.T) {
	cfg := config(logDir(t), 8, 64)
	openLog(t, cfg)
	for _, kind := range []recordlog.Kind{"", "Segments", "segments ", "objects"} {
		rc := readConfig(cfg.Dir)
		rc.Kind = kind
		if r, err := Inspect(rc); r != nil || !errors.Is(err, ErrKind) {
			t.Errorf("kind %q inspected %v, %v; want ErrKind", kind, r, err)
		}
	}
	if _, err := Inspect(readConfig(cfg.Dir)); err != nil {
		t.Errorf("the default kind: %v", err)
	}
}

// TestACallerCannotLowerTheSegmentBound: a writer and a reader open with no
// segment bound or with the kind's own, and report the kind's; any other
// bound is refused with ErrConfig naming the kind's.
func TestACallerCannotLowerTheSegmentBound(t *testing.T) {
	cfg := config(logDir(t), 8, 64)
	if err := openLog(t, cfg).Close(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		most int
		ok   bool
	}{{0, true}, {10_000, true}, {1, false}, {2, false}, {100, false}, {9_999, false}, {10_001, false}, {-1, false}} {
		w := cfg
		w.MaxSegments = c.most
		l, err := openKind(w)
		checkBoundOpened(t, "a writer", c.most, c.ok, l, err)
		rc := readConfig(cfg.Dir)
		rc.Bounds.MaxSegments = c.most
		r, err := Inspect(rc)
		checkBoundOpened(t, "a reader", c.most, c.ok, r, err)
	}
}

// checkBoundOpened checks that who, given a bound of most segments, opened
// and reports the kind's bound when ok, and is refused naming it otherwise.
func checkBoundOpened(t *testing.T, who string, most int, ok bool, r interface{ Stats() recordlog.Stats }, err error) {
	t.Helper()
	if c, closes := r.(interface{ Close() error }); closes && err == nil {
		defer func() { _ = c.Close() }()
	}
	if !ok {
		if err == nil || !errors.Is(err, ErrConfig) || !strings.Contains(err.Error(), "10000") {
			t.Errorf("%s given a bound of %d segments: %v, want ErrConfig naming 10000", who, most, err)
		}
		return
	}
	if err != nil {
		t.Errorf("%s given a bound of %d segments: %v", who, most, err)
		return
	}
	if got := r.Stats().Bounds.MaxSegments; got != 10_000 {
		t.Errorf("%s given a bound of %d segments reports %d, want 10000", who, most, got)
	}
}

// TestTheKindsSegmentBoundRefusesASealPastIt: the kind's bound lowered to two
// refuses the third seal, and the log reports that bound.
func TestTheKindsSegmentBoundRefusesASealPastIt(t *testing.T) {
	lowerSegmentBound(t, 2)
	l, err := openKind(config(logDir(t), 8, 64))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	mustAppend(t, l, "aaa")
	mustAppend(t, l, "bbb", "ccc")
	mustAppend(t, l, "ddd", "eee")
	if err := l.Append(context.Background(), []byte("fff\nggg\n")); !errors.Is(err, ErrFull) {
		t.Errorf("the third seal under a bound of two: %v, want ErrFull", err)
	}
	if st := l.Stats(); st.Sealed != 2 || st.Bounds.MaxSegments != 2 {
		t.Errorf("the stats after the bound refused a seal: %+v", st)
	}
}

// TestAReaderGivenABindingTakesOnlyItsOwn: a reader given the log's tenant
// and project opens, one given another's is ErrBinding, and one given none
// reads whatever binding the manifest holds.
func TestAReaderGivenABindingTakesOnlyItsOwn(t *testing.T) {
	cfg := config(logDir(t), 8, 64)
	openLog(t, cfg)
	for _, c := range []struct {
		tenant, project string
		ok              bool
	}{{"t1", "p1", true}, {"", "", true}, {"t2", "p1", false}, {"t1", "p2", false}, {"t1", "", false}} {
		rc := readConfig(cfg.Dir)
		rc.Tenant, rc.Project = c.tenant, c.project
		r, err := Inspect(rc)
		if (err == nil) != c.ok || (err != nil && !errors.Is(err, ErrBinding)) {
			t.Errorf("a reader bound to %q and %q: %v, want opened %v", c.tenant, c.project, err, c.ok)
		}
		if r != nil && r.Manifest().Tenant != "t1" {
			t.Errorf("the reader names tenant %q", r.Manifest().Tenant)
		}
	}
}

// TestAHoldingThatCannotBeAskedIsUnknown: a lock file that is no regular file
// is a holding of unknown, never free, and so is no lock file, which a writer
// makes before the manifest; the lock of a writer is held.
func TestAHoldingThatCannotBeAskedIsUnknown(t *testing.T) {
	cfg := config(logDir(t), 8, 64)
	l := openLog(t, cfg)
	mustAppend(t, l, "aaa")
	r, err := Inspect(readConfig(cfg.Dir))
	if err != nil {
		t.Fatal(err)
	}
	if h := r.Holding(); h != recordlog.HoldingHeld {
		t.Errorf("with the writer open: %s, want held", h)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(cfg.Dir, LockName)
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	if h := r.Holding(); h != recordlog.HoldingUnknown {
		t.Errorf("with no lock file: %s, want unknown", h)
	}
	if err := os.Mkdir(lock, 0o700); err != nil {
		t.Fatal(err)
	}
	if h := r.Holding(); h != recordlog.HoldingUnknown {
		t.Errorf("with a directory at the lock's name: %s, want unknown", h)
	}
	if err := os.RemoveAll(cfg.Dir); err != nil {
		t.Fatal(err)
	}
	if h := r.Holding(); h != recordlog.HoldingUnknown {
		t.Errorf("with the log's directory gone: %s, want unknown", h)
	}
}

// TestARefusedSpanFailsTheLogAndACancelledOneDoesNot: a span of no bytes and
// one that crosses from a sealed segment into the live one fail the log; a
// read-back asked under a context already done answers that and leaves the
// log taking appends.
func TestARefusedSpanFailsTheLogAndACancelledOneDoesNot(t *testing.T) {
	aaa := recordlog.Span{Offset: 0, Size: 4, Sum: sum("aaa")}
	for name, span := range map[string]recordlog.Span{
		"empty":   {Offset: 0, Size: 0, Sum: sum("aaa")},
		"crosses": {Offset: 4, Size: 8, Sum: sum("bbb\nccc")},
		"over":    {Offset: 0, Size: 1<<10 + 2, Sum: sum("aaa")},
	} {
		l := openLog(t, config(logDir(t), 8, 64))
		mustAppend(t, l, "aaa", "bbb")
		mustAppend(t, l, "ccc")
		if err := l.Holds(context.Background(), []recordlog.Span{aaa, span}); !errors.Is(err, ErrFailed) {
			t.Errorf("%s: %v, want ErrFailed", name, err)
		}
		if err := l.Append(context.Background(), []byte("ddd\n")); !errors.Is(err, ErrFailed) {
			t.Errorf("%s: an append after the read-back failed: %v", name, err)
		}
	}
	l := openLog(t, config(logDir(t), 8, 64))
	mustAppend(t, l, "aaa")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := l.Holds(ctx, []recordlog.Span{{Offset: 0, Size: 4, Sum: sum("zzz")}}); !errors.Is(err, context.Canceled) {
		t.Errorf("a read-back under a done context: %v", err)
	}
	mustAppend(t, l, "bbb")
	if err := l.Holds(context.Background(), []recordlog.Span{aaa}); err != nil {
		t.Errorf("an untouched read-back: %v", err)
	}
}

// TestAReadBackOfASegmentOthersMayWriteFailsTheLog: a sealed segment the
// group may write holds the line it held and still fails a read-back, which
// judges the file as the writer does, naming its mode; owner-only, it passes.
func TestAReadBackOfASegmentOthersMayWriteFailsTheLog(t *testing.T) {
	for _, c := range []struct {
		mode os.FileMode
		ok   bool
	}{{0o600, true}, {0o400, true}, {0o620, false}, {0o602, false}} {
		cfg := config(logDir(t), 8, 64)
		l := openLog(t, cfg)
		mustAppend(t, l, "aaa", "bbb")
		mustAppend(t, l, "ccc")
		if err := os.Chmod(filepath.Join(cfg.Dir, segmentFile(1)), c.mode); err != nil {
			t.Fatal(err)
		}
		err := l.Holds(context.Background(), []recordlog.Span{{Offset: 0, Size: 4, Sum: sum("aaa")}})
		switch {
		case c.ok && err != nil:
			t.Errorf("mode %04o: %v, want the line read back", c.mode, err)
		case !c.ok && (!errors.Is(err, ErrFailed) || !errors.Is(err, files.ErrMode) || !strings.Contains(fmt.Sprint(err), fmt.Sprintf("mode %04o", c.mode))):
			t.Errorf("mode %04o: %v, want ErrFailed naming the mode", c.mode, err)
		}
	}
}

// TestTheStatsCountWhatTheLogHolds: a writer counts its sealed, pruned and
// dropped segments, the bytes retained, its bounds and each append the budget
// refused; a reader counts the same segments and no refusal.
func TestTheStatsCountWhatTheLogHolds(t *testing.T) {
	cfg := config(logDir(t), 8, 16)
	l := openLog(t, cfg)
	mustAppend(t, l, "aaa", "bbb")
	mustAppend(t, l, "ccc", "ddd")
	for range 2 {
		if err := l.Append(context.Background(), []byte("e\n")); !errors.Is(err, ErrBudget) {
			t.Fatalf("an append past the budget: %v", err)
		}
	}
	if err := l.Prune(1); err != nil {
		t.Fatal(err)
	}
	want := recordlog.Stats{Kind: recordlog.KindSegments, Sealed: 1, Pruned: 1, Retained: 8, BudgetRefusals: 2,
		Bounds: recordlog.Bounds{SegmentBytes: 8, MaxBytes: 16, MaxLineBytes: 1 << 10, MaxSegments: 10_000}}
	if got := l.Stats(); got != want {
		t.Errorf("the writer's stats: %+v, want %+v", got, want)
	}
	r, err := Inspect(readConfig(cfg.Dir))
	if err != nil {
		t.Fatal(err)
	}
	want.BudgetRefusals, want.Bounds = 0, recordlog.Bounds{MaxLineBytes: 1 << 10, MaxSegments: 10_000}
	if got := r.Stats(); got != want {
		t.Errorf("the reader's stats: %+v, want %+v", got, want)
	}
}

// TestAnEmptyLiveSegmentWithNoFileOpensEmpty: the live segment of a log whose
// every line was sealed, its file not yet made, opens as no bytes.
func TestAnEmptyLiveSegmentWithNoFileOpensEmpty(t *testing.T) {
	cfg := config(logDir(t), 8, 64)
	l := openLog(t, cfg)
	mustAppend(t, l, "aaa")
	if err := l.Seal(); err != nil {
		t.Fatal(err)
	}
	r, err := Inspect(readConfig(cfg.Dir))
	if err != nil {
		t.Fatal(err)
	}
	c, err := r.Open(r.Manifest().Live)
	if err != nil || c.Size() != 0 {
		t.Fatalf("the empty live segment: %v", err)
	}
	if n, err := c.ReadAt(make([]byte, 1), 0); n != 0 || err == nil {
		t.Errorf("reading the empty live segment: %d, %v", n, err)
	}
	if err := c.Close(); err != nil {
		t.Error(err)
	}
}

// TestAWriterHoldsTheLogThroughEitherLock: with no writer and the lock file
// in place the log is free; a live file a writer locks, as trailfile's does,
// reads as held with the directory's lock file unlinked, and unknown once it
// is let go; another directory put at the log's path after the inspection is
// unknown.
func TestAWriterHoldsTheLogThroughEitherLock(t *testing.T) {
	cfg := config(logDir(t), 8, 64)
	l := openLog(t, cfg)
	mustAppend(t, l, "aaa")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := Inspect(readConfig(cfg.Dir))
	if err != nil {
		t.Fatal(err)
	}
	wantHolding(t, r, recordlog.HoldingFree, "with no writer")
	live, err := os.OpenFile(filepath.Join(cfg.Dir, LiveName), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = live.Close() }()
	if err := Lock(live); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(cfg.Dir, LockName)); err != nil {
		t.Fatal(err)
	}
	wantHolding(t, r, recordlog.HoldingHeld, "with the lock file unlinked and the live file locked")
	if err := live.Close(); err != nil {
		t.Fatal(err)
	}
	wantHolding(t, r, recordlog.HoldingUnknown, "with the lock file unlinked and the live file let go")
	if err := os.Rename(cfg.Dir, cfg.Dir+".moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(cfg.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	wantHolding(t, r, recordlog.HoldingUnknown, "with another directory at the log's path")
}

func wantHolding(t *testing.T, r interface{ Holding() recordlog.Holding }, want recordlog.Holding, when string) {
	t.Helper()
	if h := r.Holding(); h != want {
		t.Errorf("%s: %s, want %s", when, h, want)
	}
}

// TestAHeldDirectoryLockIsHeldWhateverTheLiveFile: a writer holding the
// directory's lock holds the log, even while the live file cannot be asked, as
// between a seal's rename and the next live file.
func TestAHeldDirectoryLockIsHeldWhateverTheLiveFile(t *testing.T) {
	cfg := config(logDir(t), 8, 64)
	l := openLog(t, cfg)
	mustAppend(t, l, "aaa")
	r, err := Inspect(readConfig(cfg.Dir))
	if err != nil {
		t.Fatal(err)
	}
	livePath := filepath.Join(cfg.Dir, LiveName)
	if err := os.Rename(livePath, livePath+".aside"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(LiveName+".aside", livePath); err != nil {
		t.Fatal(err)
	}
	if h := r.Holding(); h != recordlog.HoldingHeld {
		t.Errorf("with the writer open and a link at the live file's name: %s, want held", h)
	}
}
