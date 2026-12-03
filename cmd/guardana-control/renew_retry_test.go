package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ondisk "github.com/guardana/control/internal/files"
	"github.com/guardana/control/internal/policy"
)

// olderStatements renews r's bundle, serial 3, at two times a minute back
// and returns what --out held after each, the later last.
func olderStatements(t *testing.T, r renewTree) [2]string {
	t.Helper()
	start := time.Now().Truncate(time.Second).Add(-time.Minute)
	var bodies [2]string
	for i := range bodies {
		var stderr bytes.Buffer
		if code := renew(r.paths(), start.Add(time.Duration(i)*time.Second), &bytes.Buffer{}, &stderr); code != exitOK {
			t.Fatalf("the renew of serial 3: exit %d, stderr %q", code, stderr.String())
		}
		bodies[i] = readFile(t, r.out)
	}
	if bodies[0] == bodies[1] {
		t.Fatal("the two older statements are one")
	}
	return bodies
}

// newerPaths is a renew of serial 4 under r's floor directory.
func newerPaths(t *testing.T, r renewTree) renewPaths {
	t.Helper()
	p := r.paths()
	p.bundle = filepath.Join(r.dir, "newer.bundle")
	writeBundle(t, p.bundle, renewDocument(4, "allow-reads"), r.bundleSigner)
	return p
}

// loseWrites sets beforeOutReplaced, for the test's length, to rename the
// next of bodies over out, as another renew's write does, before each of the
// first losses writes a renew goes on to, or before every one when losses is
// negative. It returns the count of those writes and the body put there last.
func loseWrites(t *testing.T, out string, bodies [2]string, losses int) (writes *int, last *string) {
	t.Helper()
	writes, last = new(int), new(string)
	beforeOutReplaced = func(string) {
		*writes++
		if losses >= 0 && *writes > losses {
			return
		}
		*last = bodies[*writes%2]
		tmp := out + ".other"
		if err := os.WriteFile(tmp, []byte(*last), 0o644); err != nil { //nolint:gosec // G306: a statement is public, 0644 as renew writes it
			t.Error(err)
		}
		if err := os.Rename(tmp, out); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { beforeOutReplaced = func(string) {} })
	return writes, last
}

// shortenFloorWait sets floorLockWait to d for the test's length.
func shortenFloorWait(t *testing.T, d time.Duration) {
	t.Helper()
	saved := floorLockWait
	floorLockWait = d
	t.Cleanup(func() { floorLockWait = saved })
}

// TestARenewJudgesOutAgainWhileAnotherWriterMakesProgress: another writer
// puts an older statement at --out before each of a renew's first k writes;
// the renew judges --out again each time, then writes its own statement and
// exits 0 with the floor raised to it.
func TestARenewJudgesOutAgainWhileAnotherWriterMakesProgress(t *testing.T) {
	for _, k := range []int{3, 5} {
		t.Run(fmt.Sprintf("%d losses", k), func(t *testing.T) {
			r := newRenewTree(t)
			bodies := olderStatements(t, r)
			writes, _ := loseWrites(t, r.out, bodies, k)
			var stdout, stderr bytes.Buffer
			if code := renew(newerPaths(t, r), time.Now(), &stdout, &stderr); code != exitOK || stderr.Len() != 0 {
				t.Fatalf("a renew that lost %d writes: exit %d, stderr %q; want its statement written", k, code, stderr.String())
			}
			if *writes != k+1 {
				t.Errorf("the renew went on to %d writes, want %d", *writes, k+1)
			}
			_, st := freshStatement(t, r.out)
			if st.Serial() != 4 || !strings.Contains(stdout.String(), "digest: "+st.Digest()+"\n") {
				t.Errorf("--out holds serial %d digest %s; the renew printed %q", st.Serial(), st.Digest(), stdout.String())
			}
			if f := signerFloor(t, r.floor); f.Serial() != 4 || f.Digest() != st.Digest() {
				t.Errorf("the signer floor holds %s, want --out's statement", floorText(f))
			}
		})
	}
}

// TestARenewLosingOutUntilTheFloorsWaitEndsNamesTheDeadline: another writer
// puts an older statement at --out before every write of a renew; once the
// floor directory's wait ends the renew stops with an error that wraps the
// deadline and names --out, and --out holds what that writer put there last.
func TestARenewLosingOutUntilTheFloorsWaitEndsNamesTheDeadline(t *testing.T) {
	r := newRenewTree(t)
	bodies := olderStatements(t, r)
	shortenFloorWait(t, 3*time.Second)
	writes, last := loseWrites(t, r.out, bodies, -1)
	now := time.Now().UTC().Truncate(time.Second)
	s, err := signedStatement(newerPaths(t, r), now)
	if err != nil {
		t.Fatal(err)
	}
	err = raiseAndWrite(r.floor, r.out, s, now)
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "--out "+r.out+":") ||
		!strings.Contains(err.Error(), "the signer floor was raised to the statement and this renew wrote nothing there") {
		t.Errorf("a renew that lost every write: %v; want the deadline, --out, and nothing written", err)
	}
	if !strings.Contains(err.Error(), "; the last refusal: ") {
		t.Errorf("a renew that lost every write: %v; want its last refusal named", err)
	}
	if *writes < 2 {
		t.Errorf("the renew went on to %d writes before the deadline", *writes)
	}
	if got := readFile(t, r.out); got != *last {
		t.Errorf("--out holds %q, want what the other writer put there last, %q", got, *last)
	}
	if f := signerFloor(t, r.floor); f.Serial() != 4 {
		t.Errorf("the signer floor holds %s, want serial 4", floorText(f))
	}
}

// TestARenewRefusedTwiceOnOneEntryStops: a write refused with nothing written
// while --out stays as it was is judged again once; refused again, the renew
// exits 1 with that refusal, long before the floor directory's wait ends.
func TestARenewRefusedTwiceOnOneEntryStops(t *testing.T) {
	r := newRenewTree(t)
	renewed(t, r, r.bundle, 3)
	before := readFile(t, r.out)
	shortenFloorWait(t, 5*time.Second)
	refusal := fmt.Errorf("%w: \"out\" changed since it was judged: %w", ondisk.ErrNotJudged, ondisk.ErrNothingWritten)
	writes := 0
	writeOutOver(t, func(context.Context, string, policy.StatementEnvelope, fs.FileInfo) error {
		writes++
		return refusal
	})
	var stderr bytes.Buffer
	code := renew(newerPaths(t, r), time.Now().Add(time.Second), &bytes.Buffer{}, &stderr)
	if code != exitFail || writes != 2 || !strings.Contains(stderr.String(), refusal.Error()) {
		t.Errorf("exit %d after %d writes, stderr %q; want exit 1 after 2 with the refusal", code, writes, stderr.String())
	}
	if got := readFile(t, r.out); got != before {
		t.Errorf("--out changed under a renew whose writes were all refused: %q", got)
	}
}

// TestARenewJudgesOutAgainAfterAPutBackOfTheSameFile: before each of a
// renew's first two writes the file at --out is renamed away and back, which
// keeps its inode, size and modification time and changes its change time;
// each write is refused, and the renew judges again and writes.
func TestARenewJudgesOutAgainAfterAPutBackOfTheSameFile(t *testing.T) {
	r := newRenewTree(t)
	renewed(t, r, r.bundle, 3)
	writes := 0
	beforeOutReplaced = func(string) {
		writes++
		if writes > 2 {
			return
		}
		aside := r.out + ".aside"
		if err := os.Rename(r.out, aside); err != nil {
			t.Error(err)
		}
		if err := os.Rename(aside, r.out); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { beforeOutReplaced = func(string) {} })
	var stderr bytes.Buffer
	if code := renew(newerPaths(t, r), time.Now().Add(time.Second), &bytes.Buffer{}, &stderr); code != exitOK {
		t.Fatalf("exit %d, stderr %q; want the renew's statement written after two put-backs", code, stderr.String())
	}
	if writes != 3 {
		t.Errorf("the renew went on to %d writes, want 3", writes)
	}
	if _, st := freshStatement(t, r.out); st.Serial() != 4 {
		t.Errorf("--out holds serial %d, want 4", st.Serial())
	}
}

// TestARenewCountsRefusalsOnOneEntryAfresh: a refusal on an unchanged
// entry, then one after another writer changed it, then one more on the
// entry as that writer left it are each judged again, and the next write
// lands.
func TestARenewCountsRefusalsOnOneEntryAfresh(t *testing.T) {
	r := newRenewTree(t)
	renewed(t, r, r.bundle, 3)
	before := readFile(t, r.out)
	refusal := fmt.Errorf("%w: \"out\" changed since it was judged: %w", ondisk.ErrNotJudged, ondisk.ErrNothingWritten)
	writes := 0
	writeOutOver(t, func(ctx context.Context, out string, env policy.StatementEnvelope, judged fs.FileInfo) error {
		writes++
		switch writes {
		case 2:
			tmp := out + ".other"
			if err := os.WriteFile(tmp, []byte(before), 0o644); err != nil { //nolint:gosec // G306: a statement is public, 0644 as renew writes it
				t.Error(err)
			}
			if err := os.Rename(tmp, out); err != nil {
				t.Error(err)
			}
		case 4:
			return realWriteOut(ctx, out, env, judged)
		}
		return refusal
	})
	var stderr bytes.Buffer
	if code := renew(newerPaths(t, r), time.Now().Add(time.Second), &bytes.Buffer{}, &stderr); code != exitOK {
		t.Fatalf("exit %d after %d writes, stderr %q; want the fourth write to land", code, writes, stderr.String())
	}
	if _, st := freshStatement(t, r.out); writes != 4 || st.Serial() != 4 {
		t.Errorf("%d writes, --out holds serial %d; want 4 writes and serial 4", writes, st.Serial())
	}
}
