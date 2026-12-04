//go:build unix

package runs_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/guardana/control/internal/runs"
)

func openChecker(t *testing.T, dir string) *runs.Checker {
	t.Helper()
	c, err := runs.OpenChecker(dir)
	if err != nil {
		t.Fatalf("OpenChecker(%s): %v", dir, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func signedChecker(t *testing.T, dir string, j runs.Judge) *runs.Checker {
	t.Helper()
	c, err := runs.OpenSignedChecker(dir, runs.SignedOptions{Judge: j, PlaneOwned: true})
	if err != nil {
		t.Fatalf("OpenSignedChecker: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// checkCase is a token asked for a tenant and a project at a time, and the
// answer and the cause wanted; the cause is empty for a good token.
type checkCase struct {
	token, tenant, project string
	at                     time.Time
	want                   runs.Answer
	cause                  runs.Cause
}

func requireAnswer(t *testing.T, name string, c *runs.Checker, k checkCase) {
	t.Helper()
	requireAnswerIs(t, name, c, k, nil)
}

// requireAnswerIs is requireAnswer with the refusal also wrapping target,
// where target is not nil.
func requireAnswerIs(t *testing.T, name string, c *runs.Checker, k checkCase, target error) {
	t.Helper()
	got, err := c.Check(t.Context(), k.token, k.tenant, k.project, k.at)
	switch {
	case got != k.want:
		t.Errorf("%s: Check = %d, %v; want answer %d", name, got, err, k.want)
	case k.want == runs.AnswerGood && err != nil:
		t.Errorf("%s: a good answer came with %v", name, err)
	case k.want != runs.AnswerGood && causeOf(t, err) != k.cause:
		t.Errorf("%s: Check refused with %v, want %s", name, err, k.cause)
	case target != nil && !errors.Is(err, target):
		t.Errorf("%s: Check refused with %v, want %v", name, err, target)
	}
}

// withSecretOf is token's run id with other's secret, a token of the right
// form whose secret is wrong.
func withSecretOf(t *testing.T, token, other string) string {
	t.Helper()
	_, secret, ok := strings.Cut(other, ".")
	if !ok {
		t.Fatal("a token without a separator")
	}
	return idOf(t, token) + "." + secret
}

// TestCheckerAnswersEachToken: on an unsigned directory a token is good only
// for its own tenant and project, before its expiry, open, with its own
// secret; a child of a closed parent is good, as the plane resolves it.
func TestCheckerAnswersEachToken(t *testing.T) {
	dir := newDir(t)
	a := openAdmin(t, dir)
	_, token := openRoot(t, a)
	closed, closedToken := openRoot(t, a)
	_, childToken := openUnder(t, a, closed.ID, alice)
	if err := a.CloseRun(t.Context(), closed.ID, opened.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	c := openChecker(t, dir)
	at, expires := opened.Add(2*time.Minute), opened.Add(time.Hour)
	unknownRun := "run-" + strings.Repeat("0", 32) + token[strings.Index(token, "."):]
	for name, k := range map[string]checkCase{
		"good":                          {token, "tenant-a", "project-a", at, runs.AnswerGood, ""},
		"just before its expiry":        {token, "tenant-a", "project-a", expires.Add(-time.Nanosecond), runs.AnswerGood, ""},
		"a child of a closed parent":    {childToken, "tenant-a", "project-a", at, runs.AnswerGood, ""},
		"a wrong secret":                {withSecretOf(t, token, closedToken), "tenant-a", "project-a", at, runs.AnswerBad, runs.CauseUnknown},
		"an unknown run":                {unknownRun, "tenant-a", "project-a", at, runs.AnswerBad, runs.CauseUnknown},
		"another tenant":                {token, "tenant-b", "project-a", at, runs.AnswerBad, runs.CauseIdentity},
		"another project":               {token, "tenant-a", "project-b", at, runs.AnswerBad, runs.CauseIdentity},
		"closed":                        {closedToken, "tenant-a", "project-a", at, runs.AnswerBad, runs.CauseClosed},
		"at its expiry":                 {token, "tenant-a", "project-a", expires, runs.AnswerBad, runs.CauseExpired},
		"a zero clock":                  {token, "tenant-a", "project-a", time.Time{}, runs.AnswerBad, runs.CauseExpired},
		"malformed":                     {"run-x.y", "tenant-a", "project-a", at, runs.AnswerBad, runs.CauseMalformed},
		"empty":                         {"", "tenant-a", "project-a", at, runs.AnswerBad, runs.CauseMissing},
		"the secret where the id is":    {token[strings.Index(token, ".")+1:] + "." + token[:strings.Index(token, ".")], "tenant-a", "project-a", at, runs.AnswerBad, runs.CauseMalformed},
		"an empty tenant and project":   {token, "", "", at, runs.AnswerBad, runs.CauseIdentity},
		"the project asked as a tenant": {token, "project-a", "tenant-a", at, runs.AnswerBad, runs.CauseIdentity},
	} {
		requireAnswer(t, name, c, k)
	}
}

// TestCheckerAnswersUnknownForWhatItCannotRead: a record that cannot be
// read, a directory gone from its name, and a handle closed or never opened
// are unknown, never good.
func TestCheckerAnswersUnknownForWhatItCannotRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the superuser reads a file whatever its mode")
	}
	at := opened.Add(time.Minute)
	dir := newDir(t)
	a := openAdmin(t, dir)
	rec, token := openRoot(t, a)
	c := openChecker(t, dir)
	path := filepath.Join(dir, rec.ID+".run.json")
	if err := os.Chmod(path, 0o200); err != nil {
		t.Fatal(err)
	}
	requireAnswer(t, "an unreadable record", c, checkCase{token, "tenant-a", "project-a", at, runs.AnswerUnknown, runs.CauseUnreadable})
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	requireAnswer(t, "the record readable again", c, checkCase{token, "tenant-a", "project-a", at, runs.AnswerGood, ""})
	writeFile(t, path, []byte("{}"))
	requireAnswer(t, "a malformed record", c, checkCase{token, "tenant-a", "project-a", at, runs.AnswerUnknown, runs.CauseUnreadable})
	if err := os.Rename(dir, dir+"-moved"); err != nil {
		t.Fatal(err)
	}
	requireAnswerIs(t, "a directory gone from its name", c,
		checkCase{token, "tenant-a", "project-a", at, runs.AnswerUnknown, runs.CauseUnreadable}, runs.ErrDirectoryChanged)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	requireAnswer(t, "a closed handle", c, checkCase{token, "tenant-a", "project-a", at, runs.AnswerUnknown, runs.CauseUnreadable})
	requireAnswer(t, "the zero handle", &runs.Checker{}, checkCase{token, "tenant-a", "project-a", at, runs.AnswerUnknown, runs.CauseUnreadable})
	if _, err := runs.OpenChecker(dir); !errors.Is(err, runs.ErrNotRunsDir) {
		t.Errorf("OpenChecker of a directory no longer there = %v, want ErrNotRunsDir", err)
	}
}

// TestASignedCheckerJudgesAsThePlane: on a signed layout a record the judge
// refuses is unknown, an open record put back after its close was carried is
// closed, a child never admitted below a carried close is closed and one the
// plane admitted before is good, and another tenant's run is bad, not unknown.
func TestASignedCheckerJudgesAsThePlane(t *testing.T) {
	dir, a := newSigned(t)
	root, rootToken := openSignedRoot(t, a, "alice")
	_, mallorys := openSignedRoot(t, a, "mallory")
	admitted, admittedToken := openSignedChild(t, a, root.ID, opened)
	_, unseenToken := openSignedChild(t, a, root.ID, opened)
	other := alice
	other.TenantID = "tenant-b"
	_, otherToken, err := a.OpenSigned(t.Context(), runs.OpenRequest{Who: other, TTL: time.Hour, Now: opened}, testSigner("alice"), alicesJudge)
	if err != nil {
		t.Fatal(err)
	}
	p := signedPlane(t, dir, alicesJudge)
	at := opened.Add(time.Minute)
	if _, err := p.Resolve(t.Context(), admittedToken, alice, at); err != nil {
		t.Fatal(err)
	}
	open := readBytes(t, recordPath(dir, root.ID))
	closeSigned(t, a, root.ID, at)
	if _, err := p.Resolve(t.Context(), rootToken, alice, at); causeOf(t, err) != runs.CauseClosed {
		t.Fatalf("Resolve of the closed root = %v, want closed", err)
	}
	writeFile(t, recordPath(dir, root.ID), open)
	c := signedChecker(t, dir, alicesJudge)
	later := at.Add(time.Minute)
	for name, k := range map[string]checkCase{
		"a child admitted before":          {admittedToken, "tenant-a", "project-a", later, runs.AnswerGood, ""},
		"a signer the judge refuses":       {mallorys, "tenant-a", "project-a", later, runs.AnswerUnknown, runs.CauseUnreadable},
		"the open record put back":         {rootToken, "tenant-a", "project-a", later, runs.AnswerBad, runs.CauseClosed},
		"a child never admitted":           {unseenToken, "tenant-a", "project-a", later, runs.AnswerBad, runs.CauseClosed},
		"another tenant's run":             {otherToken, "tenant-a", "project-a", later, runs.AnswerBad, runs.CauseIdentity},
		"the admitted child at its expiry": {admittedToken, "tenant-a", "project-a", opened.Add(10 * time.Minute), runs.AnswerBad, runs.CauseExpired},
	} {
		requireAnswer(t, name, c, k)
	}
	if _, err := c.Check(t.Context(), rootToken, "tenant-a", "project-a", later); !errors.Is(err, runs.ErrReplayed) {
		t.Errorf("Check of the open record put back = %v, want ErrReplayed", err)
	}
	if _, err := c.Check(t.Context(), unseenToken, "tenant-a", "project-a", later); !errors.Is(err, runs.ErrParentClosed) {
		t.Errorf("Check of the child never admitted = %v, want ErrParentClosed", err)
	}
	requireSeen(t, dir, admitted.ID, true)
	if _, err := c.Check(t.Context(), mallorys, "tenant-a", "project-a", later); !errors.Is(err, runs.ErrUnauthenticated) {
		t.Errorf("Check of mallory's run = %v, want ErrUnauthenticated", err)
	}
}

// TestASignedCheckerCarriesNoClose: a grandchild's first check reads its
// parent's closed record on the walk and is refused as the plane refuses
// it, and the close the plane would carry is not written.
func TestASignedCheckerCarriesNoClose(t *testing.T) {
	dir, a := newSigned(t)
	root, _ := openSignedRoot(t, a, "alice")
	child, _ := openSignedChild(t, a, root.ID, opened)
	_, grandToken := openSignedChild(t, a, child.ID, opened)
	closeSigned(t, a, child.ID, opened.Add(time.Minute))
	c := signedChecker(t, dir, alicesJudge)
	at := opened.Add(2 * time.Minute)
	requireAnswerIs(t, "a grandchild of a closed child", c,
		checkCase{grandToken, "tenant-a", "project-a", at, runs.AnswerBad, runs.CauseClosed}, runs.ErrParentClosed)
	if _, err := os.Lstat(filepath.Join(dir, "state", child.ID+".closed")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the checker carried the close of %s: %v", child.ID, err)
	}
}

// TestASignedCheckerRefusesAStateRemovedUnderItsLock: a child whose root's
// state is gone while its lock file stands is unknown, as the plane refuses
// it, and a root in that case is good, as the plane resolves it.
func TestASignedCheckerRefusesAStateRemovedUnderItsLock(t *testing.T) {
	dir, a := newSigned(t)
	root, rootToken := openSignedRoot(t, a, "alice")
	_, childToken := openSignedChild(t, a, root.ID, opened)
	p := signedPlane(t, dir, alicesJudge)
	at := opened.Add(time.Minute)
	if _, err := p.Resolve(t.Context(), rootToken, alice, at); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "state", root.ID+".state.json")); err != nil {
		t.Fatal(err)
	}
	c := signedChecker(t, dir, alicesJudge)
	requireAnswer(t, "a child", c, checkCase{childToken, "tenant-a", "project-a", at, runs.AnswerUnknown, runs.CauseUnreadable})
	requireAnswer(t, "the root", c, checkCase{rootToken, "tenant-a", "project-a", at, runs.AnswerGood, ""})
	if _, err := p.Resolve(t.Context(), childToken, alice, at); causeOf(t, err) != runs.CauseUnreadable {
		t.Errorf("the plane resolved the child = %v, want unreadable", err)
	}
}

// answerOf is the answer a plane's resolve stands for.
func answerOf(err error) runs.Answer {
	var r *runs.Refusal
	switch {
	case err == nil:
		return runs.AnswerGood
	case errors.As(err, &r) && r.Cause != runs.CauseUnreadable:
		return runs.AnswerBad
	}
	return runs.AnswerUnknown
}

// TestTheCheckerAgreesWithThePlane: over every run of a signed layout and of
// an unsigned directory, at each time, the checker's answer is the one the
// plane's resolve stands for, asked first so the plane's writes cannot
// change it.
func TestTheCheckerAgreesWithThePlane(t *testing.T) {
	for _, signed := range []bool{false, true} {
		t.Run(fmt.Sprintf("signed %v", signed), func(t *testing.T) {
			l := newBusyLayout(t, signed)
			for _, at := range []time.Time{opened.Add(time.Minute), opened.Add(9 * time.Minute), opened.Add(time.Hour)} {
				for _, token := range l.tokens {
					got, cerr := l.c.Check(t.Context(), token, alice.TenantID, alice.ProjectID, at)
					_, perr := l.p.Resolve(t.Context(), token, alice, at)
					if want := answerOf(perr); got != want {
						t.Errorf("at %s: Check = %d (%v), the plane = %v", at.Format(time.TimeOnly), got, cerr, perr)
					}
				}
			}
		})
	}
}

// busyLayout is a directory holding a root, a closed root, children of
// each, a grandchild under a closed child, and on a signed layout a run of a
// signer the judge refuses, with a checker and a plane open on it.
type busyLayout struct {
	dir    string
	tokens []string
	c      *runs.Checker
	p      *runs.Plane
}

func newBusyLayout(t *testing.T, signed bool) busyLayout {
	t.Helper()
	var l busyLayout
	var a *runs.Admin
	open := func(parent string, signer string) runs.Record {
		req := runs.OpenRequest{Who: alice, Parent: parent, TTL: 10 * time.Minute, Now: opened}
		var rec runs.Record
		var token string
		var err error
		if signed {
			rec, token, err = a.OpenSigned(t.Context(), req, testSigner(signer), takeKey(signer, "alice"))
		} else {
			rec, token, err = a.Open(t.Context(), req)
		}
		if err != nil {
			t.Fatal(err)
		}
		l.tokens = append(l.tokens, token)
		return rec
	}
	closeRun := func(id string) {
		if signed {
			closeSigned(t, a, id, opened.Add(time.Minute))
		} else if err := a.CloseRun(t.Context(), id, opened.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	if signed {
		l.dir, a = newSigned(t)
	} else {
		l.dir = newDir(t)
		a = openAdmin(t, l.dir)
	}
	root, closedRoot := open("", "alice"), open("", "alice")
	open(root.ID, "alice")
	open(closedRoot.ID, "alice")
	child := open(root.ID, "alice")
	open(child.ID, "alice")
	closeRun(closedRoot.ID)
	closeRun(child.ID)
	if signed {
		open("", "mallory")
		l.c, l.p = signedChecker(t, l.dir, alicesJudge), signedPlane(t, l.dir, alicesJudge)
	} else {
		l.c, l.p = openChecker(t, l.dir), openPlane(t, l.dir)
	}
	return l
}

// TestTheCheckerWritesNothing: many checks of every run of a busy layout, of
// both kinds, while another file holds the directory's lock and each root's
// lock, leave every name under it with its bytes, mode, owner, time and link
// count; the plane's resolves of the same tokens after write state/, so the
// listing sees a write.
func TestTheCheckerWritesNothing(t *testing.T) {
	for _, signed := range []bool{false, true} {
		t.Run(fmt.Sprintf("signed %v", signed), func(t *testing.T) {
			l := newBusyLayout(t, signed)
			holdLocks(t, l.dir)
			pinTree(t, l.dir)
			before := describeTree(t, l.dir)
			done := make(chan struct{})
			go func() {
				defer close(done)
				for i := range 50 {
					at := opened.Add(time.Duration(i) * 15 * time.Second)
					for _, token := range l.tokens {
						_, _ = l.c.Check(context.Background(), token, alice.TenantID, alice.ProjectID, at)
					}
				}
			}()
			select {
			case <-done:
			case <-time.After(time.Minute):
				t.Fatal("the checks waited on a lock another file holds")
			}
			if after := describeTree(t, l.dir); after != before {
				t.Fatalf("the checks changed the directory:\nbefore\n%s\nafter\n%s", before, after)
			}
			for _, token := range l.tokens {
				_, _ = l.p.Resolve(t.Context(), token, alice, opened.Add(2*time.Minute))
			}
			if after := describeTree(t, l.dir); signed && after == before {
				t.Fatal("the plane's resolves wrote nothing either, so the listing would see no write")
			}
		})
	}
}

// holdLocks takes, on files of its own, the exclusive lock of every
// directory under dir and of every lock file, as an operator command and a
// raise hold them.
func holdLocks(t *testing.T, dir string) {
	t.Helper()
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || (!d.IsDir() && !strings.HasSuffix(path, ".lock")) {
			return err
		}
		f, err := os.Open(path) //nolint:gosec // G304: a file under the test's own directory
		if err != nil {
			return err
		}
		t.Cleanup(func() { _ = f.Close() })
		return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// pinTree dates every name under dir at a fixed time, deepest first, so a
// write in the clock tick of the fixture still moves a time.
func pinTree(t *testing.T, dir string) {
	t.Helper()
	var paths []string
	if err := filepath.WalkDir(dir, func(path string, _ fs.DirEntry, err error) error {
		paths = append(paths, path)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	pinned := time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)
	for i := len(paths) - 1; i >= 0; i-- {
		if err := os.Chtimes(paths[i], pinned, pinned); err != nil {
			t.Fatal(err)
		}
	}
}

// describeTree is every name under dir with its mode, owner, size,
// modification time, link count and contents' hash, one per line.
func describeTree(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(dir, func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("%s: no link count", path)
		}
		fmt.Fprintf(&b, "%s %v uid %d size %d mtime %d links %d", path, info.Mode(), st.Uid, info.Size(), info.ModTime().UnixNano(), st.Nlink)
		if info.Mode().IsRegular() {
			raw, err := os.ReadFile(path) //nolint:gosec // G304: a file under the test's own directory
			if err != nil {
				return err
			}
			fmt.Fprintf(&b, " sha256 %x", sha256.Sum256(raw))
		}
		b.WriteString("\n")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}
