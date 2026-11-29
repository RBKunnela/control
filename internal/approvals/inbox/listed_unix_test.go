//go:build unix

package inbox_test

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/guardana/control/internal/approvals/inbox"
)

// TestListsExactlyIsTheNameAsThePlaneReadsIt: the inbox lists an answer file
// name only spelled exactly, within the bounds the plane reads it by.
func TestListsExactlyIsTheNameAsThePlaneReadsIt(t *testing.T) {
	for name, c := range map[string]struct {
		plant func(t *testing.T, dir string)
		want  bool
	}{
		"the name alone":          {func(t *testing.T, dir string) { put(t, dir, ownName, nil) }, true},
		"no file":                 {func(t *testing.T, dir string) { put(t, dir, "notes", nil) }, false},
		"the id in lower case":    {func(t *testing.T, dir string) { put(t, dir, "approval1.key-1-approve.answer", nil) }, false},
		"the name among 4096":     {func(t *testing.T, dir string) { putNames(t, dir, 4096, 0) }, true},
		"the name among 4097":     {func(t *testing.T, dir string) { putNames(t, dir, 4097, 0) }, false},
		"one of 16 answers to it": {func(t *testing.T, dir string) { putNames(t, dir, 16, 16) }, true},
		"one of 17 answers to it": {func(t *testing.T, dir string) { putNames(t, dir, 17, 17) }, false},
	} {
		t.Run(name, func(t *testing.T) {
			dir := inboxDir(t, 0o700)
			c.plant(t, dir)
			if got := openInbox(t, dir).ListsExactly(ownName); got != c.want {
				t.Errorf("ListsExactly(%s) = %v, want %v", ownName, got, c.want)
			}
		})
	}
	if openInbox(t, inboxDir(t, 0o700)).ListsExactly("notes") {
		t.Error("a name that is no answer file name is listed")
	}
}

// putNames fills dir to n names, ownName among them and answers of APPROVAL1
// of the first answers labels.
func putNames(t *testing.T, dir string, n, answers int) {
	t.Helper()
	put(t, dir, ownName, nil)
	for i := 1; i < n; i++ {
		name := fmt.Sprintf("other-%05d", i)
		if i < answers {
			name = fmt.Sprintf("APPROVAL1.key-1-approve%s.answer", fresh(i))
		}
		put(t, dir, name, nil)
	}
}

func failOn(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// TestTheInboxIsReadThroughTheDirectoryItOpened: once the inbox is open, a
// writer of its parent can move it and put another directory at its path.
// Lstat and ListsExactly read the directory opened, never the path.
func TestTheInboxIsReadThroughTheDirectoryItOpened(t *testing.T) {
	for _, openedHoldsIt := range []bool{true, false} {
		t.Run(fmt.Sprintf("the directory opened holds the name: %v", openedHoldsIt), func(t *testing.T) {
			dir := inboxDir(t, 0o700)
			if openedHoldsIt {
				put(t, dir, ownName, nil)
			}
			in := openInbox(t, dir)
			failOn(t, os.Rename(dir, dir+".opened"))
			failOn(t, os.Mkdir(dir, 0o700))
			if !openedHoldsIt {
				put(t, dir, ownName, nil)
			}
			if got := in.ListsExactly(ownName); got != openedHoldsIt {
				t.Errorf("ListsExactly = %v, want %v", got, openedHoldsIt)
			}
			info, err := in.Lstat(ownName)
			if !openedHoldsIt {
				if !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("Lstat = %v, %v; want the name absent", info, err)
				}
				return
			}
			want, statErr := os.Lstat(filepath.Join(dir+".opened", ownName))
			failOn(t, statErr)
			if err != nil || !os.SameFile(info, want) {
				t.Errorf("Lstat = %v, %v; want the file in the directory opened", info, err)
			}
		})
	}
}

// TestAClosedInboxListsNothing: a closed inbox describes and lists no name.
func TestAClosedInboxListsNothing(t *testing.T) {
	dir := inboxDir(t, 0o700)
	put(t, dir, ownName, nil)
	in, err := inbox.OpenInbox(dir)
	failOn(t, err)
	failOn(t, in.Close())
	if in.ListsExactly(ownName) {
		t.Error("a closed inbox lists the name")
	}
	if _, err := in.Lstat(ownName); err == nil {
		t.Error("a closed inbox describes the name")
	}
	if _, err := (*inbox.Inbox)(nil).Lstat(ownName); err == nil {
		t.Error("a nil inbox describes the name")
	}
}
