//go:build unix

package files

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// ownedInfo is a FileInfo of any mode and owner, so one account can judge
// another account's entry.
type ownedInfo struct {
	mode fs.FileMode
	sys  any
}

func owned(mode fs.FileMode, uid int) ownedInfo {
	return ownedInfo{mode, &syscall.Stat_t{Uid: uint32(uid)}} //nolint:gosec // G115: test uids are small and non-negative
}

func (ownedInfo) Name() string        { return "e" }
func (ownedInfo) Size() int64         { return 0 }
func (i ownedInfo) Mode() fs.FileMode { return i.mode }
func (ownedInfo) ModTime() time.Time  { return time.Time{} }
func (i ownedInfo) IsDir() bool       { return i.mode.IsDir() }
func (i ownedInfo) Sys() any          { return i.sys }

func TestJudgeSharedOwner(t *testing.T) {
	me := os.Geteuid()
	other, dirOwner := me+1, me+2
	shared := owned(fs.ModeDir|fs.ModeSticky|0o777, dirOwner)
	for name, c := range map[string]struct {
		dir, entry fs.FileInfo
		want       error
	}{
		"root's entry":                       {shared, owned(0o644, 0), nil},
		"the directory owner's entry":        {shared, owned(0o644, dirOwner), nil},
		"this account's entry":               {shared, owned(0o644, me), nil},
		"another account's entry":            {shared, owned(0o644, other), ErrSharedDirOwner},
		"another account's directory":        {shared, owned(fs.ModeDir|0o755, other), ErrSharedDirOwner},
		"another account's, group may write": {owned(fs.ModeDir|fs.ModeSticky|0o770, dirOwner), owned(0o644, other), ErrSharedDirOwner},
		"another account's, nobody else may": {owned(fs.ModeDir|0o755, dirOwner), owned(0o644, other), nil},
		"an entry of no owner":               {shared, ownedInfo{0o644, nil}, ErrOwnerUnknown},
		"a directory of no owner":            {ownedInfo{fs.ModeDir | fs.ModeSticky | 0o777, nil}, owned(0o644, me), ErrOwnerUnknown},
	} {
		err := judgeSharedOwner("/d", c.dir, "/d/e", c.entry, 0o022)
		if (c.want == nil) != (err == nil) || (c.want != nil && !errors.Is(err, c.want)) {
			t.Errorf("%s: judgeSharedOwner = %v, want %v", name, err, c.want)
		}
	}
}

// rootsStickyTmp is /tmp with its links followed, once it is root's, sticky
// and writable by others. As root, this account is the directory's owner, so
// the cases that need another account are skipped.
func rootsStickyTmp(t *testing.T) string {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("as root, this account is the directory's owner; the case needs another account")
	}
	tmp, err := filepath.EvalSymlinks("/tmp")
	if err != nil {
		t.Fatal(err)
	}
	d, err := os.Lstat(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if owner, ok := ownerOf(d); !ok || owner != 0 || d.Mode()&fs.ModeSticky == 0 || d.Mode().Perm()&0o022 == 0 {
		t.Fatalf("%s is %v, owner %d; the case needs root's sticky directory others may write", tmp, d.Mode(), owner)
	}
	return tmp
}

// A file in root's sticky /tmp that another account owns is refused: with
// one account, this account's file is read as another's.
func TestReadUnswappableRefusesAnotherAccountsFileInASharedDirectory(t *testing.T) {
	tmp := rootsStickyTmp(t)
	f, err := os.CreateTemp(tmp, "unswappable-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(f.Name()) })
	if _, err := f.WriteString("mine\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if raw, err := ReadUnswappable(f.Name(), 1<<10, 0o022); err != nil || string(raw) != "mine\n" {
		t.Fatalf("this account's file in %s: %q, %v", tmp, raw, err)
	}
	thisAccount = func() int { return os.Geteuid() + 1 }
	t.Cleanup(func() { thisAccount = os.Geteuid })
	raw, err := ReadUnswappable(f.Name(), 1<<10, 0o022)
	if !errors.Is(err, ErrSharedDirOwner) || raw != nil {
		t.Errorf("another account's file in %s: %q, %v; want ErrSharedDirOwner", tmp, raw, err)
	}
}

// A directory or link the walk passes in root's sticky /tmp is judged by its
// owner as a file there is: another account may have made it first.
func TestUnswappableJudgeTakesInASharedDirectoryNoOtherAccountsEntry(t *testing.T) {
	tmp := rootsStickyTmp(t)
	judge := unswappableJudge(0o022)
	entry := filepath.Join(tmp, "e")
	other := os.Geteuid() + 1
	for name, c := range map[string]struct {
		judge func(string, fs.FileInfo) error
		info  fs.FileInfo
		want  error
	}{
		"another account's directory": {judge.Dir, owned(fs.ModeDir|0o755, other), ErrSharedDirOwner},
		"another account's link":      {judge.Link, owned(fs.ModeSymlink|0o777, other), ErrSharedDirOwner},
		"this account's directory":    {judge.Dir, owned(fs.ModeDir|0o755, os.Geteuid()), nil},
		"root's directory":            {judge.Dir, owned(fs.ModeDir|0o755, 0), nil},
		"this account's link":         {judge.Link, owned(fs.ModeSymlink|0o777, os.Geteuid()), nil},
	} {
		err := c.judge(entry, c.info)
		if (c.want == nil) != (err == nil) || (c.want != nil && !errors.Is(err, c.want)) {
			t.Errorf("%s in %s: %v, want %v", name, tmp, err, c.want)
		}
	}
}
