//go:build unix

package listenerauth_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/guardana/control/internal/listenerauth"
)

func writeTokens(t *testing.T, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tokens")
	if err := os.WriteFile(path, sample(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestLoadTakesOnlyAFileNoOtherAccountReads: the owner's 0600 and 0400 file
// loads; a group or other bit, a link to the loadable file and a directory
// are refused.
func TestLoadTakesOnlyAFileNoOtherAccountReads(t *testing.T) {
	for _, mode := range []os.FileMode{0o600, 0o400} {
		a, err := listenerauth.Load(writeTokens(t, mode), fixed(noon))
		if err != nil {
			t.Fatalf("mode %04o: %v", mode, err)
		}
		if s := a.Status(); s.Principals != 2 {
			t.Errorf("mode %04o: %+v", mode, s)
		}
	}
	for _, mode := range []os.FileMode{0o640, 0o620, 0o610, 0o604, 0o602, 0o601} {
		if _, err := listenerauth.Load(writeTokens(t, mode), fixed(noon)); !errors.Is(err, listenerauth.ErrFile) {
			t.Errorf("mode %04o: %v, want ErrFile", mode, err)
		}
	}
	target := writeTokens(t, 0o600)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := listenerauth.Load(link, fixed(noon)); !errors.Is(err, listenerauth.ErrFile) {
		t.Errorf("a link: %v, want ErrFile", err)
	}
	if _, err := listenerauth.Load(t.TempDir(), fixed(noon)); !errors.Is(err, listenerauth.ErrFile) {
		t.Errorf("a directory: %v, want ErrFile", err)
	}
	if _, err := listenerauth.Load(filepath.Join(t.TempDir(), "absent"), fixed(noon)); !errors.Is(err, listenerauth.ErrFile) {
		t.Errorf("an absent file: %v, want ErrFile", err)
	}
}

// TestLoadRefusesWhatParseRefuses: a malformed file of mode 0600 is refused
// as malformed.
func TestLoadRefusesWhatParseRefuses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens")
	if err := os.WriteFile(path, file(line("alice", "x", "2026-07-01")), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := listenerauth.Load(path, fixed(noon)); !errors.Is(err, listenerauth.ErrFormat) {
		t.Errorf("%v, want ErrFormat", err)
	}
}
