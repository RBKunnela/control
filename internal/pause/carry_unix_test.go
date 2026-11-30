//go:build unix

package pause

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v2File is a version 2 file holding one global entry, which a plane
// refuses and Init carries.
const v2File = `{"schema_version":"2","entries":[{"id":"g","scope":{"kind":"global"},"created_at":"2026-09-24T10:00:00Z","reason":""}]}`

// leftover writes body as the pause file in a fresh directory of mode 0700
// and leaves it at perm.
func leftover(t *testing.T, body string, perm os.FileMode) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "pause")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "pause.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, perm); err != nil {
		t.Fatal(err)
	}
	return path
}

// unchanged fails unless the file at path still holds body.
func unchanged(t *testing.T, path, body string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil || string(raw) != body {
		t.Errorf("the file holds %q, %v; want it as it was", raw, err)
	}
}

// TestInitCarriesOnlyAFileAPlaneWouldReadButForItsVersion: a version 2 file
// the group or others may write, or that another account owns, is refused
// with ErrExists and the cause a plane's read names, and left as it was; the
// same file at 0600 owned by this account is carried.
func TestInitCarriesOnlyAFileAPlaneWouldReadButForItsVersion(t *testing.T) {
	ctx := context.Background()
	for _, perm := range []os.FileMode{0o620, 0o602} {
		path := leftover(t, v2File, perm)
		_, err := Init(ctx, path, testTenancy)
		if !errors.Is(err, ErrExists) || !errors.Is(err, ErrFileMode) || !strings.Contains(err.Error(), fmt.Sprintf("mode %04o", perm)) {
			t.Errorf("Init over a version 2 file at %04o = %v; want ErrExists naming the mode", perm, err)
		}
		unchanged(t, path, v2File)
	}

	path := leftover(t, v2File, 0o600)
	actAs(t, os.Geteuid(), os.Geteuid()+1)
	if _, err := Init(ctx, path, testTenancy); !errors.Is(err, ErrExists) || !errors.Is(err, ErrFileOwner) {
		t.Errorf("Init over a version 2 file another account owns = %v; want ErrExists naming the owner", err)
	}
	unchanged(t, path, v2File)

	actAs(t, os.Geteuid())
	if done, err := Init(ctx, path, testTenancy); err != nil || done.Carried != "2" || done.Entries != 1 {
		t.Errorf("Init over a version 2 file this account owns at 0600 = %+v, %v; want it carried", done, err)
	}
}

// TestInitNamesASignedFileAsSigned: a signed file is refused with ErrExists
// and ErrSigned, not read as a malformed unsigned one, and left as it was.
func TestInitNamesASignedFileAsSigned(t *testing.T) {
	p := newSignedPlane(t)
	if err := InitSigned(t.Context(), p.path, header("alice", 1), signer("alice")); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(p.path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Init(t.Context(), p.path, testTenancy); !errors.Is(err, ErrExists) || !errors.Is(err, ErrSigned) || errors.Is(err, ErrMalformed) {
		t.Errorf("Init over a signed file = %v; want ErrExists naming it signed", err)
	}
	unchanged(t, p.path, string(before))
}

// TestASignedWriteToALeftoverUnsignedFileIsUnsigned: under the signed
// authority an unsigned file of version 1 or 2 is refused as unsigned, as a
// signed plane's read refuses it, not as a file pause init carries.
func TestASignedWriteToALeftoverUnsignedFileIsUnsigned(t *testing.T) {
	ctx := context.Background()
	for _, body := range []string{v2File, strings.Replace(v2File, `"2"`, `"1"`, 1)} {
		path := leftover(t, body, 0o600)
		if _, err := AddSigned(ctx, path, globalEntry, signer("alice")); !errors.Is(err, ErrUnsigned) || errors.Is(err, ErrVersion) {
			t.Errorf("a signed add to %s = %v, want ErrUnsigned", body, err)
		}
		if _, err := RemoveSigned(ctx, path, "g", signer("alice")); !errors.Is(err, ErrUnsigned) || errors.Is(err, ErrVersion) {
			t.Errorf("a signed removal from %s = %v, want ErrUnsigned", body, err)
		}
		if _, err := inspect(path, anyOwner); !errors.Is(err, ErrUnsigned) {
			t.Errorf("Inspect of %s = %v, want ErrUnsigned as the control", body, err)
		}
		unchanged(t, path, body)
	}
}
