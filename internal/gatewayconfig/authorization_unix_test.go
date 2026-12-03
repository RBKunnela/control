//go:build unix

package gatewayconfig

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/guardana/control/internal/brand"
	"github.com/guardana/control/internal/files"
)

// credentialSentinel is the collector's credential the tests write; no
// refusal and no warning may hold it.
const credentialSentinel = "sentinel-collector-credential-7f3a"

const exportEndpointLine = "  endpoint: https://127.0.0.1:4318/v1/logs\n"

// withExport is the document with lines added under export.
func withExport(t *testing.T, lines string) string {
	t.Helper()
	doc := strings.Replace(document, exportEndpointLine, exportEndpointLine+lines, 1)
	if doc == document {
		t.Fatal("the document has no export endpoint to add beside")
	}
	return doc
}

// credentialTree writes a configuration naming the credential file cred
// beside it, and that file holding body at mode, and returns both paths.
func credentialTree(t *testing.T, body string, mode fs.FileMode) (config, cred string) {
	t.Helper()
	config = writeDocument(t, withExport(t, "  authorization_file: cred\n"))
	cred = filepath.Join(filepath.Dir(config), "cred")
	if err := os.WriteFile(cred, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cred, mode); err != nil {
		t.Fatal(err)
	}
	return config, cred
}

// refusedCredential checks that err refuses as want, names the key and
// path, and holds no part of the credential.
func refusedCredential(t *testing.T, err error, want error, path string) {
	t.Helper()
	switch {
	case err == nil:
		t.Fatalf("LoadPlane accepted the credential file, want %v", want)
	case want != nil && !errors.Is(err, want):
		t.Errorf("LoadPlane = %v, want %v", err, want)
	case !strings.Contains(err.Error(), AuthorizationFileKey) || !strings.Contains(err.Error(), path):
		t.Errorf("the refusal %q does not name %s and %s", err, AuthorizationFileKey, path)
	}
	if strings.Contains(err.Error(), credentialSentinel[9:]) {
		t.Errorf("the refusal %q holds the credential", err)
	}
}

// TestAnAuthorizationFileSetsTheHeader: a file of mode 0600 or 0400 that
// the plane's account owns gives the Authorization header its one line,
// with or without the line's end, while Load, which does not read it,
// leaves a configuration the exporter refuses.
func TestAnAuthorizationFileSetsTheHeader(t *testing.T) {
	for _, c := range []struct {
		body string
		mode fs.FileMode
	}{
		{"Bearer " + credentialSentinel + "\n", 0o600},
		{"Bearer " + credentialSentinel, 0o400},
	} {
		config, _ := credentialTree(t, c.body, c.mode)
		cfg, err := LoadPlane(config, nil)
		if err != nil {
			t.Fatalf("a file of mode %04o: %v", c.mode, err)
		}
		headers, err := cfg.ExportHeaders()
		if err != nil || headers[AuthorizationHeader] != "Bearer "+credentialSentinel || len(headers) != 1 {
			t.Errorf("the headers sent are %d, %v; want the file's line alone", len(headers), err)
		}
		unread, err := Load(config, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := unread.ExportHeaders(); err == nil || !strings.Contains(err.Error(), "was not read") {
			t.Errorf("a configuration whose file was not read gave the exporter its headers: %v", err)
		}
	}
}

// TestAnAuthorizationFileIsJudged: each file a refusal is made for is
// refused, naming the file and never the value.
func TestAnAuthorizationFileIsJudged(t *testing.T) {
	good := "Bearer " + credentialSentinel + "\n"
	for _, c := range []struct {
		name string
		mode fs.FileMode
		want error
	}{
		{"others may read", 0o604, files.ErrMode},
		{"others may write", 0o602, files.ErrMode},
		{"others may search", 0o601, files.ErrMode},
		{"the group may read", 0o640, files.ErrMode},
		{"the group may write", 0o620, files.ErrMode},
		{"the group may search", 0o610, files.ErrMode},
	} {
		t.Run(c.name, func(t *testing.T) {
			config, cred := credentialTree(t, good, c.mode)
			_, err := LoadPlane(config, nil)
			refusedCredential(t, err, c.want, cred)
		})
	}
	t.Run("not a regular file", func(t *testing.T) {
		config, cred := credentialTree(t, good, 0o600)
		if err := os.Remove(cred); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(cred, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadPlane(config, nil)
		refusedCredential(t, err, files.ErrNotRegular, cred)
	})
	t.Run("a link", func(t *testing.T) {
		config, cred := credentialTree(t, good, 0o600)
		target := filepath.Join(filepath.Dir(cred), "target")
		if err := os.Rename(cred, target); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, cred); err != nil {
			t.Fatal(err)
		}
		_, err := LoadPlane(config, nil)
		refusedCredential(t, err, errAuthorizationLink, cred)
	})
	t.Run("a second name", func(t *testing.T) {
		config, cred := credentialTree(t, good, 0o600)
		if err := os.Link(cred, cred+".again"); err != nil {
			t.Fatal(err)
		}
		_, err := LoadPlane(config, nil)
		refusedCredential(t, err, errSecondName, cred)
	})
}

// TestAnAuthorizationFileAnotherAccountOwnsIsRefused: the seam names an
// account other than this one as the file's wanted owner, so a file this
// account owns reads as another's; root's is taken, so as root the case
// needs another account.
func TestAnAuthorizationFileAnotherAccountOwnsIsRefused(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root every file this test makes is root's, which the plane takes")
	}
	config, cred := credentialTree(t, "Bearer "+credentialSentinel+"\n", 0o600)
	credInfo, err := os.Stat(cred)
	if err != nil {
		t.Fatal(err)
	}
	me := os.Geteuid()
	wantOwner(t, func(info fs.FileInfo) int {
		if os.SameFile(info, credInfo) {
			return me + 1
		}
		return me
	})
	_, err = LoadPlane(config, nil)
	refusedCredential(t, err, files.ErrOwner, cred)
}

// TestAnAuthorizationFileHoldsOneValue: an empty file, a second line, a
// carriage return or another control character, and a file past the bound
// are refused without repeating what they hold.
func TestAnAuthorizationFileHoldsOneValue(t *testing.T) {
	for _, c := range []struct {
		name, body string
		want       error
	}{
		{"empty", "", errAuthorizationEmpty},
		{"a line's end alone", "\n", errAuthorizationEmpty},
		{"two lines", "Bearer " + credentialSentinel + "\nX-Other: " + credentialSentinel + "\n", errAuthorizationLine},
		{"a carriage return", "Bearer " + credentialSentinel + "\r\n", errAuthorizationLine},
		{"a NUL", "Bearer " + credentialSentinel + "\x00", errAuthorizationLine},
		{"a DEL", "Bearer " + credentialSentinel + "\x7f", errAuthorizationLine},
		{"a next line", "Bearer " + credentialSentinel + "\u0085", errAuthorizationLine},
		{"a line separator", "Bearer " + credentialSentinel + "\u2028", errAuthorizationLine},
		{"a byte order mark", "\ufeffBearer " + credentialSentinel, errAuthorizationLine},
		{"invalid UTF-8", "Bearer " + credentialSentinel + "\xff\x9b[31m", errAuthorizationLine},
		{"spaces alone", " \t \n", errAuthorizationEmpty},
		{"past the bound", "Bearer " + credentialSentinel + strings.Repeat("a", maxAuthorizationBytes), nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			config, cred := credentialTree(t, c.body, 0o600)
			_, err := LoadPlane(config, nil)
			refusedCredential(t, err, c.want, cred)
		})
	}
	config, _ := credentialTree(t, "Bearer "+strings.Repeat("a", maxAuthorizationBytes-len("Bearer ")), 0o600)
	if _, err := LoadPlane(config, nil); err != nil {
		t.Errorf("a file of exactly the bound: %v", err)
	}
}

// TestAnAuthorizationFileBesideAnAuthorizationHeaderIsRefused: the file and
// an Authorization header the file or the environment sets, in any case, are
// refused together, naming where the header was set and never either value.
func TestAnAuthorizationFileBesideAnAuthorizationHeaderIsRefused(t *testing.T) {
	for _, spelling := range []string{"Authorization", "authorization", "AUTHORIZATION"} {
		t.Run("the file's "+spelling, func(t *testing.T) {
			config := writeDocument(t, withExport(t, "  authorization_file: cred\n  headers:\n    "+spelling+": Bearer "+credentialSentinel+"\n"))
			cred := filepath.Join(filepath.Dir(config), "cred")
			if err := os.WriteFile(cred, []byte("Bearer "+credentialSentinel+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := LoadPlane(config, nil)
			refusedCredential(t, err, nil, "export.headers.Authorization")
			if err != nil && !strings.Contains(err.Error(), config+":") {
				t.Errorf("the refusal %q does not name where the header was set", err)
			}
		})
	}
	config, _ := credentialTree(t, "Bearer "+credentialSentinel+"\n", 0o600)
	variable := brand.EnvPrefix + "EXPORT_HEADERS_AUTHORIZATION"
	_, err := LoadPlane(config, []string{variable + "=Bearer " + credentialSentinel})
	refusedCredential(t, err, nil, variable)
}

// TestHeadersOthersMayReadAreNamed: a header the configuration file sets is
// named while the file's group or others may read it, and not once neither
// may.
func TestHeadersOthersMayReadAreNamed(t *testing.T) {
	config := writeDocument(t, withExport(t, "  headers:\n    Authorization: Bearer "+credentialSentinel+"\n    X-Tenant: acme\n"))
	for _, c := range []struct {
		mode fs.FileMode
		want string
	}{
		{0o644, "export.headers.Authorization export.headers.X-Tenant"},
		{0o640, "export.headers.Authorization export.headers.X-Tenant"},
		{0o604, "export.headers.Authorization export.headers.X-Tenant"},
		{0o600, ""},
		{0o400, ""},
	} {
		if err := os.Chmod(config, c.mode); err != nil {
			t.Fatal(err)
		}
		cfg, err := LoadPlane(config, nil)
		if err != nil {
			t.Fatal(err)
		}
		keys, mode := cfg.ExportHeadersOthersMayRead()
		if got := strings.Join(keys, " "); got != c.want || (got != "" && mode != c.mode) {
			t.Errorf("a file of mode %04o names %q at %04o, want %q", c.mode, got, mode, c.want)
		}
	}
}

// TestHeadersOthersMayReadComeFromTheFileAlone: in a configuration others
// may read, a header the file sets is named even when the environment sets it
// again, and a header only the environment or the credential file sets is
// never named.
func TestHeadersOthersMayReadComeFromTheFileAlone(t *testing.T) {
	override := []string{brand.EnvPrefix + "EXPORT_HEADERS_AUTHORIZATION=Bearer " + credentialSentinel}
	for _, c := range []struct{ headers, want string }{
		{"    Authorization: Bearer " + credentialSentinel + "\n    X-Tenant: acme\n", "export.headers.Authorization export.headers.X-Tenant"},
		{"    X-Tenant: acme\n", "export.headers.X-Tenant"},
	} {
		config := writeDocument(t, withExport(t, "  headers:\n"+c.headers))
		if err := os.Chmod(config, 0o644); err != nil { //nolint:gosec // G302: a configuration others may read
			t.Fatal(err)
		}
		cfg, err := LoadPlane(config, override)
		if err != nil {
			t.Fatal(err)
		}
		if keys, _ := cfg.ExportHeadersOthersMayRead(); strings.Join(keys, " ") != c.want {
			t.Errorf("with Authorization from the environment the names are %v, want %s", keys, c.want)
		}
	}

	fromFile, _ := credentialTree(t, "Bearer "+credentialSentinel+"\n", 0o600)
	if err := os.Chmod(fromFile, 0o644); err != nil { //nolint:gosec // G302: a configuration others may read
		t.Fatal(err)
	}
	cfg, err := LoadPlane(fromFile, nil)
	if err != nil {
		t.Fatal(err)
	}
	if keys, _ := cfg.ExportHeadersOthersMayRead(); len(keys) != 0 {
		t.Errorf("the credential file's header is named: %v", keys)
	}
}

// TestAnAuthorizationFileWithAnAccessListIsRefused: a credential file of
// mode 0600 that carries an access control list, or one whose list cannot be
// asked for, is refused, since the list may let another account read it.
func TestAnAuthorizationFileWithAnAccessListIsRefused(t *testing.T) {
	for _, c := range []struct {
		name string
		acl  func(string, fs.FileInfo) (bool, error)
		want error
	}{
		{"a list", func(string, fs.FileInfo) (bool, error) { return true, nil }, errAuthorizationACL},
		{"not known", func(string, fs.FileInfo) (bool, error) { return false, syscall.EIO }, syscall.EIO},
	} {
		t.Run(c.name, func(t *testing.T) {
			config, cred := credentialTree(t, "Bearer "+credentialSentinel+"\n", 0o600)
			file, err := os.Stat(cred)
			if err != nil {
				t.Fatal(err)
			}
			withACLProbe(t, func(path string, info fs.FileInfo) (bool, error) {
				if os.SameFile(info, file) {
					return c.acl(path, info)
				}
				return false, nil
			})
			_, err = LoadPlane(config, nil)
			refusedCredential(t, err, c.want, cred)
		})
	}
}

// TestACredentialWhereItsPathBelongsIsNotRepeated: a credential set in place
// of the file's path, with a scheme or without one, is refused without being
// repeated.
func TestACredentialWhereItsPathBelongsIsNotRepeated(t *testing.T) {
	for _, value := range []string{"Bearer " + credentialSentinel, "bearer " + credentialSentinel, credentialSentinel, "sub/" + credentialSentinel} {
		config := writeDocument(t, withExport(t, "  authorization_file: "+value+"\n"))
		_, err := LoadPlane(config, nil)
		if err == nil || !strings.Contains(err.Error(), AuthorizationFileKey) || strings.Contains(err.Error(), credentialSentinel[9:]) {
			t.Errorf("authorization_file %q: LoadPlane = %v, want a refusal that does not repeat it", value, err)
		}
	}
	config := writeDocument(t, withExport(t, "  authorization_file: Bearer "+credentialSentinel+"\n"))
	if _, err := Load(config, nil); !errors.Is(err, errAuthorizationValue) {
		t.Errorf("Load over a credential with its scheme = %v, want %v", err, errAuthorizationValue)
	}
}

// withACLProbe answers whether an entry carries an access control list with
// probe until the test ends.
func withACLProbe(t *testing.T, probe func(string, fs.FileInfo) (bool, error)) {
	t.Helper()
	hasACL = probe
	t.Cleanup(func() { hasACL = aclPresent })
}
