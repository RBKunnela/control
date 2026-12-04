//go:build unix

package runs_test

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/guardana/control/internal/runs"
)

// TestACheckerAnswersUnknownWhereThePlaneCannotWrite: a token good while the
// directory the plane writes in, the unsigned directory or a signed layout's
// state/, is writable is unknown, never good, while this process may not
// write it, and good again once it may.
func TestACheckerAnswersUnknownWhereThePlaneCannotWrite(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the superuser writes a directory whatever its mode")
	}
	at := opened.Add(time.Minute)
	dir := newDir(t)
	_, token := openRoot(t, openAdmin(t, dir))
	signedDir, a := newSigned(t)
	_, signedToken := openSignedRoot(t, a, "alice")
	for name, c := range map[string]struct {
		checker       *runs.Checker
		token, writes string
	}{
		"unsigned": {openChecker(t, dir), token, dir},
		"signed":   {signedChecker(t, signedDir, alicesJudge), signedToken, filepath.Join(signedDir, runs.StateDir)},
	} {
		good := checkCase{c.token, "tenant-a", "project-a", at, runs.AnswerGood, ""}
		requireAnswer(t, name+", writable", c.checker, good)
		if err := os.Chmod(c.writes, 0o500); err != nil { //nolint:gosec // G302: a directory its owner may read and enter but not write
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(c.writes, 0o700) }) //nolint:gosec // G302: as the fixture made it
		requireAnswerIs(t, name+", not writable", c.checker,
			checkCase{c.token, "tenant-a", "project-a", at, runs.AnswerUnknown, runs.CauseUnreadable}, syscall.EACCES)
		if err := os.Chmod(c.writes, 0o700); err != nil { //nolint:gosec // G302: as the fixture made it
			t.Fatal(err)
		}
		requireAnswer(t, name+", writable again", c.checker, good)
	}
}

// TestAMalformedTokenIsNamedAsOne: the refusal of a token that is not one
// says the token is malformed, and repeats none of it.
func TestAMalformedTokenIsNamedAsOne(t *testing.T) {
	dir := newDir(t)
	_, token := openRoot(t, openAdmin(t, dir))
	id, secret, _ := strings.Cut(token, ".")
	c := openChecker(t, dir)
	for _, bad := range []string{secret + "." + id, id + secret, id + "." + secret[:20], secret + "." + secret} {
		_, err := c.Check(t.Context(), bad, "tenant-a", "project-a", opened.Add(time.Minute))
		if causeOf(t, err) != runs.CauseMalformed || !strings.Contains(err.Error(), "runs: the token is malformed") ||
			strings.Contains(err.Error(), "file") || strings.Contains(err.Error(), secret[:8]) {
			t.Errorf("Check of a malformed token refused with %v", err)
		}
	}
}
