//go:build unix

package main

import (
	"crypto/ed25519"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/guardana/control/internal/policy/bundle"
	"github.com/guardana/control/internal/policykey"
	"github.com/guardana/control/internal/runs"
)

// helperLine is the request a proxy sends for token: its run id and its
// secret, each escaped.
func helperLine(t *testing.T, token string) string {
	t.Helper()
	id, secret, ok := strings.Cut(token, ".")
	if !ok {
		t.Fatalf("a token with no separator")
	}
	return url.PathEscape(id) + " " + url.PathEscape(secret) + "\n"
}

// steppedClock answers each time in turn and counts its readings.
type steppedClock struct {
	times []time.Time
	reads int
}

func (c *steppedClock) now() time.Time {
	c.reads++
	if c.reads > len(c.times) {
		return time.Time{}
	}
	return c.times[c.reads-1]
}

func runHelper(t *testing.T, a checkTokenArgs, input string, clock func() time.Time) (int, string, string) {
	t.Helper()
	var out, errOut strings.Builder
	code := checkTokens(t.Context(), &a, strings.NewReader(input), clock, &out, &errOut)
	return code, out.String(), errOut.String()
}

func helperArgs(dir string, w runs.Identity) checkTokenArgs {
	return checkTokenArgs{dir: dir, tenant: valueList{w.TenantID}, project: valueList{w.ProjectID}}
}

// expiresAt is the expiry run id's record holds, read as a plane reads it.
func expiresAt(t *testing.T, dir, id string) time.Time {
	t.Helper()
	p, err := runs.OpenPlane(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	rec, err := p.Lookup(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	return rec.ExpiresAt
}

// helperRuns is an unsigned runs directory holding an open run of who, a
// closed one, and one each of another tenant and of another project.
type helperRuns struct {
	dir                         string
	open, closed, tenant, other opened
}

func newHelperRuns(t *testing.T) helperRuns {
	t.Helper()
	r := helperRuns{dir: runsDir(t)}
	r.open, r.closed = openRun(t, r.dir, who, "1h"), openRun(t, r.dir, who, "1h")
	r.tenant = openRun(t, r.dir, otherTenant, "1h")
	project := who
	project.ProjectID = "invoices"
	r.other = openRun(t, r.dir, project, "1h")
	if code, _, stderr := invoke(t, "runs", "close", r.dir, r.closed.runID); code != exitOK {
		t.Fatalf("runs close answered %d: %q", code, stderr)
	}
	return r
}

// TestCheckTokenAnswersEachRequest: one answer per line, in order, the clock
// read once for each request that reaches the runs directory: OK for the
// open run's token, escaped or not, until the instant before its expiry, ERR
// for a wrong secret, an unknown run, another tenant's or project's run, a
// closed run, the instant of its expiry, a line that is not a request and a
// line over the bound.
func TestCheckTokenAnswersEachRequest(t *testing.T) {
	r := newHelperRuns(t)
	at := time.Now()
	expires := expiresAt(t, r.dir, r.open.runID)
	id, secret, _ := strings.Cut(r.open.token, ".")
	_, closedSecret, _ := strings.Cut(r.closed.token, ".")
	escapedID := strings.ReplaceAll(url.PathEscape(id), "r", "%72")
	lines := []struct{ line, answer string }{
		{helperLine(t, r.open.token), "OK"},
		{escapedID + " " + secret + "\n", "OK"},
		{id + " " + closedSecret + "\n", "ERR"},
		{"run-" + strings.Repeat("0", 32) + " " + secret + "\n", "ERR"},
		{helperLine(t, r.tenant.token), "ERR"},
		{helperLine(t, r.other.token), "ERR"},
		{helperLine(t, r.closed.token), "ERR"},
		{helperLine(t, r.open.token), "ERR"},
		{helperLine(t, r.open.token), "OK"},
		{"\n", "ERR"},
		{id + "\n", "ERR"},
		{id + " " + secret + " x\n", "ERR"},
		{id + "  " + secret + "\n", "ERR"},
		{id + ".x " + secret + "\n", "ERR"},
		{"%zz " + secret + "\n", "ERR"},
		{id + " %zz\n", "ERR"},
		{strings.Repeat("a", 4096) + "\n", "ERR"},
		{strings.Repeat("a", 4097) + "\n", "ERR"},
		{strings.TrimSuffix(helperLine(t, r.open.token), "\n"), "OK"},
	}
	clock := &steppedClock{times: []time.Time{at, at, at, at, at, at, at, expires, expires.Add(-time.Nanosecond), at}}
	var input, want strings.Builder
	for _, l := range lines {
		input.WriteString(l.line)
		want.WriteString(l.answer + "\n")
	}
	code, stdout, stderr := runHelper(t, helperArgs(r.dir, who), input.String(), clock.now)
	if code != exitOK || stdout != want.String() {
		t.Fatalf("check-token answered %d:\n%s\nwant\n%s\nstderr %s", code, stdout, want.String(), stderr)
	}
	if clock.reads != len(clock.times) {
		t.Errorf("the clock was read %d times for %d requests that reached the runs directory", clock.reads, len(clock.times))
	}
	if code, stdout, stderr := runHelper(t, helperArgs(r.dir, who), "", clock.now); code != exitOK || stdout != "" || stderr != "" {
		t.Errorf("an empty input answered %d: %q %q", code, stdout, stderr)
	}
}

// TestCheckTokenRefusesALineOverItsBound: a line of 4096 bytes is read whole
// and judged as a request, a line of 4097 is refused as over the bound
// without being judged, both are ERR, and the request after each is answered.
func TestCheckTokenRefusesALineOverItsBound(t *testing.T) {
	r := newHelperRuns(t)
	for n, over := range map[int]bool{4096: false, 4097: true} {
		input := strings.Repeat("a", n) + "\n" + helperLine(t, r.open.token)
		code, stdout, stderr := runHelper(t, helperArgs(r.dir, who), input, time.Now)
		if code != exitOK || stdout != "ERR\nOK\n" {
			t.Errorf("a line of %d bytes answered %d %q, want ERR then OK; stderr %s", n, code, stdout, stderr)
		}
		if said := strings.Contains(stderr, "a request line is over 4096 bytes"); said != over {
			t.Errorf("a line of %d bytes: stderr names it over the bound %v, want %v: %s", n, said, over, stderr)
		}
	}
}

// TestCheckTokenAnswersBHForWhatItCannotRead: a directory that is missing or
// unreadable, a roster missing, the flags of one layout for the other, and a
// directory the plane writes in that the helper may not write answer BH, as
// does a signed record the roster does not vouch for; a signed run of another
// tenant is ERR, and the signed layout's own run OK.
func TestCheckTokenAnswersBHForWhatItCannotRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the superuser reads a directory whatever its mode")
	}
	t.Cleanup(func() { checkTokenPlaneOwned = false })
	checkTokenPlaneOwned = true
	r := newHelperRuns(t)
	s := newSignedRuns(t)
	good := openSignedRun(t, s, tenantP1, "1h")
	t2 := tenantP1
	t2.TenantID = "t2"
	other := openSignedRun(t, s, t2, "1h")
	alien := openAlien(t, s.dir)
	signed := signedHelperArgs(s, newFloor(t, "roster-a", s.doc))
	noRoster, missingRoster, unsignedWithRoster := helperArgs(s.dir, tenantP1), signed, signed
	missingRoster.roster = valueList{filepath.Join(t.TempDir(), "none")}
	unsignedWithRoster.dir = r.dir
	unreadable := runsDir(t)
	openRun(t, unreadable, who, "1h")
	readOnly := runsDir(t)
	readOnlyRun := openRun(t, readOnly, who, "1h")
	s2 := newSignedRuns(t)
	stateReadOnly := openSignedRun(t, s2, tenantP1, "1h")
	for path, mode := range map[string]os.FileMode{unreadable: 0o100, readOnly: 0o500, filepath.Join(s2.dir, runs.StateDir): 0o500} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(path, 0o700) }) //nolint:gosec // G302: as the fixture made it
	}
	for name, c := range map[string]struct {
		a          checkTokenArgs
		token      string
		answer     string
		stderrSays string
	}{
		"a missing directory":            {helperArgs(filepath.Join(t.TempDir(), "none"), who), r.open.token, "BH", "not a runs directory"},
		"an unreadable directory":        {helperArgs(unreadable, who), r.open.token, "BH", "not a runs directory"},
		"a signed layout with no roster": {noRoster, good.token, "BH", "--roster, --root-key, --roster-id and --floor-dir"},
		"a missing roster":               {missingRoster, good.token, "BH", "--roster"},
		"a roster for an unsigned one":   {unsignedWithRoster, r.open.token, "BH", "--roster, --root-key, --roster-id and --floor-dir judge a signed runs directory"},
		"a record the roster refuses":    {signed, alien, "BH", runs.ErrUnauthenticated.Error()},
		"a signed run of another tenant": {signed, other.token, "ERR", "identity"},
		"a signed run":                   {signed, good.token, "OK", "judged with roster roster-a"},
		"a directory it may not write":   {helperArgs(readOnly, who), readOnlyRun.token, "BH", "cannot be written"},
		"a state/ it may not write":      {signedHelperArgs(s2, newFloor(t, "roster-a", s2.doc)), stateReadOnly.token, "BH", "cannot be written"},
	} {
		code, stdout, stderr := runHelper(t, c.a, helperLine(t, c.token), time.Now)
		if code != exitOK || stdout != c.answer+"\n" || !strings.Contains(stderr, c.stderrSays) {
			t.Errorf("%s: check-token answered %d: %q %q; want %s and stderr saying %q", name, code, stdout, stderr, c.answer, c.stderrSays)
		}
	}
}

// openSignedRun opens a run of w in s's layout, signed by alice.
func openSignedRun(t *testing.T, s signedRuns, w runs.Identity, ttl string, extra ...string) opened {
	t.Helper()
	code, stdout, stderr := invoke(t, openArgs(s.dir, w, ttl, append(s.flags(), extra...)...)...)
	if code != exitOK {
		t.Fatalf("runs open --key answered %d: %q", code, stderr)
	}
	return parseOpened(t, stdout)
}

// openAlien opens a run of t1/p1 in the signed layout dir signed by a key
// the roster does not name, and returns its token.
func openAlien(t *testing.T, dir string) string {
	t.Helper()
	key := seeded(0x6d)
	a, err := runs.OpenAdmin(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.Close() }()
	signer := runs.Signer{KeyID: policykey.KeyID(key.Public().(ed25519.PublicKey)), Sign: func(payloadType string, body []byte) ([]byte, error) {
		return bundle.SignBytesAs(payloadType, body, key)
	}}
	_, token, err := a.OpenSigned(t.Context(), runs.OpenRequest{Who: tenantP1, TTL: time.Hour, Now: time.Now()}, signer, anyRecord{})
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// TestCheckTokenWritesNothingAndNoSecret: many requests over each layout
// leave every name under it and under the floor directory with its bytes,
// mode, owner, time and link count, and no secret, token or escaped password
// reaches either stream, a secret sent as the user or as both fields
// included.
func TestCheckTokenWritesNothingAndNoSecret(t *testing.T) {
	t.Cleanup(func() { checkTokenPlaneOwned = false })
	checkTokenPlaneOwned = true
	r := newHelperRuns(t)
	s := newSignedRuns(t)
	signedRun := openSignedRun(t, s, tenantP1, "1h")
	parentID := openSignedRun(t, s, tenantP1, "1h").runID
	child := openSignedRun(t, s, tenantP1, "30m", "--parent", parentID)
	if code, _, stderr := invoke(t, s.closeArgs(s.dir, parentID)...); code != exitOK {
		t.Fatalf("runs close answered %d: %q", code, stderr)
	}
	floor := newFloor(t, "roster-a", s.doc)
	for name, c := range map[string]struct {
		a      checkTokenArgs
		tokens []string
	}{
		"unsigned": {helperArgs(r.dir, who), []string{r.open.token, r.closed.token, r.tenant.token, r.other.token}},
		"signed":   {signedHelperArgs(s, floor), []string{signedRun.token, child.token, openAlien(t, s.dir)}},
	} {
		roots := []string{filepath.Dir(c.a.dir), floor}
		pinTrees(t, roots)
		before := treesState(t, roots)
		code, stdout, stderr := runHelper(t, c.a, secretsInput(t, c.tokens), time.Now)
		if code != exitOK || !strings.Contains(stdout, "OK\n") || !strings.Contains(stdout, "ERR\n") {
			t.Errorf("%s: check-token answered %d: %q %q", name, code, stdout, stderr)
		}
		if moved := treeChanges(before, treesState(t, roots)); len(moved) > 0 {
			t.Errorf("%s: check-token changed the runs directory:\n  %s", name, strings.Join(moved, "\n  "))
		}
		requireNoSecret(t, name, stdout+stderr, c.tokens)
		if !strings.Contains(stderr, ": the token is malformed: ") || strings.Contains(stderr, "the file is malformed") {
			t.Errorf("%s: a malformed token is not named as one on stderr: %s", name, stderr)
		}
	}
}

// secretsInput is 40 rounds of request lines for each token: the token
// itself, with two spaces, and its secret sent as both fields, as the user,
// and as the user with the run id as the password.
func secretsInput(t *testing.T, tokens []string) string {
	t.Helper()
	var input strings.Builder
	for range 40 {
		for _, token := range tokens {
			id, secret, _ := strings.Cut(token, ".")
			for _, l := range []string{helperLine(t, token), strings.Replace(helperLine(t, token), " ", "  ", 1),
				url.PathEscape(secret) + " " + url.PathEscape(secret) + "\n", url.PathEscape(secret) + " x\n",
				url.PathEscape(secret) + " " + url.PathEscape(id) + "\n"} {
				input.WriteString(l)
			}
		}
	}
	return input.String()
}

// requireNoSecret fails where out holds a token, its secret, the secret
// escaped, or its first 16 characters.
func requireNoSecret(t *testing.T, name, out string, tokens []string) {
	t.Helper()
	for _, token := range tokens {
		_, secret, _ := strings.Cut(token, ".")
		for _, leak := range []string{token, secret, url.PathEscape(secret), secret[:16]} {
			if strings.Contains(out, leak) {
				t.Errorf("%s: the output holds %q of a token", name, leak)
			}
		}
	}
}

// TestCheckTokenRefusesItsFlagsBeforeReading: every flag set it cannot run
// under exits 2 with one line on stderr before a byte of input is read.
func TestCheckTokenRefusesItsFlagsBeforeReading(t *testing.T) {
	t.Cleanup(func() { checkTokenStdin = os.Stdin })
	dir := runsDir(t)
	base := []string{"--dir", dir, "--tenant", "acme", "--project", "orders"}
	for name, args := range map[string][]string{
		"no flags":                {},
		"no --dir":                base[2:],
		"no --project":            base[:4],
		"--tenant twice":          append(slices.Clone(base), "--tenant", "acme"),
		"an empty --tenant":       {"--dir", dir, "--tenant", "", "--project", "orders"},
		"--roster alone":          append(slices.Clone(base), "--roster", dir),
		"--root-key alone":        append(slices.Clone(base), "--root-key", dir),
		"--roster twice":          append(slices.Clone(base), "--roster", dir, "--roster", dir, "--root-key", dir, "--roster-id", "roster-a", "--floor-dir", dir),
		"an argument":             append(slices.Clone(base), dir),
		"an unknown flag":         append(slices.Clone(base), "--secret", "x"),
		"an empty --roster value": append(slices.Clone(base), "--roster", "", "--root-key", dir, "--roster-id", "roster-a", "--floor-dir", dir),
		"--roster with no --roster-id or --floor-dir": append(slices.Clone(base), "--roster", dir, "--root-key", dir),
		"no --floor-dir":    append(slices.Clone(base), "--roster", dir, "--root-key", dir, "--roster-id", "roster-a"),
		"no --roster-id":    append(slices.Clone(base), "--roster", dir, "--root-key", dir, "--floor-dir", dir),
		"--roster-id alone": append(slices.Clone(base), "--roster-id", "roster-a"),
		"--floor-dir alone": append(slices.Clone(base), "--floor-dir", dir),
		"--roster-id twice": append(slices.Clone(base), "--roster", dir, "--root-key", dir, "--roster-id", "roster-a",
			"--roster-id", "roster-a", "--floor-dir", dir),
		"a --roster-id no roster carries": append(slices.Clone(base), "--roster", dir, "--root-key", dir, "--roster-id", "Roster A",
			"--floor-dir", dir),
	} {
		reads := countedReader{reads: new(int)}
		checkTokenStdin = reads
		code, stdout, stderr := invoke(t, append([]string{"runs", "check-token"}, args...)...)
		if code != exitUsage || stdout != "" || stderr == "" || *reads.reads != 0 {
			t.Errorf("%s: check-token answered %d: %q %q after %d reads; want 2 before any read", name, code, stdout, stderr, *reads.reads)
		}
	}
	var out, errOut strings.Builder
	a := helperArgs(dir, who)
	if code := checkTokens(t.Context(), &a, iotest.ErrReader(os.ErrClosed), time.Now, &out, &errOut); code != exitFail ||
		!strings.Contains(errOut.String(), "reading standard input") {
		t.Errorf("a failed read answered %d: %q", code, errOut.String())
	}
}

// countedReader counts its reads and is at its end at each.
type countedReader struct{ reads *int }

func (r countedReader) Read([]byte) (int, error) {
	*r.reads++
	return 0, io.EOF
}
