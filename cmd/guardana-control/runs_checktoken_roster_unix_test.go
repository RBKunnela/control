//go:build unix

package main

import (
	"crypto/ed25519"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/guardana/control/internal/operators"
	"github.com/guardana/control/internal/policykey"
	"github.com/guardana/control/internal/policystate"
	"github.com/guardana/control/internal/runs"
	"github.com/guardana/control/internal/runs/signedruns"
	"github.com/guardana/control/internal/trust"
)

// operateT1P1 is alice's grant over t1/p1 in the roster newSignedRuns signs.
const operateT1P1 = `{"tenant":"t1","project":"p1","level":"operate"},`

// signRosterAt signs s's roster source again at serial, issued ago before
// now and without alice's grant over t1/p1 where withdraw, into out, and
// returns the document written. The source is left as it was.
func signRosterAt(t *testing.T, s signedRuns, out string, serial int64, ago time.Duration, withdraw bool) trust.Document {
	t.Helper()
	keyDir := filepath.Dir(s.root)
	tr := rosterTree{dir: filepath.Dir(keyDir), key: filepath.Join(keyDir, policykey.PrivateFile),
		source: filepath.Join(filepath.Dir(keyDir), "roster.json"), out: out}
	src, err := os.ReadFile(tr.source)
	if err != nil {
		t.Fatal(err)
	}
	body := strings.Replace(string(src), `"serial":3`, fmt.Sprintf(`"serial":%d`, serial), 1)
	if withdraw {
		body = strings.Replace(body, operateT1P1, "", 1)
	}
	if strings.Count(string(src), `"serial":3`) != 1 || withdraw && strings.Count(string(src), operateT1P1) != 1 {
		t.Fatal("the roster source is not the one newSignedRuns writes")
	}
	writeFixture(t, tr.source, body)
	defer writeFixture(t, tr.source, string(src))
	if code, _, stderr := rosterSignAt(t, tr, trust.DefaultLifetime, time.Now().Add(-ago).Truncate(time.Second)); code != exitOK {
		t.Fatalf("roster sign answered %d: %q", code, stderr)
	}
	return readRosterFile(t, out)
}

func readRosterFile(t *testing.T, path string) trust.Document {
	t.Helper()
	raw, err := os.ReadFile(path) //nolint:gosec // G304: a file under the test's temp dir
	if err != nil {
		t.Fatal(err)
	}
	env, err := trust.ParseFile(raw)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := trust.VerifyDocument(env, seeded(0x72).Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

// newFloor is an authority floor directory listing id, raised to each of
// docs in turn as the plane's refresh raises it.
func newFloor(t *testing.T, id string, docs ...trust.Document) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "authority")
	if err := policystate.InitAuthority(t.Context(), dir, id); err != nil {
		t.Fatal(err)
	}
	for _, d := range docs {
		if _, err := policystate.RaiseAuthority(t.Context(), dir, id, d.Serial(), d.Digest()); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// signedHelperArgs are the flags of a helper judging s's layout with its
// roster, as roster-a, against the floor in floorDir.
func signedHelperArgs(s signedRuns, floorDir string) checkTokenArgs {
	a := helperArgs(s.dir, tenantP1)
	a.roster, a.rootKey = valueList{s.roster}, valueList{s.root}
	a.rosterID, a.floorDir = valueList{"roster-a"}, valueList{floorDir}
	return a
}

func requireHelper(t *testing.T, name string, a checkTokenArgs, input, want, stderrSays string) {
	t.Helper()
	code, stdout, stderr := runHelper(t, a, input, time.Now)
	if code != exitOK || stdout != want || !strings.Contains(stderr, stderrSays) {
		t.Errorf("%s: check-token answered %d %q, stderr %q; want %q and stderr saying %q", name, code, stdout, stderr, want, stderrSays)
	}
}

// TestCheckTokenTakesNoRosterBelowTheFloor: a roster at the floor's serial is
// taken; once the plane took a later roster withdrawing alice's grant, that
// roster answers BH, and the older roster put back answers BH too, in a fresh
// helper below the floor. Nothing under the floor directory changes.
func TestCheckTokenTakesNoRosterBelowTheFloor(t *testing.T) {
	t.Cleanup(func() { checkTokenPlaneOwned = false })
	checkTokenPlaneOwned = true
	s := newSignedRuns(t)
	line := helperLine(t, openSignedRun(t, s, tenantP1, "1h").token)
	old, err := os.ReadFile(s.roster)
	if err != nil {
		t.Fatal(err)
	}
	floor := newFloor(t, "roster-a", s.doc)
	requireHelper(t, "serial 3 at a floor of 3", signedHelperArgs(s, floor), line, "OK\n", "judged with roster roster-a serial 3")
	newer := signRosterAt(t, s, s.roster, 9, time.Minute, true)
	if _, err := policystate.RaiseAuthority(t.Context(), floor, "roster-a", newer.Serial(), newer.Digest()); err != nil {
		t.Fatal(err)
	}
	pinTrees(t, []string{floor})
	before := treesState(t, []string{floor})
	requireHelper(t, "serial 9 without the grant", signedHelperArgs(s, floor), line, "BH\n", runs.ErrUnauthorized.Error())
	writeFixture(t, s.roster, string(old))
	requireHelper(t, "serial 3 put back below a floor of 9", signedHelperArgs(s, floor), line+line, "BH\nBH\n",
		"serial 3 is not the floor's serial 9")
	if moved := treeChanges(before, treesState(t, []string{floor})); len(moved) > 0 {
		t.Errorf("check-token changed the floor directory:\n  %s", strings.Join(moved, "\n  "))
	}
}

// TestCheckTokenTakesNoRosterBelowOneItTook: in one helper, a roster rolled
// back between two requests to one below the serial it took answers BH, though
// the floor directory was put back to that serial too, so a fresh helper takes
// it.
func TestCheckTokenTakesNoRosterBelowOneItTook(t *testing.T) {
	t.Cleanup(func() { checkTokenPlaneOwned = false })
	checkTokenPlaneOwned = true
	s := newSignedRuns(t)
	line := helperLine(t, openSignedRun(t, s, tenantP1, "1h").token)
	old, err := os.ReadFile(s.roster)
	if err != nil {
		t.Fatal(err)
	}
	floor := newFloor(t, "roster-a", signRosterAt(t, s, s.roster, 9, time.Minute, false))
	a := signedHelperArgs(s, floor)
	in := &lineByLine{lines: []string{line, line}, between: putBack(t, s.roster, string(old), floor, newFloor(t, "roster-a", s.doc))}
	var stdout, stderr strings.Builder
	if code := checkTokens(t.Context(), &a, in, time.Now, &stdout, &stderr); code != exitOK || stdout.String() != "OK\nBH\n" ||
		!strings.Contains(stderr.String(), "serial 3 is below this helper's last serial 9") {
		t.Errorf("serial 9 then serial 3 in one helper answered %d %q, stderr %q; want OK then BH", code, stdout.String(), stderr.String())
	}
	requireHelper(t, "serial 3 in a fresh helper at a floor of 3", a, line, "OK\n", "judged with roster roster-a serial 3")
}

// putBack writes roster into the roster file at path and puts the floor
// directory next in place of floor, as one put back from a copy would be.
func putBack(t *testing.T, path, roster, floor, next string) func() {
	return func() {
		writeFixture(t, path, roster)
		if err := os.Rename(floor, filepath.Join(t.TempDir(), "floor-before")); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(next, floor); err != nil {
			t.Fatal(err)
		}
	}
}

// TestCheckTokenTakesNoRosterForkedOffOneItTook: in one helper, a roster at
// the serial it took with another digest answers BH, though the floor
// directory was put back to that roster too.
func TestCheckTokenTakesNoRosterForkedOffOneItTook(t *testing.T) {
	t.Cleanup(func() { checkTokenPlaneOwned = false })
	checkTokenPlaneOwned = true
	s := newSignedRuns(t)
	line := helperLine(t, openSignedRun(t, s, tenantP1, "1h").token)
	forkedPath := filepath.Join(t.TempDir(), "forked.roster")
	forked := signRosterAt(t, s, forkedPath, 3, 2*time.Minute, false)
	raw, err := os.ReadFile(forkedPath) //nolint:gosec // G304: a file under the test's temp dir
	if err != nil {
		t.Fatal(err)
	}
	floor := newFloor(t, "roster-a", s.doc)
	a := signedHelperArgs(s, floor)
	in := &lineByLine{lines: []string{line, line}, between: putBack(t, s.roster, string(raw), floor, newFloor(t, "roster-a", forked))}
	var stdout, stderr strings.Builder
	if code := checkTokens(t.Context(), &a, in, time.Now, &stdout, &stderr); code != exitOK || stdout.String() != "OK\nBH\n" ||
		!strings.Contains(stderr.String(), "serial 3 is this helper's last serial 3 with another digest") {
		t.Errorf("serial 3 then serial 3 forked off in one helper answered %d %q, stderr %q; want OK then BH", code, stdout.String(), stderr.String())
	}
}

// TestCheckTokenWaitsForTheFloor: a roster above the serial the floor holds
// answers BH until the plane raises the floor to it, and OK from then on in
// the same helper.
func TestCheckTokenWaitsForTheFloor(t *testing.T) {
	t.Cleanup(func() { checkTokenPlaneOwned = false })
	checkTokenPlaneOwned = true
	s := newSignedRuns(t)
	line := helperLine(t, openSignedRun(t, s, tenantP1, "1h").token)
	floor := newFloor(t, "roster-a", signRosterAt(t, s, filepath.Join(t.TempDir(), "two.roster"), 2, 2*time.Minute, false))
	a := signedHelperArgs(s, floor)
	in := &lineByLine{lines: []string{line, line}, between: func() {
		if _, err := policystate.RaiseAuthority(t.Context(), floor, "roster-a", s.doc.Serial(), s.doc.Digest()); err != nil {
			t.Fatal(err)
		}
	}}
	var stdout, stderr strings.Builder
	if code := checkTokens(t.Context(), &a, in, time.Now, &stdout, &stderr); code != exitOK || stdout.String() != "BH\nOK\n" ||
		!strings.Contains(stderr.String(), "serial 3 is not the floor's serial 2") {
		t.Errorf("serial 3 above a floor of 2, then at a floor raised to 3, answered %d %q, stderr %q; want BH then OK",
			code, stdout.String(), stderr.String())
	}
}

// lineByLine hands the reader one line at each read, calling between before
// every line but the first.
type lineByLine struct {
	lines   []string
	n       int
	between func()
}

func (r *lineByLine) Read(b []byte) (int, error) {
	if r.n >= len(r.lines) {
		return 0, io.EOF
	}
	if r.n > 0 {
		r.between()
	}
	k := copy(b, r.lines[r.n])
	r.n++
	return k, nil
}

// TestCheckTokenTakesOnlyTheRosterThePlaneTakes: a roster of another id than
// --roster-id, a floor directory missing, unreadable or not listing the id,
// a floor holding no serial yet, and a floor at the roster's serial with
// another digest each answer BH; a floor at the roster's serial and digest, OK.
func TestCheckTokenTakesOnlyTheRosterThePlaneTakes(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the superuser reads a directory whatever its mode")
	}
	t.Cleanup(func() { checkTokenPlaneOwned = false })
	checkTokenPlaneOwned = true
	s := newSignedRuns(t)
	line := helperLine(t, openSignedRun(t, s, tenantP1, "1h").token)
	forked := signRosterAt(t, s, filepath.Join(t.TempDir(), "forked.roster"), 3, 2*time.Minute, false)
	if forked.Digest() == s.doc.Digest() {
		t.Fatal("the forked roster has the roster's digest")
	}
	unreadable := newFloor(t, "roster-a", s.doc)
	if err := os.Chmod(unreadable, 0o100); err != nil { //nolint:gosec // G302: a directory its owner may enter but not list
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(unreadable, 0o700) }) //nolint:gosec // G302: as InitAuthority made it
	rosterB := newFloor(t, "roster-b")
	for name, c := range map[string]struct {
		id, floor, answer, stderrSays string
	}{
		"the floor at the roster":        {"roster-a", newFloor(t, "roster-a", s.doc), "OK", "judged with roster roster-a serial 3"},
		"a floor holding no serial yet":  {"roster-a", newFloor(t, "roster-a"), "BH", "the floor holds no serial of roster-a"},
		"another --roster-id":            {"roster-b", rosterB, "BH", "roster roster-a is not --roster-id roster-b"},
		"a floor not listing the id":     {"roster-a", rosterB, "BH", "--floor-dir"},
		"a missing floor directory":      {"roster-a", filepath.Join(t.TempDir(), "none"), "BH", "--floor-dir"},
		"an unreadable floor directory":  {"roster-a", unreadable, "BH", "--floor-dir"},
		"the floor's serial, forked off": {"roster-a", newFloor(t, "roster-a", forked), "BH", "serial 3 is the floor's serial 3 with another digest"},
	} {
		a := signedHelperArgs(s, c.floor)
		a.rosterID = valueList{c.id}
		requireHelper(t, name, a, line, c.answer+"\n", c.stderrSays)
	}
}

// filePlane is a plane serving s's layout for t1/p1 with the file roster at
// s.roster, its floor in floorDir, pinning others for other authorities.
func filePlane(t *testing.T, s signedRuns, floorDir string, others ...ed25519.PublicKey) *runs.Plane {
	t.Helper()
	r, err := trust.Open(t.Context(), trust.Config{Kind: trust.KindFile, Root: seeded(0x72).Public().(ed25519.PublicKey),
		RosterID: "roster-a", Path: s.roster, FloorDir: floorDir, Others: others, Clock: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	authn, err := operators.NewAuthenticator(operators.AuthenticatorRoster, r, operators.Bounds{})
	if err != nil {
		t.Fatal(err)
	}
	authz, err := operators.NewAuthorizer(operators.AuthorizerRoster, r, operators.Bounds{})
	if err != nil {
		t.Fatal(err)
	}
	j, err := signedruns.New(authn, authz, "t1", "p1")
	if err != nil {
		t.Fatal(err)
	}
	p, err := runs.OpenSignedPlane(s.dir, runs.SignedOptions{Judge: j, PlaneOwned: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

// requireFloor fails t unless the floor in dir holds serial for roster-a.
func requireFloor(t *testing.T, dir string, serial int64) {
	t.Helper()
	floor, err := policystate.ReadAuthority(dir, "roster-a")
	if err != nil || floor.Serial != serial {
		t.Fatalf("the floor holds %+v, %v; want serial %d", floor, err, serial)
	}
}

// TestCheckTokenTakesNoRosterThePlaneCouldNotRaise: the plane took serial 4,
// which withdraws alice's grant, and cannot raise its floor past it; serial 9
// with the grant back in the roster file answers BH, as the plane refuses the
// same token.
func TestCheckTokenTakesNoRosterThePlaneCouldNotRaise(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the superuser writes a directory whatever its mode")
	}
	t.Cleanup(func() { checkTokenPlaneOwned = false })
	checkTokenPlaneOwned = true
	s := newSignedRuns(t)
	tok := openSignedRun(t, s, tenantP1, "1h").token
	floor := newFloor(t, "roster-a")
	signRosterAt(t, s, s.roster, 4, time.Minute, true)
	p := filePlane(t, s, floor)
	requireFloor(t, floor, 4)
	if err := os.Chmod(floor, 0o500); err != nil { //nolint:gosec // G302: a directory its owner may read but not write
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(floor, 0o700) }) //nolint:gosec // G302: as InitAuthority made it
	signRosterAt(t, s, s.roster, 9, time.Minute, false)
	if _, err := p.Resolve(t.Context(), tok, tenantP1, time.Now()); err == nil {
		t.Fatal("the plane holding serial 4 resolved the token; the test's premise is gone")
	}
	requireFloor(t, floor, 4)
	requireHelper(t, "serial 9 above an unwritable floor of 4", signedHelperArgs(s, floor), helperLine(t, tok), "BH\n",
		"serial 9 is not the floor's serial 4")
}

// TestCheckTokenTakesNoRosterThePlaneRefuses: a roster naming alice's key,
// which the plane pins for another authority, is one the plane refuses and so
// never raises its floor for; the helper answers BH.
func TestCheckTokenTakesNoRosterThePlaneRefuses(t *testing.T) {
	t.Cleanup(func() { checkTokenPlaneOwned = false })
	checkTokenPlaneOwned = true
	s := newSignedRuns(t)
	tok := openSignedRun(t, s, tenantP1, "1h").token
	floor := newFloor(t, "roster-a")
	p := filePlane(t, s, floor, seeded(0x61).Public().(ed25519.PublicKey))
	if _, err := p.Resolve(t.Context(), tok, tenantP1, time.Now()); err == nil {
		t.Fatal("the plane pinning alice's key for another authority resolved the token; the test's premise is gone")
	}
	requireFloor(t, floor, 0)
	requireHelper(t, "a roster the plane refuses", signedHelperArgs(s, floor), helperLine(t, tok), "BH\n",
		"the floor holds no serial of roster-a")
}
