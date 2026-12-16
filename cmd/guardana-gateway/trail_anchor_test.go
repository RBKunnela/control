package main

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/guardana/control/internal/evidence"
)

// tvBase is the set's base trail: req-1 and req-2 and plane-a's two
// checkpoints over them, and a second checkpoint 2 the same key signed.
func tvBase(t *testing.T) (base [][]byte, fork2 []byte) {
	t.Helper()
	r1, r2 := tvChain(t, "req-1", "a", 4, false), tvChain(t, "req-2", "b", 3, false)
	base = tvCheckpoints(t, "plane-a", tvKeys["plane-a"], sl(r1.seal(2)), sl(r1.seal(4), r2.seal(3)))
	fork2 = tvSign(t, tvCP("plane-a", tvTenant, 2, evidence.LineDigest(payloadOf(t, base[0])), r1.seal(4)), tvKeys["plane-a"])
	return base, fork2
}

// planeAKey is the --plane of plane-a and the set's key.
var planeAKey = "plane-a=" + filepath.Join(trailVerifyDir, "keys", "plane-a.pub")

// tvForged is n checkpoints of plane-a at 2^40, each another payload,
// signed with the key no plane is pinned to.
func tvForged(t *testing.T, n int) [][]byte {
	t.Helper()
	var out [][]byte
	for i := range n {
		out = append(out, tvSign(t, tvCP("plane-a", tvTenant, 1<<40, fmt.Sprintf("sha256:%064d", i)), tvKeys["other"]))
	}
	return out
}

// TestTrailAnchorWritesTheAnchorTheSetVerifiesAgainst: the anchor of a
// collector's log holding the base trail's checkpoints is the set's
// anchor-at-the-newest byte for byte, and trail verify matches it; with a
// fork of checkpoint 2 the log's anchor is anchor-fork's.
func TestTrailAnchorWritesTheAnchorTheSetVerifiesAgainst(t *testing.T) {
	base, fork2 := tvBase(t)
	for name, lines := range map[string][][]byte{
		"anchor-at-the-newest": base,
		"anchor-fork":          append(append([][]byte{}, base...), fork2),
	} {
		dir := t.TempDir()
		keepLog(t, dir, lines)
		code, stdout, stderr := trailCommand(t, "anchor", "--plane", planeAKey, dir)
		want, err := fs.ReadFile(os.DirFS(trailVerifyDir), name+"/anchor.json")
		if err != nil {
			t.Fatal(err)
		}
		if code != exitOK || stdout != string(want) || stderr != "" {
			t.Errorf("%s: exit %d, stderr %q, stdout\n%s\nwant\n%s", name, code, stderr, stdout, want)
		}
	}
	dir := t.TempDir()
	keepLog(t, dir, base)
	_, stdout, _ := trailCommand(t, "anchor", "--plane", planeAKey, dir)
	verifiesAtTheNewest(t, stdout)
}

// verifiesAtTheNewest holds anchor to the set's anchor-at-the-newest
// exports: trail verify matches it at checkpoint 2.
func verifiesAtTheNewest(t *testing.T, anchor string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "anchor.json")
	if err := os.WriteFile(path, []byte(anchor), 0o600); err != nil {
		t.Fatal(err)
	}
	cs := filepath.Join(trailVerifyDir, "anchor-at-the-newest")
	code, out, stderr := trailCommand(t, "verify", "--export", filepath.Join(cs, "export-1.jsonl"), "--checkpoints",
		filepath.Join(cs, "checkpoints.jsonl"), "--plane", planeAKey, "--anchor", path, "--tenant", tvTenant, "--project", tvProject)
	if code != exitOK || !strings.Contains(out, `anchor "plane-a" matched sequence=2 envelopes=1`+"\n") ||
		!strings.HasSuffix(out, "; anchor: matched=1 contradicted=0 not_checkable=0\n") {
		t.Errorf("verify against the log's anchor: exit %d, stderr %q:\n%s", code, stderr, out)
	}
}

// TestTrailAnchorAnchorsOnlyWhatItsKeyVerifies: a plane-a envelope at
// 2^40 signed with another key, and 17 such forks, are skipped and counted;
// the anchor is the one the base trail alone gives, and it verifies. A
// plane no --plane names is ignored and counted.
func TestTrailAnchorAnchorsOnlyWhatItsKeyVerifies(t *testing.T) {
	base, _ := tvBase(t)
	want, err := fs.ReadFile(os.DirFS(trailVerifyDir), "anchor-at-the-newest/anchor.json")
	if err != nil {
		t.Fatal(err)
	}
	planeB := tvCheckpoints(t, "plane-b", tvKeys["plane-b"], sl())
	for _, n := range []int{1, 17} {
		dir := t.TempDir()
		keepLog(t, dir, slices.Concat(base, tvForged(t, n), planeB))
		code, stdout, stderr := trailCommand(t, "anchor", "--plane", planeAKey, dir)
		wantErr := fmt.Sprintf(`trail anchor: plane "plane-a": envelopes its --plane key does not verify, skipped: %d`+"\n", n)
		if code != exitOK || stdout != string(want) || !strings.Contains(stderr, wantErr) ||
			!strings.Contains(stderr, "trail anchor: envelopes of planes no --plane names, ignored: 1\n") {
			t.Errorf("%d forged: exit %d, stderr %q, stdout\n%s\nwant\n%s", n, code, stderr, stdout, want)
		}
		verifiesAtTheNewest(t, stdout)
	}
}

// TestTrailAnchorCarriesThePruneMark: a plane with a mark in side.json
// carries it as pruned_through.
func TestTrailAnchorCarriesThePruneMark(t *testing.T) {
	base, _ := tvBase(t)
	dir := t.TempDir()
	keepLog(t, dir, base[1:])
	writePruneRecord(t, dir, `{"planes":{"plane-a":1}}`+"\n")
	code, stdout, stderr := trailCommand(t, "anchor", "--plane", planeAKey, dir)
	if code != exitOK || !strings.HasSuffix(stdout, `],"pruned_through":1}]}`+"\n") || stderr != "" {
		t.Errorf("exit %d, stderr %q:\n%s", code, stderr, stdout)
	}
}

// TestTrailAnchorRefusesWhatItCannotAnchorWhole: each exits 2, prints
// nothing and says why on one line.
func TestTrailAnchorRefusesWhatItCannotAnchorWhole(t *testing.T) {
	base, _ := tvBase(t)
	logDir := t.TempDir()
	keepLog(t, logDir, base)
	empty := t.TempDir()
	keepLog(t, empty, nil)
	damaged := t.TempDir()
	keepLog(t, damaged, base)
	writePruneRecord(t, damaged, "{")
	forged := t.TempDir()
	keepLog(t, forged, tvForged(t, 1))
	keys := filepath.Join(trailVerifyDir, "keys")
	a, b, other := planeAKey, "plane-b="+filepath.Join(keys, "plane-b.pub"), "plane-a="+filepath.Join(keys, "other.pub")
	for name, args := range map[string][]string{
		"no directory":           {"anchor", "--plane", a},
		"two directories":        {"anchor", "--plane", a, logDir, logDir},
		"no --plane":             {"anchor", logDir},
		"a --plane with no =":    {"anchor", "--plane", "plane-a", logDir},
		"a --plane twice":        {"anchor", "--plane", a, "--plane", a, logDir},
		"a flag":                 {"anchor", "--plane", a, "--limit", "3", logDir},
		"a flag after the dir":   {"anchor", "--plane", a, logDir, "--after", "1"},
		"an empty log":           {"anchor", "--plane", a, empty},
		"no log":                 {"anchor", "--plane", a, filepath.Join(t.TempDir(), "absent")},
		"a prune record unread":  {"anchor", "--plane", a, damaged},
		"a plane the log lacks":  {"anchor", "--plane", a, "--plane", b, logDir},
		"another key":            {"anchor", "--plane", other, logDir},
		"nothing its key signed": {"anchor", "--plane", a, forged},
	} {
		code, stdout, stderr := trailCommand(t, args...)
		if code != exitUsage || stdout != "" || !strings.HasSuffix(stderr, "\n") || !strings.Contains(lastLine(stderr), "anchor") {
			t.Errorf("%s: exit %d, stdout %q, stderr %q; want 2, nothing printed, a line why", name, code, stdout, stderr)
		}
	}
	if code, stdout, _ := trailCommand(t, "anchor", "--plane", a, logDir); code != exitOK || !bytes.HasPrefix([]byte(stdout), []byte(`{"format":`)) {
		t.Errorf("the same log whole: exit %d, %q", code, stdout)
	}
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	return lines[len(lines)-1]
}
