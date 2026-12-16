package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/guardana/control/internal/evidence/checkpoint"
)

// tvArgs is the command line case c names, its files under dir.
func tvArgs(dir string, c tvCase) []string {
	args := []string{"verify", "--checkpoints", filepath.Join(dir, c.Checkpoints), "--tenant", c.Tenant, "--project", c.Project}
	for _, x := range c.Exports {
		args = append(args, "--export", filepath.Join(dir, x))
	}
	ids := make([]string, 0, len(c.Planes))
	for id := range c.Planes {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		args = append(args, "--plane", id+"="+filepath.Join(dir, c.Planes[id]))
	}
	if c.Anchor != "" {
		args = append(args, "--anchor", filepath.Join(dir, c.Anchor))
	}
	return args
}

// tvOutput is the verdict of each request line, the kind of each chain line,
// the verdict of each anchor line and the range of each anchor_gone line
// the command printed.
func tvOutput(t *testing.T, stdout string) (requests map[string]string, faults []string, anchors, gone map[string]string) {
	t.Helper()
	requests, faults, anchors, gone = map[string]string{}, []string{}, map[string]string{}, map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(stdout, "\n"), "\n") {
		fields := strings.Fields(line)
		switch {
		case len(fields) >= 3 && fields[0] == "request":
			requests[tvQuoted(t, line, fields[1])] = fields[2]
		case len(fields) >= 3 && fields[0] == "chain":
			faults = append(faults, fields[2])
		case len(fields) >= 3 && fields[0] == "anchor":
			anchors[tvQuoted(t, line, fields[1])] = fields[2]
		case len(fields) > 0 && fields[0] == "anchor_gone":
			id, sequences := tvGoneLine(t, line, fields)
			gone[id] = sequences
		}
	}
	slices.Sort(faults)
	return requests, faults, anchors, gone
}

// tvGoneLine is the plane and the range of one anchor_gone line, whose
// fields are given.
func tvGoneLine(t *testing.T, line string, fields []string) (id, sequences string) {
	t.Helper()
	if len(fields) != 4 || fields[3] != "pruned_or_removed" {
		t.Fatalf("anchor_gone line %q", line)
	}
	sequences, ok := strings.CutPrefix(fields[2], "sequence=")
	if !ok {
		t.Fatalf("anchor_gone line %q", line)
	}
	return tvQuoted(t, line, fields[1]), sequences
}

// tvQuoted is the id quoted in line's field.
func tvQuoted(t *testing.T, line, field string) string {
	t.Helper()
	id, err := strconv.Unquote(field)
	if err != nil {
		t.Fatalf("line %q: %s is not a quoted id", line, field)
	}
	return id
}

// TestTrailVerifyGivesEveryCaseItsVerdicts runs the command over the set
// checked in and holds it to each case's verdicts, faults and exit status.
func TestTrailVerifyGivesEveryCaseItsVerdicts(t *testing.T) {
	entries, err := os.ReadDir(trailVerifyDir)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(trailVerifyDir, e.Name(), "case.json"))
		if !e.IsDir() || os.IsNotExist(err) {
			continue
		}
		var c tvCase
		if err != nil || json.Unmarshal(raw, &c) != nil {
			t.Fatalf("%s: case.json: %v", e.Name(), err)
		}
		seen++
		t.Run(e.Name(), func(t *testing.T) { tvHolds(t, filepath.Join(trailVerifyDir, e.Name()), c) })
	}
	if seen < 20 {
		t.Fatalf("%d cases under %s, want the whole set", seen, trailVerifyDir)
	}
}

// tvHolds runs the command over the case in dir and holds it to the case.
func tvHolds(t *testing.T, dir string, c tvCase) {
	t.Helper()
	code, stdout, stderr := trailCommand(t, tvArgs(dir, c)...)
	requests, faults, anchors, gone := tvOutput(t, stdout)
	want := append([]string{}, c.Faults...)
	slices.Sort(want)
	if code != c.Exit || !mapsEqual(requests, c.Requests) || !slices.Equal(faults, want) || !mapsEqual(anchors, c.Anchors) ||
		!mapsEqual(gone, c.Gone) {
		t.Errorf("exit %d, requests %v, faults %v, anchors %v, gone %v; want %d, %v, %v, %v, %v\nstdout:\n%s\nstderr: %s",
			code, requests, faults, anchors, gone, c.Exit, c.Requests, want, c.Anchors, c.Gone, stdout, stderr)
	}
	if none := strings.HasSuffix(stdout, "; anchor: none\n"); code != exitUsage && none != (c.Anchor == "") {
		t.Errorf("the summary says anchor: none %v, the case's anchor is %q:\n%s", none, c.Anchor, stdout)
	}
}

func anchorOf(verdicts ...checkpoint.AnchorVerdict) []checkpoint.AnchorResult {
	out := make([]checkpoint.AnchorResult, 0, len(verdicts))
	for _, v := range verdicts {
		out = append(out, checkpoint.AnchorResult{Plane: "plane-a", Verdict: v})
	}
	return out
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

func TestEveryVerdictMapsToItsExitStatus(t *testing.T) {
	plane := []checkpoint.Plane{{ID: "plane-a", Lowest: 1, Newest: 1, Checkpoints: 1}}
	for v, want := range map[checkpoint.Verdict]int{
		checkpoint.Unknown: 1, checkpoint.Verified: 0, checkpoint.Altered: 1, checkpoint.Truncated: 1,
		checkpoint.Unsealed: 3, checkpoint.Pruned: 0, checkpoint.Filtered: 0, checkpoint.Verdict(99): 1,
	} {
		if got := verdictExit(v); got != want {
			t.Errorf("%s exits %d, want %d", v, got, want)
		}
	}
	for name, c := range map[string]struct {
		rep  checkpoint.Report
		want int
	}{
		"nothing":              {checkpoint.Report{}, 1},
		"a plane, no request":  {checkpoint.Report{Planes: plane}, 0},
		"a fault":              {checkpoint.Report{Planes: plane, Faults: []checkpoint.Fault{{Kind: checkpoint.Gap}}}, 1},
		"unsealed":             {checkpoint.Report{Planes: plane, Requests: []checkpoint.Request{{Verdict: checkpoint.Verified}, {Verdict: checkpoint.Unsealed}}}, 3},
		"unsealed, then bad":   {checkpoint.Report{Planes: plane, Requests: []checkpoint.Request{{Verdict: checkpoint.Unsealed}, {Verdict: checkpoint.Truncated}}}, 1},
		"unknown":              {checkpoint.Report{Planes: plane, Requests: []checkpoint.Request{{}}}, 1},
		"verified, no plane":   {checkpoint.Report{Requests: []checkpoint.Request{{Verdict: checkpoint.Verified}}}, 1},
		"anchor matched":       {checkpoint.Report{Planes: plane, Anchored: true, Anchor: anchorOf(checkpoint.Matched)}, 0},
		"anchor contradicted":  {checkpoint.Report{Planes: plane, Anchored: true, Anchor: anchorOf(checkpoint.Matched, checkpoint.Contradicted)}, 1},
		"anchor not checkable": {checkpoint.Report{Planes: plane, Anchored: true, Anchor: anchorOf(checkpoint.NotCheckable)}, 1},
		"anchor unknown":       {checkpoint.Report{Planes: plane, Anchored: true, Anchor: anchorOf(checkpoint.AnchorUnknown)}, 1},
		"anchor of nothing":    {checkpoint.Report{Planes: plane, Anchored: true}, 1},
		"anchor matched, unsealed": {checkpoint.Report{Planes: plane, Anchored: true, Anchor: anchorOf(checkpoint.Matched),
			Requests: []checkpoint.Request{{Verdict: checkpoint.Unsealed}}}, 3},
	} {
		if got := trailVerifyExit(c.rep); got != c.want {
			t.Errorf("%s: exit %d, want %d", name, got, c.want)
		}
	}
}

// TestTrailVerifyPrintsWhatItVerified: each request with its counts, each
// plane's lowest and newest checkpoint, and the summary naming the
// checkpoints each plane is verified over.
func TestTrailVerifyPrintsWhatItVerified(t *testing.T) {
	dir := filepath.Join(trailVerifyDir, "unsealed-tail")
	code, stdout, _ := trailCommand(t, "verify", "--export", filepath.Join(dir, "export-1.jsonl"),
		"--checkpoints", filepath.Join(dir, "checkpoints.jsonl"), "--plane", "plane-a="+filepath.Join(trailVerifyDir, "keys", "plane-a.pub"),
		"--tenant", "acme", "--project", "orders")
	for _, want := range []string{
		`request "req-1" unsealed sealed=4 tail=2` + "\n",
		`request "req-2" verified sealed=3 tail=0` + "\n",
		`plane "plane-a" checkpoints=2 lowest=1 newest=2 issued_at=2026-12-01T10:02:00Z faults=0` + "\n",
		"summary: 2 requests: verified=1 altered=0 truncated=0 unsealed=1 pruned=0 filtered=0; 0 chain faults; 9 events, 0 gaps, 0 duplicates; " +
			`plane "plane-a" verified checkpoints 1 through 2; anchor: none` + "\n",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
	if code != exitUnsealed {
		t.Errorf("exit %d, want %d", code, exitUnsealed)
	}
}

// TestTrailVerifyRefusesInputItCannotJudge: each is exit 2, and nothing is
// printed as a verdict.
func TestTrailVerifyRefusesInputItCannotJudge(t *testing.T) {
	dir := filepath.Join(trailVerifyDir, "paged")
	key := filepath.Join(trailVerifyDir, "keys", "plane-a.pub")
	empty := filepath.Join(t.TempDir(), "empty.pub")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	x1, x2, cps := filepath.Join(dir, "export-1.jsonl"), filepath.Join(dir, "export-2.jsonl"), filepath.Join(dir, "checkpoints.jsonl")
	scope := []string{"--tenant", "acme", "--project", "orders"}
	for name, args := range map[string][]string{
		"no plane":          {"--export", x1, "--export", x2, "--checkpoints", cps},
		"a keyless plane":   {"--export", x1, "--export", x2, "--checkpoints", cps, "--plane", "plane-a=" + empty},
		"a plane with no =": {"--export", x1, "--export", x2, "--checkpoints", cps, "--plane", "plane-a"},
		"a plane twice":     {"--export", x1, "--export", x2, "--checkpoints", cps, "--plane", "plane-a=" + key, "--plane", "plane-a=" + key},
		"a page missing":    {"--export", x1, "--checkpoints", cps, "--plane", "plane-a=" + key},
		"pages reversed":    {"--export", x2, "--export", x1, "--checkpoints", cps, "--plane", "plane-a=" + key},
		"no export":         {"--checkpoints", cps, "--plane", "plane-a=" + key},
		"exports as cps":    {"--export", x1, "--export", x2, "--checkpoints", x1, "--plane", "plane-a=" + key},
		"cps as an export":  {"--export", cps, "--checkpoints", cps, "--plane", "plane-a=" + key},
		"an export's flag":  {"--export", x1, "--export", x2, "--checkpoints", cps, "--plane", "plane-a=" + key, "--limit", "5"},
		"a tenant twice":    {"--export", x1, "--export", x2, "--checkpoints", cps, "--plane", "plane-a=" + key, "--tenant", "acme"},
		"an argument":       {"--export", x1, "--export", x2, "--checkpoints", cps, "--plane", "plane-a=" + key, x1},
	} {
		code, stdout, stderr := trailCommand(t, append(append([]string{"verify"}, args...), scope...)...)
		if code != exitUsage || stdout != "" || stderr == "" {
			t.Errorf("%s: exit %d, stdout %q, stderr %q; want 2 and only a refusal", name, code, stdout, stderr)
		}
	}
	code, _, _ := trailCommand(t, "verify", "--export", x1, "--export", x2, "--checkpoints", cps, "--plane", "plane-a="+key, "--tenant", "acme")
	if code != exitUsage {
		t.Errorf("no --project: exit %d, want 2", code)
	}
	code, _, _ = trailCommand(t, "verify", "--export", x1, "--export", x2, "--checkpoints", cps, "--plane", "plane-a="+key, "--tenant", "acme", "--project", "orders")
	if code != exitOK {
		t.Errorf("the same paged case whole: exit %d, want 0", code)
	}
}

// TestTrailExportRefusesTrailVerifysFlags: export and plain trail take none
// of verify's own flags.
func TestTrailExportRefusesTrailVerifysFlags(t *testing.T) {
	x1 := filepath.Join(trailVerifyDir, "paged", "export-1.jsonl")
	trail := filepath.Join(t.TempDir(), "trail.jsonl")
	if err := os.WriteFile(trail, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"export --plane":       {"export", "--plane", "plane-a=" + x1, trail},
		"export --checkpoints": {"export", "--checkpoints", x1, trail},
		"export --export":      {"export", trail, "--export", x1},
		"trail --export":       {"--export", x1, trail},
	} {
		code, stdout, stderr := trailCommand(t, args...)
		if code != exitUsage || stdout != "" || !strings.Contains(stderr, "trail verify's") {
			t.Errorf("%s: exit %d, stdout %q, stderr %q; want 2 naming trail verify's flag", name, code, stdout, stderr)
		}
	}
}
