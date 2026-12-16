package main

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	evidencev1 "github.com/guardana/control/api/gen/go/guardana/control/evidence/v1"
	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/brand"
	"github.com/guardana/control/internal/checkpointfile"
	coveragefile "github.com/guardana/control/internal/coverage"
	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/lineexport"
	"github.com/guardana/control/internal/policykey"
	"github.com/guardana/control/internal/recordlog"
	"github.com/guardana/control/internal/trailfile"
)

// trailVerifyDir holds the adversarial set both verifiers read: per case its
// evidence exports, its checkpoint export and case.json, whose verdicts are
// written by hand in the case table, never taken from a verifier.
const trailVerifyDir = "../../testdata/trail-verify"

const tvTenant, tvProject = "acme", "orders"

var tvT0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

// The fixed seeds of the set's keys: plane-a's, plane-b's, and one no plane
// is pinned to.
var tvKeys = map[string]ed25519.PrivateKey{
	"plane-a": ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0xA1}, ed25519.SeedSize)),
	"plane-b": ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0xB2}, ed25519.SeedSize)),
	"other":   ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0xC3}, ed25519.SeedSize)),
}

// tvCase is one case as case.json states it, and the files it names.
type tvCase struct {
	Name        string            `json:"-"`
	Note        string            `json:"note"`
	Tenant      string            `json:"tenant"`
	Project     string            `json:"project"`
	Exports     []string          `json:"exports"`
	Checkpoints string            `json:"checkpoints"`
	Planes      map[string]string `json:"planes"`
	Exit        int               `json:"exit"`
	Requests    map[string]string `json:"requests"`
	Faults      []string          `json:"faults"`
	// Anchor names the case's anchor file, and Anchors its verdict on each
	// expected plane; both are absent from a case with no anchor. Gone is
	// the range each anchor_gone line names, absent when none is printed.
	Anchor  string            `json:"anchor,omitempty"`
	Anchors map[string]string `json:"anchors,omitempty"`
	Gone    map[string]string `json:"anchor_gone,omitempty"`
	files   map[string][]byte
}

// tvRequest is one chain of one request: the lines a plane's builder
// sealed, in order.
type tvRequest struct {
	id    string
	lines [][]byte
}

// tvChain builds a request's chain of n events, at most seven: proposed,
// decided, approval requested, then, resumed from its position when held,
// approval decided, started, completed, a finding.
func tvChain(t *testing.T, id, tag string, n int, held bool) tvRequest {
	t.Helper()
	ids := evidence.IDs{RequestID: id, ProjectID: tvProject, TenantID: tvTenant, RunID: "run-1"}
	tick := 0
	clock := func() time.Time { tick++; return tvT0.Add(time.Duration(tick) * time.Second) }
	seq := 0
	newID := func() string { seq++; return fmt.Sprintf("%s-%d", tag, seq) }
	b, err := evidence.NewBuilder(ids, controlv1.EnforcementMode_ENFORCEMENT_MODE_ENFORCE, clock, newID)
	if err != nil {
		t.Fatal(err)
	}
	r := tvRequest{id: id}
	steps := []func() *controlv1.Event{
		func() *controlv1.Event { return b.Proposed(&controlv1.ActionEnvelope{RequestId: id}) },
		func() *controlv1.Event { return b.Decided(&controlv1.Decision{RequestId: id}) },
		func() *controlv1.Event {
			return b.ApprovalRequested(&controlv1.Approval{ApprovalId: tag + "-approval"})
		},
		func() *controlv1.Event { return b.ApprovalDecided(&controlv1.Approval{ApprovalId: tag + "-approval"}) },
		func() *controlv1.Event { return b.Started(tag + "-exec") },
		func() *controlv1.Event { return b.Completed(&controlv1.ActionResult{}) },
		func() *controlv1.Event { return b.FindingRaised(&controlv1.Finding{FindingId: tag + "-finding"}) },
	}
	for i := range n {
		if held && i == 3 {
			if b, err = evidence.Resume(ids, controlv1.EnforcementMode_ENFORCEMENT_MODE_ENFORCE, clock, newID, b.Position()); err != nil {
				t.Fatal(err)
			}
		}
		line, err := b.Seal(steps[i]())
		if err != nil {
			t.Fatal(err)
		}
		r.lines = append(r.lines, line.Bytes())
	}
	return r
}

// seal is the seal of the request's first count lines.
func (r tvRequest) seal(count int) *evidencev1.Seal {
	return &evidencev1.Seal{RequestId: r.id, ChainStartDigest: evidence.LineDigest(r.lines[0]),
		EventCount: uint64(count), LastLineDigest: evidence.LineDigest(r.lines[count-1])} //nolint:gosec // G115: a test chain is a few lines
}

// edit decodes line i, changes it, and encodes it again; with relink, every
// later line is linked to the changed one again.
func (r tvRequest) edit(t *testing.T, i int, change func(*controlv1.Event), relink bool) tvRequest {
	t.Helper()
	out := tvRequest{id: r.id, lines: append([][]byte(nil), r.lines...)}
	for j := i; j < len(out.lines) && (j == i || relink); j++ {
		l, err := evidence.ParseLine(out.lines[j])
		if err != nil {
			t.Fatal(err)
		}
		ev := l.Event()
		if j == i {
			change(ev)
		} else {
			ev.PrevEventDigest = evidence.LineDigest(out.lines[j-1])
		}
		var buf bytes.Buffer
		if err := evidence.EncodeJSONL(&buf, []*controlv1.Event{ev}); err != nil {
			t.Fatal(err)
		}
		out.lines[j] = bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	}
	return out
}

// tvCheckpoints signs plane's checkpoints from sequence 1, each sealing its
// list, and returns every envelope line.
func tvCheckpoints(t *testing.T, plane string, key ed25519.PrivateKey, lists ...[]*evidencev1.Seal) [][]byte {
	t.Helper()
	var out [][]byte
	prev := ""
	for i, seals := range lists {
		line, digest, err := checkpointfile.Sign(tvCP(plane, tvTenant, uint64(i+1), prev, seals...), key)
		if err != nil {
			t.Fatal(err)
		}
		out, prev = append(out, line), digest
	}
	return out
}

func tvCP(plane, tenant string, seq uint64, prev string, seals ...*evidencev1.Seal) *evidencev1.Checkpoint {
	slices.SortFunc(seals, func(a, b *evidencev1.Seal) int {
		return cmp.Or(cmp.Compare(a.GetRequestId(), b.GetRequestId()), cmp.Compare(a.GetChainStartDigest(), b.GetChainStartDigest()))
	})
	return &evidencev1.Checkpoint{PlaneId: plane, TenantId: tenant, ProjectId: tvProject, Sequence: seq,
		PrevCheckpointDigest: prev, IssuedAt: timestamppb.New(tvT0.Add(time.Duration(seq) * time.Minute)), Seals: seals} //nolint:gosec // G115: a test sequence is small
}

func tvSign(t *testing.T, c *evidencev1.Checkpoint, key ed25519.PrivateKey) []byte {
	t.Helper()
	line, _, err := checkpointfile.Sign(c, key)
	if err != nil {
		t.Fatal(err)
	}
	return line
}

// tvCheckpointExport is a whole checkpoint export of lines, after the
// prunedBefore checkpoints a prune took.
func tvCheckpointExport(t *testing.T, prunedBefore uint64, lines ...[]byte) []byte {
	t.Helper()
	return tvCheckpointExportAs(t, checkpointfile.ExportHeader{PrunedBefore: prunedBefore},
		checkpointfile.ExportTrailer{EndReached: true, Next: prunedBefore + uint64(len(lines))}, lines...)
}

// tvCheckpointExportAs is a checkpoint export of lines under h and t, its
// log named as a collector's.
func tvCheckpointExportAs(t *testing.T, h checkpointfile.ExportHeader, tr checkpointfile.ExportTrailer, lines ...[]byte) []byte {
	t.Helper()
	h.Log = "/srv/collector/checkpoints"
	var buf bytes.Buffer
	if err := checkpointfile.WriteExport(&buf, h, lines, tr); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// tvFile is lines as a trail file holds them.
func tvFile(lines ...[][]byte) []byte {
	var out []byte
	for _, ls := range lines {
		for _, l := range ls {
			out = append(append(out, l...), '\n')
		}
	}
	return out
}

// tvSegment is one segment of a log, numbered seq, as the trail export
// reads it; more says later segments hold lines.
type tvSegment struct {
	seq  int
	file []byte
	more bool
}

// tvExport is the trail export of seg after the cursor after, under q, as
// a log's export writes it: the header repeats the cursor asked even when
// the export starts the next segment at its first line, which is what
// starting reads when after names the end of the segment before.
func tvExport(t *testing.T, seg tvSegment, q trailfile.Query, after string, starting bool, prunedBefore int) ([]byte, trailfile.Trailer) {
	t.Helper()
	src := trailfile.Source{Name: fmt.Sprintf("/srv/collector/trail/%06d.jsonl", seg.seq), R: bytes.NewReader(seg.file),
		Size: int64(len(seg.file)), More: seg.more, PrunedBefore: prunedBefore, Tenant: tvTenant, Project: tvProject}
	if seg.seq > 0 {
		src.Key = func(first lineexport.Digest) lineexport.Digest { return recordlog.SegmentKey(seg.seq, first) }
	}
	q.After = after
	if starting {
		q.After = ""
	}
	var buf bytes.Buffer
	tr, err := trailfile.Export(src, q, &buf)
	if err != nil {
		t.Fatal(err)
	}
	out := buf.Bytes()
	if starting && after != "" {
		out = bytes.Replace(out, []byte(`"query":{`), []byte(`"query":{"after":"`+after+`",`), 1)
	}
	return out, tr
}

// writeTrailVerifySet writes every case and the public keys under dir.
func writeTrailVerifySet(t *testing.T, dir string) {
	t.Helper()
	for name, key := range tvKeys {
		pub, _ := key.Public().(ed25519.PublicKey)
		tvWriteFile(t, filepath.Join(dir, "keys", name+".pub"), []byte(policykey.FormatPublic(pub)+"\n"))
	}
	for _, c := range trailVerifyCases(t) {
		for name, body := range c.files {
			tvWriteFile(t, filepath.Join(dir, c.Name, name), body)
		}
		raw, err := json.MarshalIndent(c, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		tvWriteFile(t, filepath.Join(dir, c.Name, "case.json"), append(raw, '\n'))
	}
}

func tvWriteFile(t *testing.T, path string, body []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // G301: checked-in test data every test runner reads
		t.Fatal(err)
	}
	if err := os.WriteFile(path, body, 0o644); err != nil { //nolint:gosec // G306: checked-in test data every test runner reads
		t.Fatal(err)
	}
}

// readTree is every file under dir by its slash-separated path.
func tvReadTree(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		body, err := os.ReadFile(path) //nolint:gosec // G304: a file of the test's own data
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		out[filepath.ToSlash(rel)] = body
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestTheTrailVerifySetIsCurrent regenerates the set and compares it byte
// for byte with the one checked in; TRAIL_VERIFY_REGENERATE=1 rewrites it.
func TestTheTrailVerifySetIsCurrent(t *testing.T) {
	if os.Getenv("TRAIL_VERIFY_REGENERATE") == "1" {
		if err := os.RemoveAll(trailVerifyDir); err != nil {
			t.Fatal(err)
		}
		writeTrailVerifySet(t, trailVerifyDir)
	}
	fresh := t.TempDir()
	writeTrailVerifySet(t, fresh)
	want, got := tvReadTree(t, fresh), tvReadTree(t, trailVerifyDir)
	if len(want) == 0 {
		t.Fatal("the generator wrote nothing")
	}
	for name, body := range want {
		if !bytes.Equal(got[name], body) {
			t.Errorf("%s differs from what the generator writes", name)
		}
	}
	for name := range got {
		if _, ok := want[name]; !ok {
			t.Errorf("%s is not one the generator writes", name)
		}
	}
	if t.Failed() {
		t.Log("regenerate with TRAIL_VERIFY_REGENERATE=1 go test -run TestTheTrailVerifySetIsCurrent ./cmd/" + brand.CLI + "/")
	}
}

// TestTheSetsExportsReadAsEvidenceExports holds every evidence export of the
// set to the strict reader coverage uses, which this lane did not write.
func TestTheSetsExportsReadAsEvidenceExports(t *testing.T) {
	read := 0
	for name, body := range tvReadTree(t, trailVerifyDir) {
		if !strings.Contains(name, "/export-") {
			continue
		}
		read++
		if _, err := coveragefile.ReadExport(bytes.NewReader(body)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if read < 25 {
		t.Fatalf("read %d exports, want one per case at least", read)
	}
}
