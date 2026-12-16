package main

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	evidencev1 "github.com/guardana/control/api/gen/go/guardana/control/evidence/v1"
	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/checkpointfile"
	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/trailfile"
)

func sl(s ...*evidencev1.Seal) []*evidencev1.Seal { return s }

// tvWhole is one export of file from its start, under q.
func tvWhole(t *testing.T, file []byte, q trailfile.Query) []byte {
	t.Helper()
	q.Limit = max(q.Limit, 1000)
	out, _ := tvExport(t, tvSegment{file: file}, q, "", false, 0)
	return out
}

// tvOne is a case of one export and one checkpoint export, plane-a expected.
func tvOne(name, note string, export, cps []byte, exit int, requests map[string]string, faults ...string) tvCase {
	return tvCase{Name: name, Note: note, Tenant: tvTenant, Project: tvProject, Exports: []string{"export-1.jsonl"},
		Checkpoints: "checkpoints.jsonl", Planes: map[string]string{"plane-a": "../keys/plane-a.pub"}, Exit: exit,
		Requests: requests, Faults: append([]string{}, faults...),
		files: map[string][]byte{"export-1.jsonl": export, "checkpoints.jsonl": cps}}
}

func both(v1, v2 string) map[string]string { return map[string]string{"req-1": v1, "req-2": v2} }

// tvReorder is r with its events in the order given, each naming the one
// before it by id and linking to its line.
func tvReorder(t *testing.T, r tvRequest, order ...int) tvRequest {
	t.Helper()
	out := tvRequest{id: r.id}
	prevID := ""
	for _, i := range order {
		l, err := evidence.ParseLine(r.lines[i])
		if err != nil {
			t.Fatal(err)
		}
		ev := l.Event()
		ev.PrevEventId, ev.PrevEventDigest = prevID, ""
		if len(out.lines) > 0 {
			ev.PrevEventDigest = evidence.LineDigest(out.lines[len(out.lines)-1])
		}
		var buf bytes.Buffer
		if err := evidence.EncodeJSONL(&buf, []*controlv1.Event{ev}); err != nil {
			t.Fatal(err)
		}
		out.lines, prevID = append(out.lines, bytes.TrimSuffix(buf.Bytes(), []byte("\n"))), ev.GetEventId()
	}
	return out
}

func tvLater(ev *controlv1.Event) { ev.OccurredAt.Nanos++ }

// trailVerifyCases is the adversarial set: two requests of plane-a, req-1
// sealed at two events by checkpoint 1 and at four by checkpoint 2, which
// also seals req-2's three, then each case's change to that.
func trailVerifyCases(t *testing.T) []tvCase {
	t.Helper()
	r1, r2 := tvChain(t, "req-1", "a", 4, false), tvChain(t, "req-2", "b", 3, false)
	keyA, keyB, other := tvKeys["plane-a"], tvKeys["plane-b"], tvKeys["other"]
	base := tvCheckpoints(t, "plane-a", keyA, sl(r1.seal(2)), sl(r1.seal(4), r2.seal(3)))
	cps := func(lines ...[]byte) []byte { return tvCheckpointExport(t, 0, lines...) }
	file := func(a, b tvRequest) []byte { return tvFile(a.lines[:2], b.lines, a.lines[2:]) }
	untouched := file(r1, r2)
	ok := both("verified", "verified")

	cases := []tvCase{
		tvOne("untouched", "the trail as the plane wrote it", tvWhole(t, untouched, trailfile.Query{}), cps(base...), 0, ok),
		tvOne("altered-relinked", "an event of req-1 altered and every later link recomputed",
			tvWhole(t, file(r1.edit(t, 1, tvLater, true), r2), trailfile.Query{}), cps(base...), 1, both("altered", "verified")),
		tvOne("altered", "an event of req-1 altered, its links left",
			tvWhole(t, file(r1.edit(t, 1, tvLater, false), r2), trailfile.Query{}), cps(base...), 1, both("altered", "verified")),
		tvOne("deleted-request", "every event of req-2 deleted",
			tvWhole(t, tvFile(r1.lines), trailfile.Query{}), cps(base...), 1, both("verified", "truncated")),
		tvOne("truncated", "the trail cut after req-2, losing req-1's last two events",
			tvWhole(t, tvFile(r1.lines[:2], r2.lines), trailfile.Query{}), cps(base...), 1, both("truncated", "verified")),
		tvOne("swapped", "two events of req-1 swapped in the file; their links still order them",
			tvWhole(t, tvFile(r1.lines[:1], r1.lines[2:3], r1.lines[1:2], r2.lines, r1.lines[3:]), trailfile.Query{}), cps(base...), 0, ok),
		tvOne("swapped-relinked", "two events of req-1 swapped with their ids and links recomputed",
			tvWhole(t, file(tvReorder(t, r1, 0, 2, 1, 3), r2), trailfile.Query{}), cps(base...), 1, both("altered", "verified")),
		tvOne("unsealed-tail", "two events of req-1 after the newest checkpoint", tvWhole(t, file(tvChain(t, "req-1", "a", 6, false), r2),
			trailfile.Query{}), cps(base...), 3, both("unsealed", "verified")),
		tvOne("deletion-disguised", "req-1's first two events deleted and pruned_before set to 1: the prune marker is unsigned, so the deletion reads as pruned",
			tvPruned(t, tvFile(r2.lines, r1.lines[2:]), 1), cps(base...), 0, both("pruned", "verified")),
		tvOne("filtered", "exported with --request req-2", tvWhole(t, untouched, trailfile.Query{Requests: []string{"req-2"}}),
			cps(base...), 0, both("filtered", "verified")),
		tvOne("replayed-checkpoint", "checkpoint 1 repeated after checkpoint 2", tvWhole(t, untouched, trailfile.Query{}),
			cps(append(base, base[0])...), 1, ok, "replay"),
		tvOne("other-key", "checkpoint 2 signed with a key no plane is pinned to", tvWhole(t, untouched, trailfile.Query{}),
			cps(base[0], tvSign(t, tvCP("plane-a", tvTenant, 2, evidence.LineDigest(payloadOf(t, base[0])), r1.seal(4), r2.seal(3)), other)),
			1, both("unsealed", "unsealed"), "bad_signature"),
		tvOne("unexpected-plane", "a checkpoint of plane-c, which is not expected", tvWhole(t, untouched, trailfile.Query{}),
			cps(append(base, tvSign(t, tvCP("plane-c", tvTenant, 1, ""), other))...), 1, ok, "unexpected_plane"),
		tvOne("other-tenant", "plane-a's checkpoint 3 names another tenant", tvWhole(t, untouched, trailfile.Query{}),
			cps(append(base, tvSign(t, tvCP("plane-a", "other", 3, evidence.LineDigest(payloadOf(t, base[1]))), keyA))...), 1, ok, "other_scope"),
		tvOne("empty", "an export of an empty trail and a checkpoint export with no checkpoint", tvWhole(t, nil, trailfile.Query{}),
			cps(), 1, map[string]string{}, "no_checkpoint"),
	}
	cases = append(cases, tvChainCases(t, r1, r2, untouched)...)
	cases = append(cases, tvSegmentCases(t, r1, r2, base)...)
	cases = append(cases, tvPlaneCases(t, keyA, keyB)...)
	cases = append(cases, tvPruneCases(t, r1, r2, base)...)
	cases = append(cases, tvQueryCases(t, r1, untouched, base)...)
	cases = append(cases, tvSignatureCases(t, r1, r2, untouched, base)...)
	cases = append(cases, tvWholeCases(t, r1, r2, untouched, base)...)
	cases = append(cases, tvAnchorCases(t, r1, r2, untouched, base)...)
	return append(cases, tvCheckpointCases(t, r1, r2, untouched, base)...)
}

// payloadOf is the payload an envelope line carries.
func payloadOf(t *testing.T, line []byte) []byte {
	t.Helper()
	env, err := checkpointfile.ParseEnvelope(line)
	if err != nil {
		t.Fatal(err)
	}
	return env.Payload
}

// tvPruned is one whole export of file as segment 2 of a log, after
// prunedBefore segments are gone.
func tvPruned(t *testing.T, file []byte, prunedBefore int) []byte {
	t.Helper()
	out, _ := tvExport(t, tvSegment{seq: 2, file: file}, trailfile.Query{Limit: 1000}, "", false, prunedBefore)
	return out
}

// tvChainCases changes the checkpoints or the chains of the base trail.
func tvChainCases(t *testing.T, r1, r2 tvRequest, untouched []byte) []tvCase {
	t.Helper()
	keyA := tvKeys["plane-a"]
	three := tvCheckpoints(t, "plane-a", keyA, sl(r1.seal(2)), sl(r1.seal(4)), sl(r2.seal(3)))
	reused := tvChain(t, "req-1", "c", 3, false)
	held := tvChain(t, "req-3", "h", 6, true)
	gone := tvChain(t, "req-0", "g", 3, false)
	three0 := map[string]string{"req-0": "pruned", "req-1": "verified", "req-2": "verified"}
	return []tvCase{
		tvOne("pruned-whole-request", "req-0, sealed only by checkpoint 1, wholly in a pruned segment; "+
			"checkpoint 2, the lowest sealing a present line, seals req-1 and req-2",
			tvPruned(t, untouched, 1),
			tvCheckpointExport(t, 0, tvCheckpoints(t, "plane-a", keyA, sl(gone.seal(3)), sl(r1.seal(4), r2.seal(3)))...), 0, three0),
		tvOne("deleted-after-prune", "req-0 sealed by checkpoint 2 and gone, pruned_before 1: "+
			"checkpoint 1 already seals a present line, so req-0 was deleted, not pruned",
			tvPruned(t, untouched, 1),
			tvCheckpointExport(t, 0, tvCheckpoints(t, "plane-a", keyA, sl(r1.seal(4), r2.seal(3)), sl(gone.seal(3)))...), 1,
			map[string]string{"req-0": "truncated", "req-1": "verified", "req-2": "verified"}),
		tvOne("missing-middle-checkpoint", "checkpoint 2 of 3 left out", tvWhole(t, untouched, trailfile.Query{}),
			tvCheckpointExport(t, 0, three[0], three[2]), 1, both("unsealed", "verified"), "gap"),
		tvOne("reused-request", "req-1 admitted again after its trail closed: two chains, each sealed",
			tvWhole(t, tvFile(r1.lines, reused.lines), trailfile.Query{}),
			tvCheckpointExport(t, 0, tvCheckpoints(t, "plane-a", keyA, sl(r1.seal(4)), sl(reused.seal(3)))...), 0,
			map[string]string{"req-1": "verified"}),
		tvOne("checkpoints-head-pruned", "checkpoints 2 and 3 of 3 kept, both exports saying their heads were pruned",
			tvPruned(t, untouched, 1), tvCheckpointExport(t, 1, three[1], three[2]), 0, both("verified", "verified")),
		tvOne("checkpoints-head-pruned-alone", "checkpoints 2 and 3 of 3 kept, only the checkpoint export saying 1 was pruned",
			tvWhole(t, untouched, trailfile.Query{}), tvCheckpointExport(t, 1, three[1], three[2]), 1, both("verified", "verified"), "no_start"),
		tvOne("head-hidden", "req-0, sealed only by checkpoint 1, deleted with checkpoint 1, the checkpoint export alone saying its head was pruned",
			tvWhole(t, untouched, trailfile.Query{}),
			tvCheckpointExport(t, 1, tvCheckpoints(t, "plane-a", keyA, sl(gone.seal(3)), sl(r1.seal(4), r2.seal(3)))[1]), 1,
			both("verified", "verified"), "no_start"),
		tvOne("checkpoints-head-missing", "checkpoints 2 and 3 of 3 kept, nothing saying 1 was pruned",
			tvWhole(t, untouched, trailfile.Query{}), tvCheckpointExport(t, 0, three[1], three[2]), 1, both("verified", "verified"), "no_start"),
		tvOne("held-resumed", "req-3 held for an approval and resumed after a restart, its link carried over",
			tvWhole(t, tvFile(held.lines), trailfile.Query{}),
			tvCheckpointExport(t, 0, tvCheckpoints(t, "plane-a", keyA, sl(held.seal(3)), sl(held.seal(6)))...), 0,
			map[string]string{"req-3": "verified"}),
	}
}

// tvSegmentCases spread the base trail over a log of segments.
func tvSegmentCases(t *testing.T, r1, r2 tvRequest, base [][]byte) []tvCase {
	t.Helper()
	cps := tvCheckpointExport(t, 0, base...)
	seg1 := tvSegment{seq: 1, file: tvFile(r1.lines[:2], r2.lines[:1]), more: true}
	seg2 := tvSegment{seq: 2, file: tvFile(r1.lines[2:], r2.lines[1:])}
	first, tr := tvExport(t, seg1, trailfile.Query{Limit: 1000}, "", false, 0)
	second, _ := tvExport(t, seg2, trailfile.Query{Limit: 1000}, tr.NextCursor, true, 0)
	two := tvOne("two-segments", "req-1 and req-2 each span two segments, exported one after the other", first, cps, 0,
		both("verified", "verified"))
	two.Exports, two.files["export-2.jsonl"] = []string{"export-1.jsonl", "export-2.jsonl"}, second

	untouched := tvSegment{file: tvFile(r1.lines[:2], r2.lines, r1.lines[2:])}
	page1, tr := tvExport(t, untouched, trailfile.Query{Limit: 3}, "", false, 0)
	page2, _ := tvExport(t, untouched, trailfile.Query{Limit: 1000}, tr.NextCursor, false, 0)
	paged := tvOne("paged", "one file exported in two pages", page1, cps, 0, both("verified", "verified"))
	paged.Exports, paged.files["export-2.jsonl"] = []string{"export-1.jsonl", "export-2.jsonl"}, page2

	return []tvCase{two, paged,
		tvOne("pruned-head", "segment 1, holding the first events of req-1 and req-2, pruned", tvPruned(t, seg2.file, 1), cps, 0,
			both("pruned", "pruned")),
		tvOne("pruned-edited", "segment 1 pruned and pruned_before edited to 0", tvPruned(t, seg2.file, 0), cps, 1,
			both("truncated", "truncated")),
	}
}

// tvPlaneCases have two planes write one request id.
func tvPlaneCases(t *testing.T, keyA, keyB ed25519.PrivateKey) []tvCase {
	t.Helper()
	a, b := tvChain(t, "req-1", "a", 3, false), tvChain(t, "req-1", "p", 3, false)
	export := tvWhole(t, tvFile(a.lines[:1], b.lines, a.lines[1:]), trailfile.Query{})
	byA := tvCheckpoints(t, "plane-a", keyA, sl(a.seal(3)))
	byB := tvCheckpoints(t, "plane-b", keyB, sl(b.seal(3)))
	shared := tvOne("shared-request", "plane-a and plane-b both write req-1, each sealing its own chain", export,
		tvCheckpointExport(t, 0, append(byA, byB...)...), 0, map[string]string{"req-1": "verified"})
	shared.Planes["plane-b"] = "../keys/plane-b.pub"
	alone := tvOne("shared-request-one-plane", "plane-b's chain of req-1 when only plane-a is expected: never counted",
		export, tvCheckpointExport(t, 0, byA...), 3, map[string]string{"req-1": "unsealed"})
	asB := tvOne("key-as-other-plane", "plane-a's key signs a checkpoint naming plane-b", export,
		tvCheckpointExport(t, 0, append(byA, tvSign(t, tvCP("plane-b", tvTenant, 1, "", b.seal(3)), keyA))...), 1,
		map[string]string{"req-1": "unsealed"}, "bad_signature", "no_checkpoint")
	asB.Planes["plane-b"] = "../keys/plane-b.pub"
	return []tvCase{shared, alone, asB}
}
