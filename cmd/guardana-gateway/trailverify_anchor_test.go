package main

import (
	"bytes"
	"encoding/base64"
	"slices"
	"testing"

	"github.com/guardana/control/internal/checkpointfile"
	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/trailfile"
)

// tvAnchored is one plane of an anchor at sequence, holding lines.
func tvAnchored(plane string, sequence uint64, lines ...[]byte) checkpointfile.AnchorPlane {
	return checkpointfile.AnchorPlane{Plane: plane, Tenant: tvTenant, Project: tvProject, Sequence: sequence, Envelopes: lines}
}

// tvAnchor is the anchor of planes as trail anchor writes it.
func tvAnchor(t *testing.T, planes ...checkpointfile.AnchorPlane) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := checkpointfile.WriteAnchor(&buf, planes); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// tvAnchoredCase is c held to anchor, with the anchor's verdict on each
// expected plane.
func tvAnchoredCase(c tvCase, anchor []byte, verdicts map[string]string) tvCase {
	c.Anchor, c.Anchors, c.files["anchor.json"] = "anchor.json", verdicts, anchor
	return c
}

// tvGone is c with the range the anchor_gone line names for plane-a.
func tvGone(c tvCase, sequences string) tvCase {
	c.Gone = map[string]string{"plane-a": sequences}
	return c
}

func onA(v string) map[string]string { return map[string]string{"plane-a": v} }

// tvAnchorCases hold exports to an anchor taken before they were changed:
// three checkpoints of plane-a, the base trail's two and a third sealing
// req-3, with the anchor at the newest the log held when it was taken.
func tvAnchorCases(t *testing.T, r1, r2 tvRequest, untouched []byte, base [][]byte) []tvCase {
	t.Helper()
	keyA := tvKeys["plane-a"]
	r3 := tvChain(t, "req-3", "c", 2, false)
	three := tvCheckpoints(t, "plane-a", keyA, sl(r1.seal(2)), sl(r1.seal(4), r2.seal(3)), sl(r3.seal(2)))
	if !bytes.Equal(three[1], base[1]) {
		t.Fatal("the third checkpoint does not extend the base trail's two")
	}
	whole := tvWhole(t, tvFile(r1.lines[:2], r2.lines, r1.lines[2:], r3.lines), trailfile.Query{})
	all3 := map[string]string{"req-1": "verified", "req-2": "verified", "req-3": "verified"}
	ok := both("verified", "verified")
	at3, at2 := tvAnchor(t, tvAnchored("plane-a", 3, three[2])), tvAnchor(t, tvAnchored("plane-a", 2, base[1]))
	cps := func(prunedBefore uint64, lines ...[]byte) []byte {
		return tvCheckpointExport(t, prunedBefore, lines...)
	}

	fork2 := tvSign(t, tvCP("plane-a", tvTenant, 2, evidence.LineDigest(payloadOf(t, base[0])), r1.seal(4)), keyA)
	off3 := tvSign(t, tvCP("plane-a", tvTenant, 3, evidence.LineDigest(payloadOf(t, base[0])), r3.seal(2)), keyA)
	skip4 := tvSign(t, tvCP("plane-a", tvTenant, 4, evidence.LineDigest(payloadOf(t, base[1])), r3.seal(2)), keyA)
	four := tvSign(t, tvCP("plane-a", tvTenant, 4, evidence.LineDigest(payloadOf(t, off3)), r3.seal(2)), keyA)
	early := tvWhole(t, tvFile(r1.lines[:2]), trailfile.Query{})

	cases := []tvCase{
		tvAnchoredCase(tvOne("anchor-matched", "the trail whole, anchored at checkpoint 3, its newest",
			whole, cps(0, three...), 0, all3), at3, onA("matched")),
		tvAnchoredCase(tvOne("anchor-at-the-newest", "the base trail whole, anchored at checkpoint 2, its newest",
			tvWhole(t, untouched, trailfile.Query{}), cps(0, base...), 0, ok), at2, onA("matched")),
		tvAnchoredCase(tvOne("anchor-newest-removed", "checkpoint 3 removed with req-3, the events it alone sealed; "+
			"anchored at 3 before", tvWhole(t, untouched, trailfile.Query{}), cps(0, base...), 1, ok), at3, onA("contradicted")),
		tvOne("anchor-newest-removed-unanchored", "checkpoint 3 removed with req-3, the events it alone sealed, and no anchor",
			tvWhole(t, untouched, trailfile.Query{}), cps(0, base...), 0, ok),
		tvAnchoredCase(tvOne("anchor-older-as-newest", "the trail and checkpoints cut back to checkpoint 1, presented as "+
			"the newest; anchored at 2 before", early, cps(0, base[0]), 1, map[string]string{"req-1": "verified"}), at2, onA("contradicted")),
		tvOne("anchor-older-as-newest-unanchored", "the trail and checkpoints cut back to checkpoint 1, and no anchor",
			early, cps(0, base[0]), 0, map[string]string{"req-1": "verified"}),
		tvAnchoredCase(tvOne("anchor-in-a-gap", "checkpoint 2 left out; anchored at 2",
			whole, cps(0, three[0], three[2]), 1, map[string]string{"req-1": "unsealed", "req-2": "unsealed", "req-3": "verified"}, "gap"),
			at2, onA("contradicted")),
		tvAnchoredCase(tvOne("anchor-fork", "the anchor holds checkpoint 2 and a second checkpoint 2 the plane's key signed",
			tvWhole(t, untouched, trailfile.Query{}), cps(0, base...), 1, ok),
			tvAnchor(t, tvAnchored("plane-a", 2, base[1], fork2)), onA("contradicted")),
		tvAnchoredCase(tvOne("anchor-other-payload", "the export's checkpoint 2 is not the one anchored at 2",
			tvWhole(t, untouched, trailfile.Query{}), cps(0, base...), 1, ok),
			tvAnchor(t, tvAnchored("plane-a", 2, fork2)), onA("contradicted")),
		tvAnchoredCase(tvOne("anchor-not-reached", "checkpoint 3 names checkpoint 1 as its previous, so the export's newest "+
			"does not chain down to anchored checkpoint 2", whole, cps(0, base[0], base[1], off3), 1, all3, "prev_mismatch"),
			at2, onA("contradicted")),
		tvAnchoredCase(tvOne("anchor-other-payload-linked", "the export's checkpoint 2 is not the one anchored at 2, "+
			"and its checkpoint 3 names the anchored one as its previous", whole, cps(0, base[0], fork2, three[2]), 1,
			map[string]string{"req-1": "verified", "req-2": "unsealed", "req-3": "verified"}, "prev_mismatch"), at2, onA("contradicted")),
		tvAnchoredCase(tvOne("anchor-gap-above", "checkpoint 3 missing and checkpoint 4 naming anchored checkpoint 2 as its previous",
			whole, cps(0, base[0], base[1], skip4), 1, all3, "gap"), at2, onA("contradicted")),
		tvGone(tvAnchoredCase(tvOne("anchor-below-pruned-head", "checkpoint 1 pruned, both exports saying so; anchored at 1",
			tvPruned(t, tvFile(r1.lines[:2], r2.lines, r1.lines[2:], r3.lines), 1), cps(1, three[1], three[2]), 1, all3),
			tvAnchor(t, tvAnchored("plane-a", 1, three[0])), onA("not_checkable")), "1-1"),
		tvGone(tvAnchoredCase(tvOne("anchor-above-pruned-head", "checkpoint 1 pruned, both exports saying so; anchored at 3",
			tvPruned(t, tvFile(r1.lines[:2], r2.lines, r1.lines[2:], r3.lines), 1), cps(1, three[1], three[2]), 0, all3),
			at3, onA("matched")), "1-1"),
		tvGone(tvAnchoredCase(tvOne("anchor-at-pruned-head", "checkpoint 1 pruned, both exports saying so; anchored at 2, "+
			"the lowest held", tvPruned(t, tvFile(r1.lines[:2], r2.lines, r1.lines[2:], r3.lines), 1), cps(1, three[1], three[2]), 0,
			all3), at2, onA("matched")), "1-1"),
		tvGone(tvAnchoredCase(tvOne("anchor-below-unpruned-head", "checkpoint 1 gone, only the checkpoint export saying it was pruned; "+
			"anchored at 1", whole, cps(1, three[1], three[2]), 1, all3, "no_start"),
			tvAnchor(t, tvAnchored("plane-a", 1, three[0])), onA("contradicted")), "1-1"),
		tvAnchoredCase(tvOne("anchor-fork-above-not-reached", "checkpoint 3 forked, checkpoint 4 extending the branch that "+
			"names checkpoint 1; anchored at 2", whole, cps(0, base[0], base[1], three[2], off3, four), 1, all3, "fork", "prev_mismatch"),
			at2, onA("contradicted")),
	}
	cases = append(append(cases, tvAnchorPruneCases(t, r3, three)...), tvAnchorIDCases(t)...)
	return append(append(cases, tvAnchorPlaneCases(t)...), tvAnchorRefusals(t, untouched, base)...)
}

// tvAnchorPruneCases have checkpoints 1 and 2 pruned with req-1 and req-2,
// and an anchor at 3 taken before the prune, with no prune mark and with
// the mark the prune left.
func tvAnchorPruneCases(t *testing.T, r3 tvRequest, three [][]byte) []tvCase {
	t.Helper()
	export, cps := tvPruned(t, tvFile(r3.lines), 1), tvCheckpointExport(t, 2, three[2])
	marked := tvAnchored("plane-a", 3, three[2])
	marked.PrunedThrough, marked.HasPruneMark = 2, true
	ok := map[string]string{"req-3": "verified"}
	return []tvCase{
		tvGone(tvAnchoredCase(tvOne("anchor-saw-pruned", "checkpoints 1 and 2 pruned, both exports saying so; anchored at 3 "+
			"before the prune", export, cps, 0, ok), tvAnchor(t, tvAnchored("plane-a", 3, three[2])), onA("matched")), "1-2"),
		tvAnchoredCase(tvOne("anchor-saw-pruned-marked", "checkpoints 1 and 2 pruned, both exports saying so; anchored at 3 "+
			"after the prune, its mark at 2", export, cps, 0, ok), tvAnchor(t, marked), onA("matched")),
	}
}

// tvAnchorPlaneCases have two planes write one request id, each sealing
// its own chain at sequence 1.
func tvAnchorPlaneCases(t *testing.T) []tvCase {
	t.Helper()
	a, b := tvChain(t, "req-1", "a", 3, false), tvChain(t, "req-1", "p", 3, false)
	export := tvWhole(t, tvFile(a.lines[:1], b.lines, a.lines[1:]), trailfile.Query{})
	byA := tvCheckpoints(t, "plane-a", tvKeys["plane-a"], sl(a.seal(3)))
	byB := tvCheckpoints(t, "plane-b", tvKeys["plane-b"], sl(b.seal(3)))
	two := func(name, note string, cps [][]byte, exit int, requests map[string]string, anchor []byte, verdicts map[string]string,
		faults ...string) tvCase {
		c := tvAnchoredCase(tvOne(name, note, export, tvCheckpointExport(t, 0, cps...), exit, requests, faults...), anchor, verdicts)
		c.Planes["plane-b"] = "../keys/plane-b.pub"
		return c
	}
	verified := map[string]string{"req-1": "verified"}
	both := tvAnchor(t, tvAnchored("plane-a", 1, byA...), tvAnchored("plane-b", 1, byB...))
	return []tvCase{
		two("anchor-two-planes", "plane-a and plane-b both anchored at 1", append(slices.Clone(byA), byB...), 0, verified,
			both, map[string]string{"plane-a": "matched", "plane-b": "matched"}),
		two("anchor-plane-not-anchored", "plane-a and plane-b expected, the anchor holding plane-b alone",
			append(slices.Clone(byA), byB...), 1, verified, tvAnchor(t, tvAnchored("plane-b", 1, byB...)),
			map[string]string{"plane-a": "not_checkable", "plane-b": "matched"}),
		two("anchor-plane-absent-from-export", "plane-b anchored at 1, the export holding none of its checkpoints",
			byA, 1, map[string]string{"req-1": "unsealed"}, both, map[string]string{"plane-a": "matched", "plane-b": "not_checkable"},
			"no_checkpoint"),
		tvAnchoredCase(tvOne("anchor-plane-without-key", "the anchor holds plane-b, and no --plane key is given for it",
			export, tvCheckpointExport(t, 0, byA...), 2, map[string]string{}), both, nil),
		two("anchor-plane-unsigned", "the anchor states plane-b beside plane-a's checkpoint 1 signed with plane-b's key",
			append(slices.Clone(byA), byB...), 2, map[string]string{},
			tvAnchor(t, tvAnchored("plane-b", 1, tvSign(t, tvCP("plane-a", tvTenant, 1, "", a.seal(3)), tvKeys["plane-b"]))), nil),
	}
}

// tvAnchorIDCases anchor a plane whose id holds U+FFFD: spelled as itself
// the anchor matches, and spelled as a lone surrogate escape or a byte that
// is not UTF-8, which a lenient reader would turn into U+FFFD, it is
// refused.
func tvAnchorIDCases(t *testing.T) []tvCase {
	t.Helper()
	const plane = "plane-\ufffd"
	r := tvChain(t, "req-1", "a", 3, false)
	export := tvWhole(t, tvFile(r.lines), trailfile.Query{})
	cps := tvCheckpoints(t, plane, tvKeys["plane-a"], sl(r.seal(3)))
	anchor := tvAnchor(t, tvAnchored(plane, 1, cps...))
	member := []byte(`"plane_id":"` + plane + `"`)
	if bytes.Count(anchor, member) != 1 {
		t.Fatal("the plane id is not in the anchor once, as itself")
	}
	spelled := func(name, note string, as string, exit int, verdicts map[string]string) tvCase {
		c := tvOne(name, note, export, tvCheckpointExport(t, 0, cps...), exit, map[string]string{})
		if exit == 0 {
			c.Requests = map[string]string{"req-1": "verified"}
		}
		c.Planes = map[string]string{plane: "../keys/plane-a.pub"}
		return tvAnchoredCase(c, bytes.Replace(anchor, member, []byte(`"plane_id":"plane-`+as+`"`), 1), verdicts)
	}
	return []tvCase{
		spelled("anchor-id-replacement", "the plane id holds U+FFFD, the anchor spelling it as itself", "\ufffd", 0,
			map[string]string{plane: "matched"}),
		spelled("anchor-id-lone-surrogate", "the anchor spells the plane id's U+FFFD as the escape of a lone surrogate",
			`\ud800`, 2, nil),
		spelled("anchor-id-not-utf8", "the anchor spells the plane id's U+FFFD as a byte that is not UTF-8", "\xff", 2, nil),
	}
}

// tvAnchorRefusals are anchors trail verify refuses as input.
func tvAnchorRefusals(t *testing.T, untouched []byte, base [][]byte) []tvCase {
	t.Helper()
	env, err := checkpointfile.ParseEnvelope(base[1])
	if err != nil {
		t.Fatal(err)
	}
	flipped := slices.Clone(env.Sig)
	flipped[0] ^= 1
	sig := func(b []byte) []byte { return []byte(base64.StdEncoding.EncodeToString(b)) }
	if bytes.Count(base[1], sig(env.Sig)) != 1 {
		t.Fatal("the signature is not in the envelope once")
	}
	tampered := bytes.Replace(base[1], sig(env.Sig), sig(flipped), 1)
	export, cps := tvWhole(t, untouched, trailfile.Query{}), tvCheckpointExport(t, 0, base...)
	otherScope := tvAnchored("plane-a", 1, tvSign(t, tvCP("plane-a", "other", 1, ""), tvKeys["plane-a"]))
	otherScope.Tenant = "other"
	statedOther := tvAnchored("plane-a", 2, base[1])
	statedOther.Tenant = "other"
	marked := tvAnchored("plane-a", 2, base[1])
	marked.HasPruneMark, marked.PrunedThrough = true, 1
	past := bytes.Replace(tvAnchor(t, marked), []byte(`"pruned_through":1}`), []byte(`"pruned_through":2}`), 1)
	if bytes.Equal(past, tvAnchor(t, marked)) {
		t.Fatal("the prune mark is not in the anchor once")
	}
	return []tvCase{
		tvAnchoredCase(tvOne("anchor-other-scope", "the anchor holds a checkpoint plane-a's key signed for another tenant, "+
			"and says so", export, cps, 2, map[string]string{}), tvAnchor(t, otherScope), nil),
		tvAnchoredCase(tvOne("anchor-payload-twice", "the anchor holds checkpoint 2 twice", export, cps, 2,
			map[string]string{}), tvAnchor(t, tvAnchored("plane-a", 2, base[1], base[1])), nil),
		tvAnchoredCase(tvOne("anchor-tampered", "one bit of the anchored checkpoint's signature flipped", export, cps, 2,
			map[string]string{}), tvAnchor(t, tvAnchored("plane-a", 2, tampered)), nil),
		tvAnchoredCase(tvOne("anchor-sequence-unsigned", "the anchor states sequence 3 beside checkpoint 2's envelope", export, cps, 2,
			map[string]string{}), tvAnchor(t, tvAnchored("plane-a", 3, base[1])), nil),
		tvAnchoredCase(tvOne("anchor-tenant-unsigned", "the anchor states tenant other beside checkpoint 2, signed for acme", export,
			cps, 2, map[string]string{}), tvAnchor(t, statedOther), nil),
		tvAnchoredCase(tvOne("anchor-pruned-through-its-sequence", "the anchor's unsigned prune mark reaches its own sequence 2",
			export, cps, 2, map[string]string{}), past, nil),
	}
}
