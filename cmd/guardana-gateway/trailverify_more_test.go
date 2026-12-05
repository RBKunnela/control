package main

import (
	"bytes"
	"encoding/base64"
	"slices"
	"strings"
	"testing"

	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/checkpointfile"
	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/trailfile"
)

// tvPruneCases are deletions a prune marker must not explain.
func tvPruneCases(t *testing.T, r1, r2 tvRequest, base [][]byte) []tvCase {
	t.Helper()
	keyA := tvKeys["plane-a"]
	q, r := tvChain(t, "req-q", "q", 2, false), tvChain(t, "req-r", "r", 6, false)
	three := tvCheckpointExport(t, 0, tvCheckpoints(t, "plane-a", keyA, sl(q.seal(2)), sl(r.seal(2)), sl(r.seal(6)))...)
	qr := func(v string) map[string]string { return map[string]string{"req-q": "verified", "req-r": v} }
	forged := r1.edit(t, 1, func(ev *controlv1.Event) { ev.EventId = "a-forged" }, false)
	r7 := tvChain(t, "req-r", "r", 7, false)
	quiet := tvCheckpointExport(t, 0, tvCheckpoints(t, "plane-a", keyA, sl(r7.seal(2)), sl(q.seal(2)), sl(r7.seal(7)))...)
	return []tvCase{
		tvOne("quiet-interval-control", "req-r sealed by checkpoints 1 and 3, quiet at checkpoint 2, which seals req-q; the "+
			"trail whole, pruned_before 1", tvPruned(t, tvFile(q.lines, r7.lines), 1), quiet, 0, qr("verified")),
		tvOne("quiet-interval-deleted", "req-r's first four events deleted, pruned_before 1: its third and fourth were first "+
			"sealed by checkpoint 3, after checkpoint 2 sealed present req-q, so no prune took them",
			tvPruned(t, tvFile(q.lines, r7.lines[4:]), 1), quiet, 1, qr("truncated")),
		tvOne("middle-deleted-moved", "req-1's third event deleted and its fourth moved first in the file, pruned_before 1: "+
			"the deleted event follows present, sealed events in link order",
			tvPruned(t, tvFile(r1.lines[3:], r1.lines[:2], r2.lines), 1), tvCheckpointExport(t, 0, base...), 1, both("truncated", "verified")),
		tvOne("prune-after-cmin", "req-q sealed by checkpoint 1 and req-r by checkpoints 2 and 3, the trail whole, pruned_before 1",
			tvPruned(t, tvFile(q.lines, r.lines), 1), three, 0, qr("verified")),
		tvOne("head-deleted-after-cmin", "every event of req-r but its last deleted, pruned_before 1: checkpoint 2 sealed "+
			"req-r's first two after checkpoint 1 sealed present req-q, so no prune took them",
			tvPruned(t, tvFile(q.lines, r.lines[5:]), 1), three, 1, qr("truncated")),
		tvOne("fork", "a second event naming req-1's first, by id and by link, beside the sealed chain",
			tvWhole(t, tvFile(r1.lines, forged.lines[1:2], r2.lines), trailfile.Query{}), tvCheckpointExport(t, 0, base...), 1,
			both("altered", "verified")),
	}
}

// tvQueryCases are exports whose query decides what the trail can say.
func tvQueryCases(t *testing.T, r1 tvRequest, untouched []byte, base [][]byte) []tvCase {
	t.Helper()
	var every []string
	for n, name := range controlv1.EventKind_name {
		if n != int32(controlv1.EventKind_EVENT_KIND_UNSPECIFIED) {
			every = append(every, name)
		}
	}
	slices.Sort(every)
	cps := tvCheckpointExport(t, 0, base...)
	noSeal := tvCheckpointExport(t, 0, tvCheckpoints(t, "plane-a", tvKeys["plane-a"], sl())...)
	return []tvCase{
		tvOne("tenant-filter-other", "exported with --tenant someone-else and verified for acme: refused",
			tvWhole(t, untouched, trailfile.Query{Tenants: []string{"someone-else"}}), cps, 2, map[string]string{}),
		tvOne("every-kind-deleted", "req-2 deleted, exported with --kind naming every kind, which leaves nothing out",
			tvWhole(t, tvFile(r1.lines), trailfile.Query{Kinds: every}), cps, 1, both("verified", "truncated")),
		tvOne("kind-filter-unsealed", "exported with --kind EVENT_KIND_POLICY_DECIDED, no checkpoint sealing anything: "+
			"the query explains the missing events, not the unsealed ones",
			tvWhole(t, untouched, trailfile.Query{Kinds: []string{"EVENT_KIND_POLICY_DECIDED"}}), noSeal, 3, both("unsealed", "unsealed")),
	}
}

// tvCheckpointCases are faults of plane-a's chain of checkpoints.
func tvCheckpointCases(t *testing.T, r1, r2 tvRequest, untouched []byte, base [][]byte) []tvCase {
	t.Helper()
	keyA := tvKeys["plane-a"]
	export := tvWhole(t, untouched, trailfile.Query{})
	ok := both("verified", "verified")
	prev := evidence.LineDigest(payloadOf(t, base[0]))
	other := tvSign(t, tvCP("plane-a", tvTenant, 2, prev, r1.seal(4)), keyA)
	wrongPrev := tvSign(t, tvCP("plane-a", tvTenant, 2, evidence.LineDigest([]byte("not checkpoint 1")), r1.seal(4), r2.seal(3)), keyA)
	malformed := bytes.Replace(base[0], []byte(`"payloadType":"application/vnd.agent-checkpoint+json"`),
		[]byte(`"payloadType":"application/vnd.other+json"`), 1)
	return []tvCase{
		tvOne("checkpoint-fork", "a second checkpoint 2, sealing less", export, tvCheckpointExport(t, 0, append(base, other)...), 1, ok, "fork"),
		tvOne("checkpoint-prev-mismatch", "checkpoint 2 naming a previous digest that is not checkpoint 1's", export,
			tvCheckpointExport(t, 0, base[0], wrongPrev), 1, ok, "prev_mismatch"),
		tvOne("checkpoint-out-of-order", "checkpoint 1 after checkpoint 2", export, tvCheckpointExport(t, 0, base[1], base[0]), 1, ok, "out_of_order"),
		tvOne("checkpoint-malformed", "a copy of checkpoint 1 under another payload type", export,
			tvCheckpointExport(t, 0, append(base, malformed)...), 1, ok, "malformed"),
	}
}

// tvSignatureCases are checkpoints the pinned key's signature check alone
// refuses: the key id names plane-a's key in all but the last.
func tvSignatureCases(t *testing.T, r1, r2 tvRequest, untouched []byte, base [][]byte) []tvCase {
	t.Helper()
	export := tvWhole(t, untouched, trailfile.Query{})
	cp2 := tvCP("plane-a", tvTenant, 2, evidence.LineDigest(payloadOf(t, base[0])), r1.seal(4), r2.seal(3))
	byA, byOther := tvSign(t, cp2, tvKeys["plane-a"]), tvSign(t, cp2, tvKeys["other"])
	keyIDOf := func(line []byte) []byte {
		env, err := checkpointfile.ParseEnvelope(line)
		if err != nil {
			t.Fatal(err)
		}
		return []byte(`"keyid":"` + env.KeyID + `"`)
	}
	env, err := checkpointfile.ParseEnvelope(byA)
	if err != nil {
		t.Fatal(err)
	}
	flipped := slices.Clone(env.Sig)
	flipped[0] ^= 1
	replace := func(line, old, repl []byte) []byte {
		if bytes.Count(line, old) != 1 {
			t.Fatalf("%s is not in the envelope once", old)
		}
		return bytes.Replace(line, old, repl, 1)
	}
	sig := func(b []byte) []byte { return []byte(base64.StdEncoding.EncodeToString(b)) }
	escaped := func(name, escape string, n int) []byte {
		return []byte(`"` + name + `":"` + strings.Repeat(escape, n) + `"`)
	}
	unsealed := both("unsealed", "unsealed")
	cps := tvCheckpointExport(t, 0, base...)
	return []tvCase{
		tvOne("signature-of-another-key", "checkpoint 2 signed with a key no plane is pinned to, its key id naming plane-a's",
			export, tvCheckpointExport(t, 0, base[0], replace(byOther, keyIDOf(byOther), keyIDOf(byA))), 1, unsealed, "bad_signature"),
		tvOne("signature-bit-flipped", "one bit of checkpoint 2's signature by plane-a's key flipped",
			export, tvCheckpointExport(t, 0, base[0], replace(byA, sig(env.Sig), sig(flipped))), 1, unsealed, "bad_signature"),
		tvOne("signature-of-another-key-id", "checkpoint 2 signed with plane-a's key, its key id naming another",
			export, tvCheckpointExport(t, 0, base[0], replace(byA, keyIDOf(byA), []byte(`"keyid":"ed25519-0000000000000000"`))),
			1, unsealed, "bad_signature"),
		tvOne("key-id-at-its-bound", "checkpoint 2's key id is 85 lone surrogate escapes, 255 bytes once decoded",
			export, tvCheckpointExport(t, 0, base[0], replace(byA, keyIDOf(byA), escaped("keyid", `\ud800`, 85))), 1, unsealed, "bad_signature"),
		tvOne("key-id-over-its-bound", "checkpoint 2's key id is 86 lone surrogate escapes, 258 bytes once decoded",
			export, replace(tvCheckpointExport(t, 0, base[0], byA), byA, replace(byA, keyIDOf(byA), escaped("keyid", `\ud800`, 86))),
			2, map[string]string{}),
		tvOne("log-over-its-bound", "the checkpoint export's log is 1366 lone surrogate escapes, 4098 bytes once decoded",
			export, replace(cps, []byte(`"log":"/srv/collector/checkpoints"`), escaped("log", `\udc80`, 1366)), 2, map[string]string{}),
	}
}
