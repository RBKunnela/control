package checkpoint_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	evidencev1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/evidence/v1alpha1"
	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/evidence/checkpoint"
	"github.com/guardana/control/internal/policy/bundle"
)

const (
	tenant  = "acme"
	project = "orders"
)

var t0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

func seeded(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
}

var keyA, keyB, keyX = seeded(0xA1), seeded(0xB2), seeded(0xC3)

// keyOf names a key by an id this test spells, not the product's: the
// verifier only matches the id an envelope names to the one it is given.
func keyOf(k ed25519.PrivateKey) checkpoint.Key {
	pub, _ := k.Public().(ed25519.PublicKey)
	return checkpoint.Key{ID: "test-" + hex.EncodeToString(pub[:4]), Public: pub}
}

// digestOf is the link to b, computed here rather than by the package.
func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// encodeLine is ev's evidence line without its line end.
func encodeLine(t *testing.T, ev *controlv1.Event) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := evidence.EncodeJSONL(&buf, []*controlv1.Event{ev}); err != nil {
		t.Fatal(err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

var kinds = []controlv1.EventKind{
	controlv1.EventKind_EVENT_KIND_ACTION_PROPOSED, controlv1.EventKind_EVENT_KIND_POLICY_DECIDED,
	controlv1.EventKind_EVENT_KIND_ACTION_STARTED, controlv1.EventKind_EVENT_KIND_ACTION_COMPLETED,
	controlv1.EventKind_EVENT_KIND_FINDING_RAISED, controlv1.EventKind_EVENT_KIND_FINDING_RAISED,
}

// chain is one chain of one request: its events and their lines, each line
// linking to the one before it.
type chain struct {
	request string
	events  []*controlv1.Event
	lines   [][]byte
}

// newChain writes n events of request, their ids prefixed by tag.
func newChain(t *testing.T, request, tag string, n int) *chain {
	t.Helper()
	c := &chain{request: request}
	for i := range n {
		ev := &controlv1.Event{EventId: fmt.Sprintf("%s-%d", tag, i+1), Kind: kinds[min(i, len(kinds)-1)],
			RequestId: request, TenantId: tenant, ProjectId: project, SchemaVersion: "1.0",
			OccurredAt: timestamppb.New(t0.Add(time.Duration(i) * time.Second)), RunId: "run-1"}
		if i > 0 {
			ev.PrevEventId = c.events[i-1].GetEventId()
		}
		c.events = append(c.events, ev)
	}
	c.relink(t, 0)
	return c
}

// relink encodes every event from i on again, each linking to the line
// before it.
func (c *chain) relink(t *testing.T, from int) {
	t.Helper()
	c.lines = c.lines[:from]
	for i := from; i < len(c.events); i++ {
		ev := c.events[i]
		if i > 0 {
			ev.PrevEventDigest = digestOf(c.lines[i-1])
		}
		c.lines = append(c.lines, encodeLine(t, ev))
	}
}

// rewrite encodes event i again as it now stands, and nothing after it.
func (c *chain) rewrite(t *testing.T, i int) {
	t.Helper()
	c.lines[i] = encodeLine(t, c.events[i])
}

// seal is the seal of the chain's first count events.
func (c *chain) seal(count int) *evidencev1alpha1.Seal {
	return &evidencev1alpha1.Seal{RequestId: c.request, ChainStartDigest: digestOf(c.lines[0]),
		EventCount: uint64(count), LastLineDigest: digestOf(c.lines[count-1])} //nolint:gosec // G115: a test chain is a few lines
}

// cp is a checkpoint of plane in the test's tenant and project.
func cp(plane string, seq uint64, prev string, seals ...*evidencev1alpha1.Seal) *evidencev1alpha1.Checkpoint {
	return &evidencev1alpha1.Checkpoint{PlaneId: plane, TenantId: tenant, ProjectId: project, Sequence: seq,
		PrevCheckpointDigest: prev, IssuedAt: timestamppb.New(t0.Add(time.Duration(seq) * time.Minute)), Seals: seals} //nolint:gosec // G115: a test sequence is small
}

// signed is c signed by k under the id keyOf gives k.
func signed(t *testing.T, k ed25519.PrivateKey, c *evidencev1alpha1.Checkpoint) checkpoint.Envelope {
	t.Helper()
	payload, err := checkpoint.Encode(c)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := bundle.SignBytesAs(checkpoint.PayloadType, payload, k)
	if err != nil {
		t.Fatal(err)
	}
	return checkpoint.Envelope{PayloadType: checkpoint.PayloadType, Payload: payload, KeyID: keyOf(k).ID, Sig: sig}
}

// planeChain signs checkpoints 1 to len(seals) of plane-a, each sealing its
// list and naming the one before it.
func planeChain(t *testing.T, k ed25519.PrivateKey, seals ...[]*evidencev1alpha1.Seal) []checkpoint.Envelope {
	t.Helper()
	var out []checkpoint.Envelope
	prev := ""
	for i, list := range seals {
		env := signed(t, k, cp("plane-a", uint64(i+1), prev, list...))
		prev = digestOf(env.Payload)
		out = append(out, env)
	}
	return out
}

// input is one whole export of lines and the checkpoints, plane "plane-a"
// expected under keyA.
func input(lines [][]byte, cps []checkpoint.Envelope) checkpoint.Input {
	return checkpoint.Input{Tenant: tenant, Project: project, Planes: map[string]checkpoint.Key{"plane-a": keyOf(keyA)},
		Exports: []checkpoint.Export{{Source: "seg-1", Events: lines, EndReached: true}}, Checkpoints: cps}
}

func verify(t *testing.T, in checkpoint.Input) checkpoint.Report {
	t.Helper()
	rep, err := checkpoint.Verify(in)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	return rep
}

// verdicts is every request's verdict by id.
func verdicts(rep checkpoint.Report) map[string]checkpoint.Request {
	out := map[string]checkpoint.Request{}
	for _, r := range rep.Requests {
		out[r.ID] = r
	}
	return out
}

func expectVerdict(t *testing.T, rep checkpoint.Report, request string, want checkpoint.Verdict) checkpoint.Request {
	t.Helper()
	got, ok := verdicts(rep)[request]
	if !ok {
		t.Fatalf("no verdict for %s in %+v", request, rep.Requests)
	}
	if got.Verdict != want {
		t.Errorf("%s is %s, want %s (%+v)", request, got.Verdict, want, got)
	}
	return got
}

func expectNoFault(t *testing.T, rep checkpoint.Report) {
	t.Helper()
	if len(rep.Faults) != 0 {
		t.Errorf("faults %+v, want none", rep.Faults)
	}
}

func expectFault(t *testing.T, rep checkpoint.Report, kind checkpoint.FaultKind) {
	t.Helper()
	for _, f := range rep.Faults {
		if f.Kind == kind {
			return
		}
	}
	t.Errorf("no %s fault among %+v", kind, rep.Faults)
}

func cat(parts ...[][]byte) [][]byte {
	var out [][]byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}
