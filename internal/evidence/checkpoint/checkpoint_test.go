package checkpoint_test

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	evidencev1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/evidence/v1alpha1"
	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/evidence/checkpoint"
	"github.com/guardana/control/pkg/contract"
)

const (
	digestA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	digestB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func golden() *evidencev1alpha1.Checkpoint {
	return &evidencev1alpha1.Checkpoint{PlaneId: "plane-a", TenantId: "acme", ProjectId: "orders", Sequence: 2,
		PrevCheckpointDigest: digestA, IssuedAt: timestamppb.New(time.Date(2026, 12, 1, 10, 0, 0, 5, time.UTC)),
		Seals: []*evidencev1alpha1.Seal{
			{RequestId: "req-1", ChainStartDigest: digestA, EventCount: 1, LastLineDigest: digestA},
			{RequestId: "req-é", ChainStartDigest: digestA, EventCount: 4, LastLineDigest: digestB},
		}}
}

// TestTheCanonicalBytesAreTheGolden pins the payload's one spelling: the
// protobuf JSON names, 64-bit integers as strings, members in field order,
// no white space, a rune past ASCII raw.
func TestTheCanonicalBytesAreTheGolden(t *testing.T) {
	got, err := checkpoint.Encode(golden())
	if err != nil {
		t.Fatal(err)
	}
	want := `{"planeId":"plane-a","tenantId":"acme","projectId":"orders","sequence":"2",` +
		`"prevCheckpointDigest":"` + digestA + `","issuedAt":"2026-12-01T10:00:00.000000005Z","seals":[` +
		`{"requestId":"req-1","chainStartDigest":"` + digestA + `","eventCount":"1","lastLineDigest":"` + digestA + `"},` +
		`{"requestId":"req-é","chainStartDigest":"` + digestA + `","eventCount":"4","lastLineDigest":"` + digestB + `"}]}`
	if string(got) != want {
		t.Errorf("canonical bytes\n got %s\nwant %s", got, want)
	}
	if checkpoint.Digest(got) != digestOf(got) {
		t.Errorf("Digest %s, want %s", checkpoint.Digest(got), digestOf(got))
	}
}

func TestDecodeReadsAnotherSpellingOfACheckpoint(t *testing.T) {
	spaced := `{ "seals": [], "sequence": 1, "planeId": "plane-a", "tenant_id": "acme", "projectId": "orders",
		"issuedAt": "2026-12-01T10:00:00Z" }`
	cp, err := checkpoint.Decode([]byte(spaced))
	if err != nil {
		t.Fatal(err)
	}
	if cp.GetSequence() != 1 || cp.GetTenantId() != "acme" {
		t.Errorf("decoded %v", cp)
	}
	nulled := strings.Replace(spaced, `"seals": [],`, `"seals": [], "prevCheckpointDigest": null,`, 1)
	if _, err := checkpoint.Decode([]byte(nulled)); !errors.Is(err, checkpoint.ErrFormat) {
		t.Errorf("a known member null, which protojson reads as absent: %v, want ErrFormat", err)
	}
}

func TestDecodeRefusesWhatIsNotACheckpoint(t *testing.T) {
	good, err := checkpoint.Encode(golden())
	if err != nil {
		t.Fatal(err)
	}
	g := string(good)
	for name, payload := range map[string]string{
		"unknown member": strings.Replace(g, `"sequence"`, `"extra":1,"sequence"`, 1),
		"null":           strings.Replace(g, `"seals":[`, `"runId":null,"seals":[`, 1),
		"not JSON":       g[:len(g)-1],
		"too large":      strings.Repeat(" ", checkpoint.MaxPayloadBytes+1),
	} {
		if _, err := checkpoint.Decode([]byte(payload)); !errors.Is(err, checkpoint.ErrFormat) {
			t.Errorf("%s: %v, want ErrFormat", name, err)
		}
	}
}

func TestCheckRefusesEachRule(t *testing.T) {
	for name, edit := range map[string]func(*evidencev1alpha1.Checkpoint){
		"no plane":          func(c *evidencev1alpha1.Checkpoint) { c.PlaneId = "" },
		"plane with space":  func(c *evidencev1alpha1.Checkpoint) { c.PlaneId = " a" },
		"no tenant":         func(c *evidencev1alpha1.Checkpoint) { c.TenantId = "" },
		"long project":      func(c *evidencev1alpha1.Checkpoint) { c.ProjectId = strings.Repeat("p", contract.MaxStringBytes+1) },
		"sequence 0":        func(c *evidencev1alpha1.Checkpoint) { c.Sequence = 0 },
		"1 with previous":   func(c *evidencev1alpha1.Checkpoint) { c.Sequence = 1 },
		"2 with none":       func(c *evidencev1alpha1.Checkpoint) { c.PrevCheckpointDigest = "" },
		"previous spelling": func(c *evidencev1alpha1.Checkpoint) { c.PrevCheckpointDigest = strings.ToUpper(digestA) },
		"no time":           func(c *evidencev1alpha1.Checkpoint) { c.IssuedAt = nil },
		"bad time":          func(c *evidencev1alpha1.Checkpoint) { c.IssuedAt = &timestamppb.Timestamp{Nanos: -1} },
		"count 0":           func(c *evidencev1alpha1.Checkpoint) { c.Seals[1].EventCount = 0 },
		"one, not the start": func(c *evidencev1alpha1.Checkpoint) {
			c.Seals[0].LastLineDigest = digestB
		},
		"no start":      func(c *evidencev1alpha1.Checkpoint) { c.Seals[1].ChainStartDigest = "" },
		"no last":       func(c *evidencev1alpha1.Checkpoint) { c.Seals[1].LastLineDigest = "" },
		"bad last":      func(c *evidencev1alpha1.Checkpoint) { c.Seals[1].LastLineDigest = "sha256:x" },
		"no request":    func(c *evidencev1alpha1.Checkpoint) { c.Seals[1].RequestId = "" },
		"out of order":  func(c *evidencev1alpha1.Checkpoint) { c.Seals[0], c.Seals[1] = c.Seals[1], c.Seals[0] },
		"one chain two": func(c *evidencev1alpha1.Checkpoint) { c.Seals[1] = proto.CloneOf(c.Seals[0]) },
	} {
		c := golden()
		edit(c)
		if _, err := checkpoint.Encode(c); !errors.Is(err, checkpoint.ErrFormat) {
			t.Errorf("%s: %v, want ErrFormat", name, err)
		}
	}
	two := golden()
	two.Seals[1].RequestId = "req-1"
	two.Seals[1].ChainStartDigest = digestB
	if _, err := checkpoint.Encode(two); err != nil {
		t.Errorf("two chains of one request, in order: %v", err)
	}
}

// worst is a checkpoint of n seals with every identifier at the longest
// spelling the identifier rule lets it have: MaxStringBytes of characters
// JSON writes as two bytes, the seals' request ids told apart by which of
// two such characters stands where, in order.
func worst(n int) *evidencev1alpha1.Checkpoint {
	long := strings.Repeat(`"`, contract.MaxStringBytes)
	c := &evidencev1alpha1.Checkpoint{PlaneId: long, TenantId: long, ProjectId: long, Sequence: math.MaxUint64,
		PrevCheckpointDigest: digestA, IssuedAt: timestamppb.New(time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC))}
	for i := range n {
		bits := fmt.Sprintf("%016b", i)
		id := long[:contract.MaxStringBytes-len(bits)] + strings.NewReplacer("0", `"`, "1", `\`).Replace(bits)
		c.Seals = append(c.Seals, &evidencev1alpha1.Seal{RequestId: id, ChainStartDigest: digestA,
			EventCount: math.MaxUint64, LastLineDigest: digestB})
	}
	return c
}

// envelopeLength is the envelope line of payload as this test spells it,
// under a key id of checkpoint.MaxKeyIDBytes; padded base64 of n bytes is
// 4*ceil(n/3) characters, none of which JSON escapes.
func envelopeLength(payload []byte) int {
	b64 := func(n int) string { return strings.Repeat("A", (n+2)/3*4) }
	return len(fmt.Sprintf(`{"payloadType":%q,"payload":%q,"signatures":[{"keyid":%q,"sig":%q}]}`, checkpoint.PayloadType,
		b64(len(payload)), strings.Repeat("k", checkpoint.MaxKeyIDBytes), b64(64)))
}

// TestTheSealBoundIsTheMostThatFitALine: MaxSealsPerCheckpoint seals at their
// longest fit a trail line; one more does not.
func TestTheSealBoundIsTheMostThatFitALine(t *testing.T) {
	n := checkpoint.MaxSealsPerCheckpoint
	payload, err := checkpoint.Encode(worst(n))
	if err != nil {
		t.Fatalf("the worst checkpoint of %d seals: %v", n, err)
	}
	if got := envelopeLength(payload); got > evidence.MaxLineBytes {
		t.Errorf("its envelope is %d bytes, past the line bound %d", got, evidence.MaxLineBytes)
	}
	over := worst(n + 1)
	if _, err := checkpoint.Encode(over); !errors.Is(err, checkpoint.ErrFormat) {
		t.Errorf("%d seals: %v, want ErrFormat", n+1, err)
	}
	raw, err := evidence.EncodeMessage(over)
	if err != nil {
		t.Fatal(err)
	}
	if got := envelopeLength(raw); got <= evidence.MaxLineBytes {
		t.Errorf("%d seals at their longest make an envelope of %d bytes, within the line bound %d: the bound is not the most that fit",
			n+1, got, evidence.MaxLineBytes)
	}
	if !proto.Equal(mustDecode(t, payload), worst(n)) {
		t.Error("the worst checkpoint does not read back as itself")
	}
}

func mustDecode(t *testing.T, payload []byte) *evidencev1alpha1.Checkpoint {
	t.Helper()
	c, err := checkpoint.Decode(payload)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
