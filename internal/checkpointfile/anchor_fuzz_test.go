package checkpointfile

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	evidencev1 "github.com/guardana/control/api/gen/go/guardana/control/evidence/v1"
	"github.com/guardana/control/internal/evidence/checkpoint"
)

// FuzzAnchor: no input panics the reader; an anchor it accepts holds what
// its rules allow, and written again from what was read it reads back as
// the same anchor. Writing again may only be refused for an envelope's size,
// since escaping can carry an envelope at the line bound past it.
func FuzzAnchor(f *testing.F) {
	for _, seed := range anchorSeeds(f) {
		f.Add([]byte(seed))
	}
	f.Fuzz(holdsAnchor)
}

func anchorSeeds(f *testing.F) []string {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x5a}, ed25519.SeedSize))
	line, _, err := Sign(&evidencev1.Checkpoint{PlaneId: "plane-a", TenantId: "acme", ProjectId: "orders", Sequence: 1,
		IssuedAt: timestamppb.New(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))}, key)
	if err != nil {
		f.Fatal(err)
	}
	var buf bytes.Buffer
	if err := WriteAnchor(&buf, []AnchorPlane{{Plane: "plane-a", Tenant: "acme", Project: "orders", Sequence: 1,
		Envelopes: [][]byte{line, line}, PrunedThrough: 0, HasPruneMark: true}}); err != nil {
		f.Fatal(err)
	}
	valid := buf.String()
	return []string{
		valid,
		strings.Replace(valid, `"version":"1.0"`, `"version":"2.0"`, 1),
		strings.Replace(valid, `"version":"1.0"`, `"version":"1.1"`, 1),
		strings.Replace(valid, `{"format"`, `{"note":1,"format"`, 1),
		strings.Replace(valid, `"sequence":1`, `"sequence":1.0`, 1),
		strings.Replace(valid, `,"pruned_through":0`, ``, 1),
		strings.Replace(valid, `"plane_id":"plane-a"`, `"plane_id":"plane-é"`, 1),
		`{"format":null}`,
		`[]`,
		"",
	}
}

func holdsAnchor(t *testing.T, raw []byte) {
	a, err := ReadAnchor(raw)
	if err != nil {
		if !errors.Is(err, ErrAnchor) {
			t.Fatalf("a refusal that is not ErrAnchor: %v", err)
		}
		return
	}
	if len(a.Planes) == 0 || len(a.Planes) > MaxAnchorPlanes {
		t.Fatalf("%d planes accepted", len(a.Planes))
	}
	planes, ok := rewritable(t, a)
	if !ok {
		return
	}
	var out bytes.Buffer
	if err := WriteAnchor(&out, planes); err != nil {
		t.Fatalf("an accepted anchor does not write again: %v", err)
	}
	again, err := ReadAnchor(out.Bytes())
	if err != nil {
		t.Fatalf("an anchor written again does not read: %v", err)
	}
	if !reflect.DeepEqual(normalised(a), normalised(again)) {
		t.Fatalf("read %+v, written again and read %+v", a, again)
	}
}

// rewritable is a as the writer takes it, false when an envelope written
// again is past the line bound.
func rewritable(t *testing.T, a *checkpoint.Anchor) ([]AnchorPlane, bool) {
	planes := make([]AnchorPlane, 0, len(a.Planes))
	for _, p := range a.Planes {
		if p.Sequence == 0 || len(p.Envelopes) == 0 || len(p.Envelopes) > MaxAnchorEnvelopes {
			t.Fatalf("a plane accepted at sequence %d with %d envelopes", p.Sequence, len(p.Envelopes))
		}
		lines := make([][]byte, 0, len(p.Envelopes))
		for _, env := range p.Envelopes {
			line, err := marshalEnvelope(env)
			if err != nil && strings.Contains(err.Error(), "the bound is") {
				return nil, false
			}
			if err != nil {
				t.Fatalf("an accepted envelope does not write again: %v", err)
			}
			lines = append(lines, line)
		}
		planes = append(planes, AnchorPlane{Plane: p.Plane, Tenant: p.Tenant, Project: p.Project, Sequence: p.Sequence,
			Envelopes: lines, PrunedThrough: p.PrunedThrough, HasPruneMark: p.HasPruneMark})
	}
	return planes, true
}

// normalised is a with every nil slice of its envelopes made empty, as a
// decode and an encode may tell them apart.
func normalised(a *checkpoint.Anchor) *checkpoint.Anchor {
	out := &checkpoint.Anchor{Planes: append([]checkpoint.Anchored(nil), a.Planes...)}
	for i, p := range out.Planes {
		envs := append([]checkpoint.Envelope(nil), p.Envelopes...)
		for j := range envs {
			if envs[j].Payload == nil {
				envs[j].Payload = []byte{}
			}
			if envs[j].Sig == nil {
				envs[j].Sig = []byte{}
			}
		}
		out.Planes[i].Envelopes = envs
	}
	return out
}
