package checkpoint_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/guardana/control/internal/evidence/checkpoint"
)

// anchorAt is an anchor of plane-a at sequence holding envs.
func anchorAt(sequence uint64, envs ...checkpoint.Envelope) *checkpoint.Anchor {
	return &checkpoint.Anchor{Planes: []checkpoint.Anchored{{Plane: "plane-a", Tenant: tenant, Project: project,
		Sequence: sequence, Envelopes: envs}}}
}

func anchorVerdictOf(t *testing.T, in checkpoint.Input) checkpoint.AnchorVerdict {
	t.Helper()
	rep := verify(t, in)
	if !rep.Anchored || len(rep.Anchor) != 1 || rep.Anchor[0].Plane != "plane-a" {
		t.Fatalf("anchor results %+v, want one for plane-a", rep.Anchor)
	}
	return rep.Anchor[0].Verdict
}

// TestAnAnchorJudgesEachWayAnExportCanStandToIt: one chain sealed by
// checkpoints 1 to 3, each change to the export or the anchor with the
// verdict that change asks for.
func TestAnAnchorJudgesEachWayAnExportCanStandToIt(t *testing.T) {
	c, cps := chainFixture(t)
	fork2 := signed(t, keyA, cp("plane-a", 2, digestOf(cps[0].Payload), c.seal(1)))
	off3 := signed(t, keyA, cp("plane-a", 3, digestOf(cps[0].Payload), c.seal(3)))
	skip4 := signed(t, keyA, cp("plane-a", 4, digestOf(cps[1].Payload), c.seal(3)))
	pruned := func(in checkpoint.Input) checkpoint.Input {
		in.HeadPruned, in.Exports[0].PrunedBefore = true, 1
		return in
	}
	for name, tc := range map[string]struct {
		in   checkpoint.Input
		a    *checkpoint.Anchor
		want checkpoint.AnchorVerdict
	}{
		"the newest, whole":         {input(c.lines, cps), anchorAt(3, cps[2]), checkpoint.Matched},
		"an older one, whole":       {input(c.lines, cps), anchorAt(2, cps[1]), checkpoint.Matched},
		"the export ends below":     {input(c.lines, cps[:2]), anchorAt(3, cps[2]), checkpoint.Contradicted},
		"the anchored one in a gap": {input(c.lines, []checkpoint.Envelope{cps[0], cps[2]}), anchorAt(2, cps[1]), checkpoint.Contradicted},
		"another at its sequence":   {input(c.lines, cps), anchorAt(2, fork2), checkpoint.Contradicted},
		"a fork in the anchor":      {input(c.lines, cps), anchorAt(2, cps[1], fork2), checkpoint.Contradicted},
		"the newest does not reach": {input(c.lines, []checkpoint.Envelope{cps[0], cps[1], off3}), anchorAt(2, cps[1]), checkpoint.Contradicted},
		"another at its sequence, the next naming the anchored": {input(c.lines, []checkpoint.Envelope{cps[0], fork2, cps[2]}),
			anchorAt(2, cps[1]), checkpoint.Contradicted},
		"a gap above, the newest naming the anchored": {input(c.lines, []checkpoint.Envelope{cps[0], cps[1], skip4}),
			anchorAt(2, cps[1]), checkpoint.Contradicted},
		"a fork above, one reaching": {input(c.lines, append(slices.Clone(cps), off3)), anchorAt(2, cps[1]), checkpoint.Matched},
		"in the pruned head":         {pruned(input(c.lines, cps[1:])), anchorAt(1, cps[0]), checkpoint.NotCheckable},
		"above the pruned head":      {pruned(input(c.lines, cps[1:])), anchorAt(2, cps[1]), checkpoint.Matched},
		"below a head one marker prunes": {func() checkpoint.Input {
			in := input(c.lines, cps[1:])
			in.HeadPruned = true
			return in
		}(), anchorAt(1, cps[0]), checkpoint.Contradicted},
		"no checkpoint of the plane": {input(c.lines, nil), anchorAt(1, cps[0]), checkpoint.NotCheckable},
	} {
		t.Run(name, func(t *testing.T) {
			tc.in.Anchor = tc.a
			if got := anchorVerdictOf(t, tc.in); got != tc.want {
				t.Errorf("%s, want %s", got, tc.want)
			}
		})
	}
}

// TestAPlaneTheAnchorDoesNotHoldIsNotCheckable: two planes expected, the
// anchor holding one; and no anchor at all reports none.
func TestAPlaneTheAnchorDoesNotHoldIsNotCheckable(t *testing.T) {
	c, cps := chainFixture(t)
	in := input(c.lines, cps)
	in.Planes["plane-b"] = keyOf(keyB)
	in.Anchor = anchorAt(3, cps[2])
	rep := verify(t, in)
	want := []checkpoint.AnchorResult{{Plane: "plane-a", Verdict: checkpoint.Matched, Sequence: 3, Envelopes: 1},
		{Plane: "plane-b", Verdict: checkpoint.NotCheckable}}
	if !slices.Equal(rep.Anchor, want) {
		t.Errorf("anchor results %+v, want %+v", rep.Anchor, want)
	}
	in.Anchor = nil
	if rep := verify(t, in); rep.Anchored || rep.Anchor != nil {
		t.Errorf("no anchor given, and the report says anchored %v, %+v", rep.Anchored, rep.Anchor)
	}
}

// TestAnAnchorNamingAnotherPlaneOfOneKeyIsRefused: two planes pinned to one
// key, and an anchor stating plane-b beside plane-a's checkpoint.
func TestAnAnchorNamingAnotherPlaneOfOneKeyIsRefused(t *testing.T) {
	c, cps := chainFixture(t)
	in := input(c.lines, cps)
	in.Planes["plane-b"] = keyOf(keyA)
	in.Anchor = &checkpoint.Anchor{Planes: []checkpoint.Anchored{{Plane: "plane-b", Tenant: tenant, Project: project, Sequence: 3,
		Envelopes: []checkpoint.Envelope{cps[2]}}}}
	if _, err := checkpoint.Verify(in); !errors.Is(err, checkpoint.ErrInput) {
		t.Errorf("err %v, want ErrInput", err)
	}
	in.Anchor.Planes[0].Plane = "plane-a"
	if _, err := checkpoint.Verify(in); err != nil {
		t.Errorf("the same anchor naming plane-a: %v", err)
	}
}

// TestAnAnchorItCannotHoldToItsKeysIsRefusedAsInput: each refusal is
// ErrInput and no report.
func TestAnAnchorItCannotHoldToItsKeysIsRefusedAsInput(t *testing.T) {
	c, cps := chainFixture(t)
	flipped := cps[2]
	flipped.Sig = slices.Clone(flipped.Sig)
	flipped.Sig[0] ^= 1
	otherTenant := cp("plane-a", 1, "")
	otherTenant.TenantId = "other"
	other := signed(t, keyA, otherTenant)
	typed := cps[2]
	typed.PayloadType = "application/vnd.other+json"
	for name, a := range map[string]*checkpoint.Anchor{
		"a bad signature":       anchorAt(3, flipped),
		"signed by another key": anchorAt(3, signed(t, keyX, cp("plane-a", 3, digestOf(cps[1].Payload), c.seal(3)))),
		"another payload type":  anchorAt(3, typed),
		"a payload not decoded": anchorAt(3, checkpoint.Envelope{PayloadType: checkpoint.PayloadType, Payload: []byte("{}"), KeyID: cps[2].KeyID, Sig: cps[2].Sig}),
		"a sequence unsigned":   anchorAt(2, cps[2]),
		"a plane unsigned": {Planes: []checkpoint.Anchored{{Plane: "plane-a", Tenant: "other", Project: project, Sequence: 3,
			Envelopes: []checkpoint.Envelope{cps[2]}}}},
		"another tenant, signed": {Planes: []checkpoint.Anchored{{Plane: "plane-a", Tenant: "other", Project: project, Sequence: 1,
			Envelopes: []checkpoint.Envelope{other}}}},
		"a plane with no key": {Planes: []checkpoint.Anchored{{Plane: "plane-b", Tenant: tenant, Project: project, Sequence: 3,
			Envelopes: []checkpoint.Envelope{cps[2]}}}},
		"a plane twice":     {Planes: []checkpoint.Anchored{anchorAt(3, cps[2]).Planes[0], anchorAt(3, cps[2]).Planes[0]}},
		"no envelope":       anchorAt(3),
		"one payload twice": anchorAt(3, cps[2], cps[2]),
	} {
		t.Run(name, func(t *testing.T) {
			in := input(c.lines, cps)
			in.Anchor = a
			rep, err := checkpoint.Verify(in)
			if !errors.Is(err, checkpoint.ErrInput) || rep.Requests != nil || rep.Anchor != nil {
				t.Errorf("err %v, report %+v; want ErrInput and no report", err, rep)
			}
		})
	}
	in := input(c.lines, cps)
	in.Anchor = anchorAt(3, cps[2])
	if _, err := checkpoint.Verify(in); err != nil {
		t.Fatalf("the same anchor whole: %v", err)
	}
}

// TestAnAnchorNamesTheCheckpointsItSawThatAreGone: the checkpoints the
// anchor's log held, from past its prune mark through the anchored one,
// that lie below the export's lowest, whatever the verdict.
func TestAnAnchorNamesTheCheckpointsItSawThatAreGone(t *testing.T) {
	c, cps := chainFixture(t)
	marked := func(a *checkpoint.Anchor, through uint64) *checkpoint.Anchor {
		a.Planes[0].PrunedThrough, a.Planes[0].HasPruneMark = through, true
		return a
	}
	for name, tc := range map[string]struct {
		held     []checkpoint.Envelope
		a        *checkpoint.Anchor
		from, to uint64
	}{
		"no mark, two gone below the anchored":     {cps[2:], anchorAt(3, cps[2]), 1, 2},
		"marked through 1, one gone":               {cps[2:], marked(anchorAt(3, cps[2]), 1), 2, 2},
		"marked through 2, none gone":              {cps[2:], marked(anchorAt(3, cps[2]), 2), 0, 0},
		"none past the anchored one":               {cps[2:], anchorAt(1, cps[0]), 1, 1},
		"the anchored one gone with the one below": {cps[2:], anchorAt(2, cps[1]), 1, 2},
		"whole":                              {cps, anchorAt(3, cps[2]), 0, 0},
		"a mark at the anchored sequence":    {cps[2:], marked(anchorAt(2, cps[1]), 2), 0, 0},
		"a mark below the anchored sequence": {cps[2:], marked(anchorAt(2, cps[1]), 1), 2, 2},
		"a mark past every sequence":         {cps[2:], marked(anchorAt(3, cps[2]), ^uint64(0)), 0, 0},
		"no checkpoint of the plane":         {nil, anchorAt(3, cps[2]), 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			in := input(c.lines, tc.held)
			in.Anchor = tc.a
			rep := verify(t, in)
			if len(rep.Anchor) != 1 || rep.Anchor[0].GoneFrom != tc.from || rep.Anchor[0].GoneTo != tc.to {
				t.Errorf("%+v, want gone %d through %d", rep.Anchor, tc.from, tc.to)
			}
		})
	}
}
