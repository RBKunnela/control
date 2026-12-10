package detector_test

import (
	"bytes"
	"strconv"
	"strings"
	"testing"
	"time"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/detector"
	"github.com/guardana/control/internal/findinglog"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

const (
	batchRun = "run-0123456789abcdef0123456789abcdef"
	heur     = controlv1.FindingSource_FINDING_SOURCE_HEURISTIC
)

// acmeFinding is a finding of acme-scan under the admitted descriptor d, of
// rule SECRET_IN_ARGS about anchor, claiming source, under its id.
func acmeFinding(d detector.Descriptor, source controlv1.FindingSource, anchor ...string) *findingv1alpha1.FindingRecord {
	pack := d.RulePack()
	return &findingv1alpha1.FindingRecord{
		SchemaVersion: "0.4", TenantId: "t1", ProjectId: "A",
		Escalation: findingv1alpha1.Escalation_ESCALATION_ALERT,
		Refs: []*findingv1alpha1.Reference{{Ref: &findingv1alpha1.Reference_Event{
			Event: &findingv1alpha1.EventRef{EventId: "e1", RequestId: "q1"}}}},
		Detector: &findingv1alpha1.DetectorRef{DetectorId: d.DetectorID(), Version: "4.2", DescriptorDigest: d.Digest(),
			RulePack: &findingv1alpha1.RulePackRef{PackId: pack.ID, Version: pack.Version, Digest: pack.Digest}},
		Anchor: anchor,
		Finding: &controlv1.Finding{
			FindingId: detector.ID(d.DetectorID(), "t1", "A", batchRun, "SECRET_IN_ARGS", "1", anchor),
			RuleId:    "SECRET_IN_ARGS", RuleVersion: "1", RunId: batchRun, Source: source,
			Severity: controlv1.FindingSeverity_FINDING_SEVERITY_HIGH, Verdict: controlv1.FindingVerdict_FINDING_VERDICT_SUSPECTED,
		},
	}
}

// batchMembers is a batch's members for d at sequence seq; findings are
// spelled by protojson.
func batchMembers(t *testing.T, d detector.Descriptor, seq int64, fs ...*findingv1alpha1.FindingRecord) map[string]string {
	t.Helper()
	items := make([]string, 0, len(fs))
	for _, f := range fs {
		raw, err := protojson.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		items = append(items, string(raw))
	}
	return map[string]string{
		"kind": strconv.Quote(detector.BatchKind), "tenant_id": `"t1"`, "project_id": `"A"`,
		"descriptor_digest": strconv.Quote(d.Digest()), "sequence": strconv.FormatInt(seq, 10),
		"findings": "[" + strings.Join(items, ",") + "]",
	}
}

func batchBody(members map[string]string) []byte {
	parts := make([]string, 0, len(members))
	for k, v := range members {
		parts = append(parts, strconv.Quote(k)+":"+v)
	}
	return []byte("{" + strings.Join(parts, ",") + "}")
}

// signedBatch is members signed by signer under keyid.
func signedBatch(t *testing.T, members map[string]string, signer, keyid string) []byte {
	t.Helper()
	return envelope(t, detector.BatchPayloadType, batchBody(members), signer, keyid)
}

func acmeBatch(t *testing.T, d detector.Descriptor, seq int64, fs ...*findingv1alpha1.FindingRecord) []byte {
	t.Helper()
	return signedBatch(t, batchMembers(t, d, seq, fs...), "acme", idOf("acme"))
}

func TestABatchOfTheAdmittedDetectorIsAccepted(t *testing.T) {
	a := admitted(t)
	f1, f2 := acmeFinding(a.Descriptor(), heur, "q1"), acmeFinding(a.Descriptor(), controlv1.FindingSource_FINDING_SOURCE_MODEL, "q2")
	v := detector.VerifyBatch(acmeBatch(t, a.Descriptor(), 1, f1, f2), a, 0, midway, findinglog.CheckFinding)
	if v.State() != detector.BatchAccepted || v.Sequence() != 1 {
		t.Fatalf("%s at sequence %d", v.State(), v.Sequence())
	}
	got := v.Findings()
	if len(got) != 2 || !proto.Equal(got[0], f1) || !proto.Equal(got[1], f2) {
		t.Fatalf("findings %v", got)
	}
	got[0].TenantId = "changed"
	if v.Findings()[0].GetTenantId() != "t1" {
		t.Errorf("a caller's write reached the verdict's findings")
	}
}

// TestTheZeroVerdictAcceptsNothing: no admitted descriptor, no checker, a
// negative last sequence, and a descriptor past its window are unknown.
func TestTheZeroVerdictAcceptsNothing(t *testing.T) {
	a := admitted(t)
	raw := acmeBatch(t, a.Descriptor(), 1, acmeFinding(a.Descriptor(), heur, "q1"))
	late := reader()
	late.Now = expiresAt
	expired := detector.Verify(routeSigned(t, descriptorBody()), routeTrust(), late)
	for name, v := range map[string]detector.BatchVerdict{
		"zero":                   {},
		"no admission":           detector.VerifyBatch(raw, detector.Admission{}, 0, midway, findinglog.CheckFinding),
		"an expired descriptor":  detector.VerifyBatch(raw, expired, 0, midway, findinglog.CheckFinding),
		"no checker":             detector.VerifyBatch(raw, a, 0, midway, nil),
		"a negative last number": detector.VerifyBatch(raw, a, -1, midway, findinglog.CheckFinding),
	} {
		if v.State() != detector.BatchUnknown || v.Findings() != nil || v.Sequence() != 0 {
			t.Errorf("%s: %s", name, v.State())
		}
	}
}

// TestASequenceAtOrBelowTheLastIsAReplay, at equal and lower sequences.
func TestASequenceAtOrBelowTheLastIsAReplay(t *testing.T) {
	a := admitted(t)
	f := acmeFinding(a.Descriptor(), heur, "q1")
	for _, c := range []struct {
		seq  int64
		want detector.BatchState
	}{{4, detector.BatchReplay}, {5, detector.BatchReplay}, {6, detector.BatchAccepted}} {
		if v := detector.VerifyBatch(acmeBatch(t, a.Descriptor(), c.seq, f), a, 5, midway, findinglog.CheckFinding); v.State() != c.want {
			t.Errorf("sequence %d after 5: %s, want %s", c.seq, v.State(), c.want)
		}
	}
}

// TestOnlyTheDescriptorsKeySignsABatch: another key under its own id or the
// detector's, the route key, and a body changed after signing.
func TestOnlyTheDescriptorsKeySignsABatch(t *testing.T) {
	a := admitted(t)
	members := batchMembers(t, a.Descriptor(), 1, acmeFinding(a.Descriptor(), heur, "q1"))
	changed := signedBatch(t, members, "acme", idOf("acme"))
	env, err := parseEnvelope(changed)
	if err != nil {
		t.Fatal(err)
	}
	env.Payload = bytes.Replace(env.Payload, []byte(`"sequence":1`), []byte(`"sequence":9`), 1)
	for name, raw := range map[string][]byte{
		"another key under its own id":    signedBatch(t, members, "mallory", idOf("mallory")),
		"another key under acme's id":     signedBatch(t, members, "mallory", idOf("acme")),
		"the route key":                   signedBatch(t, members, "route", idOf("route")),
		"a sequence raised after signing": marshal(t, env),
	} {
		if v := detector.VerifyBatch(raw, a, 0, midway, findinglog.CheckFinding); v.State() != detector.BatchBadSignature {
			t.Errorf("%s: %s, want bad signature", name, v.State())
		}
	}
}

func TestABatchForAnotherProjectOrDescriptorIsRefused(t *testing.T) {
	a := admitted(t)
	f := acmeFinding(a.Descriptor(), heur, "q1")
	for name, c := range map[string]struct {
		key, value string
		want       detector.BatchState
	}{
		"another project":    {"project_id", `"B"`, detector.BatchWrongScope},
		"another tenant":     {"tenant_id", `"t2"`, detector.BatchWrongScope},
		"another descriptor": {"descriptor_digest", `"sha256:` + strings.Repeat("4", 64) + `"`, detector.BatchWrongDescriptor},
	} {
		m := batchMembers(t, a.Descriptor(), 1, f)
		m[c.key] = c.value
		if v := detector.VerifyBatch(signedBatch(t, m, "acme", idOf("acme")), a, 0, midway, findinglog.CheckFinding); v.State() != c.want {
			t.Errorf("%s: %s, want %s", name, v.State(), c.want)
		}
	}
}

// TestEveryCapPair: a descriptor capping at each source, a finding claiming
// each, the expected verdict written out.
func TestEveryCapPair(t *testing.T) {
	d, h, m := controlv1.FindingSource_FINDING_SOURCE_DETERMINISTIC, heur, controlv1.FindingSource_FINDING_SOURCE_MODEL
	names := map[controlv1.FindingSource]string{d: "FINDING_SOURCE_DETERMINISTIC", h: "FINDING_SOURCE_HEURISTIC", m: "FINDING_SOURCE_MODEL"}
	accepted := map[[2]controlv1.FindingSource]bool{
		{d, d}: true, {d, h}: false, {d, m}: false,
		{h, d}: true, {h, h}: true, {h, m}: false,
		{m, d}: true, {m, h}: true, {m, m}: true,
	}
	for pair, ok := range accepted {
		claim, highest := pair[0], pair[1]
		a := detector.Verify(routeSigned(t, with(descriptorBody(), map[string]any{"highest_source": names[highest]})), routeTrust(), reader())
		v := detector.VerifyBatch(acmeBatch(t, a.Descriptor(), 1, acmeFinding(a.Descriptor(), claim, "q1")), a, 0, midway, findinglog.CheckFinding)
		want := detector.BatchFindingRefused
		if ok {
			want = detector.BatchAccepted
		}
		if _, cause := v.Refused(); v.State() != want || (!ok && cause != detector.FindingAboveCap) {
			t.Errorf("claim %s under cap %s: %s (%s)", names[claim], names[highest], v.State(), cause)
		}
	}
}

// TestAFindingIsRefusedForEachDefect: one change to the second of two
// findings refuses the batch, naming that finding and the cause.
func TestAFindingIsRefusedForEachDefect(t *testing.T) {
	a := admitted(t)
	cases := map[string]struct {
		edit func(*findingv1alpha1.FindingRecord)
		want detector.FindingCause
	}{
		"its anchor after its id":       {func(f *findingv1alpha1.FindingRecord) { f.Anchor = []string{"q3"} }, detector.FindingIDMismatch},
		"its run after its id":          {func(f *findingv1alpha1.FindingRecord) { f.Finding.RunId = "run-ffffffffffffffffffffffffffffffff" }, detector.FindingIDMismatch},
		"its rule version after its id": {func(f *findingv1alpha1.FindingRecord) { f.Finding.RuleVersion = "2" }, detector.FindingIDMismatch},
		"another project":               {func(f *findingv1alpha1.FindingRecord) { f.ProjectId = "B" }, detector.FindingWrongScope},
		"the built-in detector's name":  {func(f *findingv1alpha1.FindingRecord) { f.Detector.DetectorId = detector.Builtin }, detector.FindingWrongDetector},
		"another descriptor's digest":   {func(f *findingv1alpha1.FindingRecord) { f.Detector.DescriptorDigest = packDigest }, detector.FindingWrongDetector},
		"another rule pack version":     {func(f *findingv1alpha1.FindingRecord) { f.Detector.RulePack.Version = "8" }, detector.FindingWrongDetector},
		"no detector version":           {func(f *findingv1alpha1.FindingRecord) { f.Detector.Version = "" }, detector.FindingWrongDetector},
		"no detector":                   {func(f *findingv1alpha1.FindingRecord) { f.Detector = nil }, detector.FindingWrongDetector},
		"a supervised run":              {func(f *findingv1alpha1.FindingRecord) { f.SupervisedRunId = batchRun }, detector.FindingRefused},
		"a procedure": {func(f *findingv1alpha1.FindingRecord) {
			f.Procedure = &findingv1alpha1.ProcedureRef{ProcedureId: "refund", Version: "1"}
		}, detector.FindingRefused},
		"confirmed on an observation": {func(f *findingv1alpha1.FindingRecord) {
			f.Finding.Verdict = controlv1.FindingVerdict_FINDING_VERDICT_CONFIRMED
			f.Refs = []*findingv1alpha1.Reference{{Ref: &findingv1alpha1.Reference_Observation{
				Observation: &findingv1alpha1.ObservationRef{SourceId: "s", ObservationId: "obs-0123456789abcdef0123456789abcdef"}}}}
		}, detector.FindingRefused},
	}
	for name, c := range cases {
		bad := acmeFinding(a.Descriptor(), heur, "q2")
		c.edit(bad)
		v := detector.VerifyBatch(acmeBatch(t, a.Descriptor(), 1, acmeFinding(a.Descriptor(), heur, "q1"), bad), a, 0, midway, findinglog.CheckFinding)
		i, cause := v.Refused()
		if v.State() != detector.BatchFindingRefused || i != 1 || cause != c.want || v.Findings() != nil {
			t.Errorf("%s: %s at %d for %s, want %s", name, v.State(), i, cause, c.want)
		}
	}
}

// TestABatchNamesAFindingOnce: a finding twice, and one id under two
// verdicts, refuse the batch at the second; two ids are the control.
func TestABatchNamesAFindingOnce(t *testing.T) {
	a := admitted(t)
	f := acmeFinding(a.Descriptor(), heur, "q1")
	confirmed := proto.CloneOf(f)
	confirmed.Finding.Verdict = controlv1.FindingVerdict_FINDING_VERDICT_CONFIRMED
	for name, second := range map[string]*findingv1alpha1.FindingRecord{"the same finding": f, "the same id, confirmed": confirmed} {
		v := detector.VerifyBatch(acmeBatch(t, a.Descriptor(), 1, f, second), a, 0, midway, findinglog.CheckFinding)
		if i, cause := v.Refused(); v.State() != detector.BatchFindingRefused || i != 1 || cause != detector.FindingDuplicateID {
			t.Errorf("%s: %s at %d for %s, want the second refused as a duplicate id", name, v.State(), i, cause)
		}
	}
	other := acmeFinding(a.Descriptor(), heur, "q2")
	if v := detector.VerifyBatch(acmeBatch(t, a.Descriptor(), 1, f, other), a, 0, midway, findinglog.CheckFinding); v.State() != detector.BatchAccepted {
		t.Errorf("two ids: %s", v.State())
	}
}

// TestABatchIsJudgedWithinItsDescriptorsWindow: an admission kept from
// midway accepts from not_before up to expires_at, excluded, and nothing at
// the zero time.
func TestABatchIsJudgedWithinItsDescriptorsWindow(t *testing.T) {
	a := admitted(t)
	raw := acmeBatch(t, a.Descriptor(), 1, acmeFinding(a.Descriptor(), heur, "q1"))
	for _, c := range []struct {
		at   time.Time
		want detector.BatchState
	}{
		{notBefore.Add(-time.Second), detector.BatchOutsideWindow},
		{notBefore, detector.BatchAccepted},
		{expiresAt.Add(-time.Second), detector.BatchAccepted},
		{expiresAt, detector.BatchOutsideWindow},
		{expiresAt.Add(time.Hour), detector.BatchOutsideWindow},
		{time.Time{}, detector.BatchUnknown},
	} {
		v := detector.VerifyBatch(raw, a, 0, c.at, findinglog.CheckFinding)
		if v.State() != c.want || (c.want != detector.BatchAccepted && v.Findings() != nil) {
			t.Errorf("at %v: %s, want %s", c.at, v.State(), c.want)
		}
	}
}

func TestABatchOutOfShapeIsMalformed(t *testing.T) {
	a := admitted(t)
	f := acmeFinding(a.Descriptor(), heur, "q1")
	set := func(k, v string) []byte {
		m := batchMembers(t, a.Descriptor(), 1, f)
		if v == "" {
			delete(m, k)
		} else {
			m[k] = v
		}
		return signedBatch(t, m, "acme", idOf("acme"))
	}
	good := acmeBatch(t, a.Descriptor(), 1, f)
	cases := map[string][]byte{
		"another kind":                 set("kind", `"detector-batch/v1alpha2"`),
		"an unknown member":            set("plane_id", `"p"`),
		"no sequence":                  set("sequence", ""),
		"a sequence of zero":           set("sequence", "0"),
		"a sequence as a string":       set("sequence", `"1"`),
		"no findings":                  set("findings", "[]"),
		"findings not an array":        set("findings", "{}"),
		"a finding with a member more": set("findings", `[{"schemaVersion":"0.4","plane":"p"}]`),
		"a finding that is a string":   set("findings", `["x"]`),
		"a batch payload type":         envelope(t, detector.DescriptorPayloadType, batchBody(batchMembers(t, a.Descriptor(), 1, f)), "acme", idOf("acme")),
		"two signatures":               twoSignatures(t, good),
		"an envelope past the bound":   padded(t, good, detector.MaxBatchFileBytes+1),
		"too many findings":            acmeBatch(t, a.Descriptor(), 1, many(a.Descriptor(), detector.MaxBatchFindings+1)...),
	}
	for name, raw := range cases {
		if v := detector.VerifyBatch(raw, a, 0, midway, findinglog.CheckFinding); v.State() != detector.BatchMalformed {
			t.Errorf("%s: %s, want malformed", name, v.State())
		}
	}
	for name, raw := range map[string][]byte{
		"an envelope at the bound": padded(t, good, detector.MaxBatchFileBytes),
		"findings at the bound":    acmeBatch(t, a.Descriptor(), 1, many(a.Descriptor(), detector.MaxBatchFindings)...),
	} {
		if v := detector.VerifyBatch(raw, a, 0, midway, findinglog.CheckFinding); v.State() != detector.BatchAccepted {
			t.Errorf("%s: %s, want accepted", name, v.State())
		}
	}
}

func many(d detector.Descriptor, n int) []*findingv1alpha1.FindingRecord {
	out := make([]*findingv1alpha1.FindingRecord, 0, n)
	for i := range n {
		out = append(out, acmeFinding(d, heur, "q"+strconv.Itoa(i)))
	}
	return out
}

func TestStatesAndCausesAreNamed(t *testing.T) {
	if detector.BatchReplay.String() != "replay" || detector.BatchState(99).String() != "unknown" ||
		detector.FindingAboveCap.String() != "above_cap" || detector.FindingCause(99).String() != "refused" ||
		detector.StateSerialReused.String() != "serial_reused" || detector.BatchOutsideWindow.String() != "outside_window" ||
		detector.FindingDuplicateID.String() != "duplicate_id" {
		t.Errorf("names: %s %s %s %s %s", detector.BatchReplay, detector.BatchState(99), detector.FindingAboveCap,
			detector.FindingCause(99), detector.StateSerialReused)
	}
}
