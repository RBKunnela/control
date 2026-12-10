package incident_test

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/guardana/control/internal/incident"
)

// examplePreset is the preset the tree ships as an example.
const examplePreset = "../../testdata/incident/example-preset.json"

func mustPreset(t *testing.T, path string) *incident.Preset {
	t.Helper()
	raw, err := os.ReadFile(path) //nolint:gosec // G304: a file of the tree
	if err != nil {
		t.Fatal(err)
	}
	p, err := incident.ReadPreset(raw)
	if err != nil {
		t.Fatalf("ReadPreset(%s): %v", path, err)
	}
	return p
}

const smallPreset = `{"kind":"incident-preset/v1alpha1","preset_id":"p","requirements":[` +
	`{"requirement_id":"r","title":"The decisions","records":["decision","reaction_attempt"]}]}`

// verdictWords are member names that would state a verdict.
var verdictWords = []string{"pass", "passed", "fail", "failed", "compliant", "compliance", "score", "verdict", "result", "status", "met", "satisfied"}

// TestAPresetAskingForAVerdictIsRefused: a preset member or requirement
// member that names a verdict, a pass, a score or compliance is refused, as
// is any member the format does not name, another kind or version, and a
// record kind this build does not name; the near miss is read.
func TestAPresetAskingForAVerdictIsRefused(t *testing.T) {
	for _, word := range verdictWords {
		for name, doc := range map[string]string{
			"top":         strings.Replace(smallPreset, `"preset_id":"p",`, `"preset_id":"p","`+word+`":true,`, 1),
			"requirement": strings.Replace(smallPreset, `"requirement_id":"r",`, `"requirement_id":"r","`+word+`":"x",`, 1),
		} {
			if _, err := incident.ReadPreset([]byte(doc)); !errors.Is(err, incident.ErrPreset) {
				t.Errorf("a %s member %q: ReadPreset = %v, want ErrPreset", name, word, err)
			}
		}
	}
	for name, doc := range map[string]string{
		"another version":    strings.Replace(smallPreset, "v1alpha1", "v1alpha2", 1),
		"another kind":       strings.Replace(smallPreset, "incident-preset/v1alpha1", "incident-package/v1alpha1", 1),
		"a record kind none": strings.Replace(smallPreset, `"decision"`, `"compliance"`, 1),
		"a kind twice":       strings.Replace(smallPreset, `"reaction_attempt"`, `"decision"`, 1),
		"no records":         strings.Replace(smallPreset, `["decision","reaction_attempt"]`, `[]`, 1),
		"an id with spaces":  strings.Replace(smallPreset, `"requirement_id":"r"`, `"requirement_id":"r 1"`, 1),
		"a title on lines":   strings.Replace(smallPreset, `"The decisions"`, `"The\ndecisions"`, 1),
		"an id twice": strings.Replace(smallPreset, `]}]}`,
			`]},{"requirement_id":"r","title":"Again","records":["stop"]}]}`, 1),
		"a member twice":   strings.Replace(smallPreset, `"preset_id":"p",`, `"preset_id":"p","preset_id":"q",`, 1),
		"no requirements":  `{"kind":"incident-preset/v1alpha1","preset_id":"p","requirements":[]}`,
		"a byte not UTF-8": strings.Replace(smallPreset, "The decisions", "The \xffdecisions", 1),
		"an overlong":      strings.Replace(smallPreset, "The decisions", "The \xc0\xafdecisions", 1),
		"a lone surrogate": strings.Replace(smallPreset, "The decisions", `The \ud800decisions`, 1),
		"a low one first":  strings.Replace(smallPreset, "The decisions", `The \udc00\ud800decisions`, 1),
	} {
		if _, err := incident.ReadPreset([]byte(doc)); !errors.Is(err, incident.ErrPreset) {
			t.Errorf("%s: ReadPreset = %v, want ErrPreset", name, err)
		}
	}
	for _, near := range []string{smallPreset, strings.Replace(smallPreset, "The decisions", `The \ud83d\ude00 decisions \\ud800`, 1)} {
		if _, err := incident.ReadPreset([]byte(near)); err != nil {
			t.Errorf("the near miss %s: %v", near, err)
		}
	}
}

// TestAPresetAddsRecordsSourcesMissingInputsAndScopeAndNoVerdict: each
// requirement lists the records of its kinds with the input each is from,
// the inputs of its kinds missing or gapped, and the scope; no requirement
// line carries a verdict member, and no line of the package carries a pass,
// a fail, compliance or a score.
func TestAPresetAddsRecordsSourcesMissingInputsAndScopeAndNoVerdict(t *testing.T) {
	in := fullInput()
	in.Preset = mustPreset(t, examplePreset)
	in.Stops.TailBytes = 3
	in.Coverage = nil
	b := mustExport(t, in)
	p := mustRead(t, b)
	if p.Header.PresetID != "example-incident-review" || len(p.Requirements) != len(in.Preset.Requirements) {
		t.Fatalf("header %+v, %d requirements", p.Header, len(p.Requirements))
	}
	by := map[string]incident.RequirementRecord{}
	for _, r := range p.Requirements {
		by[r.RequirementID] = r
	}
	for id, r := range by {
		if r.Scope != in.Scope {
			t.Errorf("%s: scope %+v, want %+v", id, r.Scope, in.Scope)
		}
	}
	decided := by["what-was-decided"]
	if !slices.Contains(decided.Records, incident.RecordRef{Type: "event", ID: "dec-f-1", From: "trail"}) || len(decided.InputsMissing) != 0 {
		t.Errorf("what-was-decided: %+v", decided)
	}
	wantReacted(t, by["what-reacted"])
	if notSeen := by["what-was-not-seen"]; len(notSeen.Records) != 0 || !slices.Equal(notSeen.InputsMissing, []string{"coverage"}) {
		t.Errorf("what-was-not-seen: %+v", notSeen)
	}
	noVerdict(t, b)
}

// wantReacted: what reacted lists the stop from the stop list, states the
// reaction attempts and the notification delivery missing, and the stop
// list gapped.
func wantReacted(t *testing.T, reacted incident.RequirementRecord) {
	t.Helper()
	if !slices.Contains(reacted.Records, incident.RecordRef{Type: "stop", ID: "stp-f-1", From: "stops"}) ||
		!slices.Equal(reacted.InputsMissing, []string{incident.InputReactionAttempts, incident.InputNotification}) ||
		!slices.Equal(reacted.InputsGapped, []string{"stops"}) {
		t.Errorf("what-reacted: %+v", reacted)
	}
}

// noVerdict: no requirement line of package b carries a verdict member, and
// no line of it carries a pass, a fail, compliance or a score.
func noVerdict(t *testing.T, b []byte) {
	t.Helper()
	paths := memberPaths(t, b)
	for _, word := range verdictWords {
		if slices.Contains(paths["requirement"], word) {
			t.Errorf("a requirement line carries %q", word)
		}
	}
	for typ, ps := range paths {
		for _, p := range ps {
			leaf := p[strings.LastIndex(p, ".")+1:]
			if slices.Contains([]string{"pass", "passed", "fail", "failed", "compliant", "compliance", "score"}, leaf) {
				t.Errorf("a %s line carries %q", typ, p)
			}
		}
	}
}

// TestTheExamplePresetNamesEveryRecordKind: the preset the tree ships is
// read and names, across its requirements, every record kind a preset may
// name.
func TestTheExamplePresetNamesEveryRecordKind(t *testing.T) {
	p := mustPreset(t, examplePreset)
	var named []string
	for _, r := range p.Requirements {
		named = append(named, r.Kinds...)
	}
	for _, k := range []string{incident.RecordFinding, incident.RecordGroup, incident.RecordReview, incident.RecordProposal,
		incident.RecordDecision, incident.RecordApproval, incident.RecordResult, incident.RecordFindingEvent, incident.RecordPolicy,
		incident.RecordOtherEvent, incident.RecordCoverageGap, incident.RecordStop, incident.RecordCovered, incident.RecordLift,
		incident.RecordCheckpoint, incident.RecordReactionAttempt, incident.RecordNotificationDelivery} {
		if !slices.Contains(named, k) {
			t.Errorf("the example preset does not name %s", k)
		}
	}
}
