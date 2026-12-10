package incident_test

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/guardana/control/internal/incident"
)

// TestTheReaderRefuses: a package of another kind or version is refused as
// such, and one cut, altered, reordered or claiming what no input holds is
// refused; the package as written is read.
func TestTheReaderRefuses(t *testing.T) {
	good := string(mustExport(t, fullInput()))
	lines := strings.Split(strings.TrimSuffix(good, "\n"), "\n")
	last := lines[len(lines)-1]
	for name, c := range map[string]struct {
		in      string
		version bool
	}{
		"another version":            {strings.Replace(good, incident.Kind, "incident-package/v1alpha2", 1), true},
		"another kind":               {strings.Replace(good, incident.Kind, "findings-export", 1), true},
		"no kind":                    {strings.Replace(good, `"kind":"`+incident.Kind+`",`, "", 1), true},
		"no trailer":                 {strings.TrimSuffix(good, last+"\n"), false},
		"no newline at the end":      {strings.TrimSuffix(good, "\n"), false},
		"empty":                      {"", false},
		"a record dropped":           {strings.Replace(good, lines[len(lines)-2]+"\n", "", 1), false},
		"a record repeated":          {strings.Replace(good, last, lines[len(lines)-2]+"\n"+last, 1), false},
		"a header not first":         {lines[1] + "\n" + lines[0] + "\n" + strings.Join(lines[2:], "\n") + "\n", false},
		"a line after the trailer":   {good + lines[1] + "\n", false},
		"an unknown member":          {strings.Replace(good, `"type":"lift",`, `"type":"lift","arguments":"x",`, 1), false},
		"an unknown nested member":   {strings.Replace(good, `"rule_pack":{`, `"rule_pack":{"body":"x",`, 1), false},
		"a member twice":             {strings.Replace(good, `"type":"lift",`, `"type":"lift","type":"lift",`, 1), false},
		"a nested member twice":      {strings.Replace(good, `"rule_pack":{`, `"rule_pack":{"pack_id":"x",`, 1), false},
		"a null":                     {strings.Replace(good, `"type":"lift",`, `"type":"lift","note":null,`, 1), false},
		"an unknown type":            {strings.Replace(good, `"type":"lift",`, `"type":"verdict",`, 1), false},
		"a checkpoint verified":      {strings.Replace(good, `"verification":"not verified"`, `"verification":"verified"`, 1), false},
		"reaction attempts complete": {strings.Replace(good, `"input":"reaction_attempts","state":"missing","why":"a failed or unknown reaction is not stored; only stop and lift lines are"`, `"input":"reaction_attempts","state":"complete"`, 1), false},
		"delivery complete":          {strings.Replace(good, `"input":"notification_delivery","state":"missing","why":"whether a notice reached its recipient is not recorded"`, `"input":"notification_delivery","state":"complete"`, 1), false},
		"a gapped input naming none": {strings.Replace(good, `"input":"trail","file":"trail.jsonl","state":"complete"`, `"input":"trail","file":"trail.jsonl","state":"gapped"`, 1), false},
		"a state that is none":       {strings.Replace(good, `"input":"trail","file":"trail.jsonl","state":"complete"`, `"input":"trail","file":"trail.jsonl","state":"whole"`, 1), false},
		"a record from a missing input": {strings.Replace(good, `"input":"trail","file":"trail.jsonl","state":"complete"`,
			`"input":"trail","file":"trail.jsonl","state":"missing","why":"x"`, 1), false},
		"a record from no input":          {strings.Replace(good, `"from":"stops"`, `"from":"elsewhere"`, 1), false},
		"no scope":                        {strings.Replace(good, `"scope":{"finding_id":"f-1"}`, `"scope":{}`, 1), false},
		"a member in another case":        {strings.Replace(good, `"from":"stops"`, `"From":"stops"`, 1), false},
		"a nested member in another case": {strings.Replace(good, `"pack_id":`, `"Pack_id":`, 1), false},
		"a type in another case":          {strings.Replace(good, `"type":"lift",`, `"Type":"lift",`, 1), false},
		"a kind in another case":          {strings.Replace(good, `"kind":"`+incident.Kind+`"`, `"Kind":"`+incident.Kind+`"`, 1), true},
	} {
		if c.in == good {
			t.Fatalf("%s: the plant changed nothing", name)
		}
		_, err := incident.Read([]byte(c.in))
		want := incident.ErrPackage
		if c.version {
			want = incident.ErrVersion
		}
		if !errors.Is(err, want) {
			t.Errorf("%s: Read = %v, want %v", name, err, want)
		}
	}
	if _, err := incident.Read([]byte(good)); err != nil {
		t.Errorf("the package as written: %v", err)
	}
}

// manyCheckpoints is fullInput with n checkpoints in all.
func manyCheckpoints(n int) incident.Input {
	in := fullInput()
	in.Checkpoints.Entries = nil
	for i := range n {
		in.Checkpoints.Entries = append(in.Checkpoints.Entries, incident.Checkpoint{Plane: "plane-1", Tenant: tenant, Project: project,
			Sequence: uint64(i + 1), Digest: fmt.Sprintf("sha256:%064x", i)})
	}
	return in
}

// TestTheBoundsAreRefusedLoudly: a package of exactly the bound of lines or
// bytes is written, one line or byte more is refused with nothing written,
// limits past the format's bounds are refused, and with no limits given the
// format's own bound on lines holds.
func TestTheBoundsAreRefusedLoudly(t *testing.T) {
	b := mustExport(t, fullInput())
	n := bytes.Count(b, []byte("\n"))
	if got, err := incident.Export(fullInput(), incident.Limits{Records: n}); err != nil || !bytes.Equal(got, b) {
		t.Errorf("at the line bound %d: %v", n, err)
	}
	if got, err := incident.Export(fullInput(), incident.Limits{Records: n - 1}); !errors.Is(err, incident.ErrBound) || got != nil {
		t.Errorf("one line past the bound: %d bytes, %v; want ErrBound and nothing", len(got), err)
	}
	if _, err := incident.Export(fullInput(), incident.Limits{Bytes: len(b)}); err != nil {
		t.Errorf("at the byte bound %d: %v", len(b), err)
	}
	if got, err := incident.Export(fullInput(), incident.Limits{Bytes: len(b) - 1}); !errors.Is(err, incident.ErrBound) || got != nil {
		t.Errorf("one byte past the bound: %d bytes, %v; want ErrBound and nothing", len(got), err)
	}
	for _, lim := range []incident.Limits{{Records: incident.MaxRecords + 1}, {Bytes: incident.MaxBytes + 1}, {Records: -1}} {
		if _, err := incident.Export(fullInput(), lim); !errors.Is(err, incident.ErrBound) {
			t.Errorf("limits %+v: %v, want ErrBound", lim, err)
		}
	}
	others := n - 1
	if _, err := incident.Export(manyCheckpoints(incident.MaxRecords-others), incident.Limits{}); err != nil {
		t.Errorf("exactly %d lines with no limits given: %v", incident.MaxRecords, err)
	}
	if _, err := incident.Export(manyCheckpoints(incident.MaxRecords-others+1), incident.Limits{}); !errors.Is(err, incident.ErrBound) {
		t.Errorf("%d lines with no limits given: %v, want ErrBound", incident.MaxRecords+1, err)
	}
}
