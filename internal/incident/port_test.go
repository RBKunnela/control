package incident_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"testing"

	"github.com/guardana/control/internal/incident"
)

const incidentSuite = "../../testdata/ports/incident/cases.json"

// incidentRules are the rules this runner knows; a case of any other rule
// fails, so a rule added to the suite is never passed unread.
var incidentRules = []string{"kind-version", "unknown-member", "input-state", "never-stored", "record-origin",
	"checkpoint-verification", "trailer-counts", "no-verdict", "order", "bounds", "strict-object", "input-once"}

type incidentCase struct {
	Rule    string            `json:"rule"`
	Case    string            `json:"case"`
	Control bool              `json:"control,omitempty"`
	Lines   []json.RawMessage `json:"lines"`
	Repeat  *struct {
		Line  int `json:"line"`
		Times int `json:"times"`
	} `json:"repeat,omitempty"`
	Pad *struct {
		Line   int    `json:"line"`
		Member string `json:"member"`
		Bytes  int    `json:"bytes"`
	} `json:"pad,omitempty"`
	Want struct {
		Refused string            `json:"refused,omitempty"`
		Inputs  map[string]string `json:"inputs,omitempty"`
	} `json:"want"`
}

// TestTheIncidentPortSuite reads every case of the suite as a package and
// holds the reader to its want: the refusal named, or the input states
// named; a control is always read. A case of a rule this runner does not
// know, or a suite of another port or format, fails.
func TestTheIncidentPortSuite(t *testing.T) {
	cases := loadIncidentSuite(t)
	ran := 0
	for _, c := range cases {
		id := c.Rule + "/" + c.Case
		if !slices.Contains(incidentRules, c.Rule) {
			t.Errorf("%s: a rule this runner does not know", id)
			continue
		}
		if (c.Want.Refused == "") == (len(c.Want.Inputs) == 0) || c.Control != (c.Want.Refused == "") {
			t.Errorf("%s: want names neither or both of a refusal and input states, or a control that is refused", id)
			continue
		}
		p, err := incident.Read(c.packageBytes(t))
		for _, problem := range c.problems(p, err) {
			t.Errorf("%s: %s", id, problem)
		}
		ran++
	}
	if ran != len(cases) {
		t.Errorf("ran %d of %d cases", ran, len(cases))
	}
}

func loadIncidentSuite(t *testing.T) []incidentCase {
	t.Helper()
	raw, err := os.ReadFile(incidentSuite)
	if err != nil {
		t.Fatal(err)
	}
	var suite struct {
		Port   string         `json:"port"`
		Format string         `json:"format"`
		About  string         `json:"about"`
		Cases  []incidentCase `json:"cases"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&suite); err != nil {
		t.Fatal(err)
	}
	if suite.Port != "incident" || suite.Format != "0.1" || len(suite.Cases) == 0 {
		t.Fatalf("suite of port %q in format %q with %d cases", suite.Port, suite.Format, len(suite.Cases))
	}
	return suite.Cases
}

// packageBytes is the case's records, each compacted to one line or, when
// written as a string, that string, with the line repeat names standing
// that many times and the member pad names lengthened to the size it names.
func (c incidentCase) packageBytes(t *testing.T) []byte {
	t.Helper()
	id := c.Rule + "/" + c.Case
	lines := c.lineBytes(t)
	if c.Repeat != nil && (c.Repeat.Line < 0 || c.Repeat.Line >= len(lines) || c.Repeat.Times < 1 || c.Repeat.Times > incident.MaxRecords+1) {
		t.Fatalf("%s: a repeat of line %d %d times", id, c.Repeat.Line, c.Repeat.Times)
	}
	if c.Pad != nil {
		lines = c.padded(t, lines)
	}
	var pkg bytes.Buffer
	for i, l := range lines {
		times := 1
		if c.Repeat != nil && c.Repeat.Line == i {
			times = c.Repeat.Times
		}
		for range times {
			pkg.Write(l)
			pkg.WriteByte('\n')
		}
	}
	return pkg.Bytes()
}

// lineBytes is each of the case's lines compacted, or the string it is
// written as.
func (c incidentCase) lineBytes(t *testing.T) [][]byte {
	t.Helper()
	lines := make([][]byte, len(c.Lines))
	for i, l := range c.Lines {
		var raw string
		if err := json.Unmarshal(l, &raw); err == nil {
			lines[i] = []byte(raw)
			continue
		}
		var line bytes.Buffer
		if err := json.Compact(&line, l); err != nil {
			t.Fatalf("%s/%s: %v", c.Rule, c.Case, err)
		}
		lines[i] = line.Bytes()
	}
	return lines
}

// padded is lines with the string member pad names lengthened by x, so the
// package, its repeated line repeated, is pad's size; a pad that cannot be
// met fails the case.
func (c incidentCase) padded(t *testing.T, lines [][]byte) [][]byte {
	t.Helper()
	id := c.Rule + "/" + c.Case
	size := 0
	for i, l := range lines {
		times := 1
		if c.Repeat != nil && c.Repeat.Line == i {
			times = c.Repeat.Times
		}
		size += (len(l) + 1) * times
	}
	if c.Pad.Line < 0 || c.Pad.Line >= len(lines) || c.Repeat != nil && c.Repeat.Line == c.Pad.Line || c.Pad.Bytes > incident.MaxBytes+1 {
		t.Fatalf("%s: a pad of line %d to %d bytes", id, c.Pad.Line, c.Pad.Bytes)
	}
	at := bytes.Index(lines[c.Pad.Line], []byte(`"`+c.Pad.Member+`":"`))
	if at < 0 || c.Pad.Bytes < size {
		t.Fatalf("%s: line %d has no string member %q, or the package is already %d bytes", id, c.Pad.Line, c.Pad.Member, size)
	}
	at += len(c.Pad.Member) + 4
	l := lines[c.Pad.Line]
	lines[c.Pad.Line] = slices.Concat(l[:at:at], bytes.Repeat([]byte("x"), c.Pad.Bytes-size), l[at:])
	return lines
}

// problems is how what Read returned differs from the case's want.
func (c incidentCase) problems(p *incident.Package, err error) []string {
	switch c.Want.Refused {
	case "version":
		if !errors.Is(err, incident.ErrVersion) {
			return []string{fmt.Sprintf("Read = %v, want the version refusal", err)}
		}
		return nil
	case "package":
		if !errors.Is(err, incident.ErrPackage) || errors.Is(err, incident.ErrVersion) {
			return []string{fmt.Sprintf("Read = %v, want the package refusal", err)}
		}
		return nil
	case "":
	default:
		return []string{fmt.Sprintf("a refusal %q this runner does not know", c.Want.Refused)}
	}
	if err != nil {
		return []string{fmt.Sprintf("Read = %v, want it read", err)}
	}
	states := map[string]string{}
	for _, in := range p.Inputs {
		states[in.ID] = in.State
	}
	var out []string
	for input, want := range c.Want.Inputs {
		if states[input] != want {
			out = append(out, fmt.Sprintf("input %s is %q, want %q", input, states[input], want))
		}
	}
	return out
}
