package incident_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/guardana/control/internal/incident"
)

const incidentSuite = "../../testdata/ports/incident/cases.json"

// incidentRules are the rules this runner knows; a case of any other rule
// fails, so a rule added to the suite is never passed unread.
var incidentRules = []string{"kind-version", "unknown-member", "input-state", "never-stored", "record-origin",
	"checkpoint-verification", "trailer-counts", "no-verdict", "order", "bounds", "strict-object", "input-once", "integer", "utf-8"}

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
	Insert *struct {
		Line   int    `json:"line"`
		Member string `json:"member"`
		Hex    string `json:"hex"`
	} `json:"insert,omitempty"`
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
	_, cases := loadIncidentAbout(t)
	return cases
}

func loadIncidentAbout(t *testing.T) (incidentAbout, []incidentCase) {
	t.Helper()
	raw, err := os.ReadFile(incidentSuite)
	if err != nil {
		t.Fatal(err)
	}
	var suite struct {
		Port   string         `json:"port"`
		Format string         `json:"format"`
		About  incidentAbout  `json:"about"`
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
	return suite.About, suite.Cases
}

// packageBytes is the case's records, each compacted to one line or, when
// written as a string, that string, with the bytes insert names written into
// its member, the line repeat names standing that many times and the member
// pad names lengthened to the size it names.
func (c incidentCase) packageBytes(t *testing.T) []byte {
	t.Helper()
	id := c.Rule + "/" + c.Case
	lines := c.lineBytes(t)
	if c.Insert != nil {
		lines = c.inserted(t, lines)
	}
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

// inserted is lines with the bytes insert spells in hex written at the start
// of the value of its string member; an insert that cannot be met fails the
// case.
func (c incidentCase) inserted(t *testing.T, lines [][]byte) [][]byte {
	t.Helper()
	id := c.Rule + "/" + c.Case
	b, err := hex.DecodeString(c.Insert.Hex)
	if err != nil || len(b) == 0 || c.Insert.Line < 0 || c.Insert.Line >= len(lines) {
		t.Fatalf("%s: an insert of %q into line %d", id, c.Insert.Hex, c.Insert.Line)
	}
	l := lines[c.Insert.Line]
	at := bytes.Index(l, []byte(`"`+c.Insert.Member+`":"`))
	if at < 0 {
		t.Fatalf("%s: line %d has no string member %q", id, c.Insert.Line, c.Insert.Member)
	}
	at += len(c.Insert.Member) + 4
	out := slices.Clone(lines)
	out[c.Insert.Line] = slices.Concat(l[:at:at], b, l[at:])
	return out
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

type incidentAbout struct {
	Text   string `json:"text"`
	Kind   string `json:"kind"`
	Bounds struct {
		Bytes int `json:"bytes"`
		Lines int `json:"lines"`
	} `json:"bounds"`
	Records []struct {
		Type      string          `json:"type"`
		CountedAs string          `json:"counted_as,omitempty"`
		Members   json.RawMessage `json:"members"`
	} `json:"records"`
	NeverStored []string `json:"never_stored"`
}

// TestTheIncidentSuiteStatesTheFormat holds what the suite's about states as
// data to the package: the kind, the bounds, the inputs never stored, each
// record type's members and value types and the counts member counting it,
// as Package and Trailer declare them in order, and each type's name in its
// place, as Read refuses a record after one of a later type.
func TestTheIncidentSuiteStatesTheFormat(t *testing.T) {
	a, cases := loadIncidentAbout(t)
	if a.Text == "" || a.Kind != incident.Kind || a.Bounds.Bytes != incident.MaxBytes || a.Bounds.Lines != incident.MaxRecords {
		t.Errorf("about states kind %q and bounds %+v, the package %q, %d bytes and %d lines", a.Kind, a.Bounds, incident.Kind,
			incident.MaxBytes, incident.MaxRecords)
	}
	if want := []string{incident.InputReactionAttempts, incident.InputNotification}; !slices.Equal(a.NeverStored, want) {
		t.Errorf("never_stored %v, the package's %v", a.NeverStored, want)
	}
	types := incidentRecordTypes()
	if len(a.Records) != len(types) {
		t.Fatalf("records lists %d types, the package %d", len(a.Records), len(types))
	}
	for i, r := range a.Records {
		var got any
		if err := json.Unmarshal(r.Members, &got); err != nil {
			t.Fatal(err)
		}
		if want := normalJSON(t, incidentFields(types[i])); !reflect.DeepEqual(got, want) {
			t.Errorf("records[%d] %s: members %s, the package's %s", i, r.Type, r.Members, mustJSON(t, want))
		}
		if counted := incidentCountedAs(i, len(types)); r.CountedAs != counted {
			t.Errorf("records[%d] %s: counted_as %q, the trailer counts it as %q", i, r.Type, r.CountedAs, counted)
		}
	}
	checkIncidentTypeNames(t, a, cases)
}

// incidentCountedAs is the member of a trailer's counts that counts the
// records of type i of n, or "" for the header and the trailer.
func incidentCountedAs(i, n int) string {
	if i == 0 || i == n-1 {
		return ""
	}
	name, _, _ := strings.Cut(reflect.TypeFor[incident.Counts]().Field(i-1).Tag.Get("json"), ",")
	return name
}

// incidentRecordTypes is the Go type of each record, the header and the
// trailer included, in the order Package declares them.
func incidentRecordTypes() []reflect.Type {
	pkg := reflect.TypeFor[incident.Package]()
	types := make([]reflect.Type, 0, pkg.NumField()+1)
	for i := range pkg.NumField() {
		f := pkg.Field(i).Type
		if f.Kind() == reflect.Slice {
			f = f.Elem()
		}
		types = append(types, f)
	}
	return append(types, reflect.TypeFor[incident.Trailer]())
}

// checkIncidentTypeNames holds each record type's name to its place: the
// first and last lines of a control are the first and last types, and a
// record of each type right after one of the next type is out of order.
func checkIncidentTypeNames(t *testing.T, a incidentAbout, cases []incidentCase) {
	t.Helper()
	i := slices.IndexFunc(cases, func(c incidentCase) bool { return c.Control })
	if i < 0 {
		t.Fatal("the suite holds no control")
	}
	lines := cases[i].Lines
	typeOf := func(raw json.RawMessage) string {
		var probe struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(raw, &probe); err != nil {
			t.Fatal(err)
		}
		return probe.Type
	}
	if first, last := typeOf(lines[0]), typeOf(lines[len(lines)-1]); first != a.Records[0].Type || last != a.Records[len(a.Records)-1].Type {
		t.Errorf("a control runs from a %q record to a %q one, about from %q to %q", first, last, a.Records[0].Type, a.Records[len(a.Records)-1].Type)
	}
	header := append([]byte(nil), lines[0]...)
	for k := 1; k+1 < len(a.Records); k++ {
		earlier, later := a.Records[k].Type, a.Records[k+1].Type
		raw := fmt.Sprintf("%s\n{\"type\":%q}\n{\"type\":%q}\n", compactJSON(t, header), later, earlier)
		_, err := incident.Read([]byte(raw))
		if err == nil || !strings.Contains(err.Error(), "line 3: a \""+earlier+"\" record out of order") {
			t.Errorf("a %s record after a %s record: %v, want it out of order at line 3", earlier, later, err)
		}
	}
}

func incidentFields(t reflect.Type) map[string]any {
	out := map[string]any{}
	for i := range t.NumField() {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		out[name] = incidentShape(f.Type)
	}
	return out
}

func incidentShape(t reflect.Type) any {
	switch t.Kind() {
	case reflect.Pointer:
		return incidentShape(t.Elem())
	case reflect.String:
		return "string"
	case reflect.Int, reflect.Int64:
		return "int64"
	case reflect.Uint64:
		return "uint64"
	case reflect.Uint32:
		return "uint32"
	case reflect.Slice:
		if t.Elem().Kind() == reflect.String {
			return "strings"
		}
		return map[string]any{"objects": incidentFields(t.Elem())}
	case reflect.Struct:
		return map[string]any{"object": incidentFields(t)}
	}
	return "a Go type no about names: " + t.String()
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func normalJSON(t *testing.T, v any) any {
	t.Helper()
	var out any
	if err := json.Unmarshal([]byte(mustJSON(t, v)), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func compactJSON(t *testing.T, raw []byte) string {
	t.Helper()
	var b bytes.Buffer
	if err := json.Compact(&b, raw); err != nil {
		t.Fatal(err)
	}
	return b.String()
}
