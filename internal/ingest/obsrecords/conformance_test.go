package obsrecords_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	"github.com/guardana/control/internal/ingest"
	"github.com/guardana/control/internal/observe"
)

const sensorSuite = "../../../testdata/ports/sensor/cases.json"

// sensorRules are the rules this runner knows; a case of any other rule
// fails, so a rule added to the suite is never passed unread.
var sensorRules = []string{
	"valid-line", "trust-from-descriptor", "independent-refused", "supplied-id", "tenant-project", "arrival-time",
	"no-content", "ended-span", "unknown-member", "line-bound", "no-run", "text", "record", "first-reason", "batch-counts",
}

type sensorWant struct {
	DescriptorRefused string            `json:"descriptor_refused,omitempty"`
	Records           []json.RawMessage `json:"records,omitempty"`
}

type sensorCase struct {
	Rule       string            `json:"rule"`
	Case       string            `json:"case"`
	Control    bool              `json:"control,omitempty"`
	Descriptor string            `json:"descriptor"`
	Received   string            `json:"received"`
	Lines      []json.RawMessage `json:"lines"`
	Tail       *string           `json:"tail,omitempty"`
	Want       *sensorWant       `json:"want"`
}

type sensorSuiteFile struct {
	Port   string       `json:"port"`
	Format string       `json:"format"`
	About  string       `json:"about"`
	Cases  []sensorCase `json:"cases"`
}

func readSensorSuite(t *testing.T, path string) sensorSuiteFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	var doc sensorSuiteFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if doc.Port != "sensor" || doc.Format != "0.1" || len(doc.Cases) == 0 {
		t.Fatalf("port %q format %q with %d cases", doc.Port, doc.Format, len(doc.Cases))
	}
	return doc
}

// TestTheImporterPassesTheSensorSuite runs every case of the suite through
// the registry's entry for kind observation-records, as observe import does,
// and fails on a case it did not run.
func TestTheImporterPassesTheSensorSuite(t *testing.T) {
	cases := readSensorSuite(t, sensorSuite).Cases
	ran := map[string]bool{}
	for _, c := range cases {
		id := c.Rule + "/" + c.Case
		if !slices.Contains(sensorRules, c.Rule) {
			t.Errorf("%s: rule %q is not one this runner knows", id, c.Rule)
			continue
		}
		if ran[id] {
			t.Errorf("%s: two cases share this id", id)
		}
		t.Run(id, func(t *testing.T) {
			if c.Want == nil {
				t.Fatal("the case states no want")
			}
			refused, records := importCase(t, c)
			if refused != c.Want.DescriptorRefused {
				t.Fatalf("descriptor refused naming %q, want %q", refused, c.Want.DescriptorRefused)
			}
			sameRecords(t, records, c.Want.Records)
		})
		ran[id] = true
	}
	for _, c := range cases {
		if id := c.Rule + "/" + c.Case; !ran[id] {
			t.Errorf("%s: not run", id)
		}
	}
	if len(ran) != len(cases) {
		t.Errorf("ran %d case(s) of %d", len(ran), len(cases))
	}
}

// importCase reads the case's descriptor and, when it reads, imports the
// case's input at its arrival time. It returns the member a descriptor
// refusal names, or the records the import yields as log lines.
func importCase(t *testing.T, c sensorCase) (string, []json.RawMessage) {
	t.Helper()
	raw := []byte(c.Descriptor)
	desc, err := ingest.ReadDescriptor(raw)
	if err != nil {
		if !errors.Is(err, observe.ErrDescriptor) {
			t.Fatalf("ReadDescriptor = %v, want a descriptor refusal", err)
		}
		return refusedMember(err), nil
	}
	kind, ok := ingest.Lookup(desc.GetKind())
	if !ok {
		t.Fatalf("kind %q has no entry", desc.GetKind())
	}
	received, err := time.Parse(time.RFC3339Nano, c.Received)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := kind.Import(bytes.NewReader(caseInput(t, c)), desc, observe.DescriptorSHA256(raw), received)
	if err != nil {
		t.Fatalf("Import = %v", err)
	}
	var records []json.RawMessage
	for _, o := range batch.Observations {
		records = append(records, logLine(t, &observev1.Record{Record: &observev1.Record_Observation{Observation: o}}))
	}
	return "", append(records, logLine(t, &observev1.Record{Record: &observev1.Record_ImportReport{ImportReport: batch.Report}}))
}

// refusedMember is the member a descriptor refusal names: the word after
// the reader's own prefix.
func refusedMember(err error) string {
	_, rest, _ := strings.Cut(err.Error(), observe.ErrDescriptor.Error()+": ")
	member, _, _ := strings.Cut(rest, ":")
	return member
}

// caseInput is each line followed by a newline, a padded one followed by
// spaces up to its pad_to bytes first, and then the tail.
func caseInput(t *testing.T, c sensorCase) []byte {
	t.Helper()
	var in bytes.Buffer
	for _, raw := range c.Lines {
		var line string
		if err := json.Unmarshal(raw, &line); err != nil {
			var padded struct {
				Line  string `json:"line"`
				PadTo int    `json:"pad_to"`
			}
			if err := json.Unmarshal(raw, &padded); err != nil || padded.PadTo < len(padded.Line) {
				t.Fatalf("line %s is neither a string nor a line to pad: %v", raw, err)
			}
			line = padded.Line + strings.Repeat(" ", padded.PadTo-len(padded.Line))
		}
		in.WriteString(line + "\n")
	}
	if c.Tail != nil {
		in.WriteString(*c.Tail)
	}
	return in.Bytes()
}

// logLine is the record as the log writes it, which the log reads back.
func logLine(t *testing.T, r *observev1.Record) json.RawMessage {
	t.Helper()
	line, err := observe.MarshalLine(r)
	if err != nil {
		t.Fatalf("the log would refuse the record: %v", err)
	}
	if _, err := observe.UnmarshalLine(line); err != nil {
		t.Fatalf("the log would not read the record back: %v", err)
	}
	return bytes.TrimSuffix(line, []byte("\n"))
}

func sameRecords(t *testing.T, got, want []json.RawMessage) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%d record(s), want %d: %q", len(got), len(want), got)
	}
	for i := range got {
		if g, w := jsonValue(t, got[i]), jsonValue(t, want[i]); !reflect.DeepEqual(g, w) {
			t.Errorf("record %d:\n got %s\nwant %s", i, got[i], want[i])
		}
	}
}

func jsonValue(t *testing.T, raw json.RawMessage) any {
	t.Helper()
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("%s: %v", raw, err)
	}
	return v
}
