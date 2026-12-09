package main

import (
	"os"
	"strings"
	"testing"
)

const (
	sensorDescriptor = "../../internal/ingest/obsrecords/testdata/sensor.descriptor.json"
	// sensorLine is a span the fixture's outside sensor wrote in the
	// record's form, with the id the importer derives for it.
	sensorLine = `{"observation":{"schemaVersion":"0.5","observationId":"obs-33a225f5ee8a11a2007d79c2ca3ec863",` +
		`"tenantId":"tenant-a","projectId":"project-a","eventTime":"2026-12-08T09:59:30Z","stage":"STAGE_COMPLETED",` +
		`"subject":{"kind":"SUBJECT_KIND_TOOL","name":"read_file"},` +
		`"correlation":{"traceId":"4bf92f3577b34da6a3ce929d0e0e4736","spanId":"00f067aa0ba902b7"}}}`
)

// sensorTree is newObserveTree with the outside sensor's descriptor, its
// trust set to trust, and input as its lines.
func sensorTree(t *testing.T, trust, input string) observeTree {
	t.Helper()
	tr := newObserveTree(t)
	raw, err := os.ReadFile(sensorDescriptor)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, tr.source, strings.Replace(string(raw), `"TRUST_PLATFORM"`, `"`+trust+`"`, 1))
	writeFixture(t, tr.input, input)
	return tr
}

// An outside sensor's span is imported under its kind's labels, exported
// back from the log without a gap, and read again as a duplicate.
func TestObserveImportOfAnOutsideSensorsLines(t *testing.T) {
	tr := sensorTree(t, "TRUST_PLATFORM", sensorLine+"\n")
	code, stdout, stderr := invoke(t, tr.importArgs()...)
	const want = "lines_read: 1\nobserved: 1\nwritten: 1\nduplicate: 0\nconflict: 0\nrefused: 0\n"
	if code != exitOK || stderr != "" || stdout != want {
		t.Fatalf("exit %d, stderr %q, stdout\n%s\nwant 0 and\n%s", code, stderr, stdout, want)
	}
	code, stdout, stderr = invoke(t, "observe", "export", tr.log)
	if code != exitOK || !strings.Contains(stdout, `"kind":"observation-records"`) || !strings.Contains(stdout, `"schemaVersion":"0.5"`) {
		t.Fatalf("export: exit %d, stderr %q, stdout\n%s", code, stderr, stdout)
	}
	if code, stdout, stderr := invoke(t, tr.importArgs()...); code != exitOK || counted(t, stdout, "duplicate") != 1 || counted(t, stdout, "written") != 0 {
		t.Fatalf("again: exit %d, stdout %q, stderr %q; want the span a duplicate", code, stdout, stderr)
	}
}

// A refused line makes the import exit 1 with the line counted; a
// descriptor declaring independent trust is refused before anything is
// read, exit 2.
func TestObserveImportOfAnOutsideSensorRefuses(t *testing.T) {
	other := strings.Replace(sensorLine, `"tenantId":"tenant-a"`, `"tenantId":"tenant-b"`, 1)
	tr := sensorTree(t, "TRUST_PLATFORM", sensorLine+"\n"+other+"\n")
	if code, stdout, stderr := invoke(t, tr.importArgs()...); code != exitFail || counted(t, stdout, "refused") != 1 || counted(t, stdout, "written") != 1 {
		t.Errorf("a line of another tenant: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	tr = sensorTree(t, "TRUST_INDEPENDENT", sensorLine+"\n")
	code, stdout, stderr := invoke(t, tr.importArgs()...)
	if code != exitUsage || stdout != "" || !strings.Contains(stderr, `trust: TRUST_INDEPENDENT is refused for kind "observation-records"`) {
		t.Errorf("an independent descriptor: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}
