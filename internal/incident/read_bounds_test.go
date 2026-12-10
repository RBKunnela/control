package incident_test

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/guardana/control/internal/incident"
)

// TestTheReaderTakesAPackageAtItsBoundsAndNoMore: a package of exactly
// MaxBytes bytes is read and the same package one byte longer is refused,
// and so are a package of exactly MaxRecords lines and the same package
// with one more checkpoint its trailer counts.
func TestTheReaderTakesAPackageAtItsBoundsAndNoMore(t *testing.T) {
	in := fullInput()
	short := mustExport(t, in)
	in.Trail.File = strings.Repeat("x", len(in.Trail.File)+incident.MaxBytes-len(short))
	atBytes := mustExport(t, in)
	if len(atBytes) != incident.MaxBytes {
		t.Fatalf("the padded package is %d bytes, want %d", len(atBytes), incident.MaxBytes)
	}
	if _, err := incident.Read(atBytes); err != nil {
		t.Errorf("a package of exactly %d bytes: %v", incident.MaxBytes, err)
	}
	pastBytes := bytes.Replace(atBytes, []byte(`"file":"x`), []byte(`"file":"xx`), 1)
	if _, err := incident.Read(pastBytes); len(pastBytes) != incident.MaxBytes+1 || !errors.Is(err, incident.ErrPackage) {
		t.Errorf("a package of %d bytes: %v, want the package refused", len(pastBytes), err)
	}

	others := bytes.Count(short, []byte("\n")) - 1
	n := incident.MaxRecords - others
	atLines := mustExport(t, manyCheckpoints(n))
	if got := bytes.Count(atLines, []byte("\n")); got != incident.MaxRecords {
		t.Fatalf("the package of %d checkpoints is %d lines, want %d", n, got, incident.MaxRecords)
	}
	if _, err := incident.Read(atLines); err != nil {
		t.Errorf("a package of exactly %d lines: %v", incident.MaxRecords, err)
	}
	lines := strings.SplitAfter(string(atLines), "\n")
	trailer, checkpoint := lines[len(lines)-2], lines[len(lines)-3]
	if !strings.Contains(checkpoint, `"type":"checkpoint"`) || !strings.Contains(trailer, fmt.Sprintf(`"checkpoints":%d,`, n)) {
		t.Fatalf("the last records are %q and %q, want a checkpoint and a trailer counting %d", checkpoint, trailer, n)
	}
	more := strings.Replace(trailer, fmt.Sprintf(`"checkpoints":%d,`, n), fmt.Sprintf(`"checkpoints":%d,`, n+1), 1)
	pastLines := strings.Join(lines[:len(lines)-2], "") + checkpoint + more
	if _, err := incident.Read([]byte(pastLines)); strings.Count(pastLines, "\n") != incident.MaxRecords+1 || !errors.Is(err, incident.ErrPackage) {
		t.Errorf("a package of %d lines its trailer counts: %v, want the package refused", strings.Count(pastLines, "\n"), err)
	}
}
