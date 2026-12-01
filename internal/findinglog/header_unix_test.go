//go:build unix

package findinglog

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// TestALogOfSegmentsIsNamedByItsManifestAndHoldsNoHeader: two new logs draw
// two ids, held by their manifests, and neither writes a header line.
func TestALogOfSegmentsIsNamedByItsManifestAndHoldsNoHeader(t *testing.T) {
	a, b := logDir(t), logDir(t)
	la, lb := openLog(t, a), openLog(t, b)
	write(t, la, finding(idA, confirmed, "repeated_denial"))
	first, second := la.Manifest().LogID, lb.Manifest().LogID
	if !prefixedHex(first, "log-") || !prefixedHex(second, "log-") || first == second {
		t.Errorf("two new logs are named %q and %q, want two ids of the log id form", first, second)
	}
	mustDo(t, la.Close())
	if bytes.Contains(contents(t, livePath(a)), []byte("logHeader")) {
		t.Errorf("the log of segments holds a header: %q", contents(t, livePath(a)))
	}
	c, err := ReadDir(a)
	if err != nil || c.LogID != first || len(c.Records) != 2 || c.Records[0].GetFindingRecord() == nil {
		t.Errorf("ReadDir = %d records of log %q, %v; want the finding and the report of log %q", len(c.Records), c.LogID, err, first)
	}
	if reopened := openLog(t, a).Manifest().LogID; reopened != first {
		t.Errorf("a reopen named the log %q, want %q", reopened, first)
	}
}

// TestASingleFileWithAHeaderReadsAsBefore: the header of a single-file log
// is the first record ReadDir returns, and a file without one reads by its
// records alone.
func TestASingleFileWithAHeaderReadsAsBefore(t *testing.T) {
	dir := logDir(t)
	singleFile(t, dir, header02+finding01+report01)
	got := readAll(t, dir)
	if len(got) != 3 || got[0].GetLogHeader().GetLogId() != "log-0123456789abcdef0123456789abcdef" || got[2].GetSuperviseReport() == nil {
		t.Errorf("ReadDir = %v; want the header, the finding and the report", got)
	}
	bare := logDir(t)
	singleFile(t, bare, finding01+report01)
	if rs := readAll(t, bare); len(rs) != 2 || rs[0].GetFindingRecord() == nil {
		t.Errorf("ReadDir of a file with no header = %v; want its write", rs)
	}
}

// TestATornHeaderIsATornTail: a crash while the header was written leaves
// a tail ReadFile leaves out and leaves as it is.
func TestATornHeaderIsATornTail(t *testing.T) {
	whole := strings.TrimSuffix(header02, "\n")
	for name, tail := range map[string]string{
		"an opening":        `{"logHe`,
		"half a header":     whole[:50],
		"all but a newline": whole,
	} {
		dir := logDir(t)
		path := singleFile(t, dir, tail)
		if got := readAll(t, dir); len(got) != 0 {
			t.Errorf("%s: ReadDir = %v, want nothing", name, got)
		}
		if got := string(contents(t, path)); got != tail {
			t.Errorf("%s: the read changed the file to %q", name, got)
		}
	}
}

// TestAHeaderAnywhereButTheFirstLineIsDamaged: a single-file log holds one
// at its start at most, and a log of segments none, whole or torn.
func TestAHeaderAnywhereButTheFirstLineIsDamaged(t *testing.T) {
	whole := strings.TrimSuffix(header02, "\n")
	for name, body := range map[string]string{
		"after a write":            finding01 + report01 + header02,
		"twice":                    header02 + header02,
		"inside a write":           header02 + finding01 + header02 + report01,
		"torn after a write":       finding01 + report01 + whole[:40],
		"whole but its newline":    finding01 + report01 + whole,
		"of another version first": strings.Replace(header02, `"0.2"`, `"0.1"`, 1) + report01,
		"of an id of another form": strings.Replace(header02, "0123456789abcdef0123456789abcdef", "0123", 1),
	} {
		dir := logDir(t)
		path := singleFile(t, dir, body)
		if _, err := ReadFile(path); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: ReadFile = %v; want ErrDamaged", name, err)
		}
		if got := string(contents(t, path)); got != body {
			t.Errorf("%s: the read changed the file", name)
		}
	}
	for name, body := range map[string]string{
		"first":         header02 + finding01 + report01,
		"after a write": finding01 + report01 + header02,
		"torn first":    whole[:40],
	} {
		dir := logDir(t)
		rawLive(t, dir, body)
		if l, err := Open(cfg(dir)); !errors.Is(err, ErrDamaged) || l != nil {
			t.Errorf("%s in a live segment: Open = %v, %v; want ErrDamaged", name, l, err)
		}
		if got := string(contents(t, livePath(dir))); got != body {
			t.Errorf("%s in a live segment: the refused Open changed the file", name)
		}
	}
}

// TestALogOfSegmentsReadsNoHeaderInItsLiveSegment: a reader judges the live
// segment as the writer does, the header refused where it would stand in a
// single file.
func TestALogOfSegmentsReadsNoHeaderInItsLiveSegment(t *testing.T) {
	dir := logDir(t)
	rawLive(t, dir, header02+finding01+report01)
	if _, err := ReadLog(dir); !errors.Is(err, ErrDamaged) {
		t.Errorf("ReadLog = %v; want ErrDamaged", err)
	}
}

// TestAnUnknownSchemaIsRefusedByName: the reader names the field and never
// quotes the line.
func TestAnUnknownSchemaIsRefusedByName(t *testing.T) {
	dir := logDir(t)
	path := singleFile(t, dir, strings.Replace(finding01, `"0.1"`, `"0.7"`, 1)+report01)
	_, err := ReadFile(path)
	if !errors.Is(err, ErrDamaged) || !strings.Contains(err.Error(), "line 1, at byte 0: schema_version:") || strings.Contains(err.Error(), "0.7") {
		t.Errorf("ReadFile = %v; want ErrDamaged naming schema_version and not the value", err)
	}
}
