//go:build unix

package findinglog

import (
	"bytes"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"

	findingv1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1"
)

// laterFinding is idB's finding at 1.1 of tenant and project, carrying a
// member this build cannot name, without its newline.
func laterFinding(t *testing.T, tenant, project string) string {
	t.Helper()
	f := at(finding(idB, suspected, "outside"), "1.1")
	f.TenantId, f.ProjectId = tenant, project
	b := string(forge(t, findingRecord(f)))
	return strings.Replace(b, `"schemaVersion":"1.1"`, `"schemaVersion":"1.1","laterMember":1`, 1)
}

// report10 is a 1.0 supervise report counting n findings, newline and all.
func report10(t *testing.T, n uint64) string {
	t.Helper()
	return line(t, reportRecord(reportAt(writtenReport(n).GetSuperviseReport(), SchemaVersion10)))
}

// TestALineThatOnlyNamesALaterMinorIsDamage: each line names 1.1 to a
// reader that pulls the version out with encoding/json, and each fails a
// check this build applies to every line it reads, so it is damage to
// every reader, the writer and the export, never a later minor.
func TestALineThatOnlyNamesALaterMinorIsDamage(t *testing.T) {
	later := laterFinding(t, "tenant-a", "project-a")
	valid := strings.TrimSuffix(line(t, findingRecord(at(finding(idB, suspected, "outside"), SchemaVersion10))), "\n")
	members := strings.TrimSuffix(strings.TrimPrefix(valid, `{"findingRecord":{`), "}}")
	laterReport := strings.Replace(report10(t, 2), `"schemaVersion":"1.0"`, `"schemaVersion":"1.1"`, 1)
	for name, write := range map[string]string{
		"no body":                        `{"findingRecord":{"schemaVersion":"1.1"}}` + "\n" + report10(t, 1),
		"the version's proto name":       strings.Replace(later, `"schemaVersion"`, `"schema_version"`, 1) + "\n" + report10(t, 1),
		"a space outside a string":       strings.Replace(later, `{"findingRecord":{`, `{"findingRecord": {`, 1) + "\n" + report10(t, 1),
		"a carriage return":              later + "\r\n" + report10(t, 1),
		"1.0 and a later version after":  `{"findingRecord":{` + members + `,"schemaVersion":"1.1"}}` + "\n" + report10(t, 1),
		"1.0 and a stray proto name":     `{"findingRecord":{` + members + `,"schema_version":"1.1"}}` + "\n" + report10(t, 1),
		"a second outer member":          valid[:len(valid)-1] + `,"findingRecord":{"schemaVersion":"1.1"}}` + "\n" + report10(t, 1),
		"a record kind not known":        strings.Replace(later, `{"findingRecord":`, `{"laterRecord":`, 1) + "\n" + report10(t, 1),
		"a proto name of another member": strings.Replace(later, `"tenantId"`, `"tenant_id"`, 1) + "\n" + report10(t, 1),
		"an unnamed member twice":        strings.Replace(later, `"laterMember":1`, `"laterMember":1,"laterMember":2`, 1) + "\n" + report10(t, 1),
		"an unnamed member null":         strings.Replace(later, `"laterMember":1`, `"laterMember":null`, 1) + "\n" + report10(t, 1),
		"a member at its default":        strings.TrimSuffix(later, "}}") + `,"supervisedRunId":""}}` + "\n" + report10(t, 1),
	} {
		seg := logDir(t)
		rawLive(t, seg, line(t, findingRecord(finding0()))+line(t, writtenReport(1))+write)
		_, readErr := ReadLog(seg)
		_, exportErr := ExportDir(seg, exportQuery("", 10), io.Discard)
		single, _ := singleWithTail(t, write)
		_, fileErr := ReadFile(filepath.Join(single, FileName))
		_, fileExportErr := ExportFile(filepath.Join(single, FileName), exportQuery("", 10), io.Discard)
		for what, err := range map[string]error{
			"ReadLog": readErr, "Open": openLogAndClose(seg), "ExportDir": exportErr,
			"ReadFile": fileErr, "ExportFile": fileExportErr,
		} {
			if !errors.Is(err, ErrDamaged) || errors.Is(err, ErrVersion) {
				t.Errorf("%s: %s = %v; want ErrDamaged", name, what, err)
			}
		}
	}
	// The export alone reads past a later finding, to a later report that
	// miscounts it.
	seg := logDir(t)
	rawLive(t, seg, line(t, findingRecord(finding0()))+line(t, writtenReport(1))+later+"\n"+laterReport)
	single, _ := singleWithTail(t, later+"\n"+laterReport)
	_, dirErr := ExportDir(seg, exportQuery("", 10), io.Discard)
	_, fileErr := ExportFile(filepath.Join(single, FileName), exportQuery("", 10), io.Discard)
	for what, err := range map[string]error{"ExportDir": dirErr, "ExportFile": fileErr} {
		if !errors.Is(err, ErrDamaged) || errors.Is(err, ErrVersion) {
			t.Errorf("a later report that miscounts: %s = %v; want ErrDamaged", what, err)
		}
	}
}

// TestALaterMinorOfAnotherTenantIsDamage: a 1.1 finding holds to the log's
// binding as a 1.0 one does: the reader and the writer call it damage, and
// the export stops before it rather than counting it a gap.
func TestALaterMinorOfAnotherTenantIsDamage(t *testing.T) {
	for name, finding := range map[string]string{
		"another tenant":  laterFinding(t, "tenant-b", "project-a"),
		"another project": laterFinding(t, "tenant-a", "project-b"),
	} {
		seg := logDir(t)
		rawLive(t, seg, line(t, findingRecord(at(finding0(), SchemaVersion10)))+report10(t, 1)+finding+"\n"+report10(t, 1))
		if _, err := ReadLog(seg); !errors.Is(err, ErrBinding) || !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: ReadLog = %v; want ErrDamaged of the binding", name, err)
		}
		if err := openLogAndClose(seg); !errors.Is(err, ErrBinding) || !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: Open = %v; want ErrDamaged of the binding", name, err)
		}
		var out bytes.Buffer
		if _, err := ExportDir(seg, exportQuery("", 10), &out); !errors.Is(err, ErrBinding) || strings.Contains(out.String(), `"reason":"unsupported_version"`) {
			t.Errorf("%s: ExportDir = %v: %s; want it stopped by the binding before the line", name, err, out.String())
		}
		sealed := logDir(t)
		handSealed(t, sealed, report10(t, 0)+finding+"\n"+report10(t, 1), "")
		if err := openLogAndClose(sealed); !errors.Is(err, ErrBinding) || !errors.Is(err, ErrDamaged) {
			t.Errorf("%s in a sealed segment: Open = %v; want ErrDamaged of the binding", name, err)
		}
	}
	own := logDir(t)
	handSealed(t, own, report10(t, 0)+laterFinding(t, "tenant-a", "project-a")+"\n"+report10(t, 1), "")
	refusedAsVersion(t, "the log's own 1.1 line in a sealed segment: Open", openLogAndClose(own), "1.1")
	// The same line of the log's own tenant and project is the export's gap.
	seg := logDir(t)
	rawLive(t, seg, line(t, findingRecord(at(finding0(), SchemaVersion10)))+report10(t, 1)+laterFinding(t, "tenant-a", "project-a")+"\n"+report10(t, 1))
	var out bytes.Buffer
	if _, err := ExportDir(seg, exportQuery("", 10), &out); err != nil || !strings.Contains(out.String(), `"reason":"unsupported_version"`) {
		t.Errorf("ExportDir of the log's own 1.1 line = %v: %s; want its gap", err, out.String())
	}
}

func finding0() *findingv1.FindingRecord { return finding(idA, confirmed, "repeated_denial") }

// TestALaterMinorOfAnotherTenantAfterTheLastNewlineIsDamage: a whole 1.1
// finding after the last newline holds to the log's binding as the same
// line before it does, and the writer leaves every byte.
func TestALaterMinorOfAnotherTenantAfterTheLastNewlineIsDamage(t *testing.T) {
	head := line(t, findingRecord(finding0())) + line(t, writtenReport(1))
	for name, tail := range map[string]string{
		"another tenant":  laterFinding(t, "tenant-b", "project-a"),
		"another project": laterFinding(t, "tenant-a", "project-b"),
	} {
		dir := logDir(t)
		rawLive(t, dir, head+tail)
		before := contents(t, livePath(dir))
		err := openLogAndClose(dir)
		if after := contents(t, livePath(dir)); !bytes.Equal(after, before) {
			t.Errorf("%s: the file went from %d to %d bytes", name, len(before), len(after))
		}
		if !errors.Is(err, ErrDamaged) || !errors.Is(err, ErrBinding) || errors.Is(err, ErrVersion) {
			t.Errorf("%s: Open = %v; want ErrDamaged of the binding, not ErrVersion", name, err)
		}
	}
}

// TestTheWriterLeavesALaterWritersWholeLineAfterTheLastNewline: a whole
// line of a version this build does not read after the last newline is no
// line a crash cut, so the writer refuses the log naming the version and
// leaves every byte; a prefix of one, or a whole line that is damage, is
// still what it was.
func TestTheWriterLeavesALaterWritersWholeLineAfterTheLastNewline(t *testing.T) {
	head := line(t, findingRecord(finding0())) + line(t, writtenReport(1))
	for _, c := range []struct {
		name, tail, version string
		damaged             bool
	}{
		{"another major", `{"findingRecord":{"schemaVersion":"2.0"}}`, "2.0", false},
		{"a later minor", laterFinding(t, "tenant-a", "project-a"), "1.1", false},
		{"a later minor with no body", `{"findingRecord":{"schemaVersion":"1.1"}}`, "", true},
		{"another major cut short", `{"findingRecord":{"schemaVersion":"2.0"`, "", false},
	} {
		dir := logDir(t)
		rawLive(t, dir, head+c.tail)
		before := contents(t, livePath(dir))
		err := openLogAndClose(dir)
		after := contents(t, livePath(dir))
		switch {
		case c.version != "":
			refusedAsVersion(t, c.name+": Open", err, c.version)
			if !bytes.Equal(after, before) {
				t.Errorf("%s: the file went from %d to %d bytes", c.name, len(before), len(after))
			}
		case c.damaged:
			if !errors.Is(err, ErrDamaged) || !bytes.Equal(after, before) {
				t.Errorf("%s: Open = %v, %d to %d bytes; want ErrDamaged and the file as it was", c.name, err, len(before), len(after))
			}
		case err != nil || string(after) != head:
			t.Errorf("%s: Open = %v, %d bytes left; want the tail cut to %d", c.name, err, len(after), len(head))
		}
	}
}
