package observe

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// The 0.x record schemas, read with their exactness gate: a 0.x record is
// the latest of them whose members it carries: SchemaVersion05 for a record
// of a source of kind observation-records, SchemaVersion04 for a process or
// an import report naming kind host-process-events, SchemaVersion03 for a
// connection, refusals by reason, callers dropped or a source's kind,
// SchemaVersion02 for an import report naming runs in doubt, and
// SchemaVersion otherwise.
const (
	SchemaVersion   = "0.1"
	SchemaVersion02 = "0.2"
	SchemaVersion03 = "0.3"
	SchemaVersion04 = "0.4"
	SchemaVersion05 = "0.5"
)

// SchemaVersion10 is the version every record this build writes carries. It
// holds every member of SchemaVersion to SchemaVersion05, so a 1.0 record may
// carry any of them.
const SchemaVersion10 = "1.0"

// recordSchemas are the 0.x record schemas, oldest first.
var recordSchemas = []string{SchemaVersion, SchemaVersion02, SchemaVersion03, SchemaVersion04, SchemaVersion05}

// The source descriptor schemas: descriptorSchema03 exactly when the
// descriptor carries host_process_events, descriptorSchema02 exactly when it
// carries egress_access_log.
const (
	descriptorSchema01 = "0.1"
	descriptorSchema02 = "0.2"
	descriptorSchema03 = "0.3"
)

// descriptorSchemas are the source descriptor schemas, oldest first.
var descriptorSchemas = []string{descriptorSchema01, descriptorSchema02, descriptorSchema03}

// minors is the table of 0.N record versions this package reads, so none is
// read without the member gate. An alpha minor promises nothing about the
// next one, so a minor outside it is refused rather than read as the nearest
// known one.
var minors = minorsOf(recordSchemas)

// minors1 is the table of 1.N record versions this package reads. A later
// minor of major 1 may add members, so a line of one is a version this build
// does not read, never one read under 1.0's meaning.
var minors1 = minorsOf([]string{SchemaVersion10})

// recordMajors are the record tables by major; descriptorMajors the source
// descriptor's, which has no major 1.
var (
	recordMajors     = map[string]map[string]bool{"0": minors, "1": minors1}
	descriptorMajors = map[string]map[string]bool{"0": minorsOf(descriptorSchemas)}
)

func minorsOf(schemas []string) map[string]bool {
	out := make(map[string]bool, len(schemas))
	for _, v := range schemas {
		_, minor, _ := strings.Cut(v, ".")
		out[minor] = true
	}
	return out
}

// schemaIndex is v's place in schemas, oldest first, and whether it is there.
func schemaIndex(schemas []string, v string) (int, bool) {
	i := slices.Index(schemas, v)
	return i, i >= 0
}

// maxVersionBytes bounds how much of a refused version a refusal quotes.
const maxVersionBytes = 16

// ErrVersion reports a schema_version this package does not read.
var ErrVersion = errors.New("observe: unsupported schema_version")

// CheckVersion accepts exactly the record versions in the tables and refuses
// an absent, malformed, unknown-minor or other-major one, naming it.
func CheckVersion(v string) error { return checkVersion(v, recordMajors) }

func checkVersion(v string, majors map[string]map[string]bool) error {
	if v == "" {
		return fmt.Errorf("%w: absent", ErrVersion)
	}
	major, minor, ok := strings.Cut(v, ".")
	if !ok || !versionNumber(major) || !versionNumber(minor) {
		return fmt.Errorf("%w: malformed %s", ErrVersion, quoted(v, maxVersionBytes))
	}
	known, ok := majors[major]
	if !ok {
		return fmt.Errorf("%w: major %s, this reader takes %s", ErrVersion, quoted(v, maxVersionBytes), strings.Join(slices.Sorted(maps.Keys(majors)), " and "))
	}
	if !known[minor] {
		return fmt.Errorf("%w: minor %s is not in this reader's table", ErrVersion, quoted(v, maxVersionBytes))
	}
	return nil
}

// NewerMinor reports a record version of major 1 whose minor this build's
// table does not hold: a version a later release writes, whose line is
// counted as unsupported rather than as damage.
func NewerMinor(v string) bool {
	major, minor, ok := strings.Cut(v, ".")
	return ok && major == "1" && versionNumber(minor) && !minors1[minor]
}

// OtherMajor reports a well-formed record version of a major this build
// does not read.
func OtherMajor(v string) bool {
	major, minor, ok := strings.Cut(v, ".")
	_, known := recordMajors[major]
	return ok && versionNumber(major) && versionNumber(minor) && !known
}

// versionNumber reports a decimal number without a sign or a leading zero.
func versionNumber(s string) bool {
	if s == "" || len(s) > 9 || (len(s) > 1 && s[0] == '0') {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
