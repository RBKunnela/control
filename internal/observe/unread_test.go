package observe_test

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1"
	"github.com/guardana/control/internal/observe"
)

// lineAt is the writer's line of the fixture observation, or with report of
// the fixture report, its version then set to v by its bytes alone.
func lineAt(t *testing.T, v string, report bool) string {
	t.Helper()
	r := obsRecord(fixtureObservation())
	if report {
		r = reportRecord(fixtureReport())
	}
	return lineOf(t, r, v)
}

// lineOf is the writer's line of r, its version then set to v by its bytes
// alone.
func lineOf(t *testing.T, r *observev1.Record, v string) string {
	t.Helper()
	line, err := observe.MarshalLine(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(bytes.Replace(line, []byte(`"schemaVersion":"0.1"`), []byte(`"schemaVersion":"`+v+`"`), 1))
}

// inner is line's one record's members, without the braces around them.
func inner(line string) (kind, members string) {
	body := strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "}}")
	kind, members, _ = strings.Cut(strings.TrimPrefix(body, `{"`), `":{`)
	return kind, members
}

// TestALineOfALaterVersionIsJudgedBeforeItIsCalledOne: what the strict
// codec refuses is a later release's line only when it is one in every
// respect this build can judge; each case is a line that merely names 1.1
// or 2.0 and is damage, so dropping any one check makes it a later line.
func TestALineOfALaterVersionIsJudgedBeforeItIsCalledOne(t *testing.T) {
	l11, r11, l10 := lineAt(t, "1.1", false), lineAt(t, "1.1", true), lineAt(t, "1.0", false)
	_, members10 := inner(l10)
	_, members11 := inner(l11)
	orphan := fixtureObservation()
	orphan.Correlation.ParentSpanId = ""
	l11orphan := lineOf(t, obsRecord(orphan), "1.1")
	span := `"spanId":"` + fixtureSpanID + `"`
	for name, c := range map[string]struct {
		line    string
		version string // "" when the line is damage
		report  bool
	}{
		"a 1.1 observation":                            {l11, "1.1", false},
		"a 1.1 import report":                          {r11, "1.1", true},
		"a member this build cannot name":              {strings.Replace(l11, `"tenantId"`, `"laterMember":{"a":[1,{"b":"c"}]},"tenantId"`, 1), "1.1", false},
		"another major, nothing else read":             {`{"observation":{"schemaVersion":"2.0"}}`, "2.0", false},
		"another major's record kind":                  {`{"laterRecord":{"schemaVersion":"2.0","x":1}}` + "\n", "2.0", false},
		"an observation with no body":                  {`{"observation":{"schemaVersion":"1.1"}}`, "", false},
		"a report with no body":                        {`{"importReport":{"schemaVersion":"1.1"}}` + "\n", "", false},
		"the version in its proto name":                {strings.Replace(l11, `"schemaVersion"`, `"schema_version"`, 1), "", false},
		"another major in its proto name":              {`{"observation":{"schema_version":"2.0"}}`, "", false},
		"a proto name of another member":               {strings.Replace(l11, `"tenantId"`, `"tenant_id"`, 1), "", false},
		"a space outside a string":                     {strings.Replace(l11, `{"observation":{`, `{"observation": {`, 1), "", false},
		"a space in another major":                     {`{"observation": {"schemaVersion":"2.0"}}`, "", false},
		"a carriage return before newline":             {strings.TrimSuffix(l11, "\n") + "\r\n", "", false},
		"an escaped carriage return, as 1.0 holds one": {strings.Replace(l11, "read_file", `read\r_file`, 1), "1.1", false},
		"a raw carriage return in a string":            {strings.Replace(l11, "read_file", "read\r_file", 1), "", false},
		"1.0 with a later version after it":            {`{"observation":{` + members10 + `,"schemaVersion":"1.1"}}`, "", false},
		"1.0 with the version's proto name":            {`{"observation":{` + members10 + `,"schema_version":"1.1"}}`, "", false},
		"a member this build cannot name twice":        {strings.Replace(l11, `"tenantId"`, `"laterMember":1,"laterMember":2,"tenantId"`, 1), "", false},
		"a null this build cannot name":                {strings.Replace(l11, `"tenantId"`, `"laterMember":null,"tenantId"`, 1), "", false},
		"a second record after the first":              {`{"observation":{` + members11 + `},"observation":{"schemaVersion":"1.1"}}`, "", false},
		"a report beside the observation":              {`{"observation":{` + members11 + `},"importReport":{"schemaVersion":"1.1"}}`, "", false},
		"a value after the record":                     {strings.TrimSuffix(l11, "\n") + `{}`, "", false},
		"a record kind this build does not know":       {`{"laterRecord":{` + members11 + `}}`, "", false},
		"a minor with a leading zero":                  {lineAt(t, "1.01", false), "", false},
		"an alpha minor not in the table":              {lineAt(t, "0.6", false), "", false},
		"1.0 itself":                                   {strings.Replace(l10, `"tenantId"`, `"laterMember":1,"tenantId"`, 1), "", false},
		"a 1.1 body 1.0 refuses":                       {strings.Replace(l11, `"observationId":"`, `"observationId":"x`, 1), "", false},
		"a 1.1 observation of no parent span":          {l11orphan, "1.1", false},
		"a member spelled at its default":              {strings.Replace(l11orphan, span, span+`,"parentSpanId":""`, 1), "", false},
	} {
		if _, err := observe.UnmarshalLine([]byte(c.line)); err == nil {
			t.Errorf("%s: the strict codec reads it", name)
			continue
		}
		u, ok := observe.UnreadLine([]byte(c.line))
		if wrong := unreadWrong(u, ok, c.version, c.report); wrong != "" {
			t.Errorf("%s: %s", name, wrong)
		}
	}
}

// unreadWrong says how UnreadLine's u and ok miss a line of version, "" for
// damage, whose record is a report when report is set; "" when they do not.
func unreadWrong(u observe.Unread, ok bool, version string, report bool) string {
	switch {
	case version == "" && ok:
		return fmt.Sprintf("read as of %q, want damage", u.Version)
	case version != "" && (!ok || u.Version != version):
		return fmt.Sprintf("%q, %t; want %s", u.Version, ok, version)
	case version == "1.1" && (u.Record == nil || (u.Record.GetImportReport() != nil) != report):
		return fmt.Sprintf("record %v, want the line's", u.Record)
	case version == "2.0" && u.Record != nil:
		return fmt.Sprintf("another major's record %v is read", u.Record)
	}
	return ""
}

// TestALaterMinorsRecordKeepsWhatThisBuildNames: the record is the line's,
// version and all, with what this build cannot name left out.
func TestALaterMinorsRecordKeepsWhatThisBuildNames(t *testing.T) {
	l11 := lineAt(t, "1.1", false)
	u, ok := observe.UnreadLine([]byte(strings.Replace(l11, `"tenantId"`, `"laterMember":1,"tenantId"`, 1)))
	if !ok {
		t.Fatal("not a later minor")
	}
	o := u.Record.GetObservation()
	if o.GetSchemaVersion() != "1.1" || o.GetTenantId() != "tenant-a" || o.GetSubject().GetName() != "read_file" {
		t.Errorf("the record: %v", o)
	}
	if err := observe.CheckVersion(u.Version); !errors.Is(err, observe.ErrVersion) {
		t.Errorf("CheckVersion(%q) = %v", u.Version, err)
	}
}
