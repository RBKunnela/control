package otel_test

import (
	"bytes"
	"errors"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/guardana/control/adapters/otel"
	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/pkg/contract"
)

// bodyLine is one evidence line as the codec writes it, spelled here rather
// than produced by the encoder under test.
const bodyLine = `{"eventId":"evt-1","kind":"EVENT_KIND_ACTION_PROPOSED","requestId":"req-1","projectId":"proj-1","tenantId":"tenant-1","schemaVersion":"1.0"}`

// baseRequest is a request of one record, in every member the exporter writes.
// BODY stands for the body's JSON string.
const baseRequest = `{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"svc"}}]},` +
	`"scopeLogs":[{"scope":{"name":"scope"},"logRecords":[{"timeUnixNano":"1789812000000000000",` +
	`"severityNumber":"SEVERITY_NUMBER_INFO","severityText":"INFO","body":{"stringValue":BODY},` +
	`"attributes":[{"key":"k","value":{"stringValue":"v"}}]}]}]}]}`

func requestWithBody(body string) string {
	return strings.Replace(baseRequest, "BODY", body, 1)
}

func base() string { return requestWithBody(strconv.Quote(bodyLine)) }

// variant is base with old replaced by new, and fails the test when old is not
// there: a case whose change did not apply would examine the base request.
func variant(t *testing.T, old, replacement string) string {
	t.Helper()
	req := base()
	if !strings.Contains(req, old) {
		t.Fatalf("the base request holds no %q", old)
	}
	return strings.Replace(req, old, replacement, 1)
}

func TestTheBaseRequestReadsAsItsOneEvent(t *testing.T) {
	lines, err := otel.ReadRequest([]byte(base()))
	if err != nil {
		t.Fatalf("ReadRequest(base) = %v", err)
	}
	if len(lines) != 1 || string(lines[0].Bytes()) != bodyLine {
		t.Fatalf("ReadRequest(base) = %v, want the body's line as it was sent", lines)
	}
	if ev := lines[0].Event(); ev.GetEventId() != "evt-1" || ev.GetKind() != controlv1.EventKind_EVENT_KIND_ACTION_PROPOSED ||
		ev.GetTenantId() != "tenant-1" {
		t.Fatalf("ReadRequest(base) holds the event %v", ev)
	}
}

// TestTheGoldenRequestReadsBackToItsEvents pins the receiver to the encoder's
// golden: the request the protocol's own types produced, read here, gives back
// the lines the same run wrote, byte for byte.
func TestTheGoldenRequestReadsBackToItsEvents(t *testing.T) {
	lines, err := otel.ReadRequest(readFixture(t, "export_logs_request.json"))
	if err != nil {
		t.Fatalf("ReadRequest(golden) = %v", err)
	}
	var got bytes.Buffer
	for _, line := range lines {
		got.Write(line.Bytes())
		got.WriteByte('\n')
	}
	if want := readFixture(t, "events.jsonl"); !bytes.Equal(got.Bytes(), want) {
		t.Errorf("the golden request reads back as\n%s\nwant\n%s", got.Bytes(), want)
	}
}

// TestTheProtocolsSpellingsAreAcceptedAndNoOther: OTLP/JSON keys are the
// lowerCamelCase names, and the original field names "are not valid"; the
// exporter's answer reader accepts both spellings of the answer, and this
// reader accepts the first only. An enum is accepted by its name, which the
// protobuf JSON mapping and the exporter write, and by its number, which OTLP
// requires; a 64-bit integer as a decimal string or a number. null is an
// absent member, as the mapping says.
func TestTheProtocolsSpellingsAreAcceptedAndNoOther(t *testing.T) {
	accepted := map[string][2]string{
		"an enum by its number":         {`"severityNumber":"SEVERITY_NUMBER_INFO"`, `"severityNumber":9`},
		"the last enum number":          {`"severityNumber":"SEVERITY_NUMBER_INFO"`, `"severityNumber":24`},
		"an enum's zero by its name":    {`"severityNumber":"SEVERITY_NUMBER_INFO"`, `"severityNumber":"SEVERITY_NUMBER_UNSPECIFIED"`},
		"a time as a number":            {`"timeUnixNano":"1789812000000000000"`, `"timeUnixNano":1789812000000000000`},
		"the largest time":              {`"timeUnixNano":"1789812000000000000"`, `"timeUnixNano":"18446744073709551615"`},
		"a null time":                   {`"timeUnixNano":"1789812000000000000"`, `"timeUnixNano":null`},
		"null attributes":               {`"attributes":[{"key":"k","value":{"stringValue":"v"}}]`, `"attributes":null`},
		"a null resource":               {`"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"svc"}}]}`, `"resource":null`},
		"an escaped member name":        {`"severityText"`, `"severity` + esc("0054") + `ext"`},
		"a surrogate pair":              {`"severityText":"INFO"`, `"severityText":"` + esc("d83d") + esc("de00") + ` \` + esc("d800") + ` ` + esc("0041") + `"`},
		"white space around the object": {`{"resourceLogs"`, " \n\t{\"resourceLogs\""},
	}
	for name, c := range accepted {
		events, err := otel.ReadRequest([]byte(variant(t, c[0], c[1])))
		if err != nil || len(events) != 1 {
			t.Errorf("%s: ReadRequest = %d events, %v; want the one event", name, len(events), err)
		}
	}
	for _, empty := range []string{`{}`, `{"resourceLogs":[]}`, `{"resourceLogs":null}`, `{"resourceLogs":[{"scopeLogs":[{"logRecords":[]}]}]}`} {
		if events, err := otel.ReadRequest([]byte(empty)); err != nil || len(events) != 0 {
			t.Errorf("ReadRequest(%s) = %d events, %v; want none and no refusal", empty, len(events), err)
		}
	}
}

// TestEveryRefusalHasItsInput: each case is the base request with one change,
// and the base itself is accepted above, so each case is the input at which
// removing its refusal changes the result.
func TestEveryRefusalHasItsInput(t *testing.T) {
	cases := map[string][2]string{
		"a snake_case request member":    {`"resourceLogs"`, `"resource_logs"`},
		"a snake_case scope member":      {`"scopeLogs"`, `"scope_logs"`},
		"a snake_case record member":     {`"logRecords"`, `"log_records"`},
		"a snake_case time":              {`"timeUnixNano"`, `"time_unix_nano"`},
		"a snake_case severity":          {`"severityNumber"`, `"severity_number"`},
		"a snake_case string value":      {`"body":{"stringValue"`, `"body":{"string_value"`},
		"an unknown request member":      {`{"resourceLogs"`, `{"extra":1,"resourceLogs"`},
		"a protocol member not written":  {`"scopeLogs":[{`, `"scopeLogs":[{"schemaUrl":"x",`},
		"a resource member not written":  {`"resource":{`, `"resource":{"droppedAttributesCount":0,`},
		"a scope member not written":     {`"scope":{"name":"scope"}`, `"scope":{"name":"scope","version":"1"}`},
		"a record member not written":    {`"severityText":"INFO"`, `"severityText":"INFO","traceId":"00"`},
		"a key-value member not written": {`{"key":"k",`, `{"key":"k","extra":1,`},
		"a body that is not a string":    {`"body":{"stringValue"`, `"body":{"intValue":"1","stringValue"`},
		"an attribute not a string":      {`"value":{"stringValue":"v"}`, `"value":{"intValue":"1"}`},
		"an attribute with no value":     {`,"value":{"stringValue":"v"}`, ``},
		"an attribute value with none":   {`"value":{"stringValue":"v"}`, `"value":{}`},
		"a member twice":                 {`"severityText":"INFO"`, `"severityText":"INFO","severityText":"INFO"`},
		"a member twice, once escaped":   {`"severityText":"INFO"`, `"severityText":"INFO","severity` + esc("0054") + `ext":"INFO"`},
		"two documents":                  {base(), base() + `{}`},
		"a list where an object belongs": {`"resource":{`, `"resource":[{`},
		"an object where a list belongs": {`"logRecords":[`, `"logRecords":{"x":[`},
		"an unknown enum name":           {`"SEVERITY_NUMBER_INFO"`, `"SEVERITY_NUMBER_LOUD"`},
		"an enum number past the last":   {`"severityNumber":"SEVERITY_NUMBER_INFO"`, `"severityNumber":25`},
		"a negative enum number":         {`"severityNumber":"SEVERITY_NUMBER_INFO"`, `"severityNumber":-1`},
		"a fractional enum number":       {`"severityNumber":"SEVERITY_NUMBER_INFO"`, `"severityNumber":9.5`},
		"a time that is not a number":    {`"1789812000000000000"`, `"soon"`},
		"a negative time":                {`"1789812000000000000"`, `"-1"`},
		"a time past 64 bits":            {`"1789812000000000000"`, `"18446744073709551616"`},
		"a fractional time":              {`"timeUnixNano":"1789812000000000000"`, `"timeUnixNano":1.5`},
		"a text that is a number":        {`"severityText":"INFO"`, `"severityText":1`},
		"a record with no body":          {`"body":{"stringValue":` + strconv.Quote(bodyLine) + `},`, ``},
		"a null body":                    {`"body":{"stringValue":` + strconv.Quote(bodyLine) + `}`, `"body":null`},
		"a lone surrogate in a string":   {`"severityText":"INFO"`, `"severityText":"\ud800"`},
		"a lone low surrogate":           {`"severityText":"INFO"`, `"severityText":"\udc00x"`},
		"a reversed surrogate pair":      {`"severityText":"INFO"`, `"severityText":"\udc00\ud800"`},
		"a high half before a letter":    {`"severityText":"INFO"`, `"severityText":"` + esc("d800") + esc("0041") + `"`},
		"two high halves":                {`"severityText":"INFO"`, `"severityText":"` + esc("d800") + esc("d800") + esc("dc00") + `"`},
		"bytes that are not UTF-8":       {`"severityText":"INFO"`, "\"severityText\":\"I\xffO\""},
		"not an object":                  {base(), `[]`},
		"not JSON":                       {base(), `resourceLogs`},
		"nothing":                        {base(), ``},
	}
	for name, c := range cases {
		var req string
		if c[0] == base() {
			req = c[1]
		} else {
			req = variant(t, c[0], c[1])
		}
		events, err := otel.ReadRequest([]byte(req))
		if !errors.Is(err, otel.ErrRequest) || events != nil {
			t.Errorf("%s: ReadRequest = %v, %v; want ErrRequest", name, events, err)
		}
	}
}

// TestABodyIsOneEvidenceLine: the body is the record and is kept byte for
// byte, so a body with a line break, one that is not an event, one over the
// bound, and one spelling what a trail file may not hold raw are refused,
// each for its own reason.
func TestABodyIsOneEvidenceLine(t *testing.T) {
	other := strings.Replace(bodyLine, "evt-1", "evt-2", 1)
	cases := map[string]struct {
		body string
		want error
	}{
		"two lines":                  {bodyLine + "\n" + other, evidence.ErrMalformedLine},
		"a line and its newline":     {bodyLine + "\n", evidence.ErrMalformedLine},
		"a carriage return":          {bodyLine + "\r", evidence.ErrMalformedLine},
		"a raw line separator":       {strings.Replace(bodyLine, "evt-1", "evt-\u20281", 1), evidence.ErrMalformedLine},
		"a null":                     {strings.Replace(bodyLine, `"kind"`, `"runId":null,"kind"`, 1), evidence.ErrMalformedLine},
		"a newline inside the event": {strings.Replace(bodyLine, `,"kind"`, "\n,\"kind\"", 1), evidence.ErrMalformedLine},
		"not an event":               {`{"nope":1}`, evidence.ErrMalformedLine},
		"not JSON":                   {`hello`, evidence.ErrMalformedLine},
		"empty":                      {``, evidence.ErrMalformedLine},
		"a line over the bound":      {stretched(bodyLine, evidence.MaxLineBytes+1), evidence.ErrLineTooLong},
		// Raw, a line separator is three bytes; the codec writes it as six.
		// The line fits as sent and is refused as one a reader could split.
		"a line of raw separators at the bound": {longAsWritten(), evidence.ErrMalformedLine},
	}
	for name, c := range cases {
		events, err := otel.ReadRequest([]byte(requestWithBody(strconv.Quote(c.body))))
		if !errors.Is(err, otel.ErrRequest) || !errors.Is(err, c.want) || events != nil {
			t.Errorf("%s: ReadRequest = %v, %v; want ErrRequest and %v", name, events, err, c.want)
		}
	}
	if _, err := otel.ReadRequest([]byte(requestWithBody(strconv.Quote(stretched(bodyLine, evidence.MaxLineBytes))))); err != nil {
		t.Errorf("a line at the bound was refused: %v", err)
	}
}

// stretched is line with its event id lengthened to make it n bytes, still
// spelled as the codec spells it.
func stretched(line string, n int) string {
	return strings.Replace(line, `"evt-1"`, `"evt-1`+strings.Repeat("x", n-len(line))+`"`, 1)
}

// esc is the JSON escape of one UTF-16 code unit, built at run time so the
// source holds the escape and not the character it stands for.
func esc(hex string) string { return `\` + "u" + hex }

// longAsWritten is an event line under the bound as sent and over it as the
// codec writes it.
func longAsWritten() string {
	sep := string(rune(0x2028))
	prefix := `{"eventId":"evt-1","kind":"EVENT_KIND_ACTION_PROPOSED","requestId":"`
	rest := `","projectId":"proj-1","tenantId":"tenant-1","schemaVersion":"1.0"}`
	n := (evidence.MaxLineBytes - len(prefix) - len(rest)) / len(sep)
	return prefix + strings.Repeat(sep, n) + rest
}

// TestTheRequestBound: a request of MaxRequestBytes is read and one byte more
// is refused before a byte of it is parsed.
func TestTheRequestBound(t *testing.T) {
	req := base()
	at := req + strings.Repeat(" ", otel.MaxRequestBytes-len(req))
	if _, err := otel.ReadRequest([]byte(at)); err != nil {
		t.Errorf("a request of exactly the bound = %v", err)
	}
	over := at + " "
	if _, err := otel.ReadRequest([]byte(over)); !errors.Is(err, otel.ErrRequestTooLarge) {
		t.Errorf("a request one byte over the bound = %v, want ErrRequestTooLarge", err)
	}
}

// TestAnEventOfAnotherMajorIsRefused: the receiver reads an event it would
// keep, so one this build cannot read by its version is refused with the
// request, and the sender quarantines it rather than the file holding it.
func TestAnEventOfAnotherMajorIsRefused(t *testing.T) {
	// Each version as it stands inside the body's JSON string.
	for _, version := range []string{`\"2.0\"`, `\"1\"`, `\"\"`} {
		req := variant(t, `\"schemaVersion\":\"1.0\"`, `\"schemaVersion\":`+version)
		_, err := otel.ReadRequest([]byte(req))
		if !errors.Is(err, otel.ErrRequest) || !errors.Is(err, contract.ErrUnsupportedSchema) {
			t.Errorf("schemaVersion %s: ReadRequest = %v, want ErrRequest wrapping ErrUnsupportedSchema", version, err)
		}
	}
}

// TestAllocationFollowsTheRequestNotItsRecordCount: a request of many small
// records costs memory in proportion to its bytes, not one line-sized buffer
// per record, which would be MaxLineBytes times the count of records.
func TestAllocationFollowsTheRequestNotItsRecordCount(t *testing.T) {
	const records = 256
	record := `{"body":{"stringValue":` + strconv.Quote(bodyLine) + `}}`
	req := []byte(`{"resourceLogs":[{"scopeLogs":[{"logRecords":[` +
		strings.TrimSuffix(strings.Repeat(record+",", records), ",") + `]}]}]}`)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	events, err := otel.ReadRequest(req)
	runtime.ReadMemStats(&after)
	if err != nil || len(events) != records {
		t.Fatalf("ReadRequest = %d events, %v; want %d", len(events), err, records)
	}
	allocated := after.TotalAlloc - before.TotalAlloc
	if limit := uint64(4*evidence.MaxLineBytes + 64*len(req)); allocated > limit {
		t.Errorf("ReadRequest of %d bytes in %d records allocated %d bytes; want at most %d", len(req), records, allocated, limit)
	}
}

// TestALineBreakInOneOfManyBodiesRefusesTheRequest: two log records whose
// first body holds two evidence lines refuse the request rather than read as
// three events.
func TestALineBreakInOneOfManyBodiesRefusesTheRequest(t *testing.T) {
	other := strings.Replace(bodyLine, "evt-1", "evt-2", 1)
	third := strings.Replace(bodyLine, "evt-1", "evt-3", 1)
	record := func(body string) string { return `{"body":{"stringValue":` + strconv.Quote(body) + `}}` }
	req := `{"resourceLogs":[{"scopeLogs":[{"logRecords":[` + record(bodyLine+"\n"+other) + `,` + record(third) + `]}]}]}`
	events, err := otel.ReadRequest([]byte(req))
	if !errors.Is(err, otel.ErrRequest) || !errors.Is(err, evidence.ErrMalformedLine) || events != nil {
		t.Errorf("ReadRequest = %d events, %v; want ErrRequest and ErrMalformedLine", len(events), err)
	}
}
