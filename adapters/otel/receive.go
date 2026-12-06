package otel

import (
	"encoding/json"
	"fmt"
	"strconv"
	"unicode/utf8"

	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/evidence"
)

// MaxRequestBytes bounds one request the receiver reads. It admits one record
// at evidence.MaxLineBytes as the exporter spells it: the body escapes the line
// again, and encoding/json writes each of "<", ">" and "&" as six bytes, so the
// body reaches six times the line, and an identifier holding them reaches that
// again in its attribute. A batch over the bound is refused, and the exporter
// halves it down to records that fit.
const MaxRequestBytes = 16 * evidence.MaxLineBytes

const (
	// ErrRequest is a request the receiver refuses: not the JSON of an
	// ExportLogsServiceRequest as the exporter writes it, or a log record whose
	// body is not one evidence line.
	ErrRequest Error = "otel: the request is not an export of evidence lines"
	// ErrRequestTooLarge is a request over MaxRequestBytes.
	ErrRequestTooLarge Error = "otel: the request is over the bound"
)

// maxSeverityNumber is SEVERITY_NUMBER_FATAL4, the last value OTLP declares.
const maxSeverityNumber = 24

// severityNames are the names of SeverityNumber, each at its number.
var severityNames = func() map[string]bool {
	names := map[string]bool{"SEVERITY_NUMBER_UNSPECIFIED": true}
	for _, level := range []string{"TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL"} {
		names["SEVERITY_NUMBER_"+level] = true
		for i := 2; i <= 4; i++ {
			names["SEVERITY_NUMBER_"+level+strconv.Itoa(i)] = true
		}
	}
	return names
}()

// ReadRequest reads one request and returns the line each log record's body
// holds, as the bytes the body spells and the event they decode to, in the
// request's order.
//
// The request is ExportLogsServiceRequest in OTLP's JSON encoding, holding the
// members encode writes and no other: a member the protocol has and the
// exporter never writes, such as a trace id or a schema URL, is refused like
// one it does not have, because this receiver would otherwise drop it unread.
// OTLP asks a receiver to ignore unknown members; this one reads its own
// exporter's requests and ignores nothing. Every member appears once, under
// its lowerCamelCase name only: OTLP says the original field names are not
// valid keys, so "resource_logs" is refused, although the protobuf JSON mapping
// and the exporter's answer reader both accept that spelling. An enum is read
// by its name, as the mapping and the exporter write it, or by its number, as
// OTLP requires; a 64-bit integer as a decimal string or a number; null as an
// absent member. The request is UTF-8 and no string in it escapes half of a
// surrogate pair, which encoding/json would otherwise turn into U+FFFD without
// a word.
//
// Every log record's body is a string holding one evidence line, which
// evidence.ParseLine reads as exactly one event and keeps byte for byte, which
// carries a schema_version evidence.CheckEventVersion admits, and which holds
// no preview of arguments or a result and no profile naming one: the line is
// kept as it was sent, so content its producer captured would be kept too. A
// body holding a line end, over the line bound, or spelling what ParseLine
// refuses, is refused with the request. The attributes are read for their
// shape and not their meaning: the body is the record.
func ReadRequest(body []byte) ([]evidence.Line, error) {
	if len(body) > MaxRequestBytes {
		return nil, fmt.Errorf("%w: %d bytes, limit %d", ErrRequestTooLarge, len(body), MaxRequestBytes)
	}
	if !utf8.Valid(body) {
		return nil, refuse("the request is not UTF-8")
	}
	r := &requestReader{}
	if err := r.request(body); err != nil {
		return nil, err
	}
	return r.evidenceLines()
}

// requestReader gathers every log record's body, one line each, and the
// record type each names, empty for an evidence line.
type requestReader struct {
	bodies []string
	marks  []string
}

func refuse(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrRequest}, args...)...)
}

func (r *requestReader) request(raw []byte) error {
	m, err := object(raw, "request", "resourceLogs")
	if err != nil {
		return err
	}
	return each(m["resourceLogs"], "resourceLogs", r.resourceLogs)
}

func (r *requestReader) resourceLogs(raw json.RawMessage) error {
	m, err := object(raw, "resourceLogs", "resource", "scopeLogs")
	if err != nil {
		return err
	}
	if res, ok := m["resource"]; ok {
		inner, err := object(res, "resource", "attributes")
		if err != nil {
			return err
		}
		if err := each(inner["attributes"], "attributes", readAttribute); err != nil {
			return err
		}
	}
	return each(m["scopeLogs"], "scopeLogs", r.scopeLogs)
}

func (r *requestReader) scopeLogs(raw json.RawMessage) error {
	m, err := object(raw, "scopeLogs", "scope", "logRecords")
	if err != nil {
		return err
	}
	if scope, ok := m["scope"]; ok {
		inner, err := object(scope, "scope", "name")
		if err != nil {
			return err
		}
		if _, _, err := text(inner["name"], "the scope's name"); err != nil {
			return err
		}
	}
	return each(m["logRecords"], "logRecords", r.logRecord)
}

func (r *requestReader) logRecord(raw json.RawMessage) error {
	m, err := object(raw, "log record", "timeUnixNano", "severityNumber", "severityText", "body", "attributes")
	if err != nil {
		return err
	}
	if err := timeUnixNano(m["timeUnixNano"]); err != nil {
		return err
	}
	if err := severityNumber(m["severityNumber"]); err != nil {
		return err
	}
	if _, _, err := text(m["severityText"], "a severity text"); err != nil {
		return err
	}
	mark, err := recordType(m["attributes"])
	if err != nil {
		return err
	}
	// An absent body, like an absent attribute value, reaches stringValue as
	// nil, which is not an object and is refused there.
	line, err := stringValue(m["body"], "a log record's body")
	if err != nil {
		return err
	}
	r.bodies = append(r.bodies, line)
	r.marks = append(r.marks, mark)
	return nil
}

// recordType reads a log record's attributes and returns the value of its
// RecordTypeKey, empty when it carries none; a record naming it twice is
// refused.
func recordType(raw json.RawMessage) (string, error) {
	mark, marked := "", false
	err := each(raw, "attributes", func(raw json.RawMessage) error {
		key, value, err := attributeOf(raw)
		switch {
		case err != nil:
			return err
		case key != RecordTypeKey:
		case marked:
			return refuse("a log record names its record type twice")
		default:
			mark, marked = value, true
			if mark == "" {
				return refuse("a log record names an empty record type")
			}
		}
		return nil
	})
	return mark, err
}

// evidenceLines reads each body as the one line it has to be, of a version
// this build reads, holding nothing captured and spelled as the plane spells
// its event. The trail file keeps the bytes received, so a line that fits the
// bound as sent fits it there. An event of another major is refused with the
// request, so its sender quarantines it where an operator sees it.
func (r *requestReader) evidenceLines() ([]evidence.Line, error) {
	lines := make([]evidence.Line, 0, len(r.bodies))
	for i, body := range r.bodies {
		line, err := evidence.ParseLine([]byte(body))
		if err != nil {
			return nil, fmt.Errorf("%w: log record %d: %w", ErrRequest, i+1, err)
		}
		if err := evidence.CheckEventVersion(line.Event()); err != nil {
			return nil, fmt.Errorf("%w: log record %d: %w", ErrRequest, i+1, err)
		}
		if captured(line.Event()) {
			return nil, fmt.Errorf("%w: log record %d holds a preview or a redaction profile", ErrRequest, i+1)
		}
		if err := evidence.CheckCanonical(line); err != nil {
			return nil, fmt.Errorf("%w: log record %d: %w", ErrRequest, i+1, err)
		}
		lines = append(lines, line)
	}
	return lines, nil
}

// captured reports whether ev carries a preview of its arguments or its
// result, or a profile naming one, which the plane clears before it encodes
// a line.
func captured(ev *controlv1.Event) bool {
	a, res := ev.GetProposed().GetArguments(), ev.GetResult()
	return a.GetRedactedPreview() != "" || a.GetRedactionProfile() != "" ||
		res.GetRedactedResultPreview() != "" || res.GetRedactionProfile() != ""
}

func readAttribute(raw json.RawMessage) error {
	_, _, err := attributeOf(raw)
	return err
}

// attributeOf reads one attribute, whose value has to be a string.
func attributeOf(raw json.RawMessage) (string, string, error) {
	m, err := object(raw, "attribute", "key", "value")
	if err != nil {
		return "", "", err
	}
	key, _, err := text(m["key"], "an attribute's key")
	if err != nil {
		return "", "", err
	}
	value, err := stringValue(m["value"], "an attribute's value")
	return key, value, err
}

// stringValue reads an AnyValue that has to hold a string, and nothing else.
func stringValue(raw json.RawMessage, what string) (string, error) {
	m, err := object(raw, what, "stringValue")
	if err != nil {
		return "", err
	}
	s, present, err := text(m["stringValue"], what)
	switch {
	case err != nil:
		return "", err
	case !present:
		return "", refuse("%s holds no string", what)
	}
	return s, nil
}

func timeUnixNano(raw json.RawMessage) error {
	if raw == nil {
		return nil
	}
	digits := string(raw)
	if raw[0] == '"' {
		s, _, err := text(raw, "a time")
		if err != nil {
			return err
		}
		digits = s
	}
	if _, err := strconv.ParseUint(digits, 10, 64); err != nil {
		return refuse("a time is not an unsigned 64-bit count of nanoseconds")
	}
	return nil
}

func severityNumber(raw json.RawMessage) error {
	if raw == nil {
		return nil
	}
	if raw[0] == '"' {
		name, _, err := text(raw, "a severity number")
		if err != nil {
			return err
		}
		if !severityNames[name] {
			return refuse("a severity number names no value OTLP declares")
		}
		return nil
	}
	n, err := strconv.ParseInt(string(raw), 10, 32)
	if err != nil || n < 0 || n > maxSeverityNumber {
		return refuse("a severity number is no value OTLP declares")
	}
	return nil
}
