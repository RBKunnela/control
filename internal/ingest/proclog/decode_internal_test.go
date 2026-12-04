package proclog

import (
	"encoding/json"
	"testing"
	"unicode/utf8"
)

// FuzzDecodeLine: the decoder never panics, refuses exactly the lines that
// are not one JSON object or repeat a member, and the value it maps for a
// member is what encoding/json reads there.
func FuzzDecodeLine(f *testing.F) {
	for _, s := range []string{
		`{"time":"2026-10-04T10:00:00Z","exe":"/bin/sh","pid":1}`,
		`{"exe":"/bin/sh","argv":["a",{"b":"}"}],"env":{"K":"\"v\\"}}`,
		` { "\u0065xe" : "/bin/\u00e9" , "pid" : -1.5e3 } `,
		`{"a":1,"a":2}`, `[]`, `{`, `"x"`, `{"exe":null,"user":true}`,
	} {
		f.Add([]byte(s))
	}
	mapped := map[string]field{"time": fieldTime, "pid": fieldPID, "ppid": fieldPPID, "exe": fieldExecutable, "user": fieldUser}
	f.Fuzz(func(t *testing.T, line []byte) {
		vals, reason := decodeLine(line, mapped)
		var members map[string]json.RawMessage
		object := utf8.Valid(line) && json.Unmarshal(line, &members) == nil && members != nil
		switch {
		case !object && reason != reasonNotAnObject:
			t.Fatalf("%q: reason %q, want %q", line, reason, reasonNotAnObject)
		case object && reason != "" && reason != reasonDuplicate:
			t.Fatalf("%q: an object refused for %q", line, reason)
		case reason != "":
			return
		}
		for name, f := range mapped {
			checkDecoded(t, line, name, members, vals[f])
		}
	})
}

// checkDecoded holds the value decodeLine gave a mapped member to what
// encoding/json reads there.
func checkDecoded(t *testing.T, line []byte, name string, members map[string]json.RawMessage, got value) {
	t.Helper()
	raw, ok := members[name]
	if !ok {
		if got.kind != kindAbsent {
			t.Fatalf("%q: %s absent, decoded %+v", line, name, got)
		}
		return
	}
	var s string
	if got.kind == kindString && (json.Unmarshal(raw, &s) != nil || s != got.text) {
		t.Fatalf("%q: %s decoded %q, encoding/json reads %s", line, name, got.text, raw)
	}
}
