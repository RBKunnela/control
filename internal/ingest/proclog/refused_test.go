package proclog_test

import (
	"strings"
	"testing"

	"github.com/guardana/control/internal/ingest/proclog"
	"github.com/guardana/control/internal/observe"
)

// Each line is refused for exactly the reason named, the key refused_by
// counts it under.
func TestRefusals(t *testing.T) {
	cases := []struct{ name, line, reason string }{
		{"an empty line", "\n", "not_an_object"},
		{"an array", "[]\n", "not_an_object"},
		{"a string", `"x"` + "\n", "not_an_object"},
		{"a cut object", `{"time":` + "\n", "not_an_object"},
		{"invalid UTF-8", "{\"exe\":\"/usr/bin/\xc3\"}\n", "not_an_object"},
		{"a mapped member twice", `{"exe":"/bin/sh",` + procLine("", "")[1:], "duplicate_member"},
		{"an unmapped member twice", `{"argv":[],"argv":[],` + procLine("", "")[1:], "duplicate_member"},
		{"one member spelled twice", `{"\u0065xe":"/bin/sh",` + procLine("", "")[1:], "duplicate_member"},
		{"no time", procLine("time", ""), "time"},
		{"a dash time", procLine("time", `"-"`), "time"},
		{"an unparseable time", procLine("time", `"yesterday"`), "time"},
		{"a numeric time under RFC 3339", procLine("time", `1791108000`), "time"},
		{"no executable", procLine("exe", ""), "executable"},
		{"a null executable", procLine("exe", `null`), "executable"},
		{"an empty executable", procLine("exe", `""`), "executable"},
		{"a numeric executable", procLine("exe", `7`), "executable"},
		{"an executable that is an array", procLine("exe", `["/bin/sh"]`), "executable"},
		{"a relative executable", procLine("exe", `"bin/sh"`), "executable"},
		{"an executable with a dot-dot", procLine("exe", `"/usr/bin/../sh"`), "executable"},
		{"an executable ending in a slash", procLine("exe", `"/usr/bin/"`), "executable"},
		{"an executable with a trailing space", procLine("exe", `"/usr/bin/curl "`), "executable"},
		{"an executable with a control character", procLine("exe", `"/usr/bin/c\u0000url"`), "executable"},
		{"an executable past the bound", procLine("exe", `"/`+strings.Repeat("e", observe.MaxExecutableBytes)+`"`), "executable"},
		{"a line past the bound", `{"pad":"` + strings.Repeat("p", proclog.MaxLineBytes) + `"}` + "\n", "line_too_long"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := one(t, tc.line)
			if got := refusedFor(t, b); got != tc.reason {
				t.Fatalf("refused for %q, want %q; counts %v", got, tc.reason, b.Report.GetCounts())
			}
			if len(b.Observations) != 0 {
				t.Fatalf("a refused line was observed: %v", b.Observations)
			}
		})
	}
}

// The executable bound is the record's: a path of exactly
// observe.MaxExecutableBytes is a process, one byte more is refused.
func TestExecutableHasExactlyTheBound(t *testing.T) {
	exe := "/" + strings.Repeat("e", observe.MaxExecutableBytes-1)
	if got := only(t, one(t, procLine("exe", `"`+exe+`"`))).exe; got != exe {
		t.Fatalf("executable of %d bytes: %q", len(exe), got)
	}
	if got := refusedFor(t, one(t, procLine("exe", `"`+exe+`e"`))); got != "executable" {
		t.Fatalf("executable of %d bytes refused for %q", len(exe)+1, got)
	}
}
