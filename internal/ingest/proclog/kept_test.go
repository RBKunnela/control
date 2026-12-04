package proclog_test

import (
	"strings"
	"testing"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
)

// An optional value that is malformed is dropped and counted, and its line
// kept; an unset one is nothing to drop. Each case sits where the result
// changes.
func TestKept(t *testing.T) {
	cases := []struct {
		name, member, raw string
		want              proc
		dropped           uint64
	}{
		{"a pid as a string", "pid", `"4211"`, proc{pid: 4211, ppid: 4100, user: "agent"}, 0},
		{"the largest pid", "pid", `4294967295`, proc{pid: 4294967295, ppid: 4100, user: "agent"}, 0},
		{"a pid past 32 bits", "pid", `4294967296`, proc{ppid: 4100, user: "agent"}, 1},
		{"a negative pid", "pid", `-1`, proc{ppid: 4100, user: "agent"}, 1},
		{"a negative pid as a string", "pid", `"-1"`, proc{ppid: 4100, user: "agent"}, 1},
		{"a fractional pid", "pid", `1.5`, proc{ppid: 4100, user: "agent"}, 1},
		{"a pid with an exponent", "pid", `1e3`, proc{ppid: 4100, user: "agent"}, 1},
		{"a pid that is true", "pid", `true`, proc{ppid: 4100, user: "agent"}, 1},
		{"a pid that is an object", "pid", `{"n":1}`, proc{ppid: 4100, user: "agent"}, 1},
		{"a null pid", "pid", `null`, proc{ppid: 4100, user: "agent"}, 0},
		{"a dash pid", "pid", `"-"`, proc{ppid: 4100, user: "agent"}, 0},
		{"no pid", "pid", ``, proc{ppid: 4100, user: "agent"}, 0},
		{"a ppid of zero", "ppid", `0`, proc{pid: 4211, user: "agent"}, 0},
		{"a ppid past 32 bits", "ppid", `"4294967296"`, proc{pid: 4211, user: "agent"}, 1},
		{"a ppid that is an array", "ppid", `[1]`, proc{pid: 4211, user: "agent"}, 1},
		{"no ppid", "ppid", ``, proc{pid: 4211, user: "agent"}, 0},
		{"a numeric user", "user", `1000`, proc{pid: 4211, ppid: 4100, user: "1000"}, 0},
		{"a user of zero", "user", `0`, proc{pid: 4211, ppid: 4100, user: "0"}, 0},
		{"the largest numeric user", "user", `4294967295`, proc{pid: 4211, ppid: 4100, user: "4294967295"}, 0},
		{"a numeric user past 32 bits", "user", `4294967296`, proc{pid: 4211, ppid: 4100}, 1},
		{"a numeric user with a fraction", "user", `1000.0`, proc{pid: 4211, ppid: 4100}, 1},
		{"a numeric user with an exponent", "user", `1e3`, proc{pid: 4211, ppid: 4100}, 1},
		{"a numeric user with a capital exponent", "user", `1E3`, proc{pid: 4211, ppid: 4100}, 1},
		{"a negative numeric user", "user", `-1`, proc{pid: 4211, ppid: 4100}, 1},
		{"a negative zero user", "user", `-0`, proc{pid: 4211, ppid: 4100}, 1},
		{"a user of 64 bytes", "user", `"` + strings.Repeat("a", 64) + `"`, proc{pid: 4211, ppid: 4100, user: strings.Repeat("a", 64)}, 0},
		{"a user of 65 bytes", "user", `"` + strings.Repeat("a", 65) + `"`, proc{pid: 4211, ppid: 4100}, 1},
		{"a user of 64 bytes in two-byte runes", "user", `"` + strings.Repeat("é", 32) + `"`, proc{pid: 4211, ppid: 4100, user: strings.Repeat("é", 32)}, 0},
		{"a user of 66 bytes in two-byte runes", "user", `"` + strings.Repeat("é", 33) + `"`, proc{pid: 4211, ppid: 4100}, 1},
		{"a user with a space", "user", `"agent smith"`, proc{pid: 4211, ppid: 4100}, 1},
		{"a user with a leading space", "user", `" agent"`, proc{pid: 4211, ppid: 4100}, 1},
		{"a user with a no-break space", "user", `"agent\u00a0x"`, proc{pid: 4211, ppid: 4100}, 1},
		{"a user with an ideographic space", "user", `"agent\u3000x"`, proc{pid: 4211, ppid: 4100}, 1},
		{"a user with a control character", "user", `"agent\u0007"`, proc{pid: 4211, ppid: 4100}, 1},
		{"a user only spaces", "user", `"   "`, proc{pid: 4211, ppid: 4100}, 1},
		{"a user ending in a blank Braille pattern", "user", `"root\u2800"`, proc{pid: 4211, ppid: 4100}, 1},
		{"a user ending in a Hangul filler", "user", `"root\u3164"`, proc{pid: 4211, ppid: 4100}, 1},
		{"a user ending in a variation selector", "user", `"root\ufe0f"`, proc{pid: 4211, ppid: 4100}, 1},
		{"a user holding a combining grapheme joiner", "user", `"ro\u034fot"`, proc{pid: 4211, ppid: 4100}, 1},
		{"a user only a Hangul filler", "user", `"\u3164"`, proc{pid: 4211, ppid: 4100}, 1},
		{"a user only a blank Braille pattern", "user", `"\u2800"`, proc{pid: 4211, ppid: 4100}, 1},
		{"a user ending in an ideographic variation selector", "user", `"root\udb40\udd00"`, proc{pid: 4211, ppid: 4100}, 1},
		{"a user holding a Mongolian variation selector", "user", `"ro\u180bot"`, proc{pid: 4211, ppid: 4100}, 1},
		{"a user ending in a Khmer inherent vowel", "user", `"root\u17b4"`, proc{pid: 4211, ppid: 4100}, 1},
		{"a user holding a Hangul filler", "user", `"ro\uffa0ot"`, proc{pid: 4211, ppid: 4100}, 1},
		{"a user holding an equals sign", "user", `"--token=sk-X"`, proc{pid: 4211, ppid: 4100}, 1},
		{"a user that is only an equals sign", "user", `"="`, proc{pid: 4211, ppid: 4100}, 1},
		{"a user ending in a combining mark", "user", `"git\u0301"`, proc{pid: 4211, ppid: 4100, user: "git\u0301"}, 0},
		{"a user that is true", "user", `true`, proc{pid: 4211, ppid: 4100}, 1},
		{"a user that is an array", "user", `["agent"]`, proc{pid: 4211, ppid: 4100}, 1},
		{"a null user", "user", `null`, proc{pid: 4211, ppid: 4100}, 0},
		{"no user", "user", ``, proc{pid: 4211, ppid: 4100}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := one(t, procLine(tc.member, tc.raw))
			got := only(t, b)
			tc.want.exe, tc.want.at = "/usr/bin/git", "2026-10-04T10:00:00.25Z"
			if got != tc.want {
				t.Fatalf("process %+v, want %+v", got, tc.want)
			}
			if d := b.Report.GetCounts().GetStringsDropped(); d != tc.dropped {
				t.Fatalf("strings_dropped %d, want %d", d, tc.dropped)
			}
		})
	}
}

func TestTimeFormats(t *testing.T) {
	cases := []struct {
		format observev1.TimeFormat
		raw    string
		want   string
	}{
		{observev1.TimeFormat_TIME_FORMAT_RFC3339, `"2026-10-04T12:00:00.25+02:00"`, "2026-10-04T10:00:00.25Z"},
		{observev1.TimeFormat_TIME_FORMAT_UNIX_SECONDS, `1791108000.25`, "2026-10-04T10:00:00.25Z"},
		{observev1.TimeFormat_TIME_FORMAT_UNIX_SECONDS, `"1791108000"`, "2026-10-04T10:00:00Z"},
		{observev1.TimeFormat_TIME_FORMAT_UNIX_MILLISECONDS, `1791108000250`, "2026-10-04T10:00:00.25Z"},
	}
	for _, tc := range cases {
		d := host(t)
		d.HostProcessEvents.Fields.TimeFormat = tc.format
		b := importBytes(t, []byte(procLine("time", tc.raw)), d)
		if got := only(t, b).at; got != tc.want {
			t.Fatalf("%v %s: %s, want %s", tc.format, tc.raw, got, tc.want)
		}
	}
}

// TestAUserMappedToACommandLineIsDropped: a mapping that names a command
// line's member as the user copies none of it; the user is dropped and
// counted, and the line kept.
func TestAUserMappedToACommandLineIsDropped(t *testing.T) {
	d := host(t)
	d.HostProcessEvents.Fields.User = "args"
	line := `{"time":"2026-10-04T10:00:00.250Z","pid":4211,"exe":"/usr/bin/git","args":"--token=sk-X --verbose"}` + "\n"
	b := importBytes(t, []byte(line), d)
	if got := only(t, b); got.user != "" {
		t.Fatalf("user %q, want none", got.user)
	}
	if n := b.Report.GetCounts().GetStringsDropped(); n != 1 {
		t.Fatalf("strings_dropped %d, want 1", n)
	}
	for _, o := range b.Observations {
		if s := o.String(); strings.Contains(s, "sk-X") {
			t.Fatalf("the command line was copied: %s", s)
		}
	}
}
