package proclog_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	"github.com/guardana/control/internal/ingest/proclog"
	"github.com/guardana/control/internal/observe"
	"google.golang.org/protobuf/proto"
)

// neutral is the host descriptor through the neutral checks alone, so a test
// can change one member and hand it to Check.
func neutral(t *testing.T) *observev1.SourceDescriptor {
	t.Helper()
	d, err := observe.ReadNeutral(readTestdata(t, "host.descriptor.json"))
	if err != nil {
		t.Fatalf("ReadNeutral: %v", err)
	}
	return d
}

func TestCheckAcceptsTheFixtures(t *testing.T) {
	for _, name := range []string{"host.descriptor.json", "epoch.descriptor.json"} {
		loadDescriptor(t, name)
	}
}

func TestCheckRefuses(t *testing.T) {
	cases := []struct {
		name   string
		change func(d *observev1.SourceDescriptor)
		member string
	}{
		{"no mapping", func(d *observev1.SourceDescriptor) { d.HostProcessEvents = nil }, "host_process_events"},
		{"another kind", func(d *observev1.SourceDescriptor) { d.Kind = observe.KindEgressAccessLog }, "kind"},
		{"no format", func(d *observev1.SourceDescriptor) { d.HostProcessEvents.Format = "" }, "format"},
		{"another format", func(d *observev1.SourceDescriptor) { d.HostProcessEvents.Format = "json" }, "format"},
		{"no fields", func(d *observev1.SourceDescriptor) { d.HostProcessEvents.Fields = nil }, "fields.time"},
		{"no time", func(d *observev1.SourceDescriptor) { d.HostProcessEvents.Fields.Time = "" }, "fields.time"},
		{"no executable", func(d *observev1.SourceDescriptor) { d.HostProcessEvents.Fields.Executable = "" }, "fields.executable"},
		{"no time format", func(d *observev1.SourceDescriptor) {
			d.HostProcessEvents.Fields.TimeFormat = observev1.TimeFormat_TIME_FORMAT_UNSPECIFIED
		}, "fields.time_format"},
		{"an undeclared time format", func(d *observev1.SourceDescriptor) { d.HostProcessEvents.Fields.TimeFormat = 9 }, "fields.time_format"},
		{"two fields, one member", func(d *observev1.SourceDescriptor) { d.HostProcessEvents.Fields.Ppid = "pid" }, "fields.ppid"},
		{"a name of 129 bytes", func(d *observev1.SourceDescriptor) { d.HostProcessEvents.Fields.Pid = strings.Repeat("p", 129) }, "fields.pid"},
		{"a control character", func(d *observev1.SourceDescriptor) { d.HostProcessEvents.Fields.User = "user\n" }, "fields.user"},
		{"a format character", func(d *observev1.SourceDescriptor) { d.HostProcessEvents.Fields.Executable = "exe\u200b" }, "fields.executable"},
		{"whitespace only", func(d *observev1.SourceDescriptor) { d.HostProcessEvents.Fields.Time = "  " }, "fields.time"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := neutral(t)
			tc.change(d)
			err := proclog.Check(d)
			if !errors.Is(err, proclog.ErrDescriptor) || !strings.Contains(err.Error(), tc.member+":") {
				t.Fatalf("Check = %v, want ErrDescriptor naming %s", err, tc.member)
			}
			if _, err := proclog.Import(strings.NewReader(procLine("", "")), d, descSHA, received); !errors.Is(err, proclog.ErrDescriptor) {
				t.Fatalf("Import = %v, want ErrDescriptor", err)
			}
		})
	}
	if err := proclog.Check(nil); !errors.Is(err, proclog.ErrDescriptor) {
		t.Fatalf("Check(nil) = %v", err)
	}
}

func TestCheckAccepts(t *testing.T) {
	cases := []struct {
		name   string
		change func(d *observev1.SourceDescriptor)
	}{
		{"a name of 128 bytes", func(d *observev1.SourceDescriptor) { d.HostProcessEvents.Fields.Pid = strings.Repeat("p", 128) }},
		{"only time and executable", func(d *observev1.SourceDescriptor) {
			d.HostProcessEvents.Fields = &observev1.ProcessFields{
				Time: "t", TimeFormat: observev1.TimeFormat_TIME_FORMAT_UNIX_SECONDS, Executable: "e",
			}
		}},
		{"a name with a dot and a space", func(d *observev1.SourceDescriptor) { d.HostProcessEvents.Fields.User = "process user.name" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := neutral(t)
			tc.change(d)
			if err := proclog.Check(d); err != nil {
				t.Fatalf("Check = %v", err)
			}
		})
	}
}

func TestImportRefusesWhatItCannotServe(t *testing.T) {
	d := host(t)
	in := procLine("", "")
	if _, err := proclog.Import(nil, d, descSHA, received); err == nil {
		t.Fatal("a nil reader imported")
	}
	if _, err := proclog.Import(strings.NewReader(in), nil, descSHA, received); !errors.Is(err, proclog.ErrDescriptor) {
		t.Fatalf("nil descriptor: %v", err)
	}
	for _, sha := range []string{"", strings.ToUpper(descSHA), descSHA[:63], descSHA + "0", strings.Repeat("g", 64)} {
		if _, err := proclog.Import(strings.NewReader(in), d, sha, received); !errors.Is(err, proclog.ErrDescriptor) {
			t.Fatalf("digest %q: %v", sha, err)
		}
	}
	bad, ok := proto.Clone(d).(*observev1.SourceDescriptor)
	if !ok {
		t.Fatal("clone")
	}
	bad.HeartbeatSeconds = 0
	if _, err := proclog.Import(strings.NewReader(in), bad, descSHA, received); !errors.Is(err, proclog.ErrDescriptor) {
		t.Fatalf("heartbeat 0: %v", err)
	}
	for _, at := range []time.Time{{}, time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)} {
		if _, err := proclog.Import(strings.NewReader(in), d, descSHA, at); !errors.Is(err, proclog.ErrReceived) {
			t.Fatalf("received %v: %v", at, err)
		}
	}
}
