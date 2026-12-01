//go:build unix

package trailfile

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/guardana/control/internal/findinglog"
	"github.com/guardana/control/internal/observelog"
	"github.com/guardana/control/internal/recordlog"
)

// TestATrailReaderRefusesALogOfAnotherKind: an observation or a findings log
// is a log a log id and a kind name, never a trail, so each reader of trails
// refuses it as a log of another kind, writing nothing.
func TestATrailReaderRefusesALogOfAnotherKind(t *testing.T) {
	made := map[string]func(dir string) error{
		"findings": func(dir string) error {
			l, err := findinglog.Open(findinglog.Config{Dir: dir, Tenant: "tenant-a", Project: "project-a"})
			if err != nil {
				return err
			}
			return l.Close()
		},
		"observation": func(dir string) error {
			l, err := observelog.Open(observelog.Config{Dir: dir, Tenant: "tenant-a", Project: "project-a"})
			if err != nil {
				return err
			}
			return l.Close()
		},
	}
	for kind, open := range made {
		dir := filepath.Join(t.TempDir(), "log")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := open(dir); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if tr, err := ExportLog(dir, Query{Limit: 10}, &out); !errors.Is(err, recordlog.ErrLogKind) || out.Len() != 0 {
			t.Errorf("ExportLog of a %s log = %+v, %v, %d bytes written; want ErrLogKind and nothing", kind, tr, err, out.Len())
		}
		if rep, err := ReadLog(dir, 100); !errors.Is(err, recordlog.ErrLogKind) {
			t.Errorf("ReadLog of a %s log = %+v, %v; want ErrLogKind", kind, rep, err)
		}
		if raw, err := LogBytes(dir, 1<<20); !errors.Is(err, recordlog.ErrLogKind) {
			t.Errorf("LogBytes of a %s log = %q, %v; want ErrLogKind", kind, raw, err)
		}
	}
}
