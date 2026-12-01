//go:build unix

package findinglog

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/guardana/control/internal/observelog"
	"github.com/guardana/control/internal/segmentlog"
)

// namesBothKinds reports whether err names the kind of log asked for and the
// kind found.
func namesBothKinds(err error) bool {
	return err != nil && strings.Contains(err.Error(), `"findings"`) && strings.Contains(err.Error(), `"observations"`)
}

// TestALogOfOneKindIsRefusedToTheOther: a findings writer, reader and export
// refuse an observation log, empty as an import that read nothing leaves it,
// and the observation writer and reader a findings log, each naming both
// kinds and writing nothing.
func TestALogOfOneKindIsRefusedToTheOther(t *testing.T) {
	obs := logDir(t)
	ol, err := observelog.Open(observelog.Config{Dir: obs, Tenant: "tenant-a", Project: "project-a"})
	mustDo(t, err)
	mustDo(t, ol.Close())
	manifest := string(contents(t, filepath.Join(obs, segmentlog.ManifestName)))
	if l, err := Open(cfg(obs)); !namesBothKinds(err) || l != nil {
		if l != nil {
			_ = l.Close()
		}
		t.Errorf("a findings writer over an observation log = %v; want a refusal naming both kinds", err)
	}
	if _, err := ReadLog(obs); !namesBothKinds(err) {
		t.Errorf("a findings read of an observation log = %v; want a refusal naming both kinds", err)
	}
	var out bytes.Buffer
	if _, err := ExportDir(obs, ExportQuery{Limit: 1}, &out); !namesBothKinds(err) || out.Len() != 0 {
		t.Errorf("a findings export of an observation log = %v, wrote %d bytes; want a refusal naming both kinds", err, out.Len())
	}
	if got := string(contents(t, filepath.Join(obs, segmentlog.ManifestName))); got != manifest {
		t.Errorf("the refusals changed the manifest to %s", got)
	}
	if _, err := os.Lstat(livePath(obs)); err == nil {
		t.Error("the refusals made a live segment")
	}
	find := logDir(t)
	fl := openLog(t, find)
	write(t, fl, finding(idA, confirmed, "repeated_denial"))
	mustDo(t, fl.Close())
	if l, err := observelog.Open(observelog.Config{Dir: find, Tenant: "tenant-a", Project: "project-a"}); !namesBothKinds(err) || l != nil {
		t.Errorf("an observation writer over a findings log = %v; want a refusal naming both kinds", err)
	}
	if _, err := observelog.ReadLog(find); !namesBothKinds(err) {
		t.Errorf("an observation read of a findings log = %v; want a refusal naming both kinds", err)
	}
}
