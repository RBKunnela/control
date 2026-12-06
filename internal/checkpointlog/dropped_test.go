package checkpointlog

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/guardana/control/internal/segmentlog"
)

// dropFirstTombstone rewrites the manifest of the log beside dir as a seal
// at the segment bound writes it: the first segment, pruned, is no longer
// named, and the manifest counts it dropped.
func dropFirstTombstone(t *testing.T, dir string) {
	t.Helper()
	path := filepath.Join(DirOf(dir), segmentlog.ManifestName)
	raw, err := os.ReadFile(path) //nolint:gosec // G304: a test's own temporary file
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Format    string            `json:"format"`
		Version   string            `json:"version"`
		TenantID  string            `json:"tenant_id"`
		ProjectID string            `json:"project_id"`
		LogID     string            `json:"log_id,omitempty"`
		Kind      string            `json:"kind,omitempty"`
		Dropped   int               `json:"dropped"`
		Segments  []json.RawMessage `json:"segments"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var first struct{ State string }
	if err := json.Unmarshal(doc.Segments[0], &first); err != nil || first.State != "pruned" {
		t.Fatalf("the first segment is %q, %v; want pruned", first.State, err)
	}
	doc.Dropped, doc.Segments = doc.Dropped+1, doc.Segments[1:]
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(out, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestALogWhoseTombstonesWereDroppedIsNotExported: once a pruned segment's
// tombstone is dropped no position in the log is known, so a read and an
// export are refused, and the export writes nothing. The same log read
// before the drop exports.
func TestALogWhoseTombstonesWereDroppedIsNotExported(t *testing.T) {
	dir, _ := prunedLog(t)
	if _, _, err := Export(&bytes.Buffer{}, dir, 0, DefaultExportLimit); err != nil {
		t.Fatalf("Export before the drop = %v", err)
	}
	dropFirstTombstone(t, dir)
	if _, err := ReadAfter(dir, 0, 10); !errors.Is(err, ErrDropped) {
		t.Errorf("ReadAfter = %v, want ErrDropped", err)
	}
	var out bytes.Buffer
	if _, _, err := Export(&out, dir, 0, DefaultExportLimit); !errors.Is(err, ErrDropped) || out.Len() != 0 {
		t.Errorf("Export = %v and %d bytes, want ErrDropped and none", err, out.Len())
	}
}

// TestAReadCountsEveryCheckpointTheLogTook: Total is the pruned checkpoints
// and the ones left, whatever position the read starts after.
func TestAReadCountsEveryCheckpointTheLogTook(t *testing.T) {
	dir, _ := prunedLog(t)
	for _, after := range []uint64{0, 3, 5, 9} {
		p, err := ReadAfter(dir, after, 1)
		if err != nil || p.Total != 5 {
			t.Errorf("after %d: Total %d, %v; want 5", after, p.Total, err)
		}
	}
}
