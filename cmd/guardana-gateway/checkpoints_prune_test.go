package main

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/guardana/control/internal/checkpointlog"
	"github.com/guardana/control/internal/segmentlog"
)

// writePruneRecord writes body as the prune record of the checkpoint log
// beside dir.
func writePruneRecord(t *testing.T, dir, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(checkpointlog.DirOf(dir), segmentlog.SideFile), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestACollectorSkipsACheckpointAPruneRemoved: a checkpoint at or below the
// highest sequence a prune removed of its plane is answered as accepted,
// not written, counted and logged at Warn with its plane and sequence; a
// fork of one is skipped the same way, which is the limit a prune sets. A
// checkpoint the log still holds is a duplicate as before.
func TestACollectorSkipsACheckpointAPruneRemoved(t *testing.T) {
	dir := t.TempDir()
	lines := signedCheckpoints(t, "acme", "orders", 3)
	keepLog(t, dir, lines[2:])
	writePruneRecord(t, dir, `{"planes":{"plane-a":2}}`+"\n")
	l, err := checkpointlog.Open(checkpointlog.Config{Dir: dir, Binding: checkpointlog.Binding{Tenant: "acme", Project: "orders"}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	var logged bytes.Buffer
	c := newCollectedCheckpoints(l, slog.New(slog.NewTextHandler(&logged, nil)))
	if err := c.AppendCheckpoints(t.Context(), [][]byte{lines[0], forkedSecond(t), lines[2]}); err != nil {
		t.Fatalf("checkpoints a prune removed were refused: %v", err)
	}
	if got := len(collectedCheckpointLines(t, dir)); got != 1 {
		t.Errorf("the log holds %d checkpoints, want the one it held", got)
	}
	said := logged.String()
	for _, want := range []string{
		"level=WARN msg=\"collect: a checkpoint at or below what a prune removed",
		"plane=plane-a sequence=1 checkpoint_pruned_resends=1",
		"plane=plane-a sequence=2 checkpoint_pruned_resends=2",
		"plane=plane-a sequence=3 checkpoint_duplicates=1",
	} {
		if !strings.Contains(said, want) {
			t.Errorf("the collector logged no %q:\n%s", want, said)
		}
	}
	if strings.Contains(said, "checkpoint_forks") {
		t.Errorf("a fork of a pruned checkpoint was counted as a fork the log keeps:\n%s", said)
	}
}

// TestPruneOfACheckpointLogReadsItsPruneRecord: prune takes a checkpoint log
// as one with a prune record, which it reads before anything is pruned, so
// a record it cannot read refuses the prune.
func TestPruneOfACheckpointLogReadsItsPruneRecord(t *testing.T) {
	dir := t.TempDir()
	keepLog(t, dir, signedCheckpoints(t, "acme", "orders", 2))
	writePruneRecord(t, dir, `{}`+"\n")
	var stdout, stderr bytes.Buffer
	if status := run(t.Context(), []string{"prune", "--through", "1", checkpointlog.DirOf(dir)}, &stdout, &stderr); status != exitFail ||
		!strings.Contains(stderr.String(), "prune record") {
		t.Errorf("a prune of a checkpoint log with a record it cannot read: %d, %q; want exit %d naming the record",
			status, stderr.String(), exitFail)
	}
}
