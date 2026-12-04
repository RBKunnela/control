package proclog_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/guardana/control/internal/ingest/proclog"
	"github.com/guardana/control/internal/observelog"
)

// testLog is a fresh observation log in a directory only this account may
// enter, which the log requires.
func testLog(t *testing.T) *observelog.Log {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "log")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: a directory, owner-only, as the log requires
		t.Fatal(err)
	}
	l, err := observelog.Open(observelog.Config{Dir: dir, Tenant: "tenant-a", Project: "project-a"})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if err := l.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return l
}

func write(t *testing.T, l *observelog.Log, in []byte, at time.Time) (proclog.Batch, observelog.Written) {
	t.Helper()
	b, err := proclog.Import(bytes.NewReader(in), host(t), descSHA, at)
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	checkBatch(t, in, b)
	w, err := l.Write(context.Background(), b.Observations, b.Report)
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	return b, w
}

func ids(b proclog.Batch) []string {
	out := make([]string, len(b.Observations))
	for i, o := range b.Observations {
		out[i] = o.GetObservationId()
	}
	return out
}

func TestReimportYieldsOnlyDuplicates(t *testing.T) {
	l := testLog(t)
	in := readTestdata(t, "host.jsonl")
	first, w := write(t, l, in, received)
	if w != (observelog.Written{Observations: 3}) {
		t.Fatalf("first import: %+v", w)
	}
	again, w := write(t, l, in, received.Add(time.Hour))
	if w != (observelog.Written{Duplicates: 3}) {
		t.Fatalf("re-import: %+v", w)
	}
	if !slices.Equal(ids(first), ids(again)) {
		t.Fatalf("ids moved: %v, then %v", ids(first), ids(again))
	}
}

// A process's id is its mapped content, so two lines that differ only in a
// member the mapping does not name are one process, and two that differ in
// any mapped value are two.
func TestIdentityIsTheMappedContent(t *testing.T) {
	l := testLog(t)
	same := procLine("", "")
	unmapped := `{"argv":["git","status"],` + same[1:]
	in := same + same + unmapped +
		procLine("time", `"2026-10-04T10:00:00.251Z"`) +
		procLine("pid", "4212") +
		procLine("ppid", "4101") +
		procLine("exe", `"/usr/bin/gitk"`) +
		procLine("user", `"other"`)
	_, w := write(t, l, []byte(in), received)
	if w != (observelog.Written{Observations: 6, Duplicates: 2}) {
		t.Fatalf("written %+v, want 6 processes and 2 duplicates", w)
	}
}

// A refused line casts doubt on a run in a source whose records name one; a
// process names none, so the log writes the import and its report puts no run
// in doubt.
func TestTheLogTakesARefusedLineAsNoRunsDoubt(t *testing.T) {
	l := testLog(t)
	_, w := write(t, l, []byte(procLine("", "")+procLine("exe", `"git"`)), received)
	if w != (observelog.Written{Observations: 1}) {
		t.Fatalf("an import with a refused line: %+v", w)
	}
}
