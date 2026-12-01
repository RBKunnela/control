package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	"github.com/guardana/control/internal/findinglog"
	"github.com/guardana/control/internal/observe"
	"github.com/guardana/control/internal/observelog"
	"github.com/guardana/control/internal/recordlog"
	"github.com/guardana/control/internal/segmentlog"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// TestPrunePrunesAnObservationLog: prune takes an observation log, which a
// log id names, as it takes a trail: the segments through the one named are
// pruned, the log keeps its id, and a writer holding it refuses the prune.
func TestPrunePrunesAnObservationLog(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "log")
	l := threeSegmentObservationLog(t, dir)
	var stdout, stderr bytes.Buffer
	if status := run(context.Background(), []string{"prune", "--through", "1", dir}, &stdout, &stderr); status != exitFail ||
		!strings.Contains(stderr.String(), "held") {
		t.Errorf("a prune while the writer holds the log: %d, %q; want exit %d naming the writer", status, stderr.String(), exitFail)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if status := run(context.Background(), []string{"prune", "--through", "1", dir}, &stdout, &stderr); status != exitOK {
		t.Fatalf("prune: %d, %q", status, stderr.String())
	}
	if !strings.Contains(stdout.String(), "segments through 1 are pruned") {
		t.Errorf("prune printed %q", stdout.String())
	}
	firstPruned(t, dir)
}

// firstPruned checks that the observation log in dir, of three segments,
// has its first pruned, keeps its log id, and is read without it.
func firstPruned(t *testing.T, dir string) {
	t.Helper()
	v, err := segmentlog.Inspect(recordlog.Config{Kind: recordlog.KindSegments, Location: dir, AnyKind: true,
		Bounds: recordlog.Bounds{MaxLineBytes: 1 << 20}})
	if err != nil {
		t.Fatal(err)
	}
	m := v.Manifest()
	if m.Segments[0].State != recordlog.StatePruned || m.Segments[1].State != recordlog.StateSealed || !strings.HasPrefix(m.LogID, "log-") {
		t.Errorf("the log after the prune: %+v", m)
	}
	read, err := observelog.ReadDir(dir)
	if err != nil || read.Pruned != 1 || len(read.Records) != 2 {
		t.Errorf("the log read after the prune: %d records, %d pruned, %v; want 2 and 1", len(read.Records), read.Pruned, err)
	}
}

// threeSegmentObservationLog is an observation log in dir, held open, of
// three writes, each in a segment of its own.
func threeSegmentObservationLog(t *testing.T, dir string) *observelog.Log {
	t.Helper()
	l, err := observelog.Open(observelog.Config{Dir: dir, Tenant: "tenant-a", Project: "project-a", SegmentBytes: 1, MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	for range 3 {
		if _, err := l.Write(context.Background(), nil, &observev1.ImportReport{SchemaVersion: "0.1", TenantId: "tenant-a",
			ProjectId: "project-a", Source: &observev1.SourceRef{SourceId: "agent-runtime", DescriptorSha256: "d1"},
			ReceivedTime: timestamppb.New(time.Unix(1_800_000_000, 0)), Counts: &observev1.ImportCounts{}}); err != nil {
			t.Fatal(err)
		}
	}
	return l
}

// TestPrunePrunesAFindingsLog: prune takes a findings log as it takes an
// observation log: refused while supervise holds it, then its first segment
// pruned, the log keeping its id and read without the pruned write.
func TestPrunePrunesAFindingsLog(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "findings")
	l := threeSegmentFindingsLog(t, dir)
	id := l.Manifest().LogID
	var stdout, stderr bytes.Buffer
	if status := run(context.Background(), []string{"prune", "--through", "1", dir}, &stdout, &stderr); status != exitFail ||
		!strings.Contains(stderr.String(), "held") {
		t.Errorf("a prune while supervise holds the log: %d, %q; want exit %d naming the writer", status, stderr.String(), exitFail)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if status := run(context.Background(), []string{"prune", "--through", "1", dir}, &stdout, &stderr); status != exitOK ||
		!strings.Contains(stdout.String(), "segments through 1 are pruned") {
		t.Fatalf("prune: %d, %q, %q", status, stdout.String(), stderr.String())
	}
	read, err := findinglog.ReadDir(dir)
	if err != nil || read.Pruned != 1 || len(read.Records) != 2 || read.LogID != id {
		t.Errorf("the findings log read after the prune: %d records, %d pruned, log %q, %v; want 2, 1 and %q",
			len(read.Records), read.Pruned, read.LogID, err, id)
	}
}

// threeSegmentFindingsLog is a findings log in dir, held open, of three
// writes, each in a segment of its own.
func threeSegmentFindingsLog(t *testing.T, dir string) *findinglog.Log {
	t.Helper()
	l, err := findinglog.Open(findinglog.Config{Dir: dir, Tenant: "tenant-a", Project: "project-a", SegmentBytes: 1, MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	for range 3 {
		if _, err := l.Write(context.Background(), nil, &findingv1alpha1.SuperviseReport{SchemaVersion: "0.1", TenantId: "tenant-a",
			ProjectId: "project-a", RunId: "run-0123456789abcdef0123456789abcdef", Read: &findingv1alpha1.ReadCounts{EventsTaken: 1},
			Procedure: &findingv1alpha1.ProcedureRef{ProcedureId: "refund", Version: "1", Digest: strings.Repeat("a", 64)}}); err != nil {
			t.Fatal(err)
		}
	}
	return l
}

// TestTheNamedLineBoundTakesEveryNamedLogsLine: a bound below a log's own
// would refuse its sealed segments' longest lines.
func TestTheNamedLineBoundTakesEveryNamedLogsLine(t *testing.T) {
	if namedLineBound < observe.MaxLineBytes || namedLineBound < findinglog.MaxLineBytes {
		t.Errorf("the named line bound %d is below a named log's line bound", namedLineBound)
	}
}

// TestPruneOfATornLiveSegmentNamesTheStep: a live segment a crash left
// ending in part of a line refuses the prune, which writes nothing and
// names what makes the log prunable: its writer opening it once.
func TestPruneOfATornLiveSegmentNamesTheStep(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "log")
	l := threeSegmentObservationLog(t, dir)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	live := filepath.Join(dir, segmentlog.LiveName)
	f, err := os.OpenFile(live, os.O_WRONLY|os.O_APPEND, 0) //nolint:gosec // G304: the test's own temporary directory
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"observ`); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	manifest, err := os.ReadFile(filepath.Join(dir, segmentlog.ManifestName)) //nolint:gosec // G304: the test's own temporary directory
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	status := run(context.Background(), []string{"prune", "--through", "1", dir}, &stdout, &stderr)
	const want = "open the log with its writer once, an import or supervise, then prune"
	if status != exitFail || stdout.Len() != 0 || !strings.Contains(stderr.String(), want) {
		t.Errorf("a prune over a torn live segment: %d, stdout %q, stderr %q; want exit %d saying %q", status, stdout.String(),
			stderr.String(), exitFail, want)
	}
	if after, err := os.ReadFile(filepath.Join(dir, segmentlog.ManifestName)); err != nil || !bytes.Equal(after, manifest) { //nolint:gosec // G304: the test's own temporary directory
		t.Errorf("the refused prune changed the manifest: %v", err)
	}
}
