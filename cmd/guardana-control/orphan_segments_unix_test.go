//go:build unix

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	"github.com/guardana/control/internal/findinglog"
	"github.com/guardana/control/internal/segmentlog"
)

// TestFindingsReadersRefuseSegmentsBesideTheSingleFile: a findings directory
// holding the single-file log and a segment no manifest names is damage to
// notify and to findings export, exit 2 with nothing delivered or written;
// the single file alone is still exported.
func TestFindingsReadersRefuseSegmentsBesideTheSingleFile(t *testing.T) {
	for _, name := range []string{segmentlog.LiveName, "segment-00000001.jsonl"} {
		r := orphanBesideSingle(t, name)
		status, stdout, stderr := r.notify(t, "ok", "--init")
		if status != exitUsage || stdout != "" || !strings.Contains(stderr, "no manifest names them") || r.received(t) != "" {
			t.Errorf("notify beside %s: exit %d, stdout %q, stderr %q, delivered %q; want 2 naming the damage", name, status, stdout, stderr, r.received(t))
		}
		code, out, errOut := invoke(t, "findings", "export", "--findings", r.findings)
		if code != exitUsage || out != "" || !strings.Contains(errOut, "no manifest names them") {
			t.Errorf("findings export beside %s: exit %d, stdout %q, stderr %q; want 2 naming the damage", name, code, out, errOut)
		}
	}
	alone := ntOwnerDir(t)
	writeFixture(t, filepath.Join(alone, findinglog.FileName), singleFindingsLine)
	if code, out, errOut := invoke(t, "findings", "export", "--findings", alone); code != exitOK || !strings.Contains(out, `"end_reached":true`) {
		t.Errorf("findings export of the single file alone: exit %d, stdout %q, stderr %q; want 0 and the end reached", code, out, errOut)
	}
}

// orphanBesideSingle is a notify rig whose findings directory holds a
// segment, named name, of a log that lost its manifest, and the single file.
func orphanBesideSingle(t *testing.T, name string) notifyRig {
	t.Helper()
	r := notifyRig{findings: ntOwnerDir(t), state: ntOwnerDir(t), record: ntOwnerDir(t)}
	log, err := findinglog.Open(findinglog.Config{Dir: r.findings, Tenant: "tenant-a", Project: "project-a"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = log.Write(context.Background(), []*findingv1alpha1.FindingRecord{ntFinding(ntAlertID, findingv1alpha1.Escalation_ESCALATION_ALERT)}, ntReport())
	if err := errors.Join(err, log.Close()); err != nil {
		t.Fatal(err)
	}
	if name != segmentlog.LiveName {
		if err := os.Rename(filepath.Join(r.findings, segmentlog.LiveName), filepath.Join(r.findings, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(filepath.Join(r.findings, segmentlog.ManifestName)); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(r.findings, findinglog.FileName), singleFindingsLine)
	return r
}

// TestNotifyRefusesAStateAheadOfItsLog: a mark past the log's last sealed
// segment, here a log with no sealed segment, exits 2 naming the state ahead
// of its log and the step, delivering nothing; with no mark it runs.
func TestNotifyRefusesAStateAheadOfItsLog(t *testing.T) {
	r := newNotifyRig(t)
	status, stdout, stderr := r.notify(t, "ok", "--init")
	wantNotify(t, "the first run", status, stdout, stderr, exitOK,
		"helper-stdout\n1 delivered, 0 already delivered, 0 failed, 1 inform left\n")
	mark := filepath.Join(r.state, "log-read-through")
	writeFixture(t, mark, "5\n")
	before := r.received(t)
	status, stdout, stderr = r.notify(t, "ok")
	if status != exitUsage || stdout != "" || !strings.Contains(stderr, "ahead of its log") || !strings.Contains(stderr, "init") {
		t.Errorf("notify with a mark ahead of its log: exit %d, stdout %q, stderr %q; want 2 naming the state and the step", status, stdout, stderr)
	}
	if r.received(t) != before {
		t.Errorf("a refused run delivered %q", strings.TrimPrefix(r.received(t), before))
	}
	if err := os.Remove(mark); err != nil {
		t.Fatal(err)
	}
	status, stdout, stderr = r.notify(t, "ok")
	wantNotify(t, "a state with no mark", status, stdout, stderr, exitOK, "0 delivered, 1 already delivered, 0 failed, 1 inform left\n")
}
