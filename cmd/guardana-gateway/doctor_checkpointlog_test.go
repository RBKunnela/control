package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	evidencev1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/evidence/v1alpha1"
	"github.com/guardana/control/internal/checkpointfile"
	"github.com/guardana/control/internal/checkpointlog"
	"github.com/guardana/control/internal/evidence/checkpoint"
	"github.com/guardana/control/internal/policystate"
	"github.com/guardana/control/internal/segmentlog"
)

// TestDoctorReadsTheCheckpointLog: doctor names the highest checkpoint the
// plane's log holds beside the floor's, an absent log as holding none, and
// makes nothing: no log is created, and a writer holding the log does not
// stop the read.
func TestDoctorReadsTheCheckpointLog(t *testing.T) {
	tr := newTree(t)
	signCheckpoints(t, tr, testCheckpointKey)
	logDir := checkpointlog.DirOf(filepath.Join(tr.dir, "spool"))
	if line := doctorLine(t, tr, "ok      checkpoints "); !strings.Contains(line, "the log in "+filepath.ToSlash(logDir)+" holds no checkpoint yet") {
		t.Errorf("the checkpoints line %q does not say the absent log holds none", line)
	}
	if _, err := os.Lstat(logDir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("doctor made the log: %v", err)
	}
	keepPlaneLog(t, tr, signedCheckpoints(t, "acme", "orders", 3)...)
	before := dirNamesOf(t, logDir)
	held, err := checkpointlog.Open(checkpointlog.Config{Dir: filepath.Join(tr.dir, "spool"),
		Binding: checkpointlog.Binding{Plane: "plane-a", Tenant: "acme", Project: "orders"}})
	if err != nil {
		t.Fatal(err)
	}
	line := doctorLine(t, tr, "ok      checkpoints ")
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(line, "the log in "+filepath.ToSlash(logDir)+" holds checkpoint 3") {
		t.Errorf("the checkpoints line %q does not name the log's highest", line)
	}
	if after := dirNamesOf(t, logDir); !slices.Equal(after, before) {
		t.Errorf("doctor changed the log's names: %v, then %v", before, after)
	}
}

// TestDoctorFailsACheckpointLogRunCannotOpen: a log bound to another plane
// or tenant, a damaged live tail, a line that is no checkpoint envelope and
// a prune record that cannot be read each fail the check, naming the log's
// directory and the fault.
func TestDoctorFailsACheckpointLogRunCannotOpen(t *testing.T) {
	for name, c := range map[string]struct {
		edit func(t *testing.T, tr tree)
		want string
	}{
		"a log of another plane":  {logOfPlaneB, "line 1: checkpointlog: a checkpoint of another tenant, project or plane"},
		"a log of another tenant": {logOfAnotherTenant, `bound to tenant "other"`},
		"a damaged live tail": {func(t *testing.T, tr tree) { appendToLive(t, tr, "not an envelope") },
			"the live segment is damaged"},
		"a line that is no envelope": {func(t *testing.T, tr tree) { appendToLive(t, tr, `{"payloadType":"x"}`+"\n") },
			"line 2: checkpointlog: not a checkpoint envelope"},
		"a prune record that cannot be read": {func(t *testing.T, tr tree) {
			keepPlaneLog(t, tr, signedCheckpoints(t, "acme", "orders", 1)...)
			path := filepath.Join(checkpointlog.DirOf(filepath.Join(tr.dir, "spool")), segmentlog.SideFile)
			if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "the prune record"},
	} {
		t.Run(name, func(t *testing.T) {
			tr := newTree(t)
			signCheckpoints(t, tr, testCheckpointKey)
			c.edit(t, tr)
			var stdout, stderr bytes.Buffer
			if status := doctor(context.Background(), tr.config, &stdout, &stderr); status == exitOK {
				t.Fatal("doctor passed")
			}
			logDir := filepath.ToSlash(checkpointlog.DirOf(filepath.Join(tr.dir, "spool")))
			line := lineStarting(stdout.String(), "fail    checkpoints ")
			if !strings.Contains(line, "the checkpoint log in "+logDir+": ") || !strings.Contains(line, c.want) {
				t.Errorf("the checkpoints line %q does not name %s and %q in:\n%s", line, logDir, c.want, stdout.String())
			}
		})
	}
}

// logOfPlaneB keeps a checkpoint of plane-b in the tree's plane's log, as a
// plane_id renamed leaves it.
func logOfPlaneB(t *testing.T, tr tree) {
	t.Helper()
	cp := &evidencev1alpha1.Checkpoint{PlaneId: "plane-b", TenantId: "acme", ProjectId: "orders", Sequence: 1,
		IssuedAt: timestamppb.New(time.Date(2026, time.March, 1, 12, 0, 0, 0, time.UTC))}
	line, _, err := checkpointfile.Sign(cp, testCheckpointKey)
	if err != nil {
		t.Fatal(err)
	}
	l, err := checkpointlog.Open(checkpointlog.Config{Dir: filepath.Join(tr.dir, "spool"),
		Binding: checkpointlog.Binding{Plane: "plane-b", Tenant: "acme", Project: "orders"}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = l.Append(t.Context(), line)
	if err = errors.Join(err, l.Close()); err != nil {
		t.Fatal(err)
	}
}

// appendToLive keeps one checkpoint in the tree's plane's log and then
// writes tail after it in the live segment.
func appendToLive(t *testing.T, tr tree, tail string) {
	t.Helper()
	keepPlaneLog(t, tr, signedCheckpoints(t, "acme", "orders", 1)...)
	path := filepath.Join(checkpointlog.DirOf(filepath.Join(tr.dir, "spool")), segmentlog.LiveName)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0) //nolint:gosec // G304: a test's own temporary file
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteString(tail)
	if err = errors.Join(err, f.Close()); err != nil {
		t.Fatal(err)
	}
}

func dirNamesOf(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// TestDoctorFailsAFloorItsLogNamesWithAnotherDigest: a floor the start would
// refuse against the log, at the log's highest or at a line the log holds
// past it, fails the check; the floor's own digest passes.
func TestDoctorFailsAFloorItsLogNamesWithAnotherDigest(t *testing.T) {
	lines := signedCheckpoints(t, "acme", "orders", 3)
	second, err := checkpointlog.Parse(lines[1])
	if err != nil {
		t.Fatal(err)
	}
	other := checkpoint.Digest([]byte("another checkpoint"))
	for name, c := range map[string]struct {
		serial int64
		digest string
		fails  bool
	}{
		"the floor's digest at 2":           {2, second.Digest, false},
		"another digest at 2, the log at 3": {2, other, true},
		"another digest at the log's 3":     {3, other, true},
	} {
		t.Run(name, func(t *testing.T) {
			tr := newTree(t)
			signCheckpoints(t, tr, testCheckpointKey)
			keepPlaneLog(t, tr, lines...)
			if _, err := policystate.RaiseCheckpoint(t.Context(), filepath.Join(tr.dir, "cpfloor"), treeScope, c.serial, c.digest); err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			_ = doctor(context.Background(), tr.config, &stdout, &stderr)
			if !c.fails {
				if line := lineStarting(stdout.String(), "ok      checkpoints "); line == "" {
					t.Errorf("no ok checkpoints line in:\n%s", stdout.String())
				}
				return
			}
			line := lineStarting(stdout.String(), "fail    checkpoints ")
			if !strings.Contains(line, "two digests") || !strings.Contains(line, fmt.Sprintf("checkpoint %d", c.serial)) {
				t.Errorf("the checkpoints line %q does not name the fork at %d in:\n%s", line, c.serial, stdout.String())
			}
		})
	}
}
