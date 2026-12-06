package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/guardana/control/internal/evidence/checkpoint"
	"github.com/guardana/control/internal/policykey"
	"github.com/guardana/control/internal/policystate"
)

// TestDoctorReportsTheCheckpointKey: a plane signing checkpoints names its
// key by id, its plane, its interval and its floor's sequence.
func TestDoctorReportsTheCheckpointKey(t *testing.T) {
	tr := newTree(t)
	signCheckpoints(t, tr, testCheckpointKey)
	pub, _ := testCheckpointKey.Public().(ed25519.PublicKey)
	line := doctorLine(t, tr, "ok      checkpoints ")
	for _, want := range []string{"key " + policykey.KeyID(pub), "plane plane-a", "every 1s", "holds no checkpoint yet"} {
		if !strings.Contains(line, want) {
			t.Errorf("the checkpoints line %q does not say %q", line, want)
		}
	}
	if _, err := policystate.RaiseCheckpoint(t.Context(), filepath.Join(tr.dir, "cpfloor"), treeScope, 4, checkpoint.Digest([]byte("the fourth checkpoint"))); err != nil {
		t.Fatal(err)
	}
	if line := doctorLine(t, tr, "ok      checkpoints "); !strings.Contains(line, "holds checkpoint 4") {
		t.Errorf("the checkpoints line %q does not name the floor's sequence", line)
	}
}

// TestDoctorFailsACheckpointKeyItCannotUse: the policy's own key, a key the
// group may read, and no floor each fail the check, the key named by its id
// alone, and doctor makes no floor.
func TestDoctorFailsACheckpointKeyItCannotUse(t *testing.T) {
	policyPub, _ := fixtureKey().Public().(ed25519.PublicKey)
	cases := map[string]struct {
		key  ed25519.PrivateKey
		edit func(t *testing.T, tr tree)
		want string
	}{
		"the policy key": {fixtureKey(), func(*testing.T, tree) {}, policykey.KeyID(policyPub)},
		"a key the group may read": {testCheckpointKey, func(t *testing.T, tr tree) {
			if err := os.Chmod(filepath.Join(tr.dir, "checkpoint.key"), 0o640); err != nil { //nolint:gosec // G302: the mode under test
				t.Fatal(err)
			}
		}, "evidence.checkpoint_key"},
		"no floor": {testCheckpointKey, func(t *testing.T, tr tree) {
			if err := os.RemoveAll(filepath.Join(tr.dir, "cpfloor")); err != nil {
				t.Fatal(err)
			}
		}, "an operator makes the checkpoint floor"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			tr := newTree(t)
			signCheckpoints(t, tr, c.key)
			c.edit(t, tr)
			var stdout, stderr bytes.Buffer
			if status := doctor(context.Background(), tr.config, &stdout, &stderr); status == exitOK {
				t.Fatal("doctor passed")
			}
			if line := lineStarting(stdout.String(), "fail    checkpoints "); !strings.Contains(line, c.want) {
				t.Errorf("the checkpoints line %q does not name %q in:\n%s", line, c.want, stdout.String())
			}
			if name == "no floor" {
				if _, err := os.Stat(filepath.Join(tr.dir, "cpfloor")); !os.IsNotExist(err) {
					t.Errorf("doctor made the floor: %v", err)
				}
			}
		})
	}
}

func lineStarting(out, prefix string) string {
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, prefix) {
			return l
		}
	}
	return ""
}
