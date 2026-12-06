package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/guardana/control/internal/checkpointkey"
	"github.com/guardana/control/internal/policykey"
	"github.com/guardana/control/internal/policystate"
)

// TestKeygenWritesACheckpointKey: --checkpoint makes the directory and
// writes the seed line 0600, which only the checkpoint reader opens, and
// the public line the verifier reads, printing the key's id.
func TestKeygenWritesACheckpointKey(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cp")
	var stdout, stderr bytes.Buffer
	if code := writeKey(dir, bytes.NewReader(rfcSeed(t)), policykey.WriteCheckpointKeyPair, &stdout, &stderr); code != exitOK {
		t.Fatalf("keygen exit %d: %s", code, stderr.String())
	}
	if want := "key_id: " + rfcKeyID + "\npublic_key: " + rfcPublicLine + "\n"; stdout.String() != want {
		t.Errorf("stdout = %q, want %q", stdout.String(), want)
	}
	seedPath := filepath.Join(dir, checkpointkey.PrivateFile)
	info, err := os.Stat(seedPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the seed file: %v, %v; want mode 0600", info, err)
	}
	raw, err := os.ReadFile(seedPath) //nolint:gosec // G304: the test's own directory
	if err != nil {
		t.Fatal(err)
	}
	key, err := checkpointkey.ParseSeed(raw)
	if err != nil {
		t.Fatalf("the seed file does not read as a checkpoint key: %v", err)
	}
	if _, err := policykey.ParsePrivate(raw); err == nil {
		t.Error("the seed file opens as a policy key")
	}
	pub, err := policykey.ParsePublic(readFile(t, filepath.Join(dir, checkpointkey.PublicFile)))
	if err != nil || !pub.Equal(key.Public()) {
		t.Errorf("the public file: %v; want the seed's public half", err)
	}
}

// TestKeygenNeverWritesOverACheckpointKey: an existing directory is
// refused and what it holds is left as it was.
func TestKeygenNeverWritesOverACheckpointKey(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cp")
	if code, _, stderr := invoke(t, "policy", "keygen", "--checkpoint", "--out", dir); code != exitOK {
		t.Fatalf("first keygen: exit %d, %q", code, stderr)
	}
	before := readFile(t, filepath.Join(dir, checkpointkey.PrivateFile))
	code, _, stderr := invoke(t, "policy", "keygen", "--checkpoint", "--out", dir)
	if code == exitOK || !strings.Contains(stderr, policykey.ErrKeyPairExists.Error()) {
		t.Errorf("second keygen: exit %d, %q", code, stderr)
	}
	if after := readFile(t, filepath.Join(dir, checkpointkey.PrivateFile)); after != before {
		t.Error("a refused keygen changed the seed file")
	}
	if _, err := os.Stat(filepath.Join(dir, policykey.PrivateFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a checkpoint keygen wrote a policy key: %v", err)
	}
}

func checkpointInitArgs(dir string) []string {
	return []string{"policy", "state", "init", "--kind", "checkpoint", "--plane-id", "plane-a", "--tenant", "acme", "--project", "orders", dir}
}

// TestStateInitMakesACheckpointFloor: init --kind checkpoint makes the floor
// of plane-a's checkpoints for acme's orders, holding none yet, and never
// replaces it.
func TestStateInitMakesACheckpointFloor(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cpfloor")
	code, stdout, stderr := invoke(t, checkpointInitArgs(dir)...)
	if code != exitOK || stderr != "" {
		t.Fatalf("init: exit %d, stderr %q", code, stderr)
	}
	if want := "plane_id: plane-a\ntenant: acme\nproject: orders\nfloor: no checkpoint\n"; stdout != want {
		t.Errorf("init printed %q, want %q", stdout, want)
	}
	scope := policystate.CheckpointScope{Plane: "plane-a", Tenant: "acme", Project: "orders"}
	f, err := policystate.ReadCheckpoint(dir, scope)
	if err != nil || f.HasSerial() {
		t.Fatalf("ReadCheckpoint: %+v, %v; want a floor with no checkpoint", f, err)
	}
	if _, err := policystate.RaiseCheckpoint(t.Context(), dir, scope, 3, resetDigest); err != nil {
		t.Fatal(err)
	}
	stateRefused(t, "an existing checkpoint floor", exitFail, string(policystate.ErrExists), checkpointInitArgs(dir)...)
	if f, err := policystate.ReadCheckpoint(dir, scope); err != nil || f.Serial != 3 {
		t.Errorf("after a refused init the floor is %+v, %v; want 3", f, err)
	}
}

// TestStateInitCheckpointUsageErrors: each of the three names is required,
// and neither a bundle id nor a route id goes with the kind, nor the three
// with another kind.
func TestStateInitCheckpointUsageErrors(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cpfloor")
	full := checkpointInitArgs(dir)
	for name, args := range map[string][]string{
		"no plane id": append(append([]string{}, full[:5]...), full[7:]...),
		"no tenant":   append(append([]string{}, full[:7]...), full[9:]...),
		"no project":  append(append([]string{}, full[:9]...), full[11:]...),
		"a bundle id": append(append([]string{}, full[:11]...), "--bundle-id", "b", dir),
		"a route id":  append(append([]string{}, full[:11]...), "--route-id", "r", dir),
		"on a route":  {"policy", "state", "init", "--kind", "route", "--route-id", "r", "--tenant", "acme", dir},
		"on a plane":  {"policy", "state", "init", "--kind", "plane", "--bundle-id", "b", "--plane-id", "p", dir},
	} {
		if code, _, _ := invoke(t, args...); code != exitUsage {
			t.Errorf("%s: exit %d, want %d", name, code, exitUsage)
		}
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a refused init made %s: %v", dir, err)
	}
}

// TestStateInitRefusesAPlaneIdNoPlaneCarries: a plane id the configuration
// refuses as plane_id is a usage error naming it, and no floor is made; one
// it takes, an inner space included, makes the floor.
func TestStateInitRefusesAPlaneIdNoPlaneCarries(t *testing.T) {
	for id, ok := range map[string]bool{"pl ane": true, " plane": false, "pl ane": false} {
		dir := filepath.Join(t.TempDir(), "cpfloor")
		args := checkpointInitArgs(dir)
		args[6] = id
		code, _, stderr := invoke(t, args...)
		_, statErr := os.Stat(dir)
		switch {
		case ok && (code != exitOK || statErr != nil):
			t.Errorf("--plane-id %q: exit %d, %q, %v; want the floor made", id, code, stderr, statErr)
		case !ok && (code != exitUsage || !strings.Contains(stderr, "plane_id") || !errors.Is(statErr, os.ErrNotExist)):
			t.Errorf("--plane-id %q: exit %d, %q, %v; want %d naming plane_id and no floor", id, code, stderr, statErr, exitUsage)
		}
	}
}
