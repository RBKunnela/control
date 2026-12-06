//go:build unix

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"path/filepath"
	"strings"
	"testing"

	"github.com/guardana/control/internal/checkpointer"
	"github.com/guardana/control/internal/policykey"
)

// TestACheckpointKeyTheTrustRosterOrItsRootHoldsRefusesTheStart: under the
// signed authority, an operator's key the roster names and the trust root's
// key each refuse the start naming the key by its id; a key neither holds
// starts.
func TestACheckpointKeyTheTrustRosterOrItsRootHoldsRefusesTheStart(t *testing.T) {
	for name, c := range map[string]struct {
		key  ed25519.PrivateKey
		want string
	}{
		"an operator the roster names": {signedTestKey("alice"), "the trust roster"},
		"the trust root":               {signedTestKey("root"), "trust.root_public_key"},
	} {
		t.Run(name, func(t *testing.T) {
			tr := signedPlaneTree(t, "roster-a", []ed25519.PublicKey{signedTestPublic("alice")}, "roster-a")
			signCheckpointsInFile(t, tr, c.key)
			pub, _ := c.key.Public().(ed25519.PublicKey)
			_, err := buildOneAccount(t, tr)
			if err == nil || !strings.Contains(err.Error(), "evidence.checkpoint_key: key "+policykey.KeyID(pub)+" is the one "+c.want+" names") {
				t.Fatalf("build = %v, want a refusal naming %s and %s", err, policykey.KeyID(pub), c.want)
			}
		})
	}
	tr := signedPlaneTree(t, "roster-a", []ed25519.PublicKey{signedTestPublic("alice")}, "roster-a")
	signCheckpointsInFile(t, tr, testCheckpointKey)
	p, err := buildOneAccount(t, tr)
	if err != nil {
		t.Fatalf("a key no authority holds: build = %v", err)
	}
	if p.checkpoints == nil || p.checkpoints.signer == nil {
		t.Errorf("a key no authority holds signs nothing: %+v", p.checkpoints)
	}
	if err := p.close(); err != nil {
		t.Fatal(err)
	}
}

// TestACheckpointKeyTheRosterNamesAsItsTwinRefusesTheStart: a roster that
// names the negated twin of the checkpoint key, which SameKey takes for the
// same key, refuses the start as one naming the key itself does.
func TestACheckpointKeyTheRosterNamesAsItsTwinRefusesTheStart(t *testing.T) {
	pub, _ := testCheckpointKey.Public().(ed25519.PublicKey)
	tr := signedPlaneTree(t, "roster-a", []ed25519.PublicKey{signedTestPublic("alice"), policykey.Twin(pub)}, "roster-a")
	signCheckpointsInFile(t, tr, testCheckpointKey)
	_, err := buildOneAccount(t, tr)
	if err == nil || !strings.Contains(err.Error(), "evidence.checkpoint_key: key "+policykey.KeyID(pub)+" is the one the trust roster names") {
		t.Fatalf("build under a roster naming the key's twin = %v", err)
	}
}

// TestACheckpointKeyARosterInstalledLaterNamesSignsNothing: a plane that
// started signing installs a roster naming its checkpoint key, or the key's
// twin; the next checkpoint is not signed, and the integrity is unknown for
// key trust.
func TestACheckpointKeyARosterInstalledLaterNamesSignsNothing(t *testing.T) {
	pub, _ := testCheckpointKey.Public().(ed25519.PublicKey)
	for name, named := range map[string]ed25519.PublicKey{"the key": pub, "its twin": policykey.Twin(pub)} {
		t.Run(name, func(t *testing.T) { laterRosterStopsSigning(t, named) })
	}
}

// laterRosterStopsSigning starts a signing plane, then installs a roster
// that also names named, and holds the next checkpoint to be refused.
func laterRosterStopsSigning(t *testing.T, named ed25519.PublicKey) {
	t.Helper()
	tr := signedPlaneTree(t, "roster-a", []ed25519.PublicKey{signedTestPublic("alice")}, "roster-a")
	signCheckpointsInFile(t, tr, testCheckpointKey)
	p, err := buildOneAccount(t, tr)
	if err != nil {
		t.Fatal(err)
	}
	requireSigning(t, p.checkpoints)
	if err := p.checkpoints.signer.Stop(t.Context()); err != nil {
		t.Fatalf("a checkpoint under the roster that names no checkpoint key: %v", err)
	}
	writeSignedRosterAt(t, filepath.Join(tr.dir, "trust", "roster.json"), "roster-a", 2,
		[]ed25519.PublicKey{signedTestPublic("alice"), named})
	err = p.checkpoints.signer.Stop(t.Context())
	if err == nil || !strings.Contains(err.Error(), "the trust roster") {
		t.Fatalf("a checkpoint under a roster naming the key: %v", err)
	}
	if n := len(planeLog(t, tr)); n != 1 || !p.checkpoints.state.Has(checkpointer.CauseTrust) {
		t.Errorf("%d checkpoints kept, integrity causes %v; want 1 and %s", n, p.checkpoints.health()["causes"], checkpointer.CauseTrust)
	}
}

// TestDoctorFailsACheckpointKeyTheTrustRootHolds: under the signed
// authority, doctor fails the checkpoints line for the trust root's key as
// run refuses it, with no roster open; another key passes the line.
func TestDoctorFailsACheckpointKeyTheTrustRootHolds(t *testing.T) {
	for name, c := range map[string]struct {
		key  ed25519.PrivateKey
		want string
	}{
		"the trust root's key":     {signedTestKey("root"), "fail    checkpoints "},
		"a key no authority holds": {testCheckpointKey, "ok      checkpoints "},
	} {
		t.Run(name, func(t *testing.T) {
			tr := signedPlaneTree(t, "roster-a", []ed25519.PublicKey{signedTestPublic("alice")}, "roster-a")
			signCheckpointsInFile(t, tr, c.key)
			var stdout, stderr bytes.Buffer
			_ = doctor(context.Background(), tr.config, &stdout, &stderr)
			line := lineStarting(stdout.String(), c.want)
			if line == "" || c.key.Equal(signedTestKey("root")) && !strings.Contains(line, "trust.root_public_key") {
				t.Errorf("no line %q naming the trust root in:\n%s", c.want, stdout.String())
			}
		})
	}
}
