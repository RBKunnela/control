package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/checkpointer"
	"github.com/guardana/control/internal/checkpointfile"
	"github.com/guardana/control/internal/checkpointkey"
	"github.com/guardana/control/internal/checkpointlog"
	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/evidence/checkpoint"
	"github.com/guardana/control/internal/policykey"
	"github.com/guardana/control/internal/policystate"
)

var testCheckpointKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x43}, ed25519.SeedSize))

// writePrivateKey writes key as a checkpoint key file only this account can
// read.
func writePrivateKey(t *testing.T, path string, key ed25519.PrivateKey) {
	t.Helper()
	if err := os.WriteFile(path, checkpointkey.FormatSeed(key), 0o600); err != nil {
		t.Fatal(err)
	}
}

// signCheckpoints has the tree's plane sign checkpoints as plane-a under
// key, every second, its floor in cpfloor made as an operator makes it.
func signCheckpoints(t *testing.T, tr tree, key ed25519.PrivateKey) {
	t.Helper()
	path := filepath.Join(tr.dir, "checkpoint.key")
	writePrivateKey(t, path, key)
	if err := policystate.InitCheckpoint(t.Context(), filepath.Join(tr.dir, "cpfloor"), treeScope); err != nil {
		t.Fatal(err)
	}
	setEnv(t, "plane_id", "plane-a")
	setEnv(t, "evidence.checkpoint_key", path)
	setEnv(t, "evidence.checkpoint_floor_dir", filepath.Join(tr.dir, "cpfloor"))
	setEnv(t, "evidence.checkpoint_interval", "1s")
}

var treeScope = policystate.CheckpointScope{Plane: "plane-a", Tenant: "acme", Project: "orders"}

// planeLog reads every checkpoint the tree's plane kept.
func planeLog(t *testing.T, tr tree) []checkpointlog.Entry {
	t.Helper()
	p, err := checkpointlog.ReadAfter(filepath.Join(tr.dir, "spool"), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var out []checkpointlog.Entry
	for _, line := range p.Lines {
		e, err := checkpointlog.Parse(line)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	return out
}

// TestACheckpointKeyAnotherAuthorityHoldsRefusesTheStart: the policy's key,
// the freshness key, and a key whose id the policy names, each refuse the
// start, naming the key by its id and no byte of the file.
func TestACheckpointKeyAnotherAuthorityHoldsRefusesTheStart(t *testing.T) {
	for name, key := range map[string]ed25519.PrivateKey{
		"the policy key": fixtureKey(), "the freshness key": fixtureFreshnessKey(),
	} {
		t.Run(name, func(t *testing.T) {
			tr := newTree(t)
			signCheckpoints(t, tr, key)
			_, err := build(tr.load(t), discardLogger(), time.Now(), roleServe, "")
			pub, _ := key.Public().(ed25519.PublicKey)
			if err == nil || !strings.Contains(err.Error(), policykey.KeyID(pub)) {
				t.Fatalf("build = %v, want a refusal naming %s", err, policykey.KeyID(pub))
			}
			if raw := checkpointkey.FormatSeed(key); strings.Contains(err.Error(), string(raw[:20])) {
				t.Errorf("the refusal quotes the key file: %v", err)
			}
		})
	}
	tr := newTree(t)
	signCheckpoints(t, tr, testCheckpointKey)
	pub, _ := testCheckpointKey.Public().(ed25519.PublicKey)
	setEnv(t, "policy.freshness_key_id", policykey.KeyID(pub))
	if _, err := build(tr.load(t), discardLogger(), time.Now(), roleServe, ""); err == nil ||
		!strings.Contains(err.Error(), "evidence.checkpoint_key: key "+policykey.KeyID(pub)+" is the one policy.freshness_key_id names") {
		t.Fatalf("a key whose id the policy names: build = %v", err)
	}
}

// TestACheckpointKeyWhoseIdThePolicyNamesIsRefused: a policy whose key id is
// the checkpoint key's is refused by the policy's own check first, so the
// checkpoint check is held here on its own.
func TestACheckpointKeyWhoseIdThePolicyNamesIsRefused(t *testing.T) {
	cfg := newTree(t).load(t)
	pub, _ := testCheckpointKey.Public().(ed25519.PublicKey)
	cfg.Policy.KeyID = policykey.KeyID(pub)
	if err := checkCheckpointKey(t.Context(), cfg, pub, nil); err == nil ||
		!strings.Contains(err.Error(), "is the one policy.key_id names") {
		t.Errorf("checkCheckpointKey = %v", err)
	}
}

// TestAPlaneGoesOnFromItsFloorAndItsLog: each start goes on from the last
// checkpoint kept; a log behind its floor, as a restore leaves it, goes on
// from the floor.
func TestAPlaneGoesOnFromItsFloorAndItsLog(t *testing.T) {
	tr := newTree(t)
	signCheckpoints(t, tr, testCheckpointKey)
	startAndStop(t, tr)
	startAndStop(t, tr)
	got := planeLog(t, tr)
	if len(got) != 2 || got[0].Sequence != 1 || got[1].Sequence != 2 {
		t.Fatalf("two clean stops kept %+v", got)
	}
	floor, err := policystate.ReadCheckpoint(filepath.Join(tr.dir, "cpfloor"), treeScope)
	if err != nil || floor.Serial != 2 || floor.Digest != got[1].Digest {
		t.Fatalf("floor = %+v, %v; want the second checkpoint", floor, err)
	}
	ahead := checkpoint.Digest([]byte("a checkpoint the log lost to a restore"))
	if _, err := policystate.RaiseCheckpoint(t.Context(), filepath.Join(tr.dir, "cpfloor"), treeScope, 7, ahead); err != nil {
		t.Fatal(err)
	}
	startAndStop(t, tr)
	p3 := planeLog(t, tr)
	last := lastPayload(t, tr)
	if len(p3) != 3 || p3[2].Sequence != 8 || last.GetPrevCheckpointDigest() != ahead {
		t.Errorf("after a floor at 7: %+v, prev %s", p3, last.GetPrevCheckpointDigest())
	}
}

// startAndStop builds the tree's plane, which signs, and stops it cleanly.
func startAndStop(t *testing.T, tr tree) {
	t.Helper()
	p := tr.plane(t)
	requireSigning(t, p.checkpoints)
	p.checkpoints.stop()
	if err := p.close(); err != nil {
		t.Fatal(err)
	}
}

// lastPayload decodes the last checkpoint the tree's plane kept.
func lastPayload(t *testing.T, tr tree) interface{ GetPrevCheckpointDigest() string } {
	t.Helper()
	p, err := checkpointlog.ReadAfter(filepath.Join(tr.dir, "spool"), 0, 100)
	if err != nil || len(p.Lines) == 0 {
		t.Fatalf("the log: %v", err)
	}
	env, err := checkpointfile.ParseEnvelope(p.Lines[len(p.Lines)-1])
	if err != nil {
		t.Fatal(err)
	}
	cp, err := checkpoint.Decode(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	return cp
}

// TestWhatCannotBeReadLeavesThePlaneServingWithTheIntegrityUnknown: a key
// the group may read, a checkpoint log kept for another tenant, a floor that
// is a file and no floor at all each leave the plane built, signing nothing,
// its health degraded naming the cause, and no floor made.
func TestWhatCannotBeReadLeavesThePlaneServingWithTheIntegrityUnknown(t *testing.T) {
	cases := map[string]struct {
		edit  func(t *testing.T, tr tree)
		cause checkpointer.Cause
	}{
		"a key the group may read":                {keyGroupMayRead, checkpointer.CauseKey},
		"a checkpoint log of another tenant":      {logOfAnotherTenant, checkpointer.CauseAppend},
		"a floor that is a file":                  {floorAFile, checkpointer.CauseFloor},
		"no floor, which the plane does not make": {noFloor, checkpointer.CauseFloor},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			tr := newTree(t)
			signCheckpoints(t, tr, testCheckpointKey)
			c.edit(t, tr)
			p := tr.plane(t)
			if p.checkpoints == nil || p.checkpoints.signer != nil {
				t.Fatalf("checkpoints %+v: want a plane that signs nothing", p.checkpoints)
			}
			answer, _ := p.health(p.pauseSource(), time.Now)
			causes, _ := answer.Checkpoints["causes"].([]string)
			if answer.Checkpoints["integrity"] != checkpointer.StateUnknown || !slices.Equal(causes, []string{string(c.cause)}) ||
				answer.Status == "ok" {
				t.Errorf("health %s, checkpoints %v", answer.Status, answer.Checkpoints)
			}
			if info, err := os.Stat(filepath.Join(tr.dir, "cpfloor")); c.cause == checkpointer.CauseFloor && err == nil && info.IsDir() {
				t.Errorf("the plane made a floor")
			}
			before := planeLogOrNone(t, tr)
			p.checkpoints.stop()
			if entries := planeLogOrNone(t, tr); entries != before {
				t.Errorf("a plane that signs nothing kept %d checkpoints", entries-before)
			}
		})
	}
}

func keyGroupMayRead(t *testing.T, tr tree) {
	t.Helper()
	if err := os.Chmod(filepath.Join(tr.dir, "checkpoint.key"), 0o640); err != nil { //nolint:gosec // G302: the mode under test
		t.Fatal(err)
	}
}

func logOfAnotherTenant(t *testing.T, tr tree) {
	t.Helper()
	l, err := checkpointlog.Open(checkpointlog.Config{Dir: filepath.Join(tr.dir, "spool"),
		Binding: checkpointlog.Binding{Tenant: "other", Project: "orders"}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = l.Append(t.Context(), signedCheckpoints(t, "other", "orders", 1)[0])
	if err = errors.Join(err, l.Close()); err != nil {
		t.Fatal(err)
	}
}

func floorAFile(t *testing.T, tr tree) {
	t.Helper()
	noFloor(t, tr)
	if err := os.WriteFile(filepath.Join(tr.dir, "cpfloor"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

func noFloor(t *testing.T, tr tree) {
	t.Helper()
	if err := os.RemoveAll(filepath.Join(tr.dir, "cpfloor")); err != nil {
		t.Fatal(err)
	}
}

// planeLogOrNone counts the checkpoints the tree's plane kept, none where it
// made no log.
func planeLogOrNone(t *testing.T, tr tree) int {
	t.Helper()
	if _, err := os.Stat(checkpointlog.DirOf(filepath.Join(tr.dir, "spool"))); os.IsNotExist(err) {
		return 0
	}
	return len(planeLog(t, tr))
}

// TestAPlaneWithNoKeyReportsCheckpointsOff: no key, no signer, and the
// health member says off.
func TestAPlaneWithNoKeyReportsCheckpointsOff(t *testing.T) {
	tr := newTree(t)
	p := tr.plane(t)
	answer, _ := p.health(p.pauseSource(), time.Now)
	if p.checkpoints != nil || len(answer.Checkpoints) != 1 || answer.Checkpoints["integrity"] != checkpointer.StateOff {
		t.Errorf("checkpoints %v", answer.Checkpoints)
	}
	if r := p.checkpoints.reading(); r.Signing || r.Unknown != nil {
		t.Errorf("reading %+v", r)
	}
}

// TestTheSinkNotesWhatTheSpoolKept: a line the spool kept is noted at its
// place in its chain, and the next checkpoint seals it.
func TestTheSinkNotesWhatTheSpoolKept(t *testing.T) {
	tr := newTree(t)
	signCheckpoints(t, tr, testCheckpointKey)
	p := tr.plane(t)
	requireSigning(t, p.checkpoints)
	sink, ok := p.evidenceSink().(sealingSink)
	if !ok {
		t.Fatalf("the pipeline's sink is %T", p.evidenceSink())
	}
	lines := proposalChain(t, "req-1", 3)
	for _, line := range lines {
		if err := sink.Append(context.Background(), line); err != nil {
			t.Fatal(err)
		}
	}
	p.checkpoints.stop()
	if err := p.close(); err != nil {
		t.Fatal(err)
	}
	env, _ := checkpointfile.ParseEnvelope(mustLines(t, tr)[0])
	cp, err := checkpoint.Decode(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	seals := cp.GetSeals()
	if len(seals) != 1 || seals[0].GetRequestId() != "req-1" || seals[0].GetEventCount() != 3 ||
		seals[0].GetChainStartDigest() != lines[0].Digest() || seals[0].GetLastLineDigest() != lines[2].Digest() {
		t.Errorf("seals %v", seals)
	}
}

func mustLines(t *testing.T, tr tree) [][]byte {
	t.Helper()
	p, err := checkpointlog.ReadAfter(filepath.Join(tr.dir, "spool"), 0, 100)
	if err != nil || len(p.Lines) == 0 {
		t.Fatalf("the log: %d lines, %v", len(p.Lines), err)
	}
	return p.Lines
}

// requireSigning fails the test at once where the plane signs nothing, as
// a key whose access control list cannot be asked about leaves it.
func requireSigning(t *testing.T, c *planeCheckpoints) {
	t.Helper()
	if c == nil || c.signer == nil || c.export == nil {
		state, causes := c.integrity()
		t.Fatalf("the plane signs or ships no checkpoint: integrity %s, causes %v", state, causes)
	}
}

func discardLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

// proposalChain is n lines of one request's chain: a proposal, then the
// lines that follow it.
func proposalChain(t *testing.T, request string, n int) []evidence.Line {
	t.Helper()
	ids := 0
	b, err := evidence.NewBuilder(evidence.IDs{RequestID: request, TenantID: "acme", ProjectID: "orders"},
		controlv1.EnforcementMode_ENFORCEMENT_MODE_OBSERVE, time.Now, func() string { ids++; return request + "-" + strconv.Itoa(ids) })
	if err != nil {
		t.Fatal(err)
	}
	var out []evidence.Line
	for i := range n {
		var ev *controlv1.Event
		if i == 0 {
			ev = b.Proposed(nil)
		} else {
			ev = b.Decided(nil)
		}
		line, err := b.Seal(ev)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, line)
	}
	return out
}
