package main

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"path/filepath"

	"github.com/guardana/control/internal/checkpointlog"
	"github.com/guardana/control/internal/policykey"
	"github.com/guardana/control/internal/policystate"
)

// checkpoints says whether and how the plane signs checkpoints over its
// trail: the key by its id, which no other authority of the configuration
// may hold, the interval, the floor and the log as run binds it, each read
// and none written, made or locked, and the floor against the log as the
// start compares them. Whether the trust roster names the key is asked at
// start, where the roster is open.
func (d *examination) checkpoints(context.Context) (string, string, string) {
	const name = "checkpoints"
	if !d.cfg.CheckpointsOn() {
		return verdictOK, name, "off: evidence.checkpoint_key is not set, so no checkpoint seals the trail and trail verify finds each request unsealed"
	}
	key, err := d.cfg.ReadCheckpointKey()
	if err != nil {
		return verdictFail, name, err.Error() + "; run would serve, sign no checkpoint and report the integrity unknown"
	}
	pub, _ := key.Public().(ed25519.PublicKey)
	if err := checkCheckpointKey(context.Background(), d.cfg, pub, nil); err != nil {
		return verdictFail, name, err.Error()
	}
	floorDir := d.cfg.Resolve(d.cfg.Evidence.CheckpointFloorDir)
	floor, err := policystate.ReadCheckpoint(floorDir, checkpointScope(d.cfg))
	if err != nil {
		return verdictFail, name, "evidence.checkpoint_floor_dir: " + err.Error() + "; " + floorMadeBy +
			"; run would serve, sign no checkpoint and report the integrity unknown"
	}
	held := "holds no checkpoint yet"
	if floor.HasSerial() {
		held = fmt.Sprintf("holds checkpoint %d", floor.Serial)
	}
	evidenceDir := d.cfg.Resolve(d.cfg.Evidence.Dir)
	logDir := filepath.ToSlash(checkpointlog.DirOf(evidenceDir))
	scope := checkpointScope(d.cfg)
	in, err := checkpointlog.Inspect(evidenceDir, checkpointlog.Binding{Plane: scope.Plane, Tenant: scope.Tenant, Project: scope.Project})
	if err == nil {
		_, _, err = resumeOver(floor, in, scope.Plane)
	}
	if err != nil {
		return verdictFail, name, "the checkpoint log in " + logDir + ": " + err.Error() +
			"; run would serve, sign no checkpoint and report the integrity unknown"
	}
	logHeld := "holds no checkpoint yet"
	if last, kept := in.Highest(); kept {
		logHeld = fmt.Sprintf("holds checkpoint %d", last.Sequence)
	}
	return verdictOK, name, fmt.Sprintf("key %s signs as plane %s every %s; the log in %s %s; the floor in %s %s; "+
		"whether the trust roster names the key is asked at start", policykey.KeyID(pub), oneLine(d.cfg.PlaneID),
		d.cfg.Evidence.CheckpointInterval, logDir, logHeld, filepath.ToSlash(floorDir), held)
}
