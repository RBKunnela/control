package main

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"log/slog"
	"math"
	"time"

	"github.com/guardana/control/adapters/otel"
	"github.com/guardana/control/internal/checkpointer"
	"github.com/guardana/control/internal/checkpointlog"
	"github.com/guardana/control/internal/gatewayconfig"
	"github.com/guardana/control/internal/policykey"
	"github.com/guardana/control/internal/policystate"
	"github.com/guardana/control/internal/trust"
)

// planeCheckpoints is the checkpoint signer of a serving plane with a
// checkpoint key (ADR-0096). signer is nil where nothing is signed: a key, a
// log or a floor that could not be read, each a cause of state.
type planeCheckpoints struct {
	state  *checkpointer.Integrity
	notary *checkpointer.Notary
	signer *checkpointer.Signer
	log    *checkpointlog.Log
	export *otel.CheckpointExporter
	logger *slog.Logger
	// interval is evidence.checkpoint_interval.
	interval time.Duration
}

// checkpointScope is whose checkpoints the plane's floor counts: the plane's,
// of the tenant and project its events carry.
func checkpointScope(cfg *gatewayconfig.Config) policystate.CheckpointScope {
	return policystate.CheckpointScope{Plane: cfg.PlaneID, Tenant: cfg.ListenerTenant(), Project: cfg.ProjectID}
}

// openCheckpoints opens the checkpoint signer cfg configures, nil where it
// configures none. A key the policy, a pinned authority or the trust roster
// names refuses the start; a key, a log or a floor that cannot be read leaves
// the plane serving with nothing signed and the integrity unknown.
func openCheckpoints(ctx context.Context, cfg *gatewayconfig.Config, logger *slog.Logger, roster trust.Roster) (*planeCheckpoints, error) {
	if !cfg.CheckpointsOn() {
		return nil, nil
	}
	c := &planeCheckpoints{state: checkpointer.NewIntegrity(), notary: checkpointer.NewNotary(), logger: logger,
		interval: cfg.Evidence.CheckpointInterval}
	key, err := cfg.ReadCheckpointKey()
	if err != nil {
		c.unsigned(checkpointer.CauseKey, err)
		return c, nil
	}
	pub, _ := key.Public().(ed25519.PublicKey)
	if err := checkCheckpointKey(ctx, cfg, pub, roster); err != nil {
		return nil, err
	}
	scope := checkpointScope(cfg)
	if c.log, err = checkpointlog.Open(checkpointlog.Config{Dir: cfg.Resolve(cfg.Evidence.Dir),
		Binding: checkpointlog.Binding{Plane: scope.Plane, Tenant: scope.Tenant, Project: scope.Project}}); err != nil {
		c.unsigned(checkpointer.CauseAppend, fmt.Errorf("the checkpoint log: %w", err))
		return c, nil
	}
	floor := checkpointFloor{dir: cfg.Resolve(cfg.Evidence.CheckpointFloorDir), scope: scope}
	from, err := floor.resume(ctx, c.log)
	if err != nil {
		c.unsigned(checkpointer.CauseFloor, err)
		return c, nil
	}
	c.signer = checkpointer.NewSigner(checkpointer.Config{Plane: scope.Plane, Tenant: scope.Tenant, Project: scope.Project,
		Key: key, Interval: cfg.Evidence.CheckpointInterval, Now: time.Now,
		Trusted: func(ctx context.Context) error { return checkCheckpointKey(ctx, cfg, pub, roster) }},
		from, c.notary, keptLog{c}, floor, c.state)
	return c, nil
}

// unsigned marks the integrity unknown for cause at start, when nothing will
// be signed, and logs why.
func (c *planeCheckpoints) unsigned(cause checkpointer.Cause, err error) {
	c.state.Set(cause)
	c.logger.Error("no checkpoint will be signed; the integrity of the trail is unknown", "cause", string(cause), "err", err)
}

// checkCheckpointKey refuses a checkpoint key that signs for another
// authority: one the policy or freshness key id, a pinned key or the trust
// root is, and one the trust roster names or may name. The refusal names
// the key by its id only.
func checkCheckpointKey(ctx context.Context, cfg *gatewayconfig.Config, pub ed25519.PublicKey, roster trust.Roster) error {
	id := policykey.KeyID(pub)
	named := func(by string) error {
		return fmt.Errorf("evidence.checkpoint_key: key %s is the one %s names, and a checkpoint key signs nothing else", id, by)
	}
	switch id {
	case cfg.Policy.KeyID:
		return named("policy.key_id")
	case cfg.Policy.FreshnessKeyID:
		return named("policy.freshness_key_id")
	}
	for _, k := range pinnedKeys {
		key, set, err := k.read(cfg)
		if err != nil {
			return fmt.Errorf("%s: %w", k.name, err)
		}
		if set && policykey.SameKey(key, pub) {
			return named(k.name)
		}
	}
	if cfg.Approvals.Authority != gatewayconfig.AuthoritySigned {
		return nil
	}
	return checkTrustHolds(ctx, cfg, pub, roster, named)
}

// checkTrustHolds refuses a checkpoint key that is the trust root's, and,
// when roster is open, one the roster names, as itself or as the twin
// SameKey takes for it, and one whose standing the roster cannot say.
func checkTrustHolds(ctx context.Context, cfg *gatewayconfig.Config, pub ed25519.PublicKey, roster trust.Roster, named func(string) error) error {
	root, err := readRouteKey(cfg.Resolve(cfg.Trust.RootPublicKey))
	if err != nil {
		return fmt.Errorf("trust.root_public_key: %w", err)
	}
	if policykey.SameKey(root, pub) {
		return named("trust.root_public_key")
	}
	if roster == nil {
		return nil
	}
	asking, cancel := context.WithTimeout(ctx, trustOpenTimeout)
	defer cancel()
	for _, key := range []ed25519.PublicKey{pub, policykey.Twin(pub)} {
		switch a := roster.Lookup(asking, policykey.KeyID(key)); a.State() {
		case trust.StateKey:
			return named("the trust roster")
		case trust.StateUnavailable:
			return fmt.Errorf("evidence.checkpoint_key: whether the trust roster names key %s is unknown (%s), so the plane does not start",
				policykey.KeyID(pub), a.Cause())
		}
	}
	return nil
}

// floorMadeBy says who makes a checkpoint floor the plane cannot read.
const floorMadeBy = "an operator makes the checkpoint floor, which the plane only reads and raises"

// checkpointFloor is the plane's checkpoint floor directory.
type checkpointFloor struct {
	dir   string
	scope policystate.CheckpointScope
}

// Raise raises the floor to the checkpoint sequence, digest.
func (f checkpointFloor) Raise(ctx context.Context, sequence uint64, digest string) error {
	if sequence > math.MaxInt64 {
		return fmt.Errorf("checkpoint %d is past the floor's range", sequence)
	}
	_, err := policystate.RaiseCheckpoint(ctx, f.dir, f.scope, int64(sequence), digest)
	return err
}

// resume reads the floor and returns the checkpoint the next one follows:
// the higher of the floor's and the log's last, the floor raised to a log
// ahead of it, refusing a log whose line at the floor's sequence is another
// checkpoint. The plane never makes a floor: one removed would otherwise
// come back empty and let the sequence start over.
func (f checkpointFloor) resume(ctx context.Context, log *checkpointlog.Log) (checkpointer.Mark, error) {
	floor, err := policystate.ReadCheckpoint(f.dir, f.scope)
	if err != nil {
		return checkpointer.Mark{}, fmt.Errorf("evidence.checkpoint_floor_dir: %w; %s", err, floorMadeBy)
	}
	from, raise, err := resumeOver(floor, log, f.scope.Plane)
	if err != nil {
		return checkpointer.Mark{}, err
	}
	if raise {
		if err := f.Raise(ctx, from.Sequence, from.Digest); err != nil {
			return checkpointer.Mark{}, fmt.Errorf("evidence.checkpoint_floor_dir: %w", err)
		}
	}
	return from, nil
}

// heldCheckpoints is a checkpoint log as the start and doctor read what it
// holds.
type heldCheckpoints interface {
	Highest() (checkpointlog.Entry, bool)
	DigestAt(plane string, sequence uint64) (string, bool)
}

// resumeOver is checkpointer.Resume of floor and the checkpoints of plane
// log holds.
func resumeOver(floor policystate.CheckpointFloor, log heldCheckpoints, plane string) (checkpointer.Mark, bool, error) {
	last, _ := log.Highest()
	return checkpointer.Resume(checkpointer.Mark{Sequence: uint64(floor.Serial), Digest: floor.Digest}, //nolint:gosec // G115: a floor's serial is never negative
		checkpointer.Mark{Sequence: last.Sequence, Digest: last.Digest}, func(sequence uint64) (string, bool) {
			return log.DigestAt(plane, sequence)
		})
}

// keptLog is the plane's checkpoint log as the signer appends to it, waking
// the checkpoint exporter after each line kept.
type keptLog struct{ c *planeCheckpoints }

func (k keptLog) Append(ctx context.Context, line []byte) (bool, error) {
	wrote, err := k.c.log.Append(ctx, line)
	if err == nil && k.c.export != nil {
		k.c.export.Wake()
	}
	return wrote, err
}
