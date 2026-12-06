package recovery

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/guardana/control/internal/gatewayconfig"
	"github.com/guardana/control/internal/pause"
	"github.com/guardana/control/internal/policystate"
	"github.com/guardana/control/internal/runs"
)

// killPoint, when a test sets it, is called before each write a restore
// makes, with the class and what the write is; an error it returns stops
// the restore there, as a crash would.
var killPoint func(step string) error

// Report is what a restore did, class by class, and the operator's files
// the backup holds that a restore never writes.
type Report struct {
	// PlaneNotChecked is a signed restore from a manifest of the version
	// before the plane's id, which names no plane to hold to the
	// configuration's.
	PlaneNotChecked bool
	Done            []string
	// PutBack names, by key, a signed file the backup holds a copy of: an
	// operator who wants it again copies it back, and a plane takes it only
	// where the raised floor still does.
	PutBack []string
}

// Restore raises the state cfg configures to what the backup in dir holds,
// so no floor ends below the higher of the two, and closes every run at now.
// It refuses, before it writes anything: a backup readBackup refuses, a plane
// holding the spool's or the hold journal's lock, which it then holds to the
// end, and every conflict a class's own check finds, two histories of runs,
// pauses or stops and a lost signed runs layout among them. Under the signed
// authority it writes only what the plane's account owns: the floors and the
// runs' state/. The spool, the hold journal, the approvals store and every
// key are never written, so nothing held resumes.
func Restore(ctx context.Context, cfg *gatewayconfig.Config, dir string, now time.Time) (_ Report, err error) {
	if now.IsZero() {
		return Report{}, errors.New("recovery: the clock reads zero")
	}
	verified, err := os.MkdirTemp("", "state-restore-")
	if err != nil {
		return Report{}, err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(verified)) }()
	m, err := readBackup(cfg, dir, verified)
	if err != nil {
		return Report{}, err
	}
	held := map[string]bool{}
	for _, e := range m.Entries {
		held[e.Class] = true
	}
	release, err := holdPlane(cfg)
	if err != nil {
		return Report{}, err
	}
	defer func() { err = errors.Join(err, release()) }()
	r := restorer{ctx: ctx, cfg: cfg, dir: verified, now: now, held: held}
	r.out.PlaneNotChecked = m.Authority == gatewayconfig.AuthoritySigned && m.PlaneID == ""
	if err := r.checkStaging(); err != nil {
		return Report{}, err
	}
	for _, c := range classes {
		if err := r.check(c); err != nil {
			return Report{}, fmt.Errorf("%s: %w", c.key, err)
		}
	}
	for _, c := range classes {
		if err := r.class(c); err != nil {
			return r.out, fmt.Errorf("%s: %w", c.key, err)
		}
	}
	return r.out, nil
}

type restorer struct {
	ctx  context.Context
	cfg  *gatewayconfig.Config
	dir  string
	now  time.Time
	held map[string]bool
	out  Report
}

func (r *restorer) step(c class) func(string) error {
	return func(what string) error {
		if killPoint == nil {
			return nil
		}
		return killPoint(c.name + ": " + what)
	}
}

// paths is where class c lives and where the backup's verified copy of it
// is.
func (r *restorer) paths(c class) (live, from string, err error) {
	live, err = filepath.Abs(r.cfg.Resolve(c.value(r.cfg)))
	return live, filepath.Join(r.dir, filepath.FromSlash(c.name)), err
}

// restorePaths is paths for a restore of class c, with from empty where the
// backup holds no copy of c, which a class restored regardless reads as none.
func (r *restorer) restorePaths(c class) (live, from string, err error) {
	live, from, err = r.paths(c)
	if !r.held[c.name] {
		from = ""
	}
	return live, from, err
}

func (r *restorer) signed() bool { return r.cfg.Approvals.Authority == gatewayconfig.AuthoritySigned }

// checkpointScope is whose checkpoints the plane's checkpoint floor counts.
func (r *restorer) checkpointScope() policystate.CheckpointScope {
	return policystate.CheckpointScope{Plane: r.cfg.PlaneID, Tenant: r.cfg.ListenerTenant(), Project: r.cfg.ProjectID}
}

// tenancy is the tenant and project the plane's unsigned pause file names,
// which a pause file in the backup is carried under.
func (r *restorer) tenancy() pause.Tenancy {
	return pause.Tenancy{Tenant: r.cfg.TenantID, Project: r.cfg.ProjectID}
}

// checkStaging refuses a floor class whose temporary build name is, or
// holds, a path the configuration names, compared as gatewayconfig.Within
// compares them.
func (r *restorer) checkStaging() error {
	named := r.cfg.NamedPaths()
	for _, c := range classes {
		if !c.floor() || !r.restores(c) {
			continue
		}
		live, _, err := r.paths(c)
		if err != nil {
			return err
		}
		staging := policystate.StagingPath(live)
		for _, other := range named {
			within, err := gatewayconfig.Within(other.Path, staging)
			if err != nil {
				return fmt.Errorf("%w: %s is built under %s, which cannot be compared with %s: %w", ErrStaging, c.key, staging, other.Key, err)
			}
			if within {
				return fmt.Errorf("%w: %s is built under %s, which %s names", ErrStaging, c.key, staging, other.Key)
			}
		}
	}
	return nil
}

// check refuses what restoring class c would refuse, and writes nothing.
func (r *restorer) check(c class) error {
	if !r.restores(c) {
		return nil
	}
	live, from, err := r.restorePaths(c)
	if err != nil {
		return err
	}
	switch c.name {
	case ClassPlaneFloor, ClassRouteFloor, ClassAuthorityFloor, ClassPauseFloor, ClassStopsFloor, ClassCheckpointFloor:
		return r.checkFloor(c, live, from)
	case ClassRuns:
		if r.signed() {
			return runs.CheckRestoreSigned(live, from)
		}
		return runs.CheckRestoreUnsigned(live, from, r.now)
	case ClassPause:
		if r.signed() {
			return nil
		}
		raw, err := readListed(filepath.Join(from, filepath.Base(live)), pause.MaxFileBytes)
		if err != nil {
			return err
		}
		return pause.CheckMerge(r.ctx, live, r.tenancy(), raw)
	case ClassStops:
		if r.signed() {
			return nil
		}
		_, err := r.planStops(live, from)
		return err
	}
	return nil
}

// checkFloor refuses what restoring the floor class c would refuse.
func (r *restorer) checkFloor(c class, live, from string) error {
	switch c.name {
	case ClassPlaneFloor:
		return policystate.CheckPlane(r.ctx, live, from, r.now)
	case ClassRouteFloor:
		return policystate.CheckRoute(r.ctx, live, from)
	case ClassAuthorityFloor:
		return policystate.CheckAuthority(r.ctx, live, from)
	case ClassPauseFloor:
		return policystate.CheckPause(r.ctx, live, from, r.cfg.TenantID, r.cfg.ProjectID)
	case ClassCheckpointFloor:
		return policystate.CheckCheckpoint(r.ctx, live, from, r.checkpointScope())
	}
	return policystate.CheckStops(r.ctx, live, from, r.cfg.ListenerTenant(), r.cfg.ProjectID, r.stopLists())
}

// class restores one class: from the backup's copy where it holds one, and
// the runs and the plane floor whether or not it does, since every run
// closes and every plane floor is stamped at a restore.
func (r *restorer) class(c class) error {
	if !r.restores(c) {
		return nil
	}
	live, from, err := r.restorePaths(c)
	if err != nil {
		return err
	}
	step := r.step(c)
	signed := r.signed()
	var did string
	switch c.name {
	case ClassRuns:
		did, err = r.runs(live, from, signed, step)
	case ClassPause:
		did, err = r.pause(live, from, signed, step)
	case ClassStops:
		did, err = r.stops(live, from, signed, step)
	default:
		did, err = r.floor(c, live, from, step)
	}
	if err != nil {
		return err
	}
	r.out.Done = append(r.out.Done, c.key+": "+did)
	return nil
}

// floor restores the floor class c names and says how many floors it wrote.
func (r *restorer) floor(c class, live, from string, step policystate.Step) (string, error) {
	var got policystate.Restored
	var err error
	what := ""
	switch c.name {
	case ClassPlaneFloor:
		got, err = policystate.RestorePlane(r.ctx, live, from, r.now, step)
		what = "floors stamped at the restore"
	case ClassRouteFloor:
		got, err = policystate.RestoreRoute(r.ctx, live, from, step)
		what = "route floors raised"
	case ClassAuthorityFloor:
		got, err = policystate.RestoreAuthority(r.ctx, live, from, step)
		what = "authority floors raised"
	case ClassPauseFloor:
		got, err = policystate.RestorePause(r.ctx, live, from, r.cfg.TenantID, r.cfg.ProjectID, step)
		what = "pause floor raised"
	case ClassStopsFloor:
		got, err = policystate.RestoreStops(r.ctx, live, from, r.cfg.ListenerTenant(), r.cfg.ProjectID, r.stopLists(), step)
		what = "stop list floor raised"
	case ClassCheckpointFloor:
		got, err = policystate.RestoreCheckpoint(r.ctx, live, from, r.checkpointScope(), step)
		what = "checkpoint floor raised"
	default:
		return "", fmt.Errorf("recovery: %s is no class a restore knows", c.name)
	}
	return fmt.Sprintf("%d %s", len(got.Written), what), err
}

// restores reports whether a restore touches class c: configured, under an
// authority it applies to, and held by the backup, or the runs, which close,
// and the plane floor, which is stamped, whether or not it holds them.
func (r *restorer) restores(c class) bool {
	if c.value(r.cfg) == "" || !c.applies(r.cfg.Approvals.Authority) {
		return false
	}
	return r.held[c.name] || c.name == ClassRuns || c.name == ClassPlaneFloor
}

func (r *restorer) runs(live, from string, signed bool, step func(string) error) (string, error) {
	if signed {
		got, err := runs.RestoreSigned(r.ctx, live, from, step)
		if from != "" {
			r.out.PutBack = append(r.out.PutBack, "runs.dir: records/")
		}
		return fmt.Sprintf("%d closes carried, %d states joined", got.Carried, got.States), err
	}
	got, err := runs.RestoreUnsigned(r.ctx, live, from, r.now, step)
	return fmt.Sprintf("%d records closed, %d states joined", got.Closed, got.States), err
}

func (r *restorer) pause(live, from string, signed bool, step func(string) error) (string, error) {
	if signed {
		r.out.PutBack = append(r.out.PutBack, "pause.file")
		return "left to an operator; its floor is raised", nil
	}
	raw, err := readListed(filepath.Join(from, filepath.Base(live)), pause.MaxFileBytes)
	if err != nil {
		return "", err
	}
	if err := step("merge"); err != nil {
		return "", err
	}
	n, err := pause.Merge(r.ctx, live, r.tenancy(), raw)
	return fmt.Sprintf("%d entries added", n), err
}
