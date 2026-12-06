package policystate

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"

	"github.com/guardana/control/internal/canon"
	"github.com/guardana/control/internal/files"
	"github.com/guardana/control/internal/policy"
	"github.com/guardana/control/internal/policy/strictjson"
)

// KindCheckpoint is the floor of the checkpoints one plane signs over its
// trail (ADR-0096): the last sequence it kept and that checkpoint's digest,
// for its plane id, tenant and project. Its directory holds that one floor,
// and only InitCheckpoint, ReadCheckpoint and RaiseCheckpoint open it.
const KindCheckpoint Kind = "checkpoint"

// The vocabulary of a checkpoint floor.
const (
	// ErrCheckpointInvalid is a plane, tenant, project, sequence or digest no
	// checkpoint can carry.
	ErrCheckpointInvalid Error = "policystate: not a plane, tenant, project, sequence or digest a checkpoint can carry"
	// ErrCheckpointBelowFloor is a sequence below the floor's.
	ErrCheckpointBelowFloor Error = "policystate: the checkpoint's sequence is below the floor's"
	// ErrCheckpointForked is the floor's sequence with another digest: two
	// checkpoints under one sequence.
	ErrCheckpointForked Error = "policystate: the checkpoint's sequence is the floor's but its digest is another"
	// ErrCheckpointScope is a checkpoint floor kept for another plane,
	// tenant or project than the one asked for.
	ErrCheckpointScope Error = "policystate: the checkpoint floor is another plane's, tenant's or project's"
)

const (
	checkpointMarkerFile = "checkpoint.meta"
	checkpointFloorFile  = "checkpoint.floor.json"
)

var (
	checkpointMarkerMembers = []string{"schema_version", "kind", "plane", "tenant", "project"}
	checkpointFileMembers   = []string{"schema_version", "plane", "tenant", "project", "serial", "digest"}
)

// CheckpointScope is whose checkpoints a floor counts.
type CheckpointScope struct {
	Plane, Tenant, Project string
}

// CheckpointFloor is a plane's checkpoint floor: its scope, and the last
// sequence kept with the digest of the checkpoint at it. Serial is 0 and
// Digest empty while the floor holds none.
type CheckpointFloor struct {
	CheckpointScope
	Serial int64
	Digest string
}

// HasSerial reports whether a checkpoint was ever kept under the floor.
func (f CheckpointFloor) HasSerial() bool { return f.Serial != 0 }

// InitCheckpoint makes dir the checkpoint floor directory of scope, its
// floor holding no sequence yet. It makes dir, mode 0700, when nothing stands
// at the name, and refuses as InitPause does: a floor made already with
// ErrExists, one whose file is gone with ErrFloorRemoved, another kind's
// directory with ErrWrongKind, and anything a crash does not leave with
// ErrForeignFile.
func InitCheckpoint(ctx context.Context, dir string, scope CheckpointScope) (err error) {
	body, err := encodeCheckpointFile(CheckpointFloor{CheckpointScope: scope})
	if err != nil {
		return err
	}
	marker, err := encodeCheckpointMarker(scope)
	if err != nil {
		return err
	}
	if err := makeDir(dir); err != nil {
		return err
	}
	d, err := openDir(dir)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, d.close()) }()
	unlock, err := d.lockToWrite(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, unlock()) }()
	entries, err := d.readDir()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNotStateDir, err)
	}
	if !onlyLeftovers(entries) {
		if _, err := d.judgeCheckpointContents(entries); err != nil {
			return err
		}
		if holds(entries, checkpointFloorFile) {
			return fmt.Errorf("%w: %s", ErrExists, checkpointFloorFile)
		}
		return fmt.Errorf("%w: %s; a checkpoint floor is made again only in a new directory", ErrFloorRemoved, checkpointFloorFile)
	}
	if err := files.CreateNoReplaceIn(d.root, checkpointMarkerFile, marker, 0o600); err != nil {
		return fmt.Errorf("%w: the marker: %w", ErrNotStateDir, err)
	}
	return files.CreateNoReplaceIn(d.root, checkpointFloorFile, body, 0o600)
}

// ReadCheckpoint reads the checkpoint floor of scope from dir and writes
// nothing. It refuses what RaiseCheckpoint refuses before it compares, a
// directory kept for another scope with ErrCheckpointScope among them.
func ReadCheckpoint(dir string, scope CheckpointScope) (_ CheckpointFloor, err error) {
	if err := checkCheckpointScope(scope); err != nil {
		return CheckpointFloor{}, err
	}
	d, err := openDir(dir)
	if err != nil {
		return CheckpointFloor{}, err
	}
	defer func() { err = errors.Join(err, d.close()) }()
	return d.readCheckpointFloor(scope)
}

// RaiseCheckpoint holds the directory's exclusive lock while it reads the
// floor, and takes sequence serial with digest: a higher one replaces the
// file whole, the floor's own with its digest leaves it as it was. A lower
// one is ErrCheckpointBelowFloor and the floor's with another digest
// ErrCheckpointForked, each leaving the file as it was. It never creates a
// directory, a marker or a floor file, and waits for the lock until ctx ends.
func RaiseCheckpoint(ctx context.Context, dir string, scope CheckpointScope, serial int64, digest string) (CheckpointFloor, error) {
	return raiseSerial(ctx, dir, CheckpointFloor{CheckpointScope: scope, Serial: serial, Digest: digest})
}

// RestoreCheckpoint is RestorePause for a checkpoint floor directory: the
// higher sequence of live and backup with its digest, refusing one sequence
// with two digests with ErrCheckpointForked and either directory kept for
// another scope with ErrCheckpointScope.
func RestoreCheckpoint(ctx context.Context, live, backup string, scope CheckpointScope, step Step) (Restored, error) {
	if err := checkCheckpointScope(scope); err != nil {
		return Restored{}, err
	}
	return restoreFloors(ctx, checkpointKind(scope), live, backup, step)
}

// CheckCheckpoint refuses what RestoreCheckpoint would refuse, writing
// nothing.
func CheckCheckpoint(ctx context.Context, live, backup string, scope CheckpointScope) error {
	if err := checkCheckpointScope(scope); err != nil {
		return err
	}
	return checkFloors(ctx, checkpointKind(scope), live, backup)
}

func checkpointKind(scope CheckpointScope) floorKind[CheckpointFloor] {
	return floorKind[CheckpointFloor]{
		judge: func(d *dir, e []os.DirEntry) ([]string, error) {
			_, err := d.judgeCheckpointContents(e)
			return []string{checkpointFloorFile}, err
		},
		writeMarker: func(d *dir, _ []string, create bool) error {
			body, err := encodeCheckpointMarker(scope)
			if err != nil {
				return err
			}
			if create {
				return files.CreateNoReplaceIn(d.root, checkpointMarkerFile, body, 0o600)
			}
			return replaceIn(d.root, checkpointMarkerFile, body, 0o600)
		},
		maxIDs:    1,
		tooMany:   ErrCheckpointInvalid,
		read:      func(d *dir, _ string) (CheckpointFloor, error) { return d.readCheckpointFloor(scope) },
		hasSerial: CheckpointFloor.HasSerial,
		restored:  higherSerial[CheckpointFloor],
		write:     func(d *dir, f CheckpointFloor) error { return f.writeTo(d) },
	}
}

var checkpointRefusals = serialRefusals{invalid: ErrCheckpointInvalid, below: ErrCheckpointBelowFloor, forked: ErrCheckpointForked}

func (f CheckpointFloor) at() serialAt           { return serialAt{serial: f.Serial, digest: f.Digest} }
func (CheckpointFloor) refusals() serialRefusals { return checkpointRefusals }
func (f CheckpointFloor) readFrom(d *dir) (CheckpointFloor, error) {
	return d.readCheckpointFloor(f.CheckpointScope)
}

func (f CheckpointFloor) writeTo(d *dir) error {
	body, err := encodeCheckpointFile(f)
	if err != nil {
		return err
	}
	return replaceIn(d.root, checkpointFloorFile, body, 0o600)
}

func (d *dir) readCheckpointFloor(scope CheckpointScope) (CheckpointFloor, error) {
	entries, err := d.readDir()
	if err != nil {
		return CheckpointFloor{}, fmt.Errorf("%w: %w", ErrNotStateDir, err)
	}
	marked, err := d.judgeCheckpointContents(entries)
	if err != nil {
		return CheckpointFloor{}, err
	}
	if marked != scope {
		return CheckpointFloor{}, ErrCheckpointScope
	}
	raw, err := d.readFile(checkpointFloorFile, maxFileBytes)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return CheckpointFloor{}, fmt.Errorf("%w: %s", ErrNoFloor, checkpointFloorFile)
	case err != nil:
		return CheckpointFloor{}, err
	}
	f, err := decodeCheckpointFile(raw)
	switch {
	case err != nil:
		return CheckpointFloor{}, fmt.Errorf("%s: %w", checkpointFloorFile, err)
	case f.CheckpointScope != scope:
		return CheckpointFloor{}, fmt.Errorf("%w: %s", ErrNameMismatch, checkpointFloorFile)
	}
	return f, nil
}

// judgeCheckpointContents refuses a directory holding another kind's
// marker, one holding no checkpoint marker, and any name but the marker, the
// floor file and what a crash leaves. It returns the scope the marker names.
func (d *dir) judgeCheckpointContents(entries []os.DirEntry) (CheckpointScope, error) {
	for _, other := range []string{markerFile, routeMarkerFile, authorityMarkerFile, pauseMarkerFile, stopsMarkerFile} {
		if holds(entries, other) {
			return CheckpointScope{}, fmt.Errorf("%w: it holds another kind's floors, not a checkpoint floor", ErrWrongKind)
		}
	}
	if !holds(entries, checkpointMarkerFile) {
		return CheckpointScope{}, fmt.Errorf("%w: it holds no %s", ErrNotStateDir, checkpointMarkerFile)
	}
	raw, err := d.readFile(checkpointMarkerFile, maxMarkerBytes)
	if err != nil {
		return CheckpointScope{}, fmt.Errorf("%w: %w", ErrNotStateDir, err)
	}
	scope, err := decodeCheckpointMarker(raw)
	if err != nil {
		return CheckpointScope{}, fmt.Errorf("%w: the marker: %w", ErrNotStateDir, err)
	}
	if err := judgeEntries(entries, checkpointMarkerFile, []string{checkpointFloorFile}, func(name string) string { return name }); err != nil {
		return CheckpointScope{}, err
	}
	return scope, nil
}

func checkCheckpointScope(s CheckpointScope) error {
	if !policy.ValidID(s.Plane) || !policy.ValidID(s.Tenant) || !policy.ValidID(s.Project) {
		return fmt.Errorf("%w: the plane, the tenant or the project", ErrCheckpointInvalid)
	}
	return nil
}

func (f CheckpointFloor) check() error {
	if err := checkCheckpointScope(f.CheckpointScope); err != nil {
		return err
	}
	switch {
	case f.Serial == 0 && f.Digest == "":
		return nil
	case f.Serial < 1 || f.Serial > policy.MaxSerial:
		return fmt.Errorf("%w: sequence %d", ErrCheckpointInvalid, f.Serial)
	case !canon.ValidDigest(f.Digest):
		return fmt.Errorf("%w: the digest", ErrCheckpointInvalid)
	}
	return nil
}

type checkpointMarkerBody struct {
	SchemaVersion string `json:"schema_version"`
	Kind          Kind   `json:"kind"`
	Plane         string `json:"plane"`
	Tenant        string `json:"tenant"`
	Project       string `json:"project"`
}

type checkpointFileBody struct {
	SchemaVersion string  `json:"schema_version"`
	Plane         string  `json:"plane"`
	Tenant        string  `json:"tenant"`
	Project       string  `json:"project"`
	Serial        *int64  `json:"serial"`
	Digest        *string `json:"digest"`
}

func encodeCheckpointMarker(s CheckpointScope) ([]byte, error) {
	if err := checkCheckpointScope(s); err != nil {
		return nil, err
	}
	body, err := encode(checkpointMarkerBody{SchemaVersion: SchemaVersion, Kind: KindCheckpoint, Plane: s.Plane, Tenant: s.Tenant, Project: s.Project})
	if err != nil {
		return nil, err
	}
	if back, err := decodeCheckpointMarker(body); err != nil || back != s {
		return nil, errors.Join(ErrUnwritable, err)
	}
	return body, nil
}

func decodeCheckpointMarker(raw []byte) (CheckpointScope, error) {
	members, err := readObject(raw, checkpointMarkerMembers)
	if err != nil {
		return CheckpointScope{}, err
	}
	if _, err := canon.CanonicalizeJSON(raw); err != nil {
		return CheckpointScope{}, fmt.Errorf("%w: not canonical JSON", ErrMalformed)
	}
	if err := checkSchemaVersion(members["schema_version"]); err != nil {
		return CheckpointScope{}, err
	}
	if named, ok := strictjson.String(members["kind"]); !ok || Kind(named) != KindCheckpoint {
		return CheckpointScope{}, fmt.Errorf("%w: kind", ErrMalformed)
	}
	s, err := readCheckpointScope(members)
	if err != nil {
		return CheckpointScope{}, err
	}
	return s, nil
}

func readCheckpointScope(members strictjson.Object) (CheckpointScope, error) {
	plane, okP := strictjson.String(members["plane"])
	tenant, okT := strictjson.String(members["tenant"])
	project, okJ := strictjson.String(members["project"])
	if !okP || !okT || !okJ {
		return CheckpointScope{}, fmt.Errorf("%w: plane, tenant or project is not a string", ErrMalformed)
	}
	s := CheckpointScope{Plane: plane, Tenant: tenant, Project: project}
	if err := checkCheckpointScope(s); err != nil {
		return CheckpointScope{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return s, nil
}

func encodeCheckpointFile(f CheckpointFloor) ([]byte, error) {
	if err := f.check(); err != nil {
		return nil, err
	}
	out := checkpointFileBody{SchemaVersion: SchemaVersion, Plane: f.Plane, Tenant: f.Tenant, Project: f.Project}
	if f.HasSerial() {
		out.Serial, out.Digest = &f.Serial, &f.Digest
	}
	body, err := encode(out)
	if err != nil {
		return nil, err
	}
	if back, err := decodeCheckpointFile(body); err != nil || back != f {
		return nil, errors.Join(ErrUnwritable, err)
	}
	return body, nil
}

// decodeCheckpointFile reads one checkpoint floor file: serial and digest
// both null, or a sequence and digest check takes.
func decodeCheckpointFile(raw []byte) (CheckpointFloor, error) {
	members, err := readObject(raw, checkpointFileMembers)
	if err != nil {
		return CheckpointFloor{}, err
	}
	if _, err := canon.CanonicalizeJSON(raw); err != nil {
		return CheckpointFloor{}, fmt.Errorf("%w: not canonical JSON", ErrMalformed)
	}
	if err := checkSchemaVersion(members["schema_version"]); err != nil {
		return CheckpointFloor{}, err
	}
	scope, err := readCheckpointScope(members)
	if err != nil {
		return CheckpointFloor{}, err
	}
	f := CheckpointFloor{CheckpointScope: scope}
	serial, digest := members["serial"], members["digest"]
	switch {
	case isNull(serial) != isNull(digest):
		return CheckpointFloor{}, fmt.Errorf("%w: serial and digest are not both set or both null", ErrMalformed)
	case !isNull(serial):
		var ok bool
		if f.Serial, err = strconv.ParseInt(string(serial), 10, 64); err != nil || f.Serial == 0 {
			return CheckpointFloor{}, fmt.Errorf("%w: serial is not a sequence", ErrMalformed)
		}
		if f.Digest, ok = strictjson.String(digest); !ok {
			return CheckpointFloor{}, fmt.Errorf("%w: digest is not a string", ErrMalformed)
		}
	}
	if err := f.check(); err != nil {
		return CheckpointFloor{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return f, nil
}
