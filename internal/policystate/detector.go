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

// KindDetector is the floors an import of one outside detector's findings
// keeps for its tenant and project: the highest serial of the descriptor it
// admitted the detector under with that descriptor's digest, and the last
// batch sequence it accepted. Its directory holds that one floor, and only
// the functions of this kind open it.
const KindDetector Kind = "detector"

// The vocabulary of a detector floor.
const (
	// ErrDetectorInvalid is a detector, tenant, project, serial, digest or
	// sequence no detector floor holds.
	ErrDetectorInvalid Error = "policystate: not a detector, tenant, project, serial, digest or sequence a detector floor holds"
	// ErrDetectorBelowFloor is a descriptor serial below the floor's, or a
	// batch sequence not above it.
	ErrDetectorBelowFloor Error = "policystate: the descriptor serial is below the floor's or the batch sequence is not above it"
	// ErrDetectorForked is the floor's descriptor serial with another
	// digest: two descriptors under one serial.
	ErrDetectorForked Error = "policystate: the descriptor serial is the floor's but its digest is another"
	// ErrDetectorScope is a detector floor kept for another detector,
	// tenant or project than the one asked for.
	ErrDetectorScope Error = "policystate: the detector floor is another detector's, tenant's or project's"
	// ErrDetectorMoved is a held detector floor whose file no longer holds
	// the floor read under the lock, which only a writer that does not take
	// the lock changes.
	ErrDetectorMoved Error = "policystate: the detector floor changed while it was held"
)

const (
	detectorMarkerFile = "detector.meta"
	detectorFloorFile  = "detector.floor.json"
)

var (
	detectorMarkerMembers = []string{"schema_version", "kind", "detector", "tenant", "project"}
	detectorFileMembers   = []string{"schema_version", "detector", "tenant", "project", "serial", "digest", "sequence", "reset_reason", "reset_from"}
	detectorValueMembers  = []string{"serial", "digest", "sequence"}
)

// DetectorScope is whose findings a detector floor counts.
type DetectorScope struct {
	Detector, Tenant, Project string
}

// DetectorFloor is a detector's floor: its scope, the descriptor serial with
// the digest of the descriptor at it, 0 and empty while it holds none, and
// the last batch sequence accepted, 0 before the first.
type DetectorFloor struct {
	DetectorScope
	Serial   int64
	Digest   string
	Sequence int64
}

// InitDetector makes dir the detector floor directory of scope, holding no
// serial and no sequence yet. It makes dir, mode 0700, when nothing stands
// at the name, and refuses as InitCheckpoint does: a floor made already with
// ErrExists, one whose file is gone with ErrFloorRemoved, another kind's
// directory with ErrWrongKind, and anything a crash does not leave with
// ErrForeignFile.
func InitDetector(ctx context.Context, dir string, scope DetectorScope) (err error) {
	body, err := encodeDetectorFile(DetectorFloor{DetectorScope: scope}, nil)
	if err != nil {
		return err
	}
	marker, err := encodeDetectorMarker(scope)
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
		if _, err := d.judgeDetectorContents(entries); err != nil {
			return err
		}
		if holds(entries, detectorFloorFile) {
			return fmt.Errorf("%w: %s", ErrExists, detectorFloorFile)
		}
		return fmt.Errorf("%w: %s; a detector floor is made again only in a new directory", ErrFloorRemoved, detectorFloorFile)
	}
	if err := files.CreateNoReplaceIn(d.root, detectorMarkerFile, marker, 0o600); err != nil {
		return fmt.Errorf("%w: the marker: %w", ErrNotStateDir, err)
	}
	return files.CreateNoReplaceIn(d.root, detectorFloorFile, body, 0o600)
}

// ReadDetector reads the detector floor of scope from dir under the
// directory's lock and writes nothing. It refuses what RaiseDetector refuses
// before it compares, a directory kept for another scope with
// ErrDetectorScope among them.
func ReadDetector(ctx context.Context, dir string, scope DetectorScope) (_ DetectorFloor, err error) {
	if err := checkDetectorScope(scope); err != nil {
		return DetectorFloor{}, err
	}
	d, err := openDir(dir)
	if err != nil {
		return DetectorFloor{}, err
	}
	defer func() { err = errors.Join(err, d.close()) }()
	unlock, err := d.lock(ctx)
	if err != nil {
		return DetectorFloor{}, err
	}
	defer func() { err = errors.Join(err, unlock()) }()
	f, _, err := d.readDetectorFloor(scope)
	return f, err
}

// ReadDetectorOf is ReadDetector of the scope the directory's marker names,
// for a reader that learns from the directory whose floor it keeps.
func ReadDetectorOf(ctx context.Context, dir string) (_ DetectorFloor, err error) {
	d, err := openDir(dir)
	if err != nil {
		return DetectorFloor{}, err
	}
	defer func() { err = errors.Join(err, d.close()) }()
	unlock, err := d.lock(ctx)
	if err != nil {
		return DetectorFloor{}, err
	}
	defer func() { err = errors.Join(err, unlock()) }()
	entries, err := d.readDir()
	if err != nil {
		return DetectorFloor{}, fmt.Errorf("%w: %w", ErrNotStateDir, err)
	}
	scope, err := d.judgeDetectorContents(entries)
	if err != nil {
		return DetectorFloor{}, err
	}
	f, _, err := d.readDetectorFloor(scope)
	return f, err
}

// RaiseDetector holds the directory's exclusive lock while it reads the
// floor of next's scope and raises it to next, as DetectorHold.Raise does,
// waiting for the lock until ctx ends. It returns the floor it leaves.
func RaiseDetector(ctx context.Context, dir string, next DetectorFloor) (_ DetectorFloor, err error) {
	if err := next.checkRaise(); err != nil {
		return DetectorFloor{}, err
	}
	h, err := HoldDetector(ctx, dir)
	if err != nil {
		return DetectorFloor{}, err
	}
	defer func() { err = errors.Join(err, h.Close()) }()
	return h.Raise(next)
}

// raises refuses next as a raise of stored: a lower serial, the stored
// serial with another digest, or a sequence not above the stored one, since
// every raise is of a batch accepted after the floor's.
func raises(stored, next DetectorFloor) error {
	switch {
	case next.Serial < stored.Serial:
		return fmt.Errorf("%w: serial %d, the floor's %d", ErrDetectorBelowFloor, next.Serial, stored.Serial)
	case next.Serial == stored.Serial && next.Digest != stored.Digest:
		return fmt.Errorf("%w: serial %d", ErrDetectorForked, next.Serial)
	case next.Sequence <= stored.Sequence:
		return fmt.Errorf("%w: sequence %d, the floor's %d", ErrDetectorBelowFloor, next.Sequence, stored.Sequence)
	}
	return nil
}

// readDetectorFloor reads the floor of scope and the last reset of it, nil
// when it was never reset.
func (d *dir) readDetectorFloor(scope DetectorScope) (DetectorFloor, *DetectorReset, error) {
	entries, err := d.readDir()
	if err != nil {
		return DetectorFloor{}, nil, fmt.Errorf("%w: %w", ErrNotStateDir, err)
	}
	marked, err := d.judgeDetectorContents(entries)
	if err != nil {
		return DetectorFloor{}, nil, err
	}
	if marked != scope {
		return DetectorFloor{}, nil, ErrDetectorScope
	}
	raw, err := d.readFile(detectorFloorFile, maxFileBytes)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return DetectorFloor{}, nil, fmt.Errorf("%w: %s", ErrNoFloor, detectorFloorFile)
	case err != nil:
		return DetectorFloor{}, nil, err
	}
	f, note, err := decodeDetectorFile(raw)
	switch {
	case err != nil:
		return DetectorFloor{}, nil, fmt.Errorf("%s: %w", detectorFloorFile, err)
	case f.DetectorScope != scope:
		return DetectorFloor{}, nil, fmt.Errorf("%w: %s", ErrNameMismatch, detectorFloorFile)
	}
	return f, note, nil
}

// judgeDetectorContents refuses a directory holding another kind's marker,
// one holding no detector marker, and any name but the marker, the floor
// file and what a crash leaves. It returns the scope the marker names.
func (d *dir) judgeDetectorContents(entries []os.DirEntry) (DetectorScope, error) {
	for _, other := range []string{markerFile, routeMarkerFile, authorityMarkerFile, pauseMarkerFile, stopsMarkerFile, checkpointMarkerFile} {
		if holds(entries, other) {
			return DetectorScope{}, fmt.Errorf("%w: it holds another kind's floors, not a detector floor", ErrWrongKind)
		}
	}
	if !holds(entries, detectorMarkerFile) {
		return DetectorScope{}, fmt.Errorf("%w: it holds no %s", ErrNotStateDir, detectorMarkerFile)
	}
	raw, err := d.readFile(detectorMarkerFile, maxMarkerBytes)
	if err != nil {
		return DetectorScope{}, fmt.Errorf("%w: %w", ErrNotStateDir, err)
	}
	scope, err := decodeDetectorMarker(raw)
	if err != nil {
		return DetectorScope{}, fmt.Errorf("%w: the marker: %w", ErrNotStateDir, err)
	}
	if err := judgeEntries(entries, detectorMarkerFile, []string{detectorFloorFile}, func(name string) string { return name }); err != nil {
		return DetectorScope{}, err
	}
	return scope, nil
}

func checkDetectorScope(s DetectorScope) error {
	if !policy.ValidID(s.Detector) || !policy.ValidID(s.Tenant) || !policy.ValidID(s.Project) {
		return fmt.Errorf("%w: the detector, the tenant or the project", ErrDetectorInvalid)
	}
	return nil
}

// checkRaise holds a floor to what a raise names: a descriptor serial and a
// batch sequence.
func (f DetectorFloor) checkRaise() error {
	if err := f.check(); err != nil {
		return err
	}
	if f.Serial == 0 || f.Sequence == 0 {
		return fmt.Errorf("%w: a raise names a descriptor serial and a batch sequence", ErrDetectorInvalid)
	}
	return nil
}

func (f DetectorFloor) check() error {
	if err := checkDetectorScope(f.DetectorScope); err != nil {
		return err
	}
	switch {
	case f.Sequence < 0 || f.Sequence > policy.MaxSerial:
		return fmt.Errorf("%w: sequence %d", ErrDetectorInvalid, f.Sequence)
	case f.Serial == 0 && f.Digest == "":
		return nil
	case f.Serial < 1 || f.Serial > policy.MaxSerial:
		return fmt.Errorf("%w: serial %d", ErrDetectorInvalid, f.Serial)
	case !canon.ValidDigest(f.Digest):
		return fmt.Errorf("%w: the digest", ErrDetectorInvalid)
	}
	return nil
}

type detectorMarkerBody struct {
	SchemaVersion string `json:"schema_version"`
	Kind          Kind   `json:"kind"`
	Detector      string `json:"detector"`
	Tenant        string `json:"tenant"`
	Project       string `json:"project"`
}

// detectorValue is a detector floor's values as a file holds them, serial
// and digest null while it holds none.
type detectorValue struct {
	Serial   *int64  `json:"serial"`
	Digest   *string `json:"digest"`
	Sequence int64   `json:"sequence"`
}

type detectorFileBody struct {
	SchemaVersion string `json:"schema_version"`
	Detector      string `json:"detector"`
	Tenant        string `json:"tenant"`
	Project       string `json:"project"`
	detectorValue
	ResetReason *string        `json:"reset_reason"`
	ResetFrom   *detectorValue `json:"reset_from"`
}

func detectorValueOf(f DetectorFloor) detectorValue {
	v := detectorValue{Sequence: f.Sequence}
	if f.Serial != 0 {
		serial, digest := f.Serial, f.Digest
		v.Serial, v.Digest = &serial, &digest
	}
	return v
}

func encodeDetectorMarker(s DetectorScope) ([]byte, error) {
	if err := checkDetectorScope(s); err != nil {
		return nil, err
	}
	body, err := encode(detectorMarkerBody{SchemaVersion: SchemaVersion, Kind: KindDetector, Detector: s.Detector, Tenant: s.Tenant, Project: s.Project})
	if err != nil {
		return nil, err
	}
	if back, err := decodeDetectorMarker(body); err != nil || back != s {
		return nil, errors.Join(ErrUnwritable, err)
	}
	return body, nil
}

func decodeDetectorMarker(raw []byte) (DetectorScope, error) {
	members, err := readObject(raw, detectorMarkerMembers)
	if err != nil {
		return DetectorScope{}, err
	}
	if _, err := canon.CanonicalizeJSON(raw); err != nil {
		return DetectorScope{}, fmt.Errorf("%w: not canonical JSON", ErrMalformed)
	}
	if err := checkSchemaVersion(members["schema_version"]); err != nil {
		return DetectorScope{}, err
	}
	if named, ok := strictjson.String(members["kind"]); !ok || Kind(named) != KindDetector {
		return DetectorScope{}, fmt.Errorf("%w: kind", ErrMalformed)
	}
	return readDetectorScope(members)
}

func readDetectorScope(members strictjson.Object) (DetectorScope, error) {
	detector, okD := strictjson.String(members["detector"])
	tenant, okT := strictjson.String(members["tenant"])
	project, okP := strictjson.String(members["project"])
	if !okD || !okT || !okP {
		return DetectorScope{}, fmt.Errorf("%w: detector, tenant or project is not a string", ErrMalformed)
	}
	s := DetectorScope{Detector: detector, Tenant: tenant, Project: project}
	if err := checkDetectorScope(s); err != nil {
		return DetectorScope{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return s, nil
}

// encodeDetectorFile writes f with the reset note, nil when the floor was
// never reset, and reads the line back before it returns it.
func encodeDetectorFile(f DetectorFloor, note *DetectorReset) ([]byte, error) {
	if err := f.check(); err != nil {
		return nil, err
	}
	out := detectorFileBody{SchemaVersion: SchemaVersion, Detector: f.Detector, Tenant: f.Tenant, Project: f.Project, detectorValue: detectorValueOf(f)}
	var err error
	if out.ResetReason, out.ResetFrom, err = resetMembers(f.DetectorScope, note); err != nil {
		return nil, err
	}
	body, err := encode(out)
	if err != nil {
		return nil, err
	}
	back, backNote, err := decodeDetectorFile(body)
	if err != nil || back != f || (note == nil) != (backNote == nil) || (note != nil && *note != *backNote) {
		return nil, errors.Join(ErrUnwritable, err)
	}
	return body, nil
}

// resetMembers is the reset note of a floor of scope as its file holds it:
// both nil for no note, and reset_from nil for a reset that found no file.
func resetMembers(scope DetectorScope, note *DetectorReset) (*string, *detectorValue, error) {
	if note == nil {
		return nil, nil, nil
	}
	if err := checkReason(note.Reason); err != nil {
		return nil, nil, err
	}
	if err := note.From.check(); err != nil || note.From.DetectorScope != scope {
		return nil, nil, errors.Join(ErrDetectorScope, err)
	}
	reason, from := note.Reason, detectorValueOf(note.From)
	if note.FileMissing {
		return &reason, nil, nil
	}
	return &reason, &from, nil
}

// decodeDetectorFile reads one detector floor file: its scope, its values as
// readDetectorValue reads them, and its reset note, both members null while
// it was never reset and reset_from null for a reset that found no file.
func decodeDetectorFile(raw []byte) (DetectorFloor, *DetectorReset, error) {
	members, err := readObject(raw, detectorFileMembers)
	if err != nil {
		return DetectorFloor{}, nil, err
	}
	if _, err := canon.CanonicalizeJSON(raw); err != nil {
		return DetectorFloor{}, nil, fmt.Errorf("%w: not canonical JSON", ErrMalformed)
	}
	if err := checkSchemaVersion(members["schema_version"]); err != nil {
		return DetectorFloor{}, nil, err
	}
	scope, err := readDetectorScope(members)
	if err != nil {
		return DetectorFloor{}, nil, err
	}
	f, err := readDetectorValue(scope, members)
	if err != nil {
		return DetectorFloor{}, nil, err
	}
	note, err := readDetectorReset(scope, members["reset_reason"], members["reset_from"])
	if err != nil {
		return DetectorFloor{}, nil, err
	}
	return f, note, nil
}

// readDetectorValue reads a floor of scope from its serial, digest and
// sequence: serial and digest both null, or a serial and digest check takes,
// and a sequence from 0.
func readDetectorValue(scope DetectorScope, members strictjson.Object) (DetectorFloor, error) {
	f := DetectorFloor{DetectorScope: scope}
	var err error
	if f.Sequence, err = strconv.ParseInt(string(members["sequence"]), 10, 64); err != nil {
		return DetectorFloor{}, fmt.Errorf("%w: sequence is not a sequence", ErrMalformed)
	}
	serial, digest := members["serial"], members["digest"]
	switch {
	case isNull(serial) != isNull(digest):
		return DetectorFloor{}, fmt.Errorf("%w: serial and digest are not both set or both null", ErrMalformed)
	case !isNull(serial):
		var ok bool
		if f.Serial, err = strconv.ParseInt(string(serial), 10, 64); err != nil || f.Serial == 0 {
			return DetectorFloor{}, fmt.Errorf("%w: serial is not a serial", ErrMalformed)
		}
		if f.Digest, ok = strictjson.String(digest); !ok {
			return DetectorFloor{}, fmt.Errorf("%w: digest is not a string", ErrMalformed)
		}
	}
	if err := f.check(); err != nil {
		return DetectorFloor{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return f, nil
}
