package policystate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/guardana/control/internal/policy/strictjson"
)

// DetectorReset is the operator's last reset of a detector floor: why, and
// the floor it replaced. A raise keeps it.
type DetectorReset struct {
	Reason string
	// From is the floor the reset replaced, one holding nothing when the
	// file was missing.
	From DetectorFloor
	// FileMissing is true when the reset found no file to replace, so the
	// floor before it is not known.
	FileMissing bool
}

// DetectorHold is a detector floor directory held under its exclusive lock
// from the read of its floor to its raise, so no other import judges a batch
// against that floor in between. Close releases it.
type DetectorHold struct {
	d      *dir
	unlock func() error
	floor  DetectorFloor
}

// HoldDetector takes the exclusive lock of dir, waiting for it until ctx
// ends, and reads the floor of the scope the directory's marker names. It
// refuses what ReadDetectorOf refuses. The caller closes the hold.
func HoldDetector(ctx context.Context, dir string) (_ *DetectorHold, err error) {
	d, err := openDir(dir)
	if err != nil {
		return nil, err
	}
	unlock, err := d.lockToWrite(ctx)
	if err != nil {
		return nil, errors.Join(err, d.close())
	}
	h := &DetectorHold{d: d, unlock: unlock}
	defer func() {
		if err != nil {
			err = errors.Join(err, h.Close())
		}
	}()
	entries, err := d.readDir()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotStateDir, err)
	}
	scope, err := d.judgeDetectorContents(entries)
	if err != nil {
		return nil, err
	}
	if h.floor, _, err = d.readDetectorFloor(scope); err != nil {
		return nil, err
	}
	return h, nil
}

// Floor is the floor the hold read, or the one its last raise left.
func (h *DetectorHold) Floor() DetectorFloor { return h.floor }

// Raise raises the held floor to next and returns it. It compares the file
// with the floor held first and refuses one that changed as
// ErrDetectorMoved. It refuses next, leaving the file as it was, as
// ErrDetectorInvalid when it names no serial or no sequence, as
// ErrDetectorScope when it is of another scope, as ErrDetectorBelowFloor for a
// serial below the floor's or a sequence not above it, and as
// ErrDetectorForked for the floor's serial with another digest. Any other
// next replaces the file whole, keeping its reset note.
func (h *DetectorHold) Raise(next DetectorFloor) (DetectorFloor, error) {
	if h == nil || h.d == nil {
		return DetectorFloor{}, ErrClosed
	}
	if err := next.checkRaise(); err != nil {
		return DetectorFloor{}, err
	}
	if next.DetectorScope != h.floor.DetectorScope {
		return DetectorFloor{}, ErrDetectorScope
	}
	stored, note, err := h.d.readDetectorFloor(h.floor.DetectorScope)
	switch {
	case err != nil:
		return DetectorFloor{}, err
	case stored != h.floor:
		return DetectorFloor{}, fmt.Errorf("%w: the file holds sequence %d, the hold read %d", ErrDetectorMoved, stored.Sequence, h.floor.Sequence)
	}
	if err := raises(stored, next); err != nil {
		return DetectorFloor{}, err
	}
	body, err := encodeDetectorFile(next, note)
	if err != nil {
		return DetectorFloor{}, err
	}
	if err := replaceIn(h.d.root, detectorFloorFile, body, 0o600); err != nil {
		return DetectorFloor{}, err
	}
	h.floor = next
	return next, nil
}

// Close releases the lock and the directory; a second Close does nothing.
func (h *DetectorHold) Close() error {
	if h == nil || h.d == nil {
		return nil
	}
	err := errors.Join(h.unlock(), h.d.close())
	h.d = nil
	return err
}

// ResetDetector sets the detector floor in dir to to, whatever it held, and
// records reason and the floor it replaced in the file. It returns the floor
// it replaced. A floor file that is gone is written again, recorded as found
// missing, the floor it replaced returned as one holding nothing. A reset
// that finds to and this reason written already, as a retry after a write
// that failed past its rename does, writes nothing and returns the floor the
// first one replaced. It refuses a floor check refuses as ErrDetectorInvalid,
// a reason checkReason refuses as ErrReason and a directory kept for another
// scope as ErrDetectorScope, and holds the directory's exclusive lock, so no
// raise runs inside it.
func ResetDetector(ctx context.Context, dir string, to DetectorFloor, reason string) (_ DetectorFloor, err error) {
	if err := to.check(); err != nil {
		return DetectorFloor{}, err
	}
	if err := checkReason(reason); err != nil {
		return DetectorFloor{}, err
	}
	d, err := openDir(dir)
	if err != nil {
		return DetectorFloor{}, err
	}
	defer func() { err = errors.Join(err, d.close()) }()
	unlock, err := d.lockToWrite(ctx)
	if err != nil {
		return DetectorFloor{}, err
	}
	defer func() { err = errors.Join(err, unlock()) }()
	note, done, err := d.detectorResetNote(to, reason)
	if err != nil || done {
		return note.From, err
	}
	body, err := encodeDetectorFile(to, &note)
	if err != nil {
		return DetectorFloor{}, err
	}
	if err := replaceIn(d.root, detectorFloorFile, body, 0o600); err != nil {
		return DetectorFloor{}, err
	}
	return note.From, nil
}

// detectorResetNote is what a reset to to records: the floor the file
// holds, or one holding nothing when the file is gone. done is true when the
// file already holds to with this reason's note, which is then returned.
func (d *dir) detectorResetNote(to DetectorFloor, reason string) (note DetectorReset, done bool, err error) {
	stored, prior, err := d.readDetectorFloor(to.DetectorScope)
	switch {
	case errors.Is(err, ErrNoFloor):
		return DetectorReset{Reason: reason, From: DetectorFloor{DetectorScope: to.DetectorScope}, FileMissing: true}, false, nil
	case err != nil:
		return DetectorReset{}, false, err
	case stored == to && prior != nil && prior.Reason == reason:
		return *prior, true, nil
	}
	return DetectorReset{Reason: reason, From: stored}, false, nil
}

// readDetectorReset reads reset_reason and reset_from of a floor of scope:
// both null; a reason and the floor it replaced; or a reason and a null
// reset_from, for a reset that found the file missing.
func readDetectorReset(scope DetectorScope, reason, from json.RawMessage) (*DetectorReset, error) {
	if isNull(reason) && isNull(from) {
		return nil, nil
	}
	text, ok := strictjson.String(reason)
	if !ok {
		return nil, fmt.Errorf("%w: reset_from with no reset_reason", ErrMalformed)
	}
	if err := checkReason(text); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if isNull(from) {
		return &DetectorReset{Reason: text, From: DetectorFloor{DetectorScope: scope}, FileMissing: true}, nil
	}
	if len(from) == 0 || from[0] != '{' {
		return nil, fmt.Errorf("%w: reset_from is not an object", ErrMalformed)
	}
	members, err := readObject(from, detectorValueMembers)
	if err != nil {
		return nil, fmt.Errorf("reset_from: %w", err)
	}
	prior, err := readDetectorValue(scope, members)
	if err != nil {
		return nil, fmt.Errorf("reset_from: %w", err)
	}
	return &DetectorReset{Reason: text, From: prior}, nil
}
