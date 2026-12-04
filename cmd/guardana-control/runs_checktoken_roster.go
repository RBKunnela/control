package main

import (
	"fmt"
	"slices"
	"time"

	"github.com/guardana/control/internal/policystate"
	"github.com/guardana/control/internal/trust"
)

// signedRefusal is what is wrong with the flags of a signed layout: the
// four are given together, each once, or none is.
func (a *checkTokenArgs) signedRefusal() string {
	signed := []valueList{a.roster, a.rootKey, a.rosterID, a.floorDir}
	switch {
	case !slices.ContainsFunc(signed, func(l valueList) bool { return len(l) != 0 }):
		return ""
	case slices.ContainsFunc(signed, func(l valueList) bool { return !givenOnce(l) }):
		return "--roster, --root-key, --roster-id and --floor-dir are given together, each once, or none of them"
	case !trust.ValidRosterID(a.rosterID[0]):
		return "--roster-id is not an id a roster may carry"
	}
	return ""
}

// takenRoster is the serial and digest of the last roster a helper took.
type takenRoster struct {
	serial int64
	digest string
}

// takeRoster reads the roster usable at now and takes it only where the
// plane holds it: of --roster-id, at the serial and digest the floor in
// --floor-dir holds for that id, and not below the serial this helper took
// last, nor at it with another digest. The plane raises the floor before it
// takes a roster, so a roster the plane refused, or one it could not raise
// the floor to, is never taken here. The floor is read as doctor reads it,
// under no lock and never written; a floor that cannot be read refuses the
// roster.
func (h *tokenHelper) takeRoster(now time.Time) (trust.Document, error) {
	doc, err := readRosterAt(h.a.roster[0], h.a.rootKey[0], nil, now)
	if err != nil {
		return trust.Document{}, err
	}
	id := h.a.rosterID[0]
	if doc.ID() != id {
		return trust.Document{}, fmt.Errorf("--roster: roster %s is not --roster-id %s", oneLine(doc.ID()), id)
	}
	floor, err := policystate.ReadAuthority(h.a.floorDir[0], id)
	if err != nil {
		return trust.Document{}, fmt.Errorf("--floor-dir: %w", err)
	}
	if err := floorHolds(doc, floor); err != nil {
		return trust.Document{}, err
	}
	if h.taken.serial != 0 {
		if err := notBelow(doc, h.taken.serial, h.taken.digest, "this helper's last"); err != nil {
			return trust.Document{}, err
		}
	}
	h.taken = takenRoster{serial: doc.Serial(), digest: doc.Digest()}
	h.note.judged(doc)
	return doc, nil
}

// floorHolds refuses doc unless floor holds its serial and digest.
func floorHolds(doc trust.Document, floor policystate.AuthorityFloor) error {
	switch {
	case !floor.HasSerial():
		return fmt.Errorf("--roster: the plane has not taken it yet: the floor holds no serial of %s", floor.RosterID)
	case doc.Serial() != floor.Serial:
		return fmt.Errorf("--roster: serial %d is not the floor's serial %d: the plane has not taken it", doc.Serial(), floor.Serial)
	case doc.Digest() != floor.Digest:
		return fmt.Errorf("--roster: serial %d is the floor's serial %d with another digest", doc.Serial(), floor.Serial)
	}
	return nil
}

// notBelow refuses doc below serial, and at serial with another digest
// than digest; whose says whose serial it is.
func notBelow(doc trust.Document, serial int64, digest, whose string) error {
	switch {
	case doc.Serial() < serial:
		return fmt.Errorf("--roster: serial %d is below %s serial %d", doc.Serial(), whose, serial)
	case doc.Serial() == serial && doc.Digest() != digest:
		return fmt.Errorf("--roster: serial %d is %s serial %d with another digest", doc.Serial(), whose, serial)
	}
	return nil
}
