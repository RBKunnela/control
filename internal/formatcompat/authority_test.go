package formatcompat

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/guardana/control/internal/approvals"
	"github.com/guardana/control/internal/holdjournal"
	"github.com/guardana/control/internal/listenerauth"
	"github.com/guardana/control/internal/pause"
	"github.com/guardana/control/internal/recovery"
)

// fixtureBound is the most entries a reader that takes a bound lists.
const fixtureBound = 100

func authorityFormats() map[string]format {
	return map[string]format{
		"Pause file": {
			read: readPause,
		},
		"Listener token file": {
			read:     bytesOf(func(b []byte) error { _, err := listenerauth.Parse(b); return err }),
			nameless: map[string]string{"kind": "the parser quotes no line it refuses, so that no refusal spells a digest"},
		},
		"Signed pause envelope": {read: func(path string) error { _, err := pause.List(path); return err }},
		"Approvals directory":   {read: readApprovals},
		"Hold journal":          {read: readHoldJournal},
		"Spent ledger": {read: func(dir string) (err error) {
			j, err := holdjournal.OpenReadOnly(dir)
			if err != nil {
				return err
			}
			defer func() { err = errors.Join(err, j.Close()) }()
			_, err = j.InspectLedger()
			return err
		}},
		"State backup manifest": {
			read: bytesOf(func(b []byte) error { _, err := recovery.ParseManifest(b); return err }),
		},
	}
}

// readPause reads a pause file as a plane and its operator do, and a
// version no plane starts on as the command that carries it forward does:
// pause init and state restore read 1 and 2, pause sign reads 3.
func readPause(path string) error {
	_, err := pause.List(path)
	if !errors.Is(err, pause.ErrVersion) {
		return err
	}
	raw, rerr := os.ReadFile(path) //nolint:gosec // G304: a fixture of this repository
	if rerr != nil {
		return rerr
	}
	if _, _, v2err := pause.ReadUnsignedV2(raw); v2err == nil {
		return nil
	}
	if _, v3err := pause.ReadSignedV3(raw); v3err == nil {
		return nil
	}
	return err
}

func readApprovals(dir string) (err error) {
	r, err := approvals.OpenReader(dir)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, r.Close()) }()
	_, err = r.List(context.Background())
	return err
}

// readHoldJournal lists the journal as a plane at its start does; an entry
// the pass could not decode is a refusal, since such a pass is not complete.
func readHoldJournal(dir string) (err error) {
	j, err := holdjournal.OpenReadOnly(dir)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, j.Close()) }()
	l, err := j.List(context.Background(), fixtureBound)
	switch {
	case err != nil:
		return err
	case l.Unreadable > 0 || !l.Complete:
		return fmt.Errorf("%d entries unreadable, the pass complete: %t", l.Unreadable, l.Complete)
	}
	_, err = j.InspectLedger()
	return err
}
