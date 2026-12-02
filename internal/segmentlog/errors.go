package segmentlog

import "github.com/guardana/control/internal/recordlog"

// Error is a refusal by this package, matched with errors.Is. They are
// constants, so no other code in the binary can reassign one and turn a
// refusal into a pass.
type Error string

// Error returns the refusal's text.
func (e Error) Error() string { return string(e) }

const (
	// ErrNoPermissionBits is a platform that keeps no permission bits, so
	// the directory cannot be checked.
	ErrNoPermissionBits Error = "segmentlog: this platform keeps no permission bits to check"
	// ErrNoLock is a platform with no file lock, so the directory cannot be
	// held by one writer.
	ErrNoLock Error = "segmentlog: this platform has no file lock, so the directory cannot be held"
	// ErrDirectory is a directory the group or others may write, another
	// account owns, or that holds a name no writer of this package leaves.
	ErrDirectory Error = "segmentlog: the directory is not one only this account writes, or holds a foreign name"
	// ErrLocked is a directory another writer holds.
	ErrLocked Error = "segmentlog: the directory is held by another writer"
	// ErrManifest is a manifest that does not decode as this package writes
	// it, or that disagrees with the files it names.
	ErrManifest Error = "segmentlog: the manifest is refused"
	// ErrVersion is a manifest of a format or version this build does not
	// read.
	ErrVersion Error = "segmentlog: the manifest's format or version is not one this build reads"
	// ErrClock is a prune whose clock stands before the seal of a segment it
	// would prune, a date the manifest cannot hold.
	ErrClock Error = "segmentlog: the clock stands before a segment's seal"
	// ErrLiveChanged is a failed append after which the live file no longer
	// holds what the log counted, so the log fails.
	ErrLiveChanged Error = "segmentlog: the live file no longer holds what the log counted"
	// ErrLiveUnlocked is a live file its opener did not lock, so a second
	// writer would not be refused by it and a reader could not ask it.
	ErrLiveUnlocked Error = "segmentlog: the live file was opened and not locked"
	// ErrLiveTorn is a live file that ends in part of a line once its opener
	// opened it: an opener that cuts nothing, as a prune's, found what a
	// crash left, which the log's own writer cuts when it opens the log.
	ErrLiveTorn Error = "segmentlog: the live file ends in part of a line"
	// ErrHeld is a log a backup or a restore copies while a writer holds it,
	// or whether one does is unknown.
	ErrHeld Error = "segmentlog: a writer holds the log, or whether one does is unknown; stop it before a copy"
	// ErrTarget is a backup or a restore pointed at a directory that exists,
	// or inside the log it copies.
	ErrTarget Error = "segmentlog: a copy of a log goes only to a new directory outside it"
	// ErrCopy is a copy of a log that, opened to read, does not hold what was
	// copied.
	ErrCopy Error = "segmentlog: the copy does not hold what the log held"
)

// The port's refusals, as this kind returns them.
const (
	ErrKind    = recordlog.ErrKind
	ErrConfig  = recordlog.ErrConfig
	ErrBinding = recordlog.ErrBinding
	ErrLogKind = recordlog.ErrLogKind
	ErrBudget  = recordlog.ErrBudget
	ErrFull    = recordlog.ErrFull
	ErrLines   = recordlog.ErrLines
	ErrPrune   = recordlog.ErrPrune
	ErrClosed  = recordlog.ErrClosed
	ErrFailed  = recordlog.ErrFailed
	ErrMoved   = recordlog.ErrMoved
)
