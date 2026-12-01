package segmentlog

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/guardana/control/internal/recordlog"
	"github.com/guardana/control/pkg/contract"
)

// Digest is recordlog.Digest.
type Digest = recordlog.Digest

// State is recordlog.State.
type State = recordlog.State

// Segment is recordlog.Segment.
type Segment = recordlog.Segment

// Manifest is recordlog.Manifest.
type Manifest = recordlog.Manifest

// SegmentAnswer is recordlog.SegmentAnswer.
type SegmentAnswer = recordlog.SegmentAnswer

// The states of recordlog, as this kind's callers name them.
const (
	StateUnknown = recordlog.StateUnknown
	StateLive    = recordlog.StateLive
	StateSealed  = recordlog.StateSealed
	StatePruned  = recordlog.StatePruned
)

// LiveFile is the live segment's file as the log's consumer opens it, which
// judges what the file may hold and cuts what a crash left of a last line.
type LiveFile interface {
	// AppendLines writes whole lines at the end of the file and returns nil
	// once they are synced; a failed append leaves the file as it was, or
	// its error matches ErrLiveChanged.
	AppendLines(ctx context.Context, lines []byte) error
	// Check refuses, matching ErrLiveChanged, a file no longer as the last
	// append left it.
	Check() error
	Close() error
}

// Options are what a log of this kind opens with besides its
// recordlog.Config.
type Options struct {
	// OpenLive opens the live segment by name in the directory root holds,
	// the one the log judged and locked, creating it when absent, and locks
	// it with Lock, so a reader of an older build that asks the live file
	// finds the writer. The log refuses a live file no writer holds the lock
	// of once OpenLive returns. A second writer is refused by the lock on the
	// directory itself, which no unlink or replace of a name in it drops.
	OpenLive func(root *os.Root, name string) (LiveFile, error)
}

// settings are a recordlog.Config and its Options as this kind reads them.
type settings struct {
	Kind recordlog.Kind
	// Dir is the log's directory, created mode 0700 when absent.
	Dir             string
	Tenant, Project string
	LogID, LogKind  string
	AnyKind         bool
	// SegmentBytes, MaxBytes and MaxLineBytes are the port's bounds; a live
	// segment holding a line is sealed before an append would pass
	// SegmentBytes, whatever the bound then says, so a full log holds a
	// sealed segment an operator can prune unless one append alone is over
	// MaxBytes.
	SegmentBytes, MaxBytes int64
	MaxLineBytes           int
	// MaxSegments is the bound a seal keeps the manifest within.
	MaxSegments int
	OpenLive    func(root *os.Root, name string) (LiveFile, error)
	Visit       func(line []byte) error
	Now         func() time.Time
}

func settingsOf(cfg recordlog.Config, opt Options) settings {
	return settings{Kind: cfg.Kind, Dir: cfg.Location, Tenant: cfg.Tenant, Project: cfg.Project, LogID: cfg.LogID,
		LogKind: cfg.LogKind, AnyKind: cfg.AnyKind,
		SegmentBytes: cfg.Bounds.SegmentBytes, MaxBytes: cfg.Bounds.MaxBytes, MaxLineBytes: cfg.Bounds.MaxLineBytes,
		MaxSegments: cfg.Bounds.MaxSegments, OpenLive: opt.OpenLive, Visit: cfg.Visit, Now: cfg.Now}
}

// bounds are the settings' bounds as Stats reports them.
func (s settings) bounds() recordlog.Bounds {
	return recordlog.Bounds{SegmentBytes: s.SegmentBytes, MaxBytes: s.MaxBytes, MaxLineBytes: s.MaxLineBytes,
		MaxSegments: s.MaxSegments}
}

// checkKind refuses any kind but this one, the zero Kind included.
func checkKind(k recordlog.Kind) error {
	if k != recordlog.KindSegments {
		return fmt.Errorf("%w: %q", ErrKind, k)
	}
	return nil
}

// checkShared refuses what neither a writer nor a reader opens with, names
// Dir as DirOf does, and resolves a MaxSegments of zero to this kind's own.
func (s *settings) checkShared() error {
	if err := checkKind(s.Kind); err != nil {
		return err
	}
	if err := s.checkNames(); err != nil {
		return err
	}
	dir, err := DirOf(s.Dir)
	if err != nil {
		return err
	}
	s.Dir = dir
	switch {
	case s.MaxLineBytes < 1:
		return fmt.Errorf("%w: line bound %d", ErrConfig, s.MaxLineBytes)
	case s.MaxSegments < 0 || s.MaxSegments > MaxSegments:
		return fmt.Errorf("%w: a bound of %d segments, from 1 to %d", ErrConfig, s.MaxSegments, MaxSegments)
	case s.MaxSegments == 0:
		s.MaxSegments = MaxSegments
	}
	return nil
}

// checkNames refuses a log id or a log kind that is no identifier, and any
// kind asked for beside either.
func (s *settings) checkNames() error {
	switch {
	case s.LogID != "" && contract.CheckIdentifier(s.LogID) != nil:
		return fmt.Errorf("%w: the log id is no identifier", ErrConfig)
	case s.LogKind != "" && contract.CheckIdentifier(s.LogKind) != nil:
		return fmt.Errorf("%w: the log kind is no identifier", ErrConfig)
	case s.AnyKind && (s.LogID != "" || s.LogKind != ""):
		return fmt.Errorf("%w: any kind is asked for with a log id or a log kind", ErrConfig)
	}
	return nil
}

// Open opens the log cfg names as a writer that holds it until Close.
func Open(cfg recordlog.Config, opt Options) (recordlog.Log, error) {
	l, err := openSegments(settingsOf(cfg, opt))
	if err != nil {
		return nil, err
	}
	return l, nil
}

// Inspect opens the log cfg names to read, as it is now; see view.
func Inspect(cfg recordlog.Config) (recordlog.Reader, error) {
	v, err := inspect(settingsOf(cfg, Options{}))
	if err != nil {
		return nil, err
	}
	return v, nil
}

// locate answers for key, as the log logID names makes its keys, among segs
// and live.
func locate(logID string, segs []Segment, live Segment, key Digest) SegmentAnswer {
	for _, s := range segs {
		if recordlog.LogSegmentKey(logID, s.Seq, s.First) == key {
			return recordlog.Found(s)
		}
	}
	if live.Lines > 0 && recordlog.LogSegmentKey(logID, live.Seq, live.First) == key {
		return recordlog.Found(live)
	}
	return recordlog.NotFound("no segment this log names has that key")
}
