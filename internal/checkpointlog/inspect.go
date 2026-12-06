package checkpointlog

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/recordlog"
	"github.com/guardana/control/internal/segmentlog"
)

// Inspect reads the checkpoint log beside the spool or trail in dir as Open
// would open it bound to b, writing nothing, making nothing and taking no
// lock: the directory and every name in it as segmentlog.JudgeDir judges
// them, the manifest bound to b's tenant and project, every line of every
// segment not pruned an envelope Parse reads of b, the live segment's file
// and what follows its last line end as Open judges them, and the prune
// record. A log with no directory, or a directory with no manifest and no
// segment, holds none, as Open makes it.
func Inspect(dir string, b Binding) (*Inspection, error) {
	if b.Tenant == "" || b.Project == "" {
		return nil, fmt.Errorf("%w: a checkpoint log is bound to a tenant and a project", ErrBinding)
	}
	var err error
	for range movedTries {
		var in *Inspection
		in, err = inspect(DirOf(dir), b)
		if !errors.Is(err, recordlog.ErrMoved) {
			return in, err
		}
	}
	return nil, err
}

// Inspection is what Inspect read of a log: the checkpoints of its segments
// not pruned, by their highest and by their digest at each sequence, as an
// open Log answers them.
type Inspection struct {
	highest   Entry
	found     bool
	sequences map[place]string
}

// Highest is the checkpoint of the highest sequence the log holds, the
// first of two that share it; false when it holds none.
func (in *Inspection) Highest() (Entry, bool) { return in.highest, in.found }

// DigestAt is the digest of plane's checkpoint sequence the log holds, the
// first of two that share it; false when it holds none.
func (in *Inspection) DigestAt(plane string, sequence uint64) (string, bool) {
	d, ok := in.sequences[place{plane, sequence}]
	return d, ok
}

func inspect(logDir string, b Binding) (*Inspection, error) {
	in := &Inspection{sequences: map[place]string{}}
	if _, err := os.Lstat(logDir); errors.Is(err, fs.ErrNotExist) {
		return in, nil
	}
	if err := segmentlog.JudgeDir(logDir, evidence.MaxLineBytes); err != nil {
		return nil, err
	}
	unmade, err := notMade(logDir)
	switch {
	case err != nil:
		return nil, err
	case unmade:
		return in, nil
	}
	cfg := recordConfig(logDir)
	cfg.Tenant, cfg.Project = b.Tenant, b.Project
	r, err := segmentlog.Inspect(cfg)
	if err != nil {
		return nil, err
	}
	if _, err := readPruned(logDir); err != nil {
		return nil, err
	}
	if err := judgeLive(logDir); err != nil {
		return nil, err
	}
	if err := in.read(r, b); err != nil {
		return nil, err
	}
	return in, nil
}

// read reads every line of every segment of r not pruned as Parse reads it,
// refusing one of another binding than b.
func (in *Inspection) read(r recordlog.Reader, b Binding) error {
	m := r.Manifest()
	for _, s := range append(m.Segments, m.Live) {
		if s.State == recordlog.StatePruned || s.Lines == 0 {
			continue
		}
		err := eachLine(r, s, func(e Entry) error {
			if b.refuses(e) {
				return ErrBinding
			}
			in.keep(e)
			return nil
		})
		if err != nil {
			return fmt.Errorf("segment %d: %w", s.Seq, err)
		}
	}
	return nil
}

func (in *Inspection) keep(e Entry) {
	if _, ok := in.sequences[place{e.Plane, e.Sequence}]; !ok {
		in.sequences[place{e.Plane, e.Sequence}] = e.Digest
	}
	if !in.found || e.Sequence > in.highest.Sequence {
		in.highest, in.found = e, true
	}
}

// notMade reports a log directory Open would make a log in: one holding no
// manifest and no segment.
func notMade(logDir string) (bool, error) {
	if _, err := os.Lstat(filepath.Join(logDir, segmentlog.ManifestName)); !errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	holds, err := segmentlog.HoldsSegment(logDir)
	return !holds, err
}

// judgeLive refuses the live segment's file as Open refuses it: not a
// private regular file of this account with one name, or damaged after its
// last line end. No file is what Open makes.
func judgeLive(logDir string) error {
	f, err := os.OpenFile(filepath.Join(logDir, segmentlog.LiveName), os.O_RDONLY|openFlags, 0) //nolint:gosec // G304: the log's own directory
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	size, err := judgedSize(f)
	if err != nil {
		return err
	}
	_, err = lastLineEnd(f, size)
	return err
}
