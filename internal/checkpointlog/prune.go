package checkpointlog

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/files"
	"github.com/guardana/control/internal/recordlog"
	"github.com/guardana/control/internal/segmentlog"
)

// pruneRaised runs once PruneDir raised the prune record and before it
// prunes; a test seals a segment there.
var pruneRaised = func(string) {}

// maxPruneRecordBytes bounds the prune record a log reads.
const maxPruneRecordBytes = 1 << 20

// pruneRecord is what PruneDir keeps beside the log's manifest, as
// segmentlog.SideFile: for each plane, the highest checkpoint sequence a
// prune removed. The tombstones keep no sequence, so without it a checkpoint
// sent again after its segment was pruned would be written again.
type pruneRecord struct {
	Planes *map[string]uint64 `json:"planes"`
}

// PruneDir prunes the sealed segments of the checkpoint log in logDir
// through segment through, as segmentlog.Prune does, once the prune record
// holds the highest sequence of each plane those segments hold; a prune
// refused puts the record back as it was, so it never covers a line the log
// still holds. A prune that took a segment the record was not raised for, one
// sealed in between, is an error: the prune is done, and a checkpoint of that
// segment sent again would be written again.
func PruneDir(logDir string, through int, now func() time.Time) (segmentlog.Pruned, error) {
	r, err := segmentlog.Inspect(recordConfig(logDir))
	if err != nil {
		return segmentlog.Pruned{}, err
	}
	marks, err := readPruned(logDir)
	if err != nil {
		return segmentlog.Pruned{}, err
	}
	was := maps.Clone(marks)
	read, err := raiseThrough(r, through, marks)
	if err != nil {
		return segmentlog.Pruned{}, err
	}
	if len(read) > 0 {
		if err := writePruned(logDir, marks); err != nil {
			return segmentlog.Pruned{}, err
		}
	}
	pruneRaised(logDir)
	p, err := segmentlog.Prune(logDir, through, evidence.MaxLineBytes, now)
	if err != nil && len(read) > 0 {
		err = errors.Join(err, writePruned(logDir, was))
	}
	if err != nil {
		return p, err
	}
	return p, allRead(p, through, read)
}

// raiseThrough raises marks over every sealed segment through through and
// returns the segments it read.
func raiseThrough(r recordlog.Reader, through int, marks map[string]uint64) (map[int]bool, error) {
	read := map[int]bool{}
	for _, s := range r.Manifest().Segments {
		if s.State != recordlog.StateSealed || s.Seq > through {
			continue
		}
		if err := raiseMarks(r, s, marks); err != nil {
			return nil, fmt.Errorf("segment %s: %w", strconv.Itoa(s.Seq), err)
		}
		read[s.Seq] = true
	}
	return read, nil
}

// allRead refuses a prune that took a sealed segment the record was not
// raised for.
func allRead(p segmentlog.Pruned, through int, read map[int]bool) error {
	for _, s := range p.Before.Segments {
		if s.State == recordlog.StateSealed && s.Seq <= through && !read[s.Seq] {
			return fmt.Errorf("checkpointlog: segment %d was sealed after the prune record was raised, so a checkpoint of it sent again is written again", s.Seq)
		}
	}
	return nil
}

// raiseMarks raises marks to the highest sequence of each plane s holds.
func raiseMarks(r recordlog.Reader, s recordlog.Segment, marks map[string]uint64) error {
	return eachLine(r, s, func(e Entry) error {
		marks[e.Plane] = max(marks[e.Plane], e.Sequence)
		return nil
	})
}

// eachLine hands visit each whole line of s as Parse reads it, and stops at
// the first line Parse refuses or visit returns an error for, naming its
// number.
func eachLine(r recordlog.Reader, s recordlog.Segment, visit func(Entry) error) error {
	c, err := r.Open(s)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	in := bufio.NewReaderSize(io.NewSectionReader(c, 0, c.Size()), evidence.MaxLineBytes+1)
	for n := 1; ; n++ {
		raw, err := in.ReadSlice('\n')
		switch {
		case errors.Is(err, io.EOF):
			return nil
		case err != nil:
			return err
		}
		e, err := Parse(raw[:len(raw)-1])
		if err == nil {
			err = visit(e)
		}
		if err != nil {
			return fmt.Errorf("line %d: %w", n, err)
		}
	}
}

// readPruned reads the prune record in logDir; none is an empty one. A file
// that is not a regular file holding one record is an error.
func readPruned(logDir string) (map[string]uint64, error) {
	path := filepath.Join(logDir, segmentlog.SideFile)
	f, err := os.OpenFile(path, os.O_RDONLY|openFlags, 0) //nolint:gosec // G304: the log's own directory
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]uint64{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("checkpointlog: the prune record: %w", err)
	}
	defer func() { _ = f.Close() }()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("checkpointlog: the prune record is not a regular file: %w", errors.Join(err, fs.ErrInvalid))
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxPruneRecordBytes+1))
	if err != nil {
		return nil, fmt.Errorf("checkpointlog: the prune record: %w", err)
	}
	return decodePruned(raw)
}

func decodePruned(raw []byte) (map[string]uint64, error) {
	if len(raw) > maxPruneRecordBytes {
		return nil, fmt.Errorf("checkpointlog: the prune record is over %d bytes", maxPruneRecordBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var rec pruneRecord
	if err := dec.Decode(&rec); err != nil {
		return nil, fmt.Errorf("checkpointlog: the prune record: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) || rec.Planes == nil {
		return nil, errors.New("checkpointlog: the prune record is not one object with a planes member")
	}
	return *rec.Planes, nil
}

// writePruned replaces the prune record in logDir with marks, durably.
func writePruned(logDir string, marks map[string]uint64) error {
	body, err := json.Marshal(pruneRecord{Planes: &marks})
	if err != nil {
		return fmt.Errorf("checkpointlog: encoding the prune record: %w", err)
	}
	if err := files.Replace(logDir, segmentlog.SideFile, append(body, '\n'), 0o600); err != nil {
		return fmt.Errorf("checkpointlog: writing the prune record: %w", err)
	}
	return nil
}
