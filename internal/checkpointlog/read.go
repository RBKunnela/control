package checkpointlog

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"

	"github.com/guardana/control/internal/checkpointfile"
	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/recordlog"
	"github.com/guardana/control/internal/segmentlog"
)

// ErrDropped is a log whose first segments were pruned and their tombstones
// dropped: how many checkpoints they held is gone, so no position in the log
// is known.
var ErrDropped = errors.New("checkpointlog: the tombstones of the first pruned segments were dropped, " +
	"so how many checkpoints came before the rest is unknown")

// DefaultExportLimit and MaxExportLimit bound the checkpoints one export
// writes.
const (
	DefaultExportLimit = 100_000
	MaxExportLimit     = 100_000
)

// movedTries is how many times a read starts over when a writer sealed or
// pruned the segment it was opening.
const movedTries = 3

// Page is a run of checkpoint lines read from a log after a position, which
// counts every checkpoint the log took, pruned ones included.
type Page struct {
	// PrunedBefore is how many checkpoints the pruned segments held.
	PrunedBefore uint64
	// Lines are the envelopes after the position, without their line ends.
	Lines [][]byte
	// Next is the position after the last line read.
	Next uint64
	// More says the log holds lines after Next.
	More bool
	// Total is how many checkpoints the log took, pruned ones included.
	Total uint64
}

// ReadAfter reads at most limit lines after position after from the log
// beside the spool or trail in dir, as it is now, writing nothing and taking
// no lock. A position inside the pruned segments reads from the first line
// not pruned. Bytes a writer has not finished a line with are not read.
func ReadAfter(dir string, after uint64, limit int) (Page, error) {
	var err error
	for range movedTries {
		var p Page
		p, err = readAfter(DirOf(dir), after, limit+1)
		if errors.Is(err, recordlog.ErrMoved) {
			continue
		}
		if err == nil && len(p.Lines) > limit {
			p.Lines, p.Next, p.More = p.Lines[:limit], p.Next-1, true
		}
		return p, err
	}
	return Page{}, err
}

func readAfter(dir string, after uint64, limit int) (Page, error) {
	r, err := segmentlog.Inspect(recordConfig(dir))
	if err != nil {
		return Page{}, err
	}
	m := r.Manifest()
	if m.Dropped > 0 {
		return Page{}, ErrDropped
	}
	var p Page
	for _, s := range append(m.Segments, m.Live) {
		lines := uint64(s.Lines) //nolint:gosec // G115: a count of lines is never negative
		if s.State == recordlog.StatePruned {
			p.PrunedBefore += lines
		}
		p.Total += lines
	}
	p.Next = max(after, p.PrunedBefore)
	at := p.PrunedBefore
	for _, s := range append(m.Segments, m.Live) {
		if s.State == recordlog.StatePruned || s.Lines == 0 || len(p.Lines) >= limit {
			continue
		}
		lines := uint64(s.Lines) //nolint:gosec // G115: a count of lines is never negative
		if at+lines <= p.Next {
			at += lines
			continue
		}
		if err := p.read(r, s, at, limit); err != nil {
			return Page{}, fmt.Errorf("segment %s: %w", strconv.Itoa(s.Seq), err)
		}
		at += lines
	}
	return p, nil
}

// read appends the lines of s, whose first line is at position first, that
// follow p.Next, up to limit.
func (p *Page) read(r recordlog.Reader, s recordlog.Segment, first uint64, limit int) error {
	c, err := r.Open(s)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	in := bufio.NewReaderSize(io.NewSectionReader(c, 0, c.Size()), evidence.MaxLineBytes+1)
	for at := first; len(p.Lines) < limit; at++ {
		raw, err := in.ReadSlice('\n')
		switch {
		case errors.Is(err, io.EOF):
			return nil
		case err != nil:
			return err
		case at < p.Next:
			continue
		}
		line := append([]byte(nil), raw[:len(raw)-1]...)
		if _, err := checkpointfile.ParseEnvelope(line); err != nil {
			return err
		}
		p.Lines = append(p.Lines, line)
		p.Next = at + 1
	}
	return nil
}

// Export writes the checkpoint export of the log beside the spool or trail
// in dir: at most limit checkpoints after position after, its header naming
// the log's directory, how many checkpoints its pruned segments held and
// after, its trailer whether the log held no checkpoint past the last
// written and the position after that one. It returns that position, and
// whether more follow it.
func Export(w io.Writer, dir string, after uint64, limit int) (next uint64, more bool, err error) {
	if limit < 1 || limit > MaxExportLimit {
		return 0, false, fmt.Errorf("checkpointlog: a limit of %d; it is 1 to %d", limit, MaxExportLimit)
	}
	p, err := ReadAfter(dir, after, limit)
	if err != nil {
		return 0, false, err
	}
	err = checkpointfile.WriteExport(w, checkpointfile.ExportHeader{Log: DirOf(dir), PrunedBefore: p.PrunedBefore, After: after},
		p.Lines, checkpointfile.ExportTrailer{EndReached: !p.More, Next: p.Next})
	return p.Next, p.More, err
}
