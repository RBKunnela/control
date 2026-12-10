package reviewlog

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"

	"github.com/guardana/control/internal/recordlog"
	"github.com/guardana/control/internal/reviewlog/review"
	"github.com/guardana/control/internal/segmentlog"
)

// movedTries is how many times a read starts over when a writer sealed or
// pruned the segment it was opening.
const movedTries = 3

// Committed is what a read of a reviews log found.
type Committed struct {
	// LogID names the log: a review's revision is counted within one log.
	Tenant, Project, LogID string
	// Lines are the reviews of the log, in log order, each with its digest.
	Lines []review.Line
	// Tail is the bytes after the live segment's last line end: an append
	// in flight, or what a crash left, which the next writer cuts.
	Tail int64
}

// Read reads the reviews log in dir as it is now, writing nothing and taking
// no lock. Every line is read as Open reads it, and the read is refused as
// Open refuses it: as ErrDamaged, or as ErrPruned for a log one of whose
// segments was pruned. A directory holding another kind of log is
// recordlog.ErrLogKind.
func Read(dir string) (Committed, error) {
	var err error
	for range movedTries {
		var c Committed
		c, err = read(dir)
		if !errors.Is(err, recordlog.ErrMoved) {
			return c, err
		}
	}
	return Committed{}, err
}

func read(dir string) (Committed, error) {
	r, err := segmentlog.Inspect(recordConfig(dir))
	if err != nil {
		return Committed{}, err
	}
	m := r.Manifest()
	if prunedAny(m) {
		return Committed{}, ErrPruned
	}
	c := Committed{Tenant: m.Tenant, Project: m.Project, LogID: m.LogID, Tail: m.Tail}
	v := &visitor{heads: map[string]head{}, first: map[string]int64{}, tenant: m.Tenant, project: m.Project}
	for _, s := range append(m.Segments, m.Live) {
		if s.Lines == 0 {
			continue
		}
		if err := c.readSegment(r, s, v); err != nil {
			return Committed{}, fmt.Errorf("segment %s: %w", strconv.Itoa(s.Seq), err)
		}
	}
	if err := v.firstHold(); err != nil {
		return Committed{}, err
	}
	return c, nil
}

// readSegment appends the whole lines of s, each judged by v.
func (c *Committed) readSegment(r recordlog.Reader, s recordlog.Segment, v *visitor) error {
	content, err := r.Open(s)
	if err != nil {
		return err
	}
	defer func() { _ = content.Close() }()
	in := bufio.NewReaderSize(io.NewSectionReader(content, 0, content.Size()), review.MaxLineBytes+1)
	for range s.Lines {
		raw, err := in.ReadSlice('\n')
		if err != nil {
			return fmt.Errorf("%w: the segment holds fewer whole lines than its manifest names: %w", ErrDamaged, err)
		}
		l, err := v.judge(raw)
		if err != nil {
			return err
		}
		c.Lines = append(c.Lines, l)
	}
	return nil
}
