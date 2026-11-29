package segmentlog

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"

	"github.com/guardana/control/internal/recordlog"
)

// Holds reads back each span where the log wrote it, through the directory
// the log holds, reading no more than those lines. A span no segment not
// pruned holds whole, a file that is not the regular file the log wrote, a
// read that fails and a line of another digest each fail the log.
func (l *segments) Holds(ctx context.Context, spans []recordlog.Span) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.usable(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := l.readBack(spans); err != nil {
		return l.fail(fmt.Errorf("a line the log wrote is no longer as it was written: %w", err))
	}
	return nil
}

func (l *segments) readBack(spans []recordlog.Span) error {
	opened := map[string]*os.File{}
	defer func() {
		for _, f := range opened {
			_ = f.Close()
		}
	}()
	for _, sp := range spans {
		name, offset, err := l.spanAt(sp)
		if err != nil {
			return err
		}
		f, ok := opened[name]
		if !ok {
			if f, err = openJudged(l.root, name, os.O_RDONLY); err != nil {
				return err
			}
			opened[name] = f
		}
		line := make([]byte, sp.Size)
		if _, err := f.ReadAt(line, offset); err != nil {
			return fmt.Errorf("%s at offset %d: %w", name, offset, err)
		}
		if sha256.Sum256(line) != sp.Sum {
			return fmt.Errorf("%s at offset %d holds another line", name, offset)
		}
	}
	return nil
}

// spanAt is the file of the segment holding the line at sp, and the line's
// offset in it. Offsets count the sealed segments not pruned, in order, then
// the live one.
func (l *segments) spanAt(sp recordlog.Span) (string, int64, error) {
	if sp.Offset < 0 || sp.Size < 1 || sp.Size > int64(l.cfg.MaxLineBytes)+1 {
		return "", 0, fmt.Errorf("a span of %d bytes at offset %d is no line of this log", sp.Size, sp.Offset)
	}
	var start int64
	for _, s := range l.segs {
		if s.State != StateSealed {
			continue
		}
		if sp.Offset+sp.Size <= start+s.Bytes {
			return within(s.File, sp, start)
		}
		start += s.Bytes
	}
	if sp.Offset+sp.Size <= start+l.live.bytes {
		return within(LiveName, sp, start)
	}
	return "", 0, fmt.Errorf("no segment holds the line at offset %d", sp.Offset)
}

// within is sp's offset in the segment name, which begins at start; a span
// that begins in an earlier segment is in none.
func within(name string, sp recordlog.Span, start int64) (string, int64, error) {
	if sp.Offset < start {
		return "", 0, fmt.Errorf("the line at offset %d crosses into %s", sp.Offset, name)
	}
	return name, sp.Offset - start, nil
}

// Stats is what the log counts now.
func (l *segments) Stats() recordlog.Stats {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.cfg.bounds()
	b.MaxSegments = l.most
	return statsOf(l.manifest(), b, l.refused)
}

// statsOf is the Stats of a log of this kind found as m.
func statsOf(m Manifest, b recordlog.Bounds, refused uint64) recordlog.Stats {
	sealed, pruned := m.Counts()
	return recordlog.Stats{Kind: recordlog.KindSegments, Sealed: sealed, Pruned: pruned, Dropped: m.Dropped,
		Retained: m.Retained, Bounds: b, BudgetRefusals: refused}
}
