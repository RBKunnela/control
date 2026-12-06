package evidence

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"

	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"google.golang.org/protobuf/proto"
)

// ErrNoEvent is an Append of a line that holds no event.
var ErrNoEvent = errors.New("evidence: no event to append")

// Sink is where an enforcing plane writes the lines of its trails (ADR-0014).
// Append stores line.Bytes() as they are and returns only when the line is
// durable under the sink's own policy. An error means the line is not
// durable, and a caller never answers an agent as if it were: before an
// effect the call is blocked, after one the result is delivered and the plane
// stops taking material calls.
type Sink interface {
	Append(ctx context.Context, line Line) error
}

// MemorySink keeps lines in memory, in the order they were appended, for
// tests. The zero value is ready to use and safe for concurrent use.
type MemorySink struct {
	mu    sync.Mutex
	lines []Line
}

// Append stores a copy of line, so a caller that goes on mutating what it
// handed in does not rewrite the record. It refuses a line holding no event
// and a context that is already done, because a record nobody waited for is
// not one anybody holds.
func (s *MemorySink) Append(ctx context.Context, line Line) error {
	if line.event == nil {
		return fmt.Errorf("%w: append", ErrNoEvent)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	kept := Line{event: proto.CloneOf(line.event), raw: bytes.Clone(line.raw), chainStart: line.chainStart, position: line.position}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines = append(s.lines, kept)
	return nil
}

// Events returns clones of the event of every line appended so far, in order.
func (s *MemorySink) Events() []*controlv1.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*controlv1.Event, len(s.lines))
	for i, l := range s.lines {
		out[i] = proto.CloneOf(l.event)
	}
	return out
}

// Kept returns copies of every line appended so far, in order, each with the
// chain and position it was sealed at.
func (s *MemorySink) Kept() []Line {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Line, len(s.lines))
	for i, l := range s.lines {
		out[i] = Line{event: proto.CloneOf(l.event), raw: bytes.Clone(l.raw), chainStart: l.chainStart, position: l.position}
	}
	return out
}

// Lines returns copies of the bytes of every line appended so far, in order,
// each without its line end.
func (s *MemorySink) Lines() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([][]byte, len(s.lines))
	for i, l := range s.lines {
		out[i] = bytes.Clone(l.raw)
	}
	return out
}
