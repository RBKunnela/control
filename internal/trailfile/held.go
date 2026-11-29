package trailfile

import (
	"context"

	"github.com/guardana/control/internal/recordlog"
)

// stillHeld reads back, through the log, each line the index answers an
// append with, where the log wrote it, reading no more than those lines. A
// line gone, cut or changed means the index no longer says what the log
// holds, so the log fails, refusing this append and every later call.
func (l *Log) stillHeld(ctx context.Context, held []place) error {
	if len(held) == 0 {
		return nil
	}
	spans := make([]recordlog.Span, 0, len(held))
	for _, p := range held {
		spans = append(spans, recordlog.Span{Offset: p.at, Size: p.size, Sum: p.line})
	}
	return l.latch(l.rl.Holds(ctx, spans))
}
