package gateway_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/core"
	"github.com/guardana/control/internal/gateway"
)

// afterTheCodec is a reading no evidence line can carry.
var afterTheCodec = time.Date(10000, time.January, 1, 0, 0, 0, 0, time.UTC)

// sinkCounts is what the plane counted as failed appends: its seal failures,
// those of them after an effect and of an abandon, and each of its sink
// failures.
type sinkCounts struct {
	seal, sealAfter, sealAbandoned, before, after, abandoned uint64
	halted                                                   bool
}

func countsOf(s gateway.Stats) sinkCounts {
	return sinkCounts{
		s.SealFailures, s.SealFailuresAfterEffect, s.SealFailuresAbandoned,
		s.SinkFailuresBeforeEffect, s.SinkFailuresAfterEffect, s.SinkFailuresAbandoned, s.SinkHalted,
	}
}

// TestAnEventThatCannotBeSealedIsNotASinkFailure: a closing record the codec
// cannot write is counted as a seal failure, in its phase, and as no sink
// failure, and the plane does what a refused append makes it do: the close
// is not recorded and halts material calls, an abort or an abandon halts
// nothing. The same record refused by the sink is counted as the sink's.
func TestAnEventThatCannotBeSealedIsNotASinkFailure(t *testing.T) {
	cases := []struct {
		name    string
		end     func(h *harness, d gateway.Disposition, unsealable bool) error
		refuse  controlv1.EventKind
		sealed  sinkCounts
		refused sinkCounts
	}{
		{"a close", func(h *harness, d gateway.Disposition, unsealable bool) error {
			res := result(controlv1.ResultStatus_RESULT_STATUS_SUCCESS)
			if unsealable {
				res.EndedAt = timestamppb.New(afterTheCodec)
			}
			return h.p.Close(context.Background(), d, []byte(`{}`), res)
		}, kindCompleted, sinkCounts{seal: 1, sealAfter: 1, halted: true}, sinkCounts{after: 1, halted: true}},
		{"an abort", func(h *harness, d gateway.Disposition, unsealable bool) error {
			if unsealable {
				h.clock.set(afterTheCodec)
			}
			return h.p.Abort(context.Background(), d, gateway.AbortUnroutable)
		}, kindFailed, sinkCounts{seal: 1}, sinkCounts{before: 1}},
		{"an abandon", func(h *harness, d gateway.Disposition, unsealable bool) error {
			if unsealable {
				h.clock.set(afterTheCodec)
			}
			return h.p.Abandon(context.Background(), d)
		}, kindFailed, sinkCounts{seal: 1, sealAbandoned: 1}, sinkCounts{abandoned: 1}},
	}
	for _, c := range cases {
		for _, unsealable := range []bool{true, false} {
			h := build(t, modeEnforce, snapshot(t, allowWrites))
			d := h.admit(writeEnvelope(), []byte(`{}`))
			if d.Action != core.Execute {
				t.Fatalf("%s: Action = %d", c.name, d.Action)
			}
			want := c.sealed
			if !unsealable {
				h.sink.refuse[c.refuse] = true
				want = c.refused
			}
			if err := c.end(h, d, unsealable); !errors.Is(err, gateway.ErrNotRecorded) {
				t.Errorf("%s, unsealable %t: %v, want ErrNotRecorded", c.name, unsealable, err)
			}
			if got := countsOf(h.p.Stats()); got != want {
				t.Errorf("%s, unsealable %t: counted %+v, want %+v", c.name, unsealable, got, want)
			}
		}
	}
}
