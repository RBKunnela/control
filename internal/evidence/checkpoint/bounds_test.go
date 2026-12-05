package checkpoint_test

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	evidencev1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/evidence/v1alpha1"
	"github.com/guardana/control/internal/evidence/checkpoint"
)

// TestDecodeHoldsThePayloadBound: a payload padded with JSON white space to
// exactly MaxPayloadBytes decodes, and one byte more is refused for its
// length.
func TestDecodeHoldsThePayloadBound(t *testing.T) {
	payload, err := checkpoint.Encode(golden())
	if err != nil {
		t.Fatal(err)
	}
	padded := func(n int) []byte {
		body := bytes.TrimSuffix(payload, []byte("}"))
		return append(append(body, bytes.Repeat([]byte(" "), n-len(payload))...), '}')
	}
	if _, err := checkpoint.Decode(padded(checkpoint.MaxPayloadBytes)); err != nil {
		t.Errorf("a payload of %d bytes: %v", checkpoint.MaxPayloadBytes, err)
	}
	_, err = checkpoint.Decode(padded(checkpoint.MaxPayloadBytes + 1))
	if !errors.Is(err, checkpoint.ErrFormat) || !strings.Contains(err.Error(), "the bound is") {
		t.Errorf("a payload of %d bytes: %v, want refused for its length", checkpoint.MaxPayloadBytes+1, err)
	}
}

func TestTheDefaultLimitsAreTheConstants(t *testing.T) {
	want := checkpoint.Limits{Exports: 10_000, Events: 1_000_000, Requests: 100_000, Checkpoints: 100_000, Seals: 1_000_000, Planes: 64}
	if got := checkpoint.DefaultLimits(); got != want {
		t.Errorf("DefaultLimits %+v, want %+v", got, want)
	}
	if got := (checkpoint.Limits{}).WithDefaults(); got != want {
		t.Errorf("zero limits read as %+v, want %+v", got, want)
	}
	if got := (checkpoint.Limits{Seals: 3}).WithDefaults(); got.Seals != 3 || got.Planes != 64 {
		t.Errorf("one limit set reads as %+v", got)
	}
}

// chained is n exports chaining one after the other, lines in the first.
func chained(lines [][]byte, n int) []checkpoint.Export {
	out := make([]checkpoint.Export, n)
	for i := range out {
		out[i] = checkpoint.Export{Source: "seg-1", NextCursor: fmt.Sprintf("v1:c%d", i+1)}
		if i > 0 {
			out[i].After = out[i-1].NextCursor
		}
	}
	out[0].Events = lines
	out[n-1].NextCursor, out[n-1].EndReached = "", true
	return out
}

func expectBound(t *testing.T, name string, in checkpoint.Input, over bool) {
	t.Helper()
	_, err := checkpoint.Verify(in)
	switch {
	case over && !errors.Is(err, checkpoint.ErrBound):
		t.Errorf("%s past its limit: %v, want ErrBound", name, err)
	case over && name == "requests read" && !strings.Contains(err.Error(), "more than 2 requests"):
		t.Errorf("%s past its limit: %v, want refused while reading", name, err)
	case !over && err != nil:
		t.Errorf("%s at its limit: %v", name, err)
	}
}

// TestEveryTotalHoldsAtItsLimitAndRefusesOneMore: each total through a
// small limit, at the limit and one past it.
func TestEveryTotalHoldsAtItsLimitAndRefusesOneMore(t *testing.T) {
	c, d, e := newChain(t, "req-1", "a", 3), newChain(t, "req-2", "b", 1), newChain(t, "req-3", "c", 1)
	cps := func(n int) []checkpoint.Envelope {
		lists := make([][]*evidencev1alpha1.Seal, n)
		return planeChain(t, keyA, lists...)
	}
	for _, x := range []struct {
		name  string
		limit checkpoint.Limits
		in    func(over bool) checkpoint.Input
	}{
		{"exports", checkpoint.Limits{Exports: 2}, func(over bool) checkpoint.Input {
			in := input(nil, cps(1))
			in.Exports = chained(c.lines, 2+b2i(over))
			return in
		}},
		{"events", checkpoint.Limits{Events: 3}, func(over bool) checkpoint.Input {
			lines := c.lines
			if over {
				lines = cat(c.lines, d.lines)
			}
			return input(lines, cps(1))
		}},
		{"requests read", checkpoint.Limits{Requests: 2}, func(over bool) checkpoint.Input {
			lines := cat(c.lines, d.lines)
			if over {
				lines = cat(lines, e.lines)
			}
			return input(lines, cps(1))
		}},
		{"requests sealed", checkpoint.Limits{Requests: 2}, func(over bool) checkpoint.Input {
			lines := c.lines
			if over {
				lines = cat(c.lines, d.lines)
			}
			return input(lines, planeChain(t, keyA, seals(e.seal(1))))
		}},
		{"checkpoints", checkpoint.Limits{Checkpoints: 2}, func(over bool) checkpoint.Input {
			return input(c.lines, cps(2+b2i(over)))
		}},
		{"seals", checkpoint.Limits{Seals: 2}, func(over bool) checkpoint.Input {
			list := seals(c.seal(3), d.seal(1))
			if over {
				list = append(list, e.seal(1))
			}
			return input(nil, planeChain(t, keyA, list))
		}},
		{"planes", checkpoint.Limits{Planes: 1}, func(over bool) checkpoint.Input {
			in := input(c.lines, cps(1))
			if over {
				in.Planes["plane-b"] = keyOf(keyB)
			}
			return in
		}},
	} {
		for _, over := range []bool{false, true} {
			in := x.in(over)
			in.Limits = x.limit
			expectBound(t, x.name, in, over)
		}
	}
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// TestTheDefaultLimitsHoldWhereTheyAreCheapToReach: planes, checkpoints and
// exports at the constants and one past each, with no Limits given.
func TestTheDefaultLimitsHoldWhereTheyAreCheapToReach(t *testing.T) {
	c := newChain(t, "req-1", "a", 1)
	planes := func(n int) checkpoint.Input {
		in := input(c.lines, nil)
		for i := range n - 1 {
			in.Planes[fmt.Sprintf("plane-%d", i)] = keyOf(keyB)
		}
		return in
	}
	expectBound(t, "planes", planes(checkpoint.MaxPlanes), false)
	expectBound(t, "planes", planes(checkpoint.MaxPlanes+1), true)

	expectBound(t, "checkpoints", input(c.lines, make([]checkpoint.Envelope, checkpoint.MaxCheckpoints)), false)
	expectBound(t, "checkpoints", input(c.lines, make([]checkpoint.Envelope, checkpoint.MaxCheckpoints+1)), true)

	exports := func(n int) checkpoint.Input {
		in := input(nil, nil)
		in.Exports = chained(c.lines, n)
		return in
	}
	expectBound(t, "exports", exports(checkpoint.MaxExports), false)
	expectBound(t, "exports", exports(checkpoint.MaxExports+1), true)
}
