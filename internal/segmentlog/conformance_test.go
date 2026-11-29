package segmentlog

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/guardana/control/internal/recordlog"
)

// conformanceDir holds the record log port's cases, each rule with a
// negative control that a kind must also pass.
const conformanceDir = "../../testdata/ports/record-log"

// opener is how a kind opens the port's two sides from one configuration.
type opener struct {
	log  func(recordlog.Config) (recordlog.Log, error)
	read func(recordlog.Config) (recordlog.Reader, error)
}

// kinds are every kind the conformance cases run against.
var kinds = map[recordlog.Kind]opener{
	recordlog.KindSegments: {
		log:  func(cfg recordlog.Config) (recordlog.Log, error) { return Open(cfg, Options{OpenLive: openTestLive}) },
		read: Inspect,
	},
}

type conformanceCase struct {
	Rule            string `json:"rule"`
	SegmentBytes    int64  `json:"segment_bytes"`
	MaxBytes        int64  `json:"max_bytes"`
	Steps           []step `json:"steps"`
	NegativeControl []step `json:"negative_control"`
}

// step is one call and what it must answer: an append of lines, or of raw
// bytes, a seal, a prune, a close, a reopen, a reopen with other bounds, a
// read-back of lines at their offsets, a locate of the segment of a number
// that a line begins, the bytes retained, or whether a writer holds the log.
// A locate or a retained step with reader set asks a Reader opened then.
type step struct {
	Append   []string   `json:"append"`
	Raw      *string    `json:"raw"`
	Seal     bool       `json:"seal"`
	Prune    int        `json:"prune"`
	Close    bool       `json:"close"`
	Reopen   bool       `json:"reopen"`
	Bounds   []int64    `json:"bounds"`
	Holds    []spanStep `json:"holds"`
	Reader   bool       `json:"reader"`
	Locate   string     `json:"locate"`
	Seq      int        `json:"seq"`
	State    string     `json:"state"`
	Retained *int64     `json:"retained"`
	Holding  string     `json:"holding"`
	Want     string     `json:"want"`
}

// spanStep is a line read back at an offset over the lines retained.
type spanStep struct {
	Line   string `json:"line"`
	Offset int64  `json:"offset"`
}

var wanted = map[string]error{"": nil, "budget": ErrBudget, "prune": ErrPrune, "lines": ErrLines, "failed": ErrFailed}

// TestEveryKindPassesTheConformanceCases runs every case and its negative
// control against every kind. A case with no negative control, or one that
// asks nothing, is refused.
func TestEveryKindPassesTheConformanceCases(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join(conformanceDir, "*.json"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no conformance cases in %s: %v", conformanceDir, err)
	}
	for _, path := range paths {
		raw, err := os.ReadFile(path) //nolint:gosec // G304: the repository's own cases
		if err != nil {
			t.Fatal(err)
		}
		var c conformanceCase
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if c.Rule == "" || len(c.Steps) == 0 || len(c.NegativeControl) == 0 {
			t.Fatalf("%s: a case names its rule, its steps and its negative control", path)
		}
		for kind, open := range kinds {
			t.Run(string(kind)+"/"+filepath.Base(path), func(t *testing.T) {
				runSteps(t, kind, open, c, c.Steps)
				runSteps(t, kind, open, c, c.NegativeControl)
			})
		}
	}
}

func runSteps(t *testing.T, kind recordlog.Kind, open opener, c conformanceCase, steps []step) {
	t.Helper()
	r := &runner{t: t, kind: open, cfg: recordlog.Config{Kind: kind, Location: logDir(t), Tenant: "t1", Project: "p1",
		Bounds: recordlog.Bounds{SegmentBytes: c.SegmentBytes, MaxBytes: c.MaxBytes, MaxLineBytes: 1 << 10},
		Now:    clockAt(1_800_000_000)}}
	r.open()
	defer func() { _ = r.l.Close() }()
	for i, s := range steps {
		want, ok := wanted[s.Want]
		if !ok {
			t.Fatalf("step %d: no answer is named %q", i, s.Want)
		}
		if got := r.apply(i, s); !errors.Is(got, want) || (want == nil && got != nil) {
			t.Errorf("step %d: %v, want %v", i, got, want)
		}
	}
}

// runner is one kind's log under the steps of a case.
type runner struct {
	t    *testing.T
	kind opener
	cfg  recordlog.Config
	l    recordlog.Log
}

func (r *runner) open() {
	r.t.Helper()
	l, err := r.kind.log(r.cfg)
	if err != nil {
		r.t.Fatal(err)
	}
	r.l = l
}

// apply takes one step and returns what its call answered; a step that asks
// checks its own answer.
func (r *runner) apply(i int, s step) error {
	r.t.Helper()
	switch {
	case s.Append != nil:
		return r.l.Append(context.Background(), []byte(joinLines(s.Append...)))
	case s.Raw != nil:
		return r.l.Append(context.Background(), []byte(*s.Raw))
	case s.Seal:
		return r.l.Seal()
	case s.Prune != 0:
		return r.l.Prune(s.Prune)
	case s.Holds != nil:
		return r.l.Holds(context.Background(), spans(s.Holds))
	case s.Close:
		return r.l.Close()
	case s.Reopen || s.Bounds != nil:
		r.reopen(s.Bounds)
	default:
		r.check(i, s)
	}
	return nil
}

func spans(steps []spanStep) []recordlog.Span {
	out := make([]recordlog.Span, 0, len(steps))
	for _, s := range steps {
		out = append(out, recordlog.Span{Offset: s.Offset, Size: int64(len(s.Line)) + 1, Sum: sum(s.Line)})
	}
	return out
}

// reopen closes the log and opens it again, with other bounds when given.
func (r *runner) reopen(bounds []int64) {
	r.t.Helper()
	if bounds != nil {
		r.cfg.Bounds.SegmentBytes, r.cfg.Bounds.MaxBytes = bounds[0], bounds[1]
	}
	if err := r.l.Close(); err != nil {
		r.t.Fatal(err)
	}
	r.open()
}

// answerer is what the port's two sides both answer.
type answerer interface {
	Locate(key recordlog.Digest) recordlog.SegmentAnswer
	Manifest() recordlog.Manifest
}

// check takes a step that asks what the log, or a reader of it, answers.
func (r *runner) check(i int, s step) {
	r.t.Helper()
	var a answerer = r.l
	if s.Reader || s.Holding != "" {
		reader, err := r.kind.read(r.cfg)
		if err != nil {
			r.t.Fatalf("step %d: opening a reader: %v", i, err)
		}
		if s.Holding != "" {
			if got := reader.Holding().String(); got != s.Holding {
				r.t.Errorf("step %d: the log is %s, want %s", i, got, s.Holding)
			}
			return
		}
		a = reader
	}
	switch {
	case s.Locate != "":
		if s.Seq < 1 {
			r.t.Fatalf("step %d locates no segment number", i)
		}
		if got := a.Locate(recordlog.SegmentKey(s.Seq, sum(s.Locate))).State().String(); got != s.State {
			r.t.Errorf("step %d: %s of segment %d is located %s, want %s", i, s.Locate, s.Seq, got, s.State)
		}
	case s.Retained != nil:
		if got := a.Manifest().Retained; got != *s.Retained {
			r.t.Errorf("step %d: %d bytes retained, want %d", i, got, *s.Retained)
		}
	default:
		r.t.Fatalf("step %d asks nothing", i)
	}
}
