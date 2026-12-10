package incident

import (
	"fmt"
	"strconv"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/reviewlog/review"
)

// Origin is where an input was read from. File is empty when the operator
// named none, and Absent is a file or directory named that does not exist:
// either is missing, and nothing is made up for it.
type Origin struct {
	File   string
	Absent bool
}

// FindingsLog is a findings log as read: supervise's, or a detector's when
// Detector is set.
type FindingsLog struct {
	Origin
	Detector bool
	Records  []*findingv1alpha1.Record
	// Pruned counts the log's segments that are gone.
	Pruned int
	// TailBytes is what the log holds past its last committed write; held
	// says a writer was still writing it.
	TailBytes int64
	TailHeld  bool
}

// ReviewsLog is a reviews log as read. Its reader refuses a log whose
// manifest names a pruned segment, so none of it is ever gone.
type ReviewsLog struct {
	Origin
	Tenant, Project string
	// LogID names the log a review's revision is counted within.
	LogID     string
	Lines     []review.Line
	TailBytes int64
}

// Trail is a trail export as read: Whole as the export reader judged it,
// and NotWhole why not.
type Trail struct {
	Origin
	Whole    bool
	NotWhole string
	Events   []*controlv1.Event
}

// CoverageRow is one row of the coverage lines.
type CoverageRow struct {
	Row, Item, State, Reason string
	Gap                      bool
}

// Coverage is coverage lines as read, which name no tenant or project.
type Coverage struct {
	Origin
	Rows []CoverageRow
}

// StopLine is one line of a stop list as read, unjudged: of the kind
// typeStop, typeCovered or typeLift. Line counts from 1, the header's.
type StopLine struct {
	Line                                           int64
	Kind                                           string
	TenantID, ProjectID                            string
	EntryID, FindingID, RunID, Scope, Subject      string
	ProcedureID, ProcedureVersion, ProcedureDigest string
	RuleID, RuleVersion                            string
	CreatedAt, ExpiresAt                           string
	ThroughLine                                    int64
}

// The kinds of StopLine.
const (
	StopKindStop    = typeStop
	StopKindCovered = typeCovered
	StopKindLift    = typeLift
)

// StopList is a stop list as read. Unread are the lines that could not be
// read, NoHeader says the list holds no line or a first line read that is
// not a header, and TailBytes what follows the last newline.
type StopList struct {
	Origin
	Lines     []StopLine
	Unread    []int64
	NoHeader  bool
	TailBytes int64
}

// Checkpoint is one checkpoint envelope of the log as read.
type Checkpoint struct {
	Plane, Tenant, Project string
	Sequence               uint64
	Digest                 string
}

// Checkpoints is a checkpoint log as read: PrunedBefore checkpoints were
// in pruned segments, More says a bound left later ones unread, and
// Dropped says the tombstones of its first pruned segments are gone, so
// nothing of it was read.
type Checkpoints struct {
	Origin
	Entries      []Checkpoint
	PrunedBefore uint64
	More         bool
	Dropped      bool
}

// Input is everything one package is made from. A nil input was not named.
type Input struct {
	Tenant, Project string
	Scope           Scope
	Findings        []FindingsLog
	Reviews         *ReviewsLog
	Trail           *Trail
	Coverage        *Coverage
	Stops           *StopList
	Checkpoints     *Checkpoints
	// CheckpointsUnread is why a caller that cannot read a checkpoint log
	// states it missing; empty, a nil Checkpoints was not given.
	CheckpointsUnread string
	Preset            *Preset
}

// state is an input's state from its origin and its gaps.
func state(o *Origin, named bool, gaps []string) (string, string) {
	switch {
	case !named:
		return StateMissing, "not given"
	case o.Absent:
		return StateMissing, "the file or directory given does not exist"
	case len(gaps) > 0:
		return StateGapped, ""
	}
	return StateComplete, ""
}

func (l *FindingsLog) gaps() []string {
	var g []string
	if l.Pruned > 0 {
		g = append(g, strconv.Itoa(l.Pruned)+" segment(s) pruned")
	}
	if l.TailBytes > 0 {
		what := "a write no report closes"
		if l.TailHeld {
			what = "a write still open"
		}
		g = append(g, fmt.Sprintf("%d byte(s) after the last committed write: %s", l.TailBytes, what))
	}
	return g
}

func (l *ReviewsLog) gaps() []string {
	var g []string
	if l.TailBytes > 0 {
		g = append(g, fmt.Sprintf("%d byte(s) after the last whole line", l.TailBytes))
	}
	return g
}

func (t *Trail) gaps() []string {
	if t.Whole {
		return nil
	}
	if t.NotWhole == "" {
		return []string{"the export is not whole"}
	}
	return []string{t.NotWhole}
}

func (s *StopList) gaps() []string {
	var g []string
	if s.NoHeader {
		g = append(g, "no header line opens the list")
	}
	for _, n := range s.Unread {
		g = append(g, "line "+strconv.FormatInt(n, 10)+" could not be read")
	}
	if s.TailBytes > 0 {
		g = append(g, fmt.Sprintf("%d byte(s) after the last newline", s.TailBytes))
	}
	return g
}

func (c *Checkpoints) gaps() []string {
	var g []string
	if c.Dropped {
		g = append(g, "the tombstones of its first pruned segments were dropped, so none of it was read")
	}
	if c.PrunedBefore > 0 {
		g = append(g, strconv.FormatUint(c.PrunedBefore, 10)+" checkpoint(s) in pruned segments")
	}
	if c.More {
		g = append(g, "later checkpoints were not read")
	}
	return g
}

// inputRecords states every input in a fixed order, the two that are never
// stored last, and the id each record names as its origin.
func (in *Input) inputRecords() []InputRecord {
	var out []InputRecord
	add := func(name, id string, o *Origin, named bool, gaps []string) {
		r := InputRecord{Type: typeInput, ID: id, Input: name}
		if o != nil {
			r.File = o.File
		}
		r.State, r.Why = state(o, named, gaps)
		if r.State == StateGapped {
			r.Gaps = gaps
		}
		out = append(out, r)
	}
	if len(in.Findings) == 0 {
		add(InputFindings, InputFindings, nil, false, nil)
	}
	for i := range in.Findings {
		l := &in.Findings[i]
		add(l.name(), findingsID(i), &l.Origin, true, l.gaps())
	}
	if in.Reviews == nil {
		add(InputReviews, InputReviews, nil, false, nil)
	} else {
		add(InputReviews, InputReviews, &in.Reviews.Origin, true, in.Reviews.gaps())
	}
	if in.Trail == nil {
		add(InputTrail, InputTrail, nil, false, nil)
	} else {
		add(InputTrail, InputTrail, &in.Trail.Origin, true, in.Trail.gaps())
	}
	if in.Coverage == nil {
		add(InputCoverage, InputCoverage, nil, false, nil)
	} else {
		add(InputCoverage, InputCoverage, &in.Coverage.Origin, true, nil)
	}
	if in.Stops == nil {
		add(InputStops, InputStops, nil, false, nil)
	} else {
		add(InputStops, InputStops, &in.Stops.Origin, true, in.Stops.gaps())
	}
	switch {
	case in.Checkpoints == nil && in.CheckpointsUnread != "":
		out = append(out, InputRecord{Type: typeInput, ID: InputCheckpoints, Input: InputCheckpoints, State: StateMissing,
			Why: in.CheckpointsUnread})
	case in.Checkpoints == nil:
		add(InputCheckpoints, InputCheckpoints, nil, false, nil)
	default:
		add(InputCheckpoints, InputCheckpoints, &in.Checkpoints.Origin, true, in.Checkpoints.gaps())
	}
	return append(out,
		InputRecord{Type: typeInput, ID: InputReactionAttempts, Input: InputReactionAttempts, State: StateMissing,
			Why: "a failed or unknown reaction is not stored; only stop and lift lines are"},
		InputRecord{Type: typeInput, ID: InputNotification, Input: InputNotification, State: StateMissing,
			Why: "whether a notice reached its recipient is not recorded"})
}

func (l *FindingsLog) name() string {
	if l.Detector {
		return InputDetectorFindings
	}
	return InputFindings
}

func findingsID(i int) string { return InputFindings + "-" + strconv.Itoa(i+1) }
