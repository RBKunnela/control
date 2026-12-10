package coverage

import (
	"encoding/json"
	"maps"
	"slices"
	"time"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	"github.com/guardana/control/internal/observe"
)

// LinesKind names the line format JSONLines writes; every line carries it.
const LinesKind = "coverage-lines/v1alpha1"

// The row members a line names, one per row Lines prints, then the summary.
const (
	RowPath                 = "path"
	RowUndeclaredEgress     = "undeclared_egress"
	RowUndeclaredEgressCut  = "undeclared_egress_cut"
	RowUndeclaredProcess    = "undeclared_process"
	RowUndeclaredProcessCut = "undeclared_process_cut"
	RowRefused              = "refused"
	RowUnseen               = "unseen"
	RowUnclosed             = "unclosed"
	RowNotWhole             = "not_whole"
	RowRunEgress            = "run_egress"
	RowRunEgressCut         = "run_egress_cut"
	RowEgressJoin           = "egress_join"
	RowUndeclaredPaths      = "undeclared_paths"
	RowSummary              = "summary"
)

var stateTokens = [...]string{NotCovered: "not_covered", Unknown: "unknown", Observed: "observed", Decided: "decided", Enforced: "enforced"}

var livenessTokens = map[observe.Liveness]string{observe.NeverHeard: "never_heard", observe.Lapsed: "lapsed", observe.Ahead: "ahead", observe.Live: "live"}

// Line is one line of the JSON lines form of a map. Which members are set
// depends on Row; Gap is set on every row that makes the exit status 1.
type Line struct {
	Kind             string       `json:"kind"`
	Row              string       `json:"row"`
	Item             string       `json:"item,omitempty"`
	PathKind         string       `json:"path_kind,omitempty"`
	State            string       `json:"state,omitempty"`
	Reason           string       `json:"reason,omitempty"`
	Trust            string       `json:"trust,omitempty"`
	Sampled          *bool        `json:"sampled,omitempty"`
	Sensor           string       `json:"sensor,omitempty"`
	Liveness         string       `json:"liveness,omitempty"`
	LastHeard        string       `json:"last_heard,omitempty"`
	HeartbeatSeconds *uint32      `json:"heartbeat_seconds,omitempty"`
	SourceID         string       `json:"source_id,omitempty"`
	Planes           []LinePlane  `json:"planes,omitempty"`
	Sources          []LineSource `json:"sources,omitempty"`
	Joins            *LineJoins   `json:"joins,omitempty"`
	Count            *uint64      `json:"count,omitempty"`
	Reasons          []LineCount  `json:"reasons,omitempty"`
	ReasonsCut       int          `json:"reasons_cut,omitempty"`
	Pruned           *int         `json:"pruned,omitempty"`
	Attributed       *int         `json:"attributed,omitempty"`
	OutsideWindow    *int         `json:"outside_window,omitempty"`
	UnknownRun       *int         `json:"unknown_run,omitempty"`
	Unattributed     *int         `json:"unattributed,omitempty"`
	Unnamed          *int         `json:"unnamed,omitempty"`
	Rows             *int         `json:"rows,omitempty"`
	Gaps             *int         `json:"gaps,omitempty"`
	ExitStatus       *int         `json:"exit_status,omitempty"`
	Gap              bool         `json:"gap"`
}

// LinePlane is one plane's state for a path.
type LinePlane struct {
	Plane  string `json:"plane"`
	State  string `json:"state"`
	Reason string `json:"reason"`
}

// LineSource is one source's part of a row: its state for a path, or what
// it holds of an undeclared host or executable.
type LineSource struct {
	SourceID         string   `json:"source_id"`
	State            string   `json:"state,omitempty"`
	Trust            string   `json:"trust,omitempty"`
	Sampled          *bool    `json:"sampled,omitempty"`
	Liveness         string   `json:"liveness,omitempty"`
	LastHeard        string   `json:"last_heard,omitempty"`
	HeartbeatSeconds *uint32  `json:"heartbeat_seconds,omitempty"`
	Connections      *int     `json:"connections,omitempty"`
	Ports            []uint32 `json:"ports,omitempty"`
	Processes        *int     `json:"processes,omitempty"`
	Reason           string   `json:"reason,omitempty"`
}

// LineJoins counts a path's joins as its join lines do; NoneChecked says why
// none was checked beside a decided path that names no source.
type LineJoins struct {
	Joined      int         `json:"joined"`
	Around      []string    `json:"around"`
	NotChecked  []LineCount `json:"not_checked"`
	Cut         int         `json:"cut"`
	NoneChecked string      `json:"none_checked,omitempty"`
}

// LineCount is a count under its reason.
type LineCount struct {
	Reason string `json:"reason"`
	Count  uint64 `json:"count"`
}

func ref[T any](v T) *T { return &v }

func stateToken(s State) string {
	if int(s) < len(stateTokens) {
		return stateTokens[s]
	}
	return stateTokens[NotCovered]
}

// JSONLines is the map as JSON lines: one line per row Lines prints, a path
// with its plane, source and join lines in one, in the same order, then a
// summary line counting the rows and those that are gaps and giving the
// exit status. Each line ends in a newline.
func (r *Report) JSONLines() ([]byte, error) {
	rows := r.lineRows()
	gaps := 0
	for _, l := range rows {
		if l.Gap {
			gaps++
		}
	}
	rows = append(rows, Line{Row: RowSummary, Rows: ref(len(rows)), Gaps: ref(gaps), ExitStatus: ref(ExitStatus(r, nil))})
	var out []byte
	for _, l := range rows {
		l.Kind = LinesKind
		b, err := json.Marshal(l)
		if err != nil {
			return nil, err
		}
		out = append(append(out, b...), '\n')
	}
	return out, nil
}

func (r *Report) lineRows() []Line {
	var out []Line
	for _, p := range r.Paths {
		out = append(out, pathLine(p))
	}
	for _, d := range r.Undeclared {
		l := Line{Row: RowUndeclaredEgress, Item: d.Host, State: "undeclared", Reason: NoPlaneDecidesEgress, Gap: true}
		for _, u := range d.Sources {
			s := heardSource(u.SourceID, u.Trust, u.Sampled, u.Liveness, u.LastHeard, u.HeartbeatSeconds)
			s.Connections, s.Ports = ref(u.Connections), u.Ports
			l.Sources = append(l.Sources, s)
		}
		out = append(out, l)
	}
	out = appendCut(out, RowUndeclaredEgressCut, r.UndeclaredCut)
	for _, d := range r.UndeclaredProcesses {
		l := Line{Row: RowUndeclaredProcess, Item: d.Executable, State: "undeclared", Gap: true}
		for _, u := range d.Sources {
			s := heardSource(u.SourceID, u.Trust, u.Sampled, u.Liveness, u.LastHeard, u.HeartbeatSeconds)
			s.Processes = ref(u.Processes)
			l.Sources = append(l.Sources, s)
		}
		out = append(out, l)
	}
	out = appendCut(out, RowUndeclaredProcessCut, r.UndeclaredProcessesCut)
	for _, f := range r.Refused {
		out = append(out, refusedLine(f))
	}
	for _, u := range r.Unseen {
		l := Line{Row: RowUnseen, Item: u.SourceID, Sensor: sensors[u.Kind].word, Liveness: livenessTokens[u.Liveness], Gap: true,
			HeartbeatSeconds: ref(u.HeartbeatSeconds)}
		if u.Liveness != observe.NeverHeard {
			l.LastHeard = u.LastHeard.UTC().Format(time.RFC3339)
		}
		out = append(out, l)
	}
	for _, id := range r.Unclosed {
		out = append(out, Line{Row: RowUnclosed, Item: id, Gap: true})
	}
	for _, s := range r.NotWhole {
		out = append(out, Line{Row: RowNotWhole, Item: s.SourceID, Pruned: ref(s.Pruned), Gap: true})
	}
	return append(append(out, r.runLineRows()...), Line{Row: RowUndeclaredPaths, State: stateToken(Unknown)})
}

func appendCut(out []Line, row string, cut int) []Line {
	if cut <= 0 {
		return out
	}
	return append(out, Line{Row: row, Count: ref(uint64(cut)), Gap: true})
}

// lineJoins counts a path's joins; around reports a join around the plane
// or one cut, each a gap.
func lineJoins(joins []JoinCheck) (out *LineJoins, around bool) {
	out = &LineJoins{Around: []string{}, NotChecked: []LineCount{}}
	why := map[string]int{}
	for _, j := range joins {
		switch j.Join {
		case Joined:
			out.Joined++
		case JoinAround:
			out.Around = append(out.Around, j.ObservationID)
			around = true
		case JoinNotChecked:
			if why[j.Why] == 0 {
				out.NotChecked = append(out.NotChecked, LineCount{Reason: j.Why})
			}
			why[j.Why]++
		}
		if j.Cut {
			out.Cut++
			around = true
		}
	}
	for i := range out.NotChecked {
		out.NotChecked[i].Count = uint64(why[out.NotChecked[i].Reason]) //nolint:gosec // G115: a count is never negative
	}
	return out, around
}

func pathLine(p PathCoverage) Line {
	l := Line{Row: RowPath, Item: p.Path.ID, PathKind: p.Path.Kind, State: stateToken(p.State), Reason: p.Basis, Gap: p.State < Observed}
	if p.State == Observed {
		l.Trust, l.Sampled = trustName(p.Trust), ref(p.Sampled)
	}
	for _, pl := range p.Planes {
		l.Planes = append(l.Planes, LinePlane{Plane: pl.Plane, State: stateToken(pl.State), Reason: pl.Basis})
	}
	for _, s := range p.Sources {
		ls := LineSource{SourceID: s.SourceID, State: stateToken(s.State), Reason: s.Basis}
		if s.State == Observed {
			ls.Trust, ls.Sampled = trustName(s.Trust), ref(s.Sampled)
		}
		l.Sources = append(l.Sources, ls)
	}
	if p.State >= Decided && len(p.Path.Sources) == 0 {
		l.Joins = &LineJoins{Around: []string{}, NotChecked: []LineCount{}, NoneChecked: "no source is named for it"}
	}
	if len(p.Joins) > 0 {
		var around bool
		l.Joins, around = lineJoins(p.Joins)
		l.Gap = l.Gap || around
	}
	return l
}

func heardSource(id string, trust observev1.Trust, sampled bool, liveness observe.Liveness, last time.Time, heartbeat uint32) LineSource {
	s := LineSource{SourceID: id, Trust: trustName(trust), Sampled: ref(sampled), Liveness: livenessTokens[liveness], HeartbeatSeconds: ref(heartbeat)}
	if liveness != observe.NeverHeard {
		s.LastHeard = last.UTC().Format(time.RFC3339)
	}
	return s
}

func refusedLine(f RefusedSource) Line {
	reasons := slices.Sorted(maps.Keys(f.By))
	shown := reasons[:min(len(reasons), maxReasonsPrinted)]
	l := Line{Row: RowRefused, Item: f.SourceID, Sensor: sensors[f.Kind].word, Count: ref(f.Refused), ReasonsCut: len(reasons) - len(shown), Gap: true}
	for _, reason := range shown {
		l.Reasons = append(l.Reasons, LineCount{Reason: reason, Count: f.By[reason]})
	}
	return l
}

func (r *Report) runLineRows() []Line {
	var out []Line
	for _, e := range r.RunRows {
		out = append(out, Line{Row: RowRunEgress, Item: e.RunID, SourceID: e.SourceID, Attributed: ref(e.Attributed),
			OutsideWindow: ref(e.OutsideWindow), UnknownRun: ref(e.UnknownRun), Reason: NoPlaneDecidesEgress, Gap: e.UnknownRun > 0})
	}
	out = appendCut(out, RowRunEgressCut, r.RunRowsCut)
	for _, j := range r.EgressJoins {
		if j.Admission != observe.EgressAdmitted {
			out = append(out, Line{Row: RowEgressJoin, Item: j.SourceID, State: "not_joined", Reason: j.Admission.String()})
			continue
		}
		out = append(out, Line{Row: RowEgressJoin, Item: j.SourceID, State: "joined", Unattributed: ref(j.Unattributed),
			Unnamed: ref(j.Unnamed), Reason: NoPlaneDecidesEgress, Gap: j.Unnamed > 0})
	}
	return out
}
