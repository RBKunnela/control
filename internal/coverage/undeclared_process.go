package coverage

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	"github.com/guardana/control/internal/observe"
)

// UndeclaredProcess is an executable process sources observed that no
// process path declares, and each source that did, by source id.
type UndeclaredProcess struct {
	Executable string
	Sources    []UndeclaredProcessSource
}

// UndeclaredProcessSource is what one process source holds of an undeclared
// executable: its own processes of it, live or not, since a past process
// still ran.
type UndeclaredProcessSource struct {
	SourceID string
	// Trust is the weaker of the descriptor's and its processes' trust.
	Trust            observev1.Trust
	Sampled          bool
	Liveness         observe.Liveness
	LastHeard        time.Time
	HeartbeatSeconds uint32
	Processes        int
}

// undeclaredProcesses is every executable the process sources given
// observed that no process path declares, sorted by bytes and cut at
// MaxUndeclared as hosts are, and how many were cut.
func (in Input) undeclaredProcesses() ([]UndeclaredProcess, int) {
	declared := map[string]bool{}
	for _, p := range in.Inventory.Paths {
		if p.Kind == KindProcess {
			declared[p.Name] = true
		}
	}
	byExe := map[string][]UndeclaredProcessSource{}
	for i := range in.Sources {
		src := &in.Sources[i]
		if src.Descriptor.GetKind() != observe.KindHostProcessEvents {
			continue
		}
		for exe, u := range in.processesOf(src) {
			if !declared[exe] {
				byExe[exe] = append(byExe[exe], u)
			}
		}
	}
	exes := slices.Sorted(maps.Keys(byExe))
	cut := max(len(exes)-MaxUndeclared, 0)
	exes = exes[:len(exes)-cut]
	out := make([]UndeclaredProcess, 0, len(exes))
	for _, e := range exes {
		srcs := byExe[e]
		slices.SortFunc(srcs, func(a, b UndeclaredProcessSource) int { return cmp.Compare(a.SourceID, b.SourceID) })
		out = append(out, UndeclaredProcess{Executable: e, Sources: srcs})
	}
	return out, cut
}

// processesOf is, per executable, what the source's own processes say of it.
func (in Input) processesOf(src *Source) map[string]UndeclaredProcessSource {
	b := in.heard(src)
	base := UndeclaredProcessSource{SourceID: b.SourceID, Trust: b.Trust, Sampled: b.Sampled,
		Liveness: b.Liveness, LastHeard: b.LastHeard, HeartbeatSeconds: b.HeartbeatSeconds}
	out := map[string]UndeclaredProcessSource{}
	for _, r := range src.Records {
		o := r.GetObservation()
		if o == nil || o.GetSubject().GetKind() != observev1.SubjectKind_SUBJECT_KIND_PROCESS ||
			!ownedBy(src, o.GetSource().GetSourceId(), o.GetTenantId(), o.GetProjectId()) {
			continue
		}
		exe := o.GetSubject().GetName()
		u, ok := out[exe]
		if !ok {
			u = base
		}
		u.Trust = weaker(u.Trust, o.GetSource().GetTrust())
		u.Processes++
		out[exe] = u
	}
	return out
}

// undeclaredProcessLines prints a row per undeclared executable, and one
// line counting the executables cut.
func undeclaredProcessLines(rows []UndeclaredProcess, cut int) []string {
	out := make([]string, 0, len(rows)+1)
	for _, d := range rows {
		parts := make([]string, 0, len(d.Sources))
		for _, u := range d.Sources {
			noun := "processes"
			if u.Processes == 1 {
				noun = "process"
			}
			heard := heardText(UndeclaredSource{Trust: u.Trust, Sampled: u.Sampled, Liveness: u.Liveness,
				LastHeard: u.LastHeard, HeartbeatSeconds: u.HeartbeatSeconds})
			parts = append(parts, fmt.Sprintf("by %s: %s; %d %s", printable(u.SourceID), heard, u.Processes, noun))
		}
		out = append(out, fmt.Sprintf("undeclared process %s: observed %s", printable(d.Executable), strings.Join(parts, "; ")))
	}
	if cut > 0 {
		out = append(out, fmt.Sprintf("undeclared process: %d more executables not printed", cut))
	}
	return out
}
