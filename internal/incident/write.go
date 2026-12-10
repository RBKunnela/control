package incident

import (
	"encoding/json"
	"fmt"
)

// lines is every record of p in the order a package holds them, the header
// first and the trailer last.
func (p *Package) lines() []any {
	out := []any{p.Header}
	add := func(n int, at func(int) any) {
		for i := range n {
			out = append(out, at(i))
		}
	}
	add(len(p.Inputs), func(i int) any { return p.Inputs[i] })
	add(len(p.Groups), func(i int) any { return p.Groups[i] })
	add(len(p.Findings), func(i int) any { return p.Findings[i] })
	add(len(p.Reviews), func(i int) any { return p.Reviews[i] })
	add(len(p.Events), func(i int) any { return p.Events[i] })
	add(len(p.CoverageGaps), func(i int) any { return p.CoverageGaps[i] })
	add(len(p.Stops), func(i int) any { return p.Stops[i] })
	add(len(p.Covered), func(i int) any { return p.Covered[i] })
	add(len(p.Lifts), func(i int) any { return p.Lifts[i] })
	add(len(p.Checkpoints), func(i int) any { return p.Checkpoints[i] })
	add(len(p.Requirements), func(i int) any { return p.Requirements[i] })
	return append(out, Trailer{Type: typeTrailer, Counts: p.counts()})
}

// marshal writes p as JSON lines, refusing as ErrBound, before any byte is
// returned, more than records lines or size bytes.
func (p *Package) marshal(records, size int) ([]byte, error) {
	lines := p.lines()
	if len(lines) > records {
		return nil, fmt.Errorf("%w: %d records, bound %d; narrow the scope or the inputs", ErrBound, len(lines), records)
	}
	var out []byte
	for _, l := range lines {
		b, err := json.Marshal(l)
		if err != nil {
			return nil, err
		}
		out = append(append(out, b...), '\n')
		if len(out) > size {
			return nil, fmt.Errorf("%w: past %d bytes; narrow the scope or the inputs", ErrBound, size)
		}
	}
	return out, nil
}
