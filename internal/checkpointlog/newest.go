package checkpointlog

import (
	"bufio"
	"cmp"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"

	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/evidence/checkpoint"
	"github.com/guardana/control/internal/recordlog"
	"github.com/guardana/control/internal/segmentlog"
)

// Newest is what a log holds of one plane at its highest sequence: whose
// checkpoints they are, the sequence, every envelope line of it in the
// order the log took them, more than one being a fork, and the prune mark,
// when HasPruneMark, the highest sequence of the plane a prune removed.
type Newest struct {
	Plane, Tenant, Project string
	Sequence               uint64
	Lines                  [][]byte
	PrunedThrough          uint64
	HasPruneMark           bool
}

// NewestBounds are what ReadNewest holds: the planes, the lines of one
// plane's highest sequence, and the bytes of the lines it keeps at once,
// lines of a sequence a later one supersedes included.
type NewestBounds struct {
	Planes, Lines int
	Bytes         int
}

// ErrNewestBound is a log ReadNewest cannot hold within its bounds.
var ErrNewestBound = errors.New("checkpointlog: past a bound of the newest checkpoints")

// Skipped is what ReadNewest left out: per plane keys names, the envelopes
// of the plane its key does not verify, and the envelopes of planes keys
// does not name.
type Skipped struct {
	Unverified map[string]int
	Unnamed    int
}

// ReadNewest reads every line of every segment not pruned of the log beside
// the spool or trail in dir, as it is now, writing nothing and taking no
// lock, and returns, by plane id, the newest checkpoints of each plane keys
// names that its key verifies: the lines at the highest sequence at which
// one does. A line of a plane keys does not name, or one its key does not
// verify, is skipped and counted. A line Parse refuses, kept lines of more
// than one tenant or project, a prune record that cannot be read, and a log
// past b are refused. One envelope sent twice in two spellings is kept
// once. Bytes a writer has not finished a line with are not read.
func ReadNewest(dir string, b NewestBounds, keys map[string]checkpoint.Key) ([]Newest, Skipped, error) {
	var err error
	for range movedTries {
		var out []Newest
		var skipped Skipped
		out, skipped, err = readNewest(DirOf(dir), b, keys)
		if !errors.Is(err, recordlog.ErrMoved) {
			return out, skipped, err
		}
	}
	return nil, Skipped{}, err
}

// newestOf is what readNewest holds of one plane while it reads.
type newestOf struct {
	Newest
	ids []envelopeID
}

func readNewest(logDir string, b NewestBounds, keys map[string]checkpoint.Key) ([]Newest, Skipped, error) {
	r, err := segmentlog.Inspect(recordConfig(logDir))
	if err != nil {
		return nil, Skipped{}, err
	}
	marks, err := readPruned(logDir)
	if err != nil {
		return nil, Skipped{}, err
	}
	n := newestReader{b: b, keys: keys, planes: map[string]*newestOf{}, skipped: Skipped{Unverified: map[string]int{}}}
	m := r.Manifest()
	for _, s := range append(m.Segments, m.Live) {
		if s.State == recordlog.StatePruned || s.Lines == 0 {
			continue
		}
		if err := n.segment(r, s); err != nil {
			return nil, Skipped{}, fmt.Errorf("segment %s: %w", strconv.Itoa(s.Seq), err)
		}
	}
	out := make([]Newest, 0, len(n.planes))
	for _, p := range n.planes {
		if len(p.Lines) > b.Lines {
			return nil, Skipped{}, fmt.Errorf("%w: more than %d envelopes of one plane's highest sequence", ErrNewestBound, b.Lines)
		}
		p.PrunedThrough, p.HasPruneMark = marks[p.Plane]
		out = append(out, p.Newest)
	}
	slices.SortFunc(out, func(a, b Newest) int { return cmp.Compare(a.Plane, b.Plane) })
	return out, n.skipped, nil
}

// newestReader holds each plane's highest sequence read so far, the bytes
// of the lines kept, and what it skipped.
type newestReader struct {
	b               NewestBounds
	keys            map[string]checkpoint.Key
	planes          map[string]*newestOf
	tenant, project string
	bytes           int
	skipped         Skipped
}

// segment reads the whole lines of s.
func (n *newestReader) segment(r recordlog.Reader, s recordlog.Segment) error {
	c, err := r.Open(s)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	in := bufio.NewReaderSize(io.NewSectionReader(c, 0, c.Size()), evidence.MaxLineBytes+1)
	for number := 1; ; number++ {
		raw, err := in.ReadSlice('\n')
		switch {
		case errors.Is(err, io.EOF):
			return nil
		case err != nil:
			return err
		}
		if err := n.line(raw[:len(raw)-1]); err != nil {
			return fmt.Errorf("line %d: %w", number, err)
		}
	}
}

// verified reports whether env's plane is named and its key verifies env,
// counting the envelope as skipped when not.
func (n *newestReader) verified(e Entry, env checkpoint.Envelope) bool {
	key, named := n.keys[e.Plane]
	switch {
	case !named:
		n.skipped.Unnamed++
		return false
	case !key.Verifies(env):
		n.skipped.Unverified[e.Plane]++
		return false
	}
	return true
}

// bind takes the first kept line's tenant and project as the log's, and
// refuses a kept line of another.
func (n *newestReader) bind(e Entry) error {
	if n.tenant == "" {
		n.tenant, n.project = e.Tenant, e.Project
	}
	if e.Tenant != n.tenant || e.Project != n.project {
		return ErrBinding
	}
	return nil
}

// line keeps one envelope line its plane's key verifies when its sequence
// is the plane's highest so far, dropping the lines of a lower sequence the
// plane held. A second signature over a payload already kept adds nothing,
// and an anchor holding one payload twice is refused, so it is skipped.
func (n *newestReader) line(raw []byte) error {
	e, _, env, err := parseEnvelope(raw)
	if err != nil {
		return err
	}
	id := envelopeID(sha256.Sum256(env.Payload))
	if !n.verified(e, env) {
		return nil
	}
	if err := n.bind(e); err != nil {
		return err
	}
	p := n.planes[e.Plane]
	switch {
	case p == nil:
		if len(n.planes) >= n.b.Planes {
			return fmt.Errorf("%w: more than %d planes", ErrNewestBound, n.b.Planes)
		}
		p = &newestOf{Newest: Newest{Plane: e.Plane, Tenant: e.Tenant, Project: e.Project}}
		n.planes[e.Plane] = p
	case e.Sequence < p.Sequence, e.Sequence == p.Sequence && slices.Contains(p.ids, id):
		return nil
	}
	if e.Sequence > p.Sequence {
		for _, l := range p.Lines {
			n.bytes -= len(l)
		}
		p.Sequence, p.Lines, p.ids = e.Sequence, nil, nil
	}
	if n.bytes += len(raw); n.bytes > n.b.Bytes {
		return fmt.Errorf("%w: the newest envelopes are past %d bytes", ErrNewestBound, n.b.Bytes)
	}
	p.Lines, p.ids = append(p.Lines, append([]byte(nil), raw...)), append(p.ids, id)
	return nil
}
