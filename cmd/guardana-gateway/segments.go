package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/guardana/control/internal/checkpointlog"
	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/recordlog"
	"github.com/guardana/control/internal/segmentlog"
	"github.com/guardana/control/internal/trailfile"
)

const pruneForm = "--through <segment> <dir>"

// trailSegments prints what the log in a directory of segments holds: its
// statistics, the log id and kind of records of a log a log id names, the
// counts of sealed, pruned and dropped segments against the most a manifest
// holds, then one line per segment and one for the live segment, each with
// the key a cursor names it by, reading and writing nothing else. It exits 1 when the directory is no log this build reads, or
// whether a collector holds it is unknown.
func trailSegments(dir string, stdout, stderr io.Writer) int {
	v, err := inspectAny(dir)
	if err != nil {
		return fail(stderr, "trail segments", err)
	}
	held, err := v.Holding().Held()
	if err != nil {
		return fail(stderr, "trail segments", err)
	}
	m, st := v.Manifest(), v.Stats()
	collector := "none"
	if held {
		collector = "holds it"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "tenant=%s project=%s retained_bytes=%d collector=%s", shown(m.Tenant), shown(m.Project), st.Retained, collector)
	if m.LogID != "" {
		fmt.Fprintf(&b, " log_id=%s records=%s", shown(m.LogID), shown(m.LogKind))
	}
	b.WriteString("\n")
	fmt.Fprintf(&b, "segments sealed=%d pruned=%d dropped=%d most=%d\n", st.Sealed, st.Pruned, st.Dropped,
		st.Bounds.MaxSegments)
	// The byte bounds and the budget's refusals are the collector's, which a
	// reader in another process does not see.
	fmt.Fprintf(&b, "kind=%s max_line_bytes=%d segment_bytes=unknown max_bytes=unknown budget_refusals=unknown\n", st.Kind,
		st.Bounds.MaxLineBytes)
	for _, s := range m.Segments {
		k := recordlog.LogSegmentKey(m.LogID, s.Seq, s.First)
		fmt.Fprintf(&b, "segment=%d state=%s lines=%d bytes=%d key=%s sealed_at=%s", s.Seq, s.State, s.Lines, s.Bytes,
			hex.EncodeToString(k[:]), s.SealedAt.Format(time.RFC3339))
		if s.State == recordlog.StatePruned {
			b.WriteString(" pruned_at=" + s.PrunedAt.Format(time.RFC3339))
		}
		b.WriteString("\n")
	}
	key := "none"
	if m.Live.Lines > 0 {
		k := recordlog.LogSegmentKey(m.LogID, m.Live.Seq, m.Live.First)
		key = hex.EncodeToString(k[:])
	}
	fmt.Fprintf(&b, "segment=%d state=live lines=%d bytes=%d key=%s tail_bytes=%d\n", m.Live.Seq, m.Live.Lines,
		m.Live.Bytes, key, m.Tail)
	if _, err := io.WriteString(stdout, b.String()); err != nil {
		return fail(stderr, "trail segments", errors.Join(errors.New("writing to standard output"), err))
	}
	return exitOK
}

// inspectAny opens the log of segments in dir to read it as it is now,
// whatever its kind: a trail, an observation or a findings log.
func inspectAny(dir string) (recordlog.Reader, error) {
	return segmentlog.Inspect(recordlog.Config{Kind: recordlog.KindSegments, Location: dir, AnyKind: true,
		Bounds: recordlog.Bounds{MaxLineBytes: evidence.MaxLineBytes}})
}

func declarePrune(flags *flag.FlagSet) commandFunc {
	through := flags.Int("through", 0, "prune every sealed segment up to and including this `segment` number")
	return func(_ context.Context, args []string, stdout, stderr io.Writer) int {
		switch {
		case *through < 1:
			writeLine(stderr, flags.Name()+": --through names the last sealed segment to prune, from 1")
			return exitUsage
		case len(args) != 1:
			writeLine(stderr, flags.Name()+": name one directory of segments: a trail, an observation or a findings log")
			return exitUsage
		}
		return prune(args[0], *through, stdout, stderr)
	}
}

// logName is the log directory dir as segmentlog.DirOf names it, which every
// writer and reader of it opens; dir as given when DirOf refuses it, as the
// library's own refusal of dir then says.
func logName(dir string) string {
	if name, err := segmentlog.DirOf(dir); err == nil {
		return name
	}
	return dir
}

// reviewsLogKind is the kind a reviews log's manifest names. The plane links
// none of the reviews packages, so it is spelled here.
const reviewsLogKind = "reviews"

// prune removes the sealed segments of the log in dir through the one
// numbered through, as an operator decides: each one's tombstone, keeping
// its lines, bytes and the digests of its first and last line, is written
// before its file is unlinked. A trail is held as a collector holds it, every
// line read; a log a log id names, an observation, a findings or a detector
// findings log, as its writer holds it, each sealed segment checked against
// its manifest; a checkpoint log's prune record is raised first, so a
// checkpoint of a pruned segment sent again is not written again. A reviews
// log is refused, as a review's revision needs every review before it. A
// writer holding the log is refused, so it is stopped first. dir is
// inspected, held and named as segmentlog.DirOf names it.
func prune(dir string, through int, stdout, stderr io.Writer) int {
	dir, err := segmentlog.DirOf(dir)
	if err != nil {
		return fail(stderr, "prune", err)
	}
	v, err := inspectAny(dir)
	if err != nil {
		return fail(stderr, "prune", err)
	}
	m := v.Manifest()
	by := pruneTrail
	switch {
	case m.LogKind == reviewsLogKind:
		return fail(stderr, "prune", fmt.Errorf("%s: a reviews log is never pruned: a review's revision needs every review before it",
			strconv.Quote(dir)))
	case m.LogKind == checkpointlog.LogKind:
		by = pruneCheckpoints
	case m.LogID != "":
		by = pruneNamed
	}
	before, after, err := by(dir, through, m)
	if err != nil {
		return fail(stderr, "prune", err)
	}
	if _, err := fmt.Fprintf(stdout, "prune: segments through %d are pruned; %d byte(s) removed, %d retained\n",
		through, before-after, after); err != nil {
		return fail(stderr, "prune", fmt.Errorf("writing to standard output: %w", err))
	}
	return exitOK
}

// pruneTrail prunes a trail as its collector holds it, every line read, and
// returns the bytes it retained before and after.
func pruneTrail(dir string, through int, m recordlog.Manifest) (int64, int64, error) {
	l, err := trailfile.OpenLog(trailfile.LogConfig{Dir: dir, Tenant: m.Tenant, Project: m.Project})
	if err != nil {
		return 0, 0, fmt.Errorf("%s: %w", strconv.Quote(dir), err)
	}
	before := l.Manifest().Retained
	err = l.Prune(through)
	after := l.Manifest().Retained
	return before, after, errors.Join(err, l.Close())
}

// namedLineBound is the line bound a log a log id names is pruned and
// copied under. The plane links none of the observation, findings and
// reviews packages, so it takes the trail's, which is past each of those
// logs' own.
const namedLineBound = evidence.MaxLineBytes

// pruneNamed prunes a log a log id names, an observation, a findings or a
// detector findings log, as its writer holds it, each sealed segment checked
// against the manifest.
// A live segment a crash left ending in part of a line is refused, naming
// the step that cuts it: only the log's own writer knows its lines.
func pruneNamed(dir string, through int, _ recordlog.Manifest) (int64, int64, error) {
	p, err := segmentlog.Prune(dir, through, namedLineBound, time.Now)
	if errors.Is(err, segmentlog.ErrLiveTorn) {
		return 0, 0, fmt.Errorf("%s: %w; open the log with its writer once, an import or supervise, then prune", strconv.Quote(dir), err)
	}
	if err != nil {
		return 0, 0, fmt.Errorf("%s: %w", strconv.Quote(dir), err)
	}
	return p.Before.Retained, p.After.Retained, nil
}

// pruneCheckpoints prunes a checkpoint log as pruneNamed prunes a log, once
// its prune record holds the highest sequence of each plane the segments
// through hold.
func pruneCheckpoints(dir string, through int, _ recordlog.Manifest) (int64, int64, error) {
	p, err := checkpointlog.PruneDir(dir, through, time.Now)
	if errors.Is(err, segmentlog.ErrLiveTorn) {
		return 0, 0, fmt.Errorf("%s: %w; start the plane or the collector that writes the log once, then prune", strconv.Quote(dir), err)
	}
	if err != nil {
		return 0, 0, fmt.Errorf("%s: %w", strconv.Quote(dir), err)
	}
	return p.Before.Retained, p.After.Retained, nil
}
