package checkpointfile

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/guardana/control/internal/brand"
	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/evidence/checkpoint"
)

const (
	evidenceFormat = brand.OTelNamespace + ".evidence-export"
	evidenceMajor  = "1"
	// MaxEvidenceLineBytes bounds one record of an evidence export before
	// its line end: an evidence line and the record around it.
	MaxEvidenceLineBytes = evidence.MaxLineBytes + 4096
)

// ErrEvidence is an evidence export this package does not read, or one cut
// short. Its text names the line and the member at fault, never what they
// hold.
var ErrEvidence = errors.New("checkpointfile: not a whole evidence export")

var gapReasons = []string{"malformed", "too_long", "unsupported_version", "conflicting_event_id", "carriage_return", "partial_tail"}

// evidenceReader is one evidence export being read.
type evidenceReader struct {
	x       checkpoint.Export
	limit   int
	header  bool
	trailer bool
	counts  map[string]uint64
}

// ReadEvidenceExport reads an evidence export (docs/contracts.md, "The
// evidence export") of at most limit events: a header of this format and
// major, event, gap and duplicate records, and a trailer whose counts are
// the records read. Each event record's event member is kept as its bytes
// stand. An export with no trailer was cut short and is refused, as is a
// line past MaxEvidenceLineBytes and anything after the trailer.
func ReadEvidenceExport(r io.Reader, limit int) (checkpoint.Export, error) {
	in := bufio.NewReaderSize(struct{ io.Reader }{r}, MaxEvidenceLineBytes+1)
	er := &evidenceReader{limit: limit, counts: map[string]uint64{}}
	for number := 1; ; number++ {
		raw, err := in.ReadSlice('\n')
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			return checkpoint.Export{}, fmt.Errorf("%w: line %d: past %d bytes", ErrEvidence, number, MaxEvidenceLineBytes)
		case err == io.EOF && len(raw) == 0 && er.trailer:
			return er.x, nil
		case err == io.EOF:
			return checkpoint.Export{}, fmt.Errorf("%w: line %d: cut short before its trailer", ErrEvidence, number)
		case err != nil:
			return checkpoint.Export{}, fmt.Errorf("%w: line %d: reading: %w", ErrEvidence, number, err)
		}
		if err := er.record(raw[:len(raw)-1]); err != nil {
			return checkpoint.Export{}, fmt.Errorf("%w: line %d: %w", ErrEvidence, number, err)
		}
	}
}

func (er *evidenceReader) record(raw []byte) error {
	probe, err := object(raw, recordMembers, []string{"type"})
	if err != nil {
		return err
	}
	kind, err := probe.str("type")
	switch {
	case err != nil:
		return err
	case er.trailer:
		return errors.New("a record after the trailer")
	case !er.header && kind != "header":
		return errors.New("the first record is not the header")
	case er.header && kind == "header":
		return errors.New("a second header")
	}
	read, ok := map[string]func([]byte) error{"header": er.readHeader, "event": er.readEvent, "gap": er.readGap,
		"duplicate": er.readDuplicate, "trailer": er.readTrailer}[kind]
	if !ok {
		return errors.New("type: not a record type this reader knows")
	}
	if err := read(raw); err != nil {
		return fmt.Errorf("%s: %w", kind, err)
	}
	er.counts[kind]++
	return nil
}

var recordMembers = []string{"type", "format", "version", "file", "source", "pruned_before", "query", "offset", "cursor",
	"event", "reason", "event_id", "first_offset", "next_cursor", "end_reached", "tail_bytes", "writer_held",
	"counts", "scanned_bytes", "dedup_scope"}

func (er *evidenceReader) readHeader(raw []byte) error {
	m, err := object(raw, []string{"type", "format", "version", "file", "source", "pruned_before", "query"},
		[]string{"type", "format", "version", "file", "query"})
	if err != nil {
		return err
	}
	if f, err := m.str("format"); err != nil || f != evidenceFormat {
		return fmt.Errorf("format: not %s", evidenceFormat)
	}
	v, err := m.str("version")
	if err != nil || !ofMajor(v, evidenceMajor) {
		return fmt.Errorf("version: not of major %s", evidenceMajor)
	}
	if _, err := m.str("file"); err != nil {
		return err
	}
	if _, ok := m["source"]; ok {
		if er.x.Source, err = m.str("source"); err != nil || er.x.Source == "" {
			return errors.New("source: not a digest")
		}
	}
	if er.x.PrunedBefore, err = prunedBefore(m, v); err != nil {
		return err
	}
	if err := er.readQuery(m["query"]); err != nil {
		return fmt.Errorf("query: %w", err)
	}
	er.header = true
	return nil
}

// prunedBefore is the header's count of segments pruned before the export,
// which a header of minor 0 does not name and a later one must.
func prunedBefore(m members, version string) (uint64, error) {
	if _, ok := m["pruned_before"]; ok {
		return m.count("pruned_before")
	}
	if strings.HasSuffix(version, ".0") {
		return 0, nil
	}
	return 0, errors.New("pruned_before: required from minor 1")
}

func (er *evidenceReader) readQuery(raw []byte) error {
	m, err := object(raw, []string{"after", "limit", "max_bytes", "request", "run", "tenant", "project", "kind"}, []string{"limit"})
	if err != nil {
		return err
	}
	if _, err := m.count("limit"); err != nil {
		return err
	}
	if _, ok := m["max_bytes"]; ok {
		if _, err := m.count("max_bytes"); err != nil {
			return err
		}
	}
	if _, ok := m["after"]; ok {
		if er.x.After, err = m.str("after"); err != nil || er.x.After == "" {
			return errors.New("after: not a cursor")
		}
	}
	f := &er.x.Filters
	for name, into := range map[string]*[]string{"request": &f.Requests, "run": &f.Runs, "tenant": &f.Tenants,
		"project": &f.Projects, "kind": &f.Kinds} {
		if *into, err = m.list(name); err != nil {
			return err
		}
	}
	return nil
}

func (er *evidenceReader) readEvent(raw []byte) error {
	all := []string{"type", "offset", "cursor", "event"}
	m, err := object(raw, all, all)
	if err != nil {
		return err
	}
	if _, err := m.count("offset"); err != nil {
		return err
	}
	if c, err := m.str("cursor"); err != nil || c == "" {
		return errors.New("cursor: not a cursor")
	}
	if len(er.x.Events) >= er.limit {
		return fmt.Errorf("more than %d events", er.limit)
	}
	er.x.Events = append(er.x.Events, slices.Clone(m["event"]))
	return nil
}

func (er *evidenceReader) readGap(raw []byte) error {
	m, err := object(raw, []string{"type", "offset", "cursor", "reason"}, []string{"type", "offset", "reason"})
	if err != nil {
		return err
	}
	if _, err := m.count("offset"); err != nil {
		return err
	}
	if reason, err := m.str("reason"); err != nil || !slices.Contains(gapReasons, reason) {
		return errors.New("reason: not one the format names")
	}
	er.x.Gaps++
	return nil
}

func (er *evidenceReader) readDuplicate(raw []byte) error {
	all := []string{"type", "offset", "event_id", "first_offset"}
	m, err := object(raw, all, all)
	if err != nil {
		return err
	}
	for _, name := range []string{"offset", "first_offset"} {
		if _, err := m.count(name); err != nil {
			return err
		}
	}
	er.x.Duplicates++
	return nil
}

// readTrailer takes where the next export starts and whether this one
// reached the end, and refuses counts other than the records read.
func (er *evidenceReader) readTrailer(raw []byte) error {
	m, err := object(raw, []string{"type", "next_cursor", "end_reached", "tail_bytes", "writer_held", "counts",
		"scanned_bytes", "dedup_scope"}, []string{"type", "end_reached", "tail_bytes", "writer_held", "counts",
		"scanned_bytes", "dedup_scope"})
	if err != nil {
		return err
	}
	if _, ok := m["next_cursor"]; ok {
		if er.x.NextCursor, err = m.str("next_cursor"); err != nil || er.x.NextCursor == "" {
			return errors.New("next_cursor: not a cursor")
		}
	}
	if er.x.EndReached, err = m.flag("end_reached"); err != nil {
		return err
	}
	if err := er.readCounts(m); err != nil {
		return err
	}
	er.trailer = true
	return nil
}

// readCounts checks the trailer's flags and counts, and refuses counts of
// records other than the ones read.
func (er *evidenceReader) readCounts(m members) error {
	if _, err := m.flag("writer_held"); err != nil {
		return err
	}
	for _, name := range []string{"tail_bytes", "scanned_bytes"} {
		if _, err := m.count(name); err != nil {
			return err
		}
	}
	all := []string{"event", "gap", "duplicate"}
	c, err := object(m["counts"], all, all)
	if err != nil {
		return fmt.Errorf("counts: %w", err)
	}
	for _, name := range all {
		if n, err := c.count(name); err != nil || n != er.counts[name] {
			return fmt.Errorf("counts: %s does not count the records read", name)
		}
	}
	return nil
}
