package findinglog

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	findingv1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1"
)

// lineFault is a line the reader refuses: over MaxLineBytes, or judged and
// found damaged. Its cause can quote the line, so it is worded without it,
// naming at most the field a fieldError names.
type lineFault struct {
	number int
	offset int64
	over   bool
	field  fieldError
}

func (f *lineFault) Error() string {
	switch {
	case f.over:
		return fmt.Sprintf("%s: line %d, at byte %d, is over %d bytes", ErrDamaged, f.number, f.offset, MaxLineBytes)
	case f.field != "":
		return fmt.Sprintf("%s: line %d, at byte %d: %s", ErrDamaged, f.number, f.offset, f.field)
	}
	return fmt.Sprintf("%s: line %d, at byte %d", ErrDamaged, f.number, f.offset)
}

func (f *lineFault) Unwrap() error { return ErrDamaged }

// scanLog reads r as whole lines of a log of kind k and returns the length up to the end of
// the last report, or of the log's header when no report follows it. The
// findings after it are a write a crash cut before its report, so they are
// read and judged but not committed. A line that is not one record in the
// writer's form, a carriage return, a key carried twice, a report whose
// findings written is not the number of findings of its write and a header
// anywhere but the first line of a single-file log, which header says r is,
// are ErrDamaged: the writer leaves none of them. When keep is not nil, it is
// handed the header, then each write's records with their lines, newline
// included, once the write's report closes it.
//
// A line naming a record version this build does not read is ErrVersion,
// never damage. When newer is not nil, a line of a later minor of major 1 is
// skipped and counted there instead: its finding still counts toward its
// write, and its report still closes it.
func scanLog(k logKind, r io.Reader, header bool, keep func([]*findingv1.Record, [][]byte), newer *int) (int64, error) {
	return scanBound(k, r, header, nil, keep, newer)
}

// scanBound is scanLog of a log bound to bound, when it is not nil: a line
// of a later minor of another tenant or project is damage, as a line this
// build reads is.
func scanBound(k logKind, r io.Reader, header bool, bound *binding, keep func([]*findingv1.Record, [][]byte), newer *int) (int64, error) {
	reader := bufio.NewReaderSize(r, MaxLineBytes+1)
	s := &scan{ids: index{}, pending: index{}, keep: keep}
	var offset int64
	for number := 1; ; number++ {
		line, err := reader.ReadSlice('\n')
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			return 0, &lineFault{number: number, offset: offset, over: true}
		case errors.Is(err, io.EOF) && len(line) == 0:
			return s.committed, nil
		case err != nil:
			return 0, fmt.Errorf("reading line %d: %w", number, err)
		}
		record, err := s.ids.read(k, s.pending, s.unread, line, header && number == 1)
		if bound.refusesLater(err) {
			return 0, fmt.Errorf("%w: %w: line %d, at byte %d", ErrDamaged, ErrBinding, number, offset)
		}
		closed := err == nil && endsWrite(record)
		switch skip, ends := s.newerLine(err, newer); {
		case skip:
			closed = ends
		case err != nil:
			return 0, lineError(err, number, offset)
		default:
			s.add(record, line)
		}
		offset += int64(len(line))
		if closed {
			s.close(offset)
		}
	}
}

// scan is what scanLog holds between lines: the keys committed and those of
// the write still open, its records and lines for keep, how many of its
// findings are of a later minor, and where the last closed write ends.
type scan struct {
	ids, pending index
	keep         func([]*findingv1.Record, [][]byte)
	write        []*findingv1.Record
	lines        [][]byte
	unread       int
	committed    int64
}

func (s *scan) add(record *findingv1.Record, line []byte) {
	if s.keep != nil {
		s.write = append(s.write, record)
		s.lines = append(s.lines, bytes.Clone(line))
	}
}

// close commits the open write, which ends at offset.
func (s *scan) close(offset int64) {
	s.ids.add(s.pending)
	clear(s.pending)
	s.unread, s.committed = 0, offset
	if s.keep != nil {
		s.keep(s.write, s.lines)
		s.write, s.lines = nil, nil
	}
}

// newerLine reports whether err is a line of a later minor of major 1 that
// a reader counting them in newer skips, and whether that line closes its
// write; a skipped finding still counts toward its write's report.
func (s *scan) newerLine(err error, newer *int) (skip, ends bool) {
	var u unreadVersion
	if newer == nil || !errors.As(err, &u) || !NewerMinor(u.version) {
		return false, false
	}
	*newer++
	if u.record.GetFindingRecord() != nil {
		s.unread++
	}
	return true, closes(u.record)
}

// lineError is the refusal of line number at offset: ErrVersion for a
// version this build does not read, ErrDamaged for any other.
func lineError(err error, number int, offset int64) error {
	var u unreadVersion
	if errors.As(err, &u) {
		return fmt.Errorf("%w: line %d, at byte %d: %w", ErrVersion, number, offset, u)
	}
	fault := &lineFault{number: number, offset: offset}
	errors.As(err, &fault.field)
	return fault
}

// read judges one whole line of a log of kind k and adds a finding to
// pending. A report must count the findings of its write, pending and the
// unread ones of a later minor, as the writer sets it, and only a line
// header says may be one is the header. A line naming a record version this
// build does not read is an unreadVersion; a later minor's report still
// counts its write.
func (ids index) read(k logKind, pending index, unread int, line []byte, header bool) (*findingv1.Record, error) {
	r, err := unmarshalLineIn(k, line)
	if err != nil {
		return nil, unreadLine(k, len(pending)+unread, line, err)
	}
	if r.GetLogHeader() != nil && !header {
		return nil, fieldError("log_header: not the first line of a single-file log")
	}
	if n, ok := written(r); ok && n != uint64(len(pending)+unread) { //nolint:gosec // G115: two counts of lines, never negative
		return nil, errors.New("a report that miscounts its write")
	}
	f := r.GetFindingRecord()
	if f == nil {
		return r, nil
	}
	fk := keyOf(f)
	_, held := ids[fk]
	_, waiting := pending[fk]
	if held || waiting {
		return nil, errors.New("a key an earlier line carries")
	}
	sum, err := digest(f)
	if err != nil {
		return nil, err
	}
	pending[fk] = sum
	return r, nil
}

// unreadLine is the refusal of a line of a log of kind k that did not decode
// as err: its unreadVersion when it is a whole line of a version this build
// does not read, unless it is a report that does not count the open write's
// findings, which number n; err otherwise.
func unreadLine(k logKind, n int, line []byte, err error) error {
	u, ok := unreadVersionOf(k, line)
	if !ok {
		return err
	}
	if w, report := written(u.record); report && w != uint64(n) { //nolint:gosec // G115: a count of lines, never negative
		return errors.New("a report that miscounts its write")
	}
	return u
}

// endsWrite reports whether r closes a write: a report, or a single-file
// log's header, which precedes the first.
func endsWrite(r *findingv1.Record) bool { return closes(r) || r.GetLogHeader() != nil }

// lastLineEnd returns the length of a log of kind k up to and including its last
// newline. Only the last MaxLineBytes+1 bytes are read: a writer leaves at
// most MaxLineBytes after the last newline, so a newline that is not among
// them is ErrDamaged. So is a tail that cannot be the start of a line the
// writer writes, which is no write a crash cut; header says the file is a
// single-file log, whose first line may be a header.
func lastLineEnd(k logKind, f io.ReaderAt, size int64, header bool) (int64, error) {
	if size == 0 {
		return 0, nil
	}
	window := min(size, int64(MaxLineBytes)+1)
	tail := make([]byte, window)
	if _, err := f.ReadAt(tail, size-window); err != nil {
		return 0, err
	}
	start := bytes.LastIndexByte(tail, '\n') + 1
	end := size - window + int64(start)
	switch {
	case start == 0 && size > MaxLineBytes:
		return 0, fmt.Errorf("%w: more than %d bytes follow the last newline", ErrDamaged, MaxLineBytes)
	case start < len(tail) && !torn(k, tail[start:], header && end == 0):
		return 0, fmt.Errorf("%w: the bytes after the last newline are not the start of a log line", ErrDamaged)
	}
	return end, nil
}

// opening is a way a line a writer writes can begin: an object whose one
// member is a record's kind, in its JSON name and with no space, and the
// name of that member.
type opening struct {
	prefix []byte
	field  string
}

var openings = func() []opening {
	fields := (&findingv1.Record{}).ProtoReflect().Descriptor().Fields()
	out := make([]opening, 0, fields.Len())
	for i := range fields.Len() {
		fd := fields.Get(i)
		out = append(out, opening{prefix: []byte(`{"` + fd.JSONName() + `":`), field: string(fd.Name())})
	}
	return out
}()

// torn reports whether tail can be what a crash left of a line the writer
// of a log of kind k wrote; first says whether it starts a single-file log,
// the one place a header stands. A whole JSON value can, only when it reads as one record
// in the writer's form: the write was cut between the object and its
// newline. Anything shorter can only when it agrees with one opening as far
// as either goes and is a proper prefix of one JSON value.
func torn(k logKind, tail []byte, first bool) bool {
	if json.Valid(tail) {
		r, err := unmarshalLineIn(k, tail)
		if _, unread := unreadVersionOf(k, tail); err != nil && unread {
			return true
		}
		return err == nil && (first || r.GetLogHeader() == nil)
	}
	for _, o := range openings {
		n := min(len(tail), len(o.prefix))
		if bytes.Equal(tail[:n], o.prefix[:n]) && k.opens(o.field, first) {
			return prefixOfOneValue(tail)
		}
	}
	return false
}

// prefixOfOneValue reports whether b is a proper prefix of one JSON value: a
// walk of its tokens meets no syntax error, and ends only because the bytes
// ran out inside that value. A value that closes with bytes after it is not.
func prefixOfOneValue(b []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(b))
	depth := 0
	for {
		tok, err := dec.Token()
		switch {
		case errors.Is(err, io.ErrUnexpectedEOF):
			return true
		case errors.Is(err, io.EOF):
			return depth > 0
		case err != nil:
			return false
		}
		switch tok {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
		if depth == 0 {
			return false
		}
	}
}

// unreadTail refuses the bytes of a log of kind k in f from end to size,
// those after its last newline, when they are a whole line of a version
// this build does not read: a crash leaves a line short of its newline, but
// such a line may be a later writer's whole write, which is not this
// writer's to cut. A later minor's line of another tenant or project than
// bound is damage there as it is before the last newline.
func unreadTail(k logKind, f io.ReaderAt, end, size int64, bound *binding) error {
	if end >= size {
		return nil
	}
	tail := make([]byte, size-end)
	if _, err := f.ReadAt(tail, end); err != nil {
		return err
	}
	u, ok := unreadVersionOf(k, tail)
	switch {
	case !ok:
		return nil
	case bound.refusesLater(u):
		return fmt.Errorf("%w: %w: the line after the last newline, at byte %d", ErrDamaged, ErrBinding, end)
	}
	return fmt.Errorf("%w: the line after the last newline, at byte %d: %w", ErrVersion, end, u)
}
