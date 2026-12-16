package observelog

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1"
	"github.com/guardana/control/internal/observe"
)

// readIndex reads r as whole log lines and returns the index of the
// observations every import report closes and the kind of each source those
// writes name, with the length up to the end of the last report. The observations after it are a write a crash cut before
// its report, so they are read and judged but not indexed. A line that is not
// one record this build reads in the form the codec writes it, a carriage
// return, and an observation id carried with two contents are ErrDamaged: a
// writer of this package leaves none of them, nor a line of a later minor
// of another tenant or project than bound.
func readIndex(r io.Reader, bound *binding) (index, sourceKinds, int64, error) {
	kinds := sourceKinds{}
	ids, committed, err := scanBound(r, bound, kinds.note, nil)
	var fault *lineFault
	var u unreadVersion
	switch {
	case errors.As(err, &u):
		return nil, nil, 0, err
	case errors.As(err, &fault) && errors.Is(fault.cause, bufio.ErrBufferFull):
		return nil, nil, 0, fmt.Errorf("%w: line %d is over %d bytes", ErrDamaged, fault.number, observe.MaxLineBytes)
	case errors.As(err, &fault):
		return nil, nil, 0, fmt.Errorf("%w: line %d: %w", ErrDamaged, fault.number, fault.cause)
	case err != nil:
		return nil, nil, 0, err
	}
	return ids, kinds, committed, nil
}

// lineFault is a line the log's reader refuses: over observe.MaxLineBytes, or
// judged and found damaged. Each caller words it, since only some may repeat
// the cause, which can quote the line.
type lineFault struct {
	number int
	offset int64
	cause  error
}

func (f *lineFault) Error() string {
	return fmt.Sprintf("line %d at byte %d: %v", f.number, f.offset, f.cause)
}

func (f *lineFault) Unwrap() error { return f.cause }

// scanLog judges r as readIndex describes and, when keep is not nil, hands it
// each write's records once the write's import report closes it. A line
// naming a record version this build does not read is ErrVersion, never
// damage. When newer is not nil, a line of a later minor of major 1 is
// skipped and counted there instead, and closes its write when it is an
// import report.
func scanLog(r io.Reader, keep func([]*observev1.Record), newer *int) (index, int64, error) {
	return scanBound(r, nil, keep, newer)
}

// scanBound is scanLog of a log bound to bound, when it is not nil: a line
// of a later minor of another tenant or project is damage, as a line this
// build reads is.
func scanBound(r io.Reader, bound *binding, keep func([]*observev1.Record), newer *int) (index, int64, error) {
	reader := bufio.NewReaderSize(r, observe.MaxLineBytes+1)
	s := &scan{ids: index{}, pending: index{}, keep: keep}
	var offset int64
	for number := 1; ; number++ {
		line, err := reader.ReadSlice('\n')
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			return nil, 0, &lineFault{number: number, offset: offset, cause: err}
		case errors.Is(err, io.EOF) && len(line) == 0:
			return s.ids, s.committed, nil
		case err != nil:
			return nil, 0, fmt.Errorf("reading line %d: %w", number, err)
		}
		record, closes, err := s.ids.read(s.pending, line)
		if bound.refusesLater(err) {
			return nil, 0, fmt.Errorf("%w: %w: line %d", ErrDamaged, ErrBinding, number)
		}
		switch skip, ends := newerLine(err, newer); {
		case skip:
			closes = ends
		case err != nil:
			return nil, 0, lineError(err, number, offset)
		case keep != nil:
			s.write = append(s.write, record)
		}
		offset += int64(len(line))
		if closes {
			s.close(offset)
		}
	}
}

// scan is what scanLog holds between lines: the ids committed and those of
// the write still open, its records for keep, and where the last closed
// write ends.
type scan struct {
	ids, pending index
	keep         func([]*observev1.Record)
	write        []*observev1.Record
	committed    int64
}

// close commits the open write, which ends at offset.
func (s *scan) close(offset int64) {
	s.ids.add(s.pending)
	clear(s.pending)
	s.committed = offset
	if s.keep != nil {
		s.keep(s.write)
		s.write = nil
	}
}

// newerLine reports whether err is a line of a later minor of major 1 that
// a reader counting them in newer skips, and whether that line, an import
// report, closes its write.
func newerLine(err error, newer *int) (skip, closes bool) {
	var u unreadVersion
	if newer == nil || !errors.As(err, &u) || !observe.NewerMinor(u.version) {
		return false, false
	}
	*newer++
	return true, u.record.GetImportReport() != nil
}

// lineError is the refusal of line number at offset: the unreadVersion of a
// version this build does not read, a lineFault for any other.
func lineError(err error, number int, offset int64) error {
	var u unreadVersion
	if errors.As(err, &u) {
		u.number, u.offset = number, offset
		return u
	}
	return &lineFault{number: number, offset: offset, cause: err}
}

// read judges one whole line and adds an observation to pending. It returns
// the line's record and whether it is an import report, which closes its
// write.
func (ids index) read(pending index, line []byte) (*observev1.Record, bool, error) {
	// The form refuses a carriage return anywhere, a string's or not, and a
	// member this build cannot name, which a later minor may carry.
	err := observe.CheckLineForm(line)
	var r *observev1.Record
	if err == nil {
		r, err = observe.UnmarshalLine(line)
	}
	if err != nil {
		if u, ok := unreadVersionOf(line); ok {
			return nil, false, u
		}
		return nil, false, err
	}
	o := r.GetObservation()
	if o == nil {
		return r, true, nil
	}
	h, id := heldOf(o), o.GetObservationId()
	kept, ok := ids[id]
	if !ok {
		kept, ok = pending[id]
	}
	if h.sum == "" || (ok && kept.sum != h.sum) {
		return nil, false, errors.New("an observation id an earlier line carries with other content")
	}
	pending[id] = h
	return r, false, nil
}

// lastLineEnd returns the length of the file up to and including its last
// newline. Only the last observe.MaxLineBytes+1 bytes are read: a writer
// leaves at most observe.MaxLineBytes after the last newline, so a newline
// that is not among them is ErrDamaged. So is a tail that cannot be the start
// of a line the codec writes, which is no write a crash cut.
func lastLineEnd(f io.ReaderAt, size int64) (int64, error) {
	if size == 0 {
		return 0, nil
	}
	window := min(size, int64(observe.MaxLineBytes)+1)
	tail := make([]byte, window)
	if _, err := f.ReadAt(tail, size-window); err != nil {
		return 0, err
	}
	start := bytes.LastIndexByte(tail, '\n') + 1
	switch {
	case start == 0 && size > observe.MaxLineBytes:
		return 0, fmt.Errorf("%w: more than %d bytes follow the last newline", ErrDamaged, observe.MaxLineBytes)
	case start < len(tail) && !torn(tail[start:]):
		return 0, fmt.Errorf("%w: the bytes after the last newline are not the start of a log line", ErrDamaged)
	}
	return size - window + int64(start), nil
}

// openings are the ways a line the codec writes can begin: an object whose
// one member is a record's kind, in its JSON name and with no space, which is
// how protojson compacted spells it.
var openings = func() [][]byte {
	fields := (&observev1.Record{}).ProtoReflect().Descriptor().Fields()
	out := make([][]byte, 0, fields.Len())
	for i := range fields.Len() {
		out = append(out, []byte(`{"`+fields.Get(i).JSONName()+`":`))
	}
	return out
}()

// torn reports whether tail can be what a crash left of a line the codec
// wrote. A whole JSON value can, only when it reads as one record in the
// codec's form: the write was cut between the object and its newline.
// Anything shorter can only when it agrees with one opening as far as either
// goes and is a proper prefix of one JSON value.
func torn(tail []byte) bool {
	if json.Valid(tail) {
		_, err := observe.UnmarshalLine(tail)
		if _, unread := unreadVersionOf(tail); err != nil && unread {
			return true
		}
		return err == nil && observe.CheckLineForm(tail) == nil
	}
	for _, opening := range openings {
		n := min(len(tail), len(opening))
		if bytes.Equal(tail[:n], opening[:n]) {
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

// unreadVersion is a line naming a record version this build does not read:
// a later minor of major 1, which a reader that tolerates it skips, or
// another major, which every reader refuses. It is never damage.
type unreadVersion struct {
	version string
	// record is a later minor's record, with what this build cannot name
	// left out; nil for another major.
	record *observev1.Record
	// number is the line's, 0 for bytes after the last newline.
	number int
	offset int64
}

// Error names the line and the version; the version is repeated only once
// observe.NewerMinor or observe.OtherMajor has held it to digits and a dot.
func (u unreadVersion) Error() string {
	what := "of a major this build does not read"
	if observe.NewerMinor(u.version) {
		what = "a later minor than this build reads"
	}
	where := fmt.Sprintf("line %d, at byte %d", u.number, u.offset)
	if u.number == 0 {
		where = fmt.Sprintf("the line after the last newline, at byte %d", u.offset)
	}
	return fmt.Sprintf("%s: %s: record version %s is %s", ErrVersion, where, strconv.Quote(u.version), what)
}

func (u unreadVersion) Unwrap() error { return ErrVersion }

// refusesLater reports whether err is a line of a later minor whose record is
// of another tenant or project than b; a nil b refuses none.
func (b *binding) refusesLater(err error) bool {
	var u unreadVersion
	return b != nil && errors.As(err, &u) && u.record != nil && b.refuses(u.record)
}

// unreadVersionOf returns, for a line that did not decode, the version this
// build does not read that it is a whole line of, as observe.UnreadLine
// judges it; ok is false for every other line, which stays damage.
func unreadVersionOf(line []byte) (unreadVersion, bool) {
	u, ok := observe.UnreadLine(line)
	if !ok {
		return unreadVersion{}, false
	}
	return unreadVersion{version: u.Version, record: u.Record}, true
}

// unreadTail refuses the bytes of f from end to size, those after its last
// newline, when they are a whole line of a version this build does not
// read: a crash leaves a line short of its newline, but such a line may be
// a later writer's whole write, which is not this writer's to cut. A later
// minor's line of another tenant or project than bound is damage there as
// it is before the last newline.
func unreadTail(f io.ReaderAt, end, size int64, bound *binding) error {
	if end >= size {
		return nil
	}
	tail := make([]byte, size-end)
	if _, err := f.ReadAt(tail, end); err != nil {
		return err
	}
	u, ok := unreadVersionOf(tail)
	switch {
	case !ok:
		return nil
	case bound.refusesLater(u):
		return fmt.Errorf("%w: %w: the line after the last newline, at byte %d", ErrDamaged, ErrBinding, end)
	}
	u.offset = end
	return u
}
