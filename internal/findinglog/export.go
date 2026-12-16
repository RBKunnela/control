package findinglog

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"

	findingv1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1"
	"github.com/guardana/control/internal/brand"
	"github.com/guardana/control/internal/files"
	"github.com/guardana/control/internal/lineexport"
	"github.com/guardana/control/internal/recordlog"
	"github.com/guardana/control/internal/segmentlog"
)

const (
	// ExportFormat names the format ExportFile writes.
	ExportFormat = brand.OTelNamespace + ".findings-export"
	// ExportVersion is the format's version, unstable as the records are.
	ExportVersion = "0.3"

	// DefaultExportLimit is the records an export writes when not told.
	DefaultExportLimit = 1000
	// MaxExportLimit is the most records one export writes.
	MaxExportLimit = 100_000
)

// Record types, gap reasons and identities, as the export spells them.
const (
	typeFinding     = "finding_record"
	typeReport      = "supervise_report"
	typeImport      = "import_report"
	gapMalformed    = "malformed"
	gapVersion      = "unsupported_version"
	gapConflict     = "conflicting_finding"
	identityLogID   = "log_id"
	identityContent = "content"
	identityNone    = "none"
)

// The export's refusals. Each is returned before a byte is written.
const (
	// ErrExportQuery is a limit or a byte bound out of range.
	ErrExportQuery Error = "findinglog: the export query is out of range"
	// ErrCursorMalformed is a cursor not spelled as an export spells one.
	ErrCursorMalformed Error = "findinglog: not a cursor an export writes"
	// ErrCursorOtherLog is a cursor of another log: another first line, so
	// for a log with a header another log id, or no segment of this log.
	ErrCursorOtherLog Error = "findinglog: the cursor is of another log"
	// ErrCursorExpired is a cursor naming a segment of a log that was
	// pruned.
	ErrCursorExpired Error = "findinglog: cursor expired: the segment it names was pruned"
	// ErrCursorPastEnd is a cursor past the end of the last committed write.
	ErrCursorPastEnd Error = "findinglog: the cursor is past the last committed write"
	// ErrCursorOffLine is a cursor whose offset does not follow a newline.
	ErrCursorOffLine Error = "findinglog: the cursor is not at the end of a line"
	// ErrCursorChanged is a cursor whose line is not the line ending there.
	ErrCursorChanged Error = "findinglog: the cursor's line is not the line ending there"
	// ErrExportShortRead is a log that no longer holds what it held when the
	// export opened it.
	ErrExportShortRead Error = "findinglog: the log no longer holds what it held when the export opened it"
	// ErrByteBound is a next line longer than the byte bound.
	ErrByteBound Error = "findinglog: the next line is longer than the byte bound"
)

// ExportQuery is where an export starts and how much it writes.
type ExportQuery struct {
	// After is a cursor an earlier export of this log returned; empty starts
	// at the log's first line.
	After string
	// Limit bounds the records written, every type counted.
	Limit int
	// MaxBytes bounds the bytes of whole lines the export reads; 0 is no
	// bound. The judgement of the log before it reads every line.
	MaxBytes int64
}

// queryRecord is the query as the export's header repeats it.
type queryRecord struct {
	After    string `json:"after,omitempty"`
	Limit    int    `json:"limit"`
	MaxBytes int64  `json:"max_bytes,omitempty"`
}

// ExportFile writes the findings log at path as the findings export, JSON
// Lines framed by a header and a trailer, and returns what the trailer said.
//
// The file is opened read only and judged as ReadFile judges it, under no
// lock, and a log ReadFile refuses is refused. The export reads to the end of
// the last write a report committed: the lines after it are a write still
// open, never a record, and with the bytes after the last newline they are
// the trailer's tail, a gap only when no writer holds the log. Each finding
// and each report is a record carrying its line as the log holds it; the
// log's header is none. A cursor names the log by its first line, which in a
// log with a header holds its log id, and the trailer's identity says which:
// "log_id", "content" for a log with no header, or "none" before a line is
// committed.
//
// A refused query, log or cursor writes nothing. An error after the header
// leaves the output without its trailer.
func ExportFile(path string, q ExportQuery, w io.Writer) (lineexport.Trailer, error) {
	if err := q.check(); err != nil {
		return lineexport.Trailer{}, err
	}
	f, size, err := openToRead(path)
	if err != nil {
		return lineexport.Trailer{}, err
	}
	defer func() { _ = f.Close() }()
	committed, identity, err := judgeCommitted(f, size)
	if err != nil {
		return lineexport.Trailer{}, err
	}
	src := lineexport.Source{Name: path, R: f, Size: size, Identity: identity,
		Committed: func() (int64, error) { return committed, nil },
		Held:      func() (bool, error) { return heldByWriter(f) }}
	return lineexport.Export(exportFormat(), src,
		lineexport.Query{After: q.After, Limit: q.Limit, MaxBytes: q.MaxBytes, Echo: queryRecord(q)}, judgeFileLine, w)
}

func (q ExportQuery) check() error {
	switch {
	case q.Limit < 1 || q.Limit > MaxExportLimit:
		return fmt.Errorf("%w: limit %d, want 1 to %d", ErrExportQuery, q.Limit, MaxExportLimit)
	case q.MaxBytes < 0:
		return fmt.Errorf("%w: byte bound %d", ErrExportQuery, q.MaxBytes)
	}
	return nil
}

func exportFormat() lineexport.Format {
	return lineexport.Format{Name: ExportFormat, Version: ExportVersion, Lines: []string{typeFinding, typeReport, typeImport},
		IDMember: "finding_key", Conflict: gapConflict, MaxLineBytes: MaxLineBytes, PrunedBefore: true,
		Refusals: lineexport.Refusals{
			CursorMalformed: ErrCursorMalformed, CursorOtherFile: ErrCursorOtherLog, CursorPastEnd: ErrCursorPastEnd,
			CursorOffLine: ErrCursorOffLine, CursorChanged: ErrCursorChanged, ShortRead: ErrExportShortRead, ByteBound: ErrByteBound,
			CursorExpired: ErrCursorExpired,
		}}
}

// ExportDir exports the findings log in dir, of either form: a log of
// segments, one segment at a time, as ExportLog does, or the single-file log
// as ExportFile does. A log of segments is the log supervision writes or a
// detector findings log, each record of a write of the one closed by an
// import report among them. A directory holding both, or a segment and no
// manifest, beside the single file or not, is ErrDamaged, and one holding
// neither is ErrNoLog, which matches fs.ErrNotExist too. Nothing is written
// before any of these refusals. dir is judged and read as readDir names it,
// once.
func ExportDir(dir string, q ExportQuery, w io.Writer) (lineexport.Trailer, error) {
	dir, err := readDir(dir)
	if err != nil {
		return lineexport.Trailer{}, err
	}
	single, err := present(filepath.Join(dir, FileName))
	if err != nil {
		return lineexport.Trailer{}, err
	}
	segments, err := present(filepath.Join(dir, segmentlog.ManifestName))
	switch {
	case err != nil:
		return lineexport.Trailer{}, err
	case single && segments:
		return lineexport.Trailer{}, fmt.Errorf("%w: %s holds the single-file log and a log of segments", ErrDamaged, strconv.Quote(dir))
	case single:
		if err := noOrphan(dir); err != nil {
			return lineexport.Trailer{}, err
		}
		return ExportFile(filepath.Join(dir, FileName), q, w)
	case segments:
		return exportSegments(dir, q, w)
	}
	return lineexport.Trailer{}, noLog(dir)
}

// ExportLog exports one segment of the log of segments in dir, the log
// supervision writes or a detector findings log, as ExportFile exports a
// file, holding no lock: with no cursor the first segment not
// pruned, else the one the cursor names. A segment is exported to its last
// report, as ReadLog reads it. A cursor is keyed by the log's id, so one of
// another log is ErrCursorOtherLog, and one of a pruned segment is
// ErrCursorExpired; the trailer's identity is "log_id". The header's
// pruned_before counts the segments before the one exported that are gone.
// A record of another tenant or project than the log is bound to stops the
// export before it, as ErrDamaged, with no trailer. dir is read as readDir
// names it, absolute, and the header names a segment's file there.
func ExportLog(dir string, q ExportQuery, w io.Writer) (lineexport.Trailer, error) {
	dir, err := readDir(dir)
	if err != nil {
		return lineexport.Trailer{}, err
	}
	return exportSegments(dir, q, w)
}

// exportSegments is ExportLog of dir, named as readDir names it.
func exportSegments(dir string, q ExportQuery, w io.Writer) (lineexport.Trailer, error) {
	if err := q.check(); err != nil {
		return lineexport.Trailer{}, err
	}
	bound := &kindBinding{}
	src := lineexport.LogSource{Dir: dir, Identity: identityLogID,
		Open: func() (recordlog.Reader, error) {
			k, err := kindOfLog(dir)
			if err != nil {
				return nil, err
			}
			v, err := segmentlog.Inspect(recordConfigOf(k, dir))
			if err == nil {
				m := v.Manifest()
				*bound = kindBinding{binding: binding{tenant: m.Tenant, project: m.Project}, kind: k}
			}
			return v, err
		},
		Committed: func(r io.ReaderAt, size int64) (func() (int64, error), error) {
			committed, err := segmentCommitted(bound.kind, r, size)
			if err != nil {
				return nil, err
			}
			return func() (int64, error) { return committed, nil }, nil
		}}
	return lineexport.ExportLog(exportFormat(), src,
		lineexport.Query{After: q.After, Limit: q.Limit, MaxBytes: q.MaxBytes, Echo: queryRecord(q)}, bound.judge, w)
}

// segmentCommitted judges the first size bytes of one segment of a log of
// kind k as the writer does and returns where its last committed write
// ends. Duplicates across segments are the writer's to judge at its open; a
// segment alone is judged line by line.
func segmentCommitted(k logKind, r io.ReaderAt, size int64) (int64, error) {
	end, err := lastLineEnd(k, r, size, false)
	if err != nil {
		return 0, err
	}
	var newer int
	committed, err := scanLog(k, io.NewSectionReader(r, 0, end), false, nil, &newer)
	return committed, err
}

// openToRead opens the log file at path read only, as ReadFile does, and
// returns it with its length when opened.
func openToRead(path string) (*os.File, int64, error) {
	if !files.PermissionBits {
		return nil, 0, ErrNoPermissionBits
	}
	named, err := os.Lstat(path)
	switch {
	case err != nil:
		return nil, 0, err
	case !named.Mode().IsRegular():
		return nil, 0, fmt.Errorf("%w: %s", ErrNotRegular, strconv.Quote(path))
	}
	f, err := os.OpenFile(path, os.O_RDONLY|openFlags, 0) //nolint:gosec // G304: the path is the operator's to name, and the descriptor is judged before a byte is read
	if err != nil {
		return nil, 0, err
	}
	info, err := f.Stat()
	if err == nil {
		err = judgeFile(info)
	}
	if err == nil && info.Size() > MaxLogBytes {
		err = fmt.Errorf("%w: %d bytes, limit %d", ErrTooLarge, info.Size(), MaxLogBytes)
	}
	if err != nil {
		return nil, 0, errors.Join(err, f.Close())
	}
	return f, info.Size(), nil
}

// judgeCommitted judges the first size bytes of r as Open does and returns
// where the last committed write ends, and what the first committed line
// says the log's identity rests on.
func judgeCommitted(r io.ReaderAt, size int64) (int64, string, error) {
	end, err := lastLineEnd(kindFindings, r, size, true)
	if err != nil {
		return 0, "", err
	}
	var newer int
	committed, err := scanLog(kindFindings, io.NewSectionReader(r, 0, end), true, nil, &newer)
	if err != nil || committed == 0 {
		return committed, identityNone, err
	}
	first, err := bufio.NewReaderSize(io.NewSectionReader(r, 0, committed), MaxLineBytes+1).ReadSlice('\n')
	if err != nil {
		return 0, "", fmt.Errorf("%w: %w", ErrExportShortRead, err)
	}
	rec, err := unmarshalLine(first)
	switch {
	case err != nil:
		return 0, "", fmt.Errorf("%w: line 1 no longer reads as it did", ErrExportShortRead)
	case rec.GetLogHeader() != nil:
		return committed, identityLogID, nil
	}
	return committed, identityContent, nil
}

// judgeFileLine says what record one committed line of a single-file log
// is; its first line may be the header, which is no record.
func judgeFileLine(l lineexport.Line) lineexport.Verdict {
	v, _ := judgeLine(kindFindings, l, l.Offset == 0)
	return v
}

// kindBinding is the tenant, project and kind of a log of segments an
// export reads.
type kindBinding struct {
	binding
	kind logKind
}

// judge says what record one committed line of a segment of a log bound to
// b is; a log of segments holds no header. A record of another tenant or
// project, which no writer bound to the log leaves, stops the export before
// it.
func (b *kindBinding) judge(l lineexport.Line) lineexport.Verdict {
	v, r := judgeLine(b.kind, l, false)
	if r != nil && b.refuses(r) {
		return lineexport.Verdict{Refuse: fmt.Errorf("%w: %w: the log is bound to tenant %q and project %q",
			ErrDamaged, ErrBinding, b.tenant, b.project)}
	}
	return v
}

// judgeLine says what record one committed line of a log of kind k is,
// header saying whether a header may stand there, and returns the record of
// a line that is a finding or a report. A line of a version this build does
// not read is that gap, returned with a later minor's record as far as this
// build reads it, so a binding judges it as any other; the log was judged
// before the export, so any other gap here is a line changed since.
func judgeLine(k logKind, l lineexport.Line, header bool) (lineexport.Verdict, *findingv1.Record) {
	r, err := unmarshalLineIn(k, l.Bytes)
	if err != nil {
		if u, ok := unreadVersionOf(k, l.Bytes); ok {
			return lineexport.Verdict{Type: lineexport.Gap, Reason: gapVersion}, u.record
		}
	}
	switch {
	case err != nil:
		return lineexport.Verdict{Type: lineexport.Gap, Reason: gapMalformed}, nil
	case r.GetLogHeader() != nil && header:
		return lineexport.Verdict{Pass: true}, nil
	case r.GetLogHeader() != nil:
		return lineexport.Verdict{Type: lineexport.Gap, Reason: gapMalformed}, nil
	case r.GetSuperviseReport() != nil:
		return lineexport.Verdict{Type: typeReport}, r
	case r.GetImportReport() != nil:
		return lineexport.Verdict{Type: typeImport}, r
	}
	f := r.GetFindingRecord()
	sum, err := digest(f)
	var content lineexport.Digest
	if err == nil {
		_, err = hex.Decode(content[:], []byte(sum))
	}
	if err != nil {
		return lineexport.Verdict{Type: lineexport.Gap, Reason: gapMalformed}, nil
	}
	fk := keyOf(f)
	return lineexport.Verdict{Type: typeFinding, ID: fk.id + ":" + fk.verdict.String(), Content: content}, r
}
