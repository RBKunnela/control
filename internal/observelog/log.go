package observelog

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1"
	"github.com/guardana/control/internal/observe"
	"github.com/guardana/control/internal/recordlog"
	"github.com/guardana/control/internal/segmentlog"
	"google.golang.org/protobuf/proto"
)

// The bounds a log opens with when its Config gives none.
const (
	DefaultSegmentBytes int64 = 64 << 20
	DefaultMaxBytes           = MaxLogBytes
)

// Config is what a log opens with.
type Config struct {
	// Dir is the log's directory, created mode 0700 when absent.
	Dir string
	// Tenant and Project bind the log and every record it takes.
	Tenant, Project string
	// SegmentBytes and MaxBytes bound a live segment before it is sealed and
	// the segments not pruned; zero is the default of each.
	SegmentBytes, MaxBytes int64
	// Now dates seals; nil is the system clock.
	Now func() time.Time
}

// Log appends observe records to an observation log of segments, bound to
// one tenant and project, under the record log port. It keeps every
// observation id of the segments not pruned with its content digest, so an
// observation read again is counted as a duplicate and one resent with other
// content as a conflict, and neither is appended; one whose segment was
// pruned is written again.
type Log struct {
	mu     sync.Mutex
	rl     recordlog.Log
	bound  binding
	ids    index
	kinds  sourceKinds
	failed error
}

// Written is what one Write found: the observations it appended, and those
// it did not because the log held their id with the same content or with
// other content.
type Written struct {
	Observations, Duplicates, Conflicts int
}

// Open opens the log in cfg.Dir and holds it until Close; a log another
// writer holds is refused. A directory holding no log is made one, named by
// a new random log id. Every line of every segment not pruned is read and
// judged, and the open is refused as ErrDamaged when a line is not one record
// in the codec's form, carries an observation id another line carries with
// other content, is of another tenant or project than the log, or is not
// closed by an import report. A directory holding the single-file log, as
// segmentlog.DirOf names it, is refused as ErrSingleFile, and a log of
// another kind of record, a findings log, as recordlog.ErrLogKind.
func Open(cfg Config) (*Log, error) { return open(cfg, osOps) }

func open(cfg Config, ops fileOps) (*Log, error) {
	if cfg.Dir == "" {
		return nil, ErrPath
	}
	dir, err := segmentlog.DirOf(cfg.Dir)
	if err != nil {
		return nil, err
	}
	if err := noSingleFile(dir); err != nil {
		return nil, err
	}
	id, err := newLogID()
	if err != nil {
		return nil, err
	}
	l := &Log{bound: binding{tenant: cfg.Tenant, project: cfg.Project}}
	v := &visitor{ids: index{}, kinds: sourceKinds{}, pending: index{}, bound: l.bound}
	rc := recordConfig(dir)
	rc.Tenant, rc.Project, rc.LogID, rc.Visit, rc.Now = cfg.Tenant, cfg.Project, id, v.line, cfg.Now
	rc.Bounds.SegmentBytes, rc.Bounds.MaxBytes = cfg.SegmentBytes, cfg.MaxBytes
	if rc.Bounds.SegmentBytes == 0 && rc.Bounds.MaxBytes == 0 {
		rc.Bounds.SegmentBytes, rc.Bounds.MaxBytes = DefaultSegmentBytes, DefaultMaxBytes
	}
	if rc.Now == nil {
		rc.Now = time.Now
	}
	rl, err := segmentlog.Open(rc, segmentlog.Options{OpenLive: func(root *os.Root, name string) (segmentlog.LiveFile, error) {
		return openLiveWith(root, name, l.bound, ops)
	}})
	if errors.Is(err, segmentlog.ErrLocked) {
		return nil, fmt.Errorf("%w: %w", ErrLocked, err)
	}
	if err != nil {
		return nil, err
	}
	if len(v.write) != 0 {
		return nil, errors.Join(fmt.Errorf("%w: a write no import report closes before the live segment", ErrDamaged), rl.Close())
	}
	l.rl, l.ids, l.kinds = rl, v.ids, v.kinds
	return l, nil
}

// logKind names the records an observation log holds in its manifest, so a
// findings writer or reader refuses one.
const logKind = "observations"

// recordConfig is the record log in dir as a reader opens it. An observation
// log is of the segments kind: no key selects another until a second kind
// exists.
func recordConfig(dir string) recordlog.Config {
	return recordlog.Config{Kind: recordlog.KindSegments, Location: dir, LogKind: logKind,
		Bounds: recordlog.Bounds{MaxLineBytes: observe.MaxLineBytes}}
}

// newLogID draws the name a log made now is given.
func newLogID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("drawing the log id: %w", err)
	}
	return "log-" + hex.EncodeToString(b[:]), nil
}

// noSingleFile refuses a directory holding the single-file log.
func noSingleFile(dir string) error {
	_, err := os.Lstat(filepath.Join(dir, FileName))
	switch {
	case err == nil:
		return fmt.Errorf("%w: %s", ErrSingleFile, strconv.Quote(dir))
	case errors.Is(err, fs.ErrNotExist):
		return nil
	}
	return err
}

// visitor reads the lines of a log as its writer opens it.
type visitor struct {
	ids, pending index
	kinds        sourceKinds
	bound        binding
	write        []*observev1.Record
	number       int
}

func (v *visitor) line(line []byte) error {
	v.number++
	rec, closes, err := v.ids.read(v.pending, line)
	var u unreadVersion
	switch {
	case v.bound.refusesLater(err):
		return fmt.Errorf("%w: %w: line %d", ErrDamaged, ErrBinding, v.number)
	case errors.As(err, &u):
		u.number = v.number
		return fmt.Errorf("%w of the segments not pruned", u)
	case err != nil:
		return fmt.Errorf("%w: line %d: %w", ErrDamaged, v.number, err)
	}
	if v.bound.refuses(rec) {
		return fmt.Errorf("%w: %w: line %d", ErrDamaged, ErrBinding, v.number)
	}
	v.write = append(v.write, rec)
	if closes {
		v.ids.add(v.pending)
		clear(v.pending)
		v.kinds.note(v.write)
		v.write = nil
	}
	return nil
}

// binding is the tenant and project a log is bound to.
type binding struct{ tenant, project string }

// refuses reports whether r is of another tenant or project than b.
func (b binding) refuses(r *observev1.Record) bool {
	if o := r.GetObservation(); o != nil {
		return o.GetTenantId() != b.tenant || o.GetProjectId() != b.project
	}
	ir := r.GetImportReport()
	return ir.GetTenantId() != b.tenant || ir.GetProjectId() != b.project
}

// Write appends the observations the log does not hold yet, then report, in
// one append that is durable before Write returns. An observation whose id
// the log or an earlier one of obs holds is not appended: a duplicate when
// its content digest is the same, a conflict when it is not. The report
// written is a copy of report with those counts added to its own, and the
// runs the conflicts claim to the runs it puts in doubt.
//
// An observation or a report the codec refuses, or none for report, refuses
// the whole call as ErrRecord; one of another tenant or project than the log
// as ErrBinding; one naming a source the log holds records of under another
// kind, or two kinds for one source, as ErrKind; and an append past the
// log's byte bound as recordlog.ErrBudget, until an operator prunes. None of
// them writes anything. A log whose live segment changed under it, or that a
// seal left part way, refuses this write and every later one.
func (l *Log) Write(ctx context.Context, obs []*observev1.Observation, report *observev1.ImportReport) (Written, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case l.rl == nil:
		return Written{}, ErrClosed
	case l.failed != nil:
		return Written{}, l.failed
	}
	b, err := l.ids.fresh(obs)
	if err != nil {
		return Written{}, err
	}
	line, err := reportLine(report, b.found, &b.doubt)
	if err != nil {
		return Written{}, err
	}
	records := batchRecords(obs, report)
	for i, r := range records {
		if l.bound.refuses(r) {
			return Written{}, fmt.Errorf("%w: record %d of the write", ErrBinding, i)
		}
	}
	kinds, err := l.kinds.admit(records)
	if err != nil {
		return Written{}, err
	}
	if err := l.rl.Append(ctx, append(b.lines, line...)); err != nil {
		if errors.Is(err, recordlog.ErrFailed) {
			l.failed = err
		}
		return Written{}, err
	}
	l.ids.add(b.added)
	maps.Copy(l.kinds, kinds)
	return b.found, nil
}

// reportLine encodes a copy of report with found's duplicates and conflicts
// added to its counts, and doubt's runs to its runs in doubt. report itself
// must be one the codec writes, so runs in doubt it names in another form
// are refused rather than put in order.
func reportLine(report *observev1.ImportReport, found Written, doubt *observe.Doubt) ([]byte, error) {
	if report == nil {
		return nil, fmt.Errorf("%w: no import report", ErrRecord)
	}
	if _, err := observe.MarshalLine(&observev1.Record{Record: &observev1.Record_ImportReport{ImportReport: report}}); err != nil {
		return nil, fmt.Errorf("%w: the import report: %w", ErrRecord, err)
	}
	r, ok := proto.Clone(report).(*observev1.ImportReport)
	if !ok {
		return nil, fmt.Errorf("%w: the import report does not copy", ErrRecord)
	}
	// Merged before this write's own conflicts are counted, which doubt
	// already names, so they are not read as conflicts that name no run.
	doubt.Merge(r)
	if r.Counts == nil {
		r.Counts = &observev1.ImportCounts{}
	}
	r.Counts.Duplicate += uint64(found.Duplicates) //nolint:gosec // G115: a count is never negative
	r.Counts.Conflict += uint64(found.Conflicts)   //nolint:gosec // G115: a count is never negative
	doubt.Fill(r)
	line, err := observe.MarshalLine(&observev1.Record{Record: &observev1.Record_ImportReport{ImportReport: r}})
	if err != nil {
		return nil, fmt.Errorf("%w: the import report: %w", ErrRecord, err)
	}
	return line, nil
}

// Manifest is the log as it is now.
func (l *Log) Manifest() recordlog.Manifest {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.rl == nil {
		return recordlog.Manifest{}
	}
	return l.rl.Manifest()
}

// Close releases the log. A second Close does nothing.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.rl == nil {
		return nil
	}
	err := l.rl.Close()
	l.rl = nil
	return err
}
