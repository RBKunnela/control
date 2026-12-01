package findinglog

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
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

// Log appends findings to a findings log of segments, bound to one tenant
// and project, under the record log port. It keys every finding of the
// segments not pruned on its id and verdict with its content digest, so a
// finding written again is counted as a duplicate and one with other content
// as a conflict, and neither is appended; one whose segment was pruned is
// written again.
type Log struct {
	mu     sync.Mutex
	rl     recordlog.Log
	bound  binding
	keys   index
	failed error
}

// Result is what one Write found: the findings it appended, those it did not
// because the log held their id and verdict with the same content, and the
// finding id of each it did not because the log held them with other
// content, in the order given.
type Result struct {
	Written, Duplicates int
	Conflicts           []string
}

// Open opens the log in cfg.Dir and holds it until Close; a log another
// writer holds is ErrLocked. A directory holding no log is made one, named
// by a new random log id. Every line of every segment not pruned is read and
// judged, and the open is refused as ErrDamaged when a line is not one record
// in the writer's form, carries a finding id and verdict another line
// carries, is a header, is of another tenant or project than the log, or is
// not closed by a report. A directory holding the single-file log, as
// segmentlog.DirOf names it, is refused as ErrSingleFile, a log bound to
// another tenant or project as recordlog.ErrBinding, and a log of another
// kind of record, an observation log, as recordlog.ErrLogKind.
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
	v := &visitor{keys: index{}, pending: index{}, bound: l.bound}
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
		return openLiveWith(root, name, ops)
	}})
	if errors.Is(err, segmentlog.ErrLocked) {
		return nil, fmt.Errorf("%w: %w", ErrLocked, err)
	}
	if err != nil {
		return nil, err
	}
	if v.open {
		return nil, errors.Join(fmt.Errorf("%w: a write no report closes before the live segment", ErrDamaged), rl.Close())
	}
	l.rl, l.keys = rl, v.keys
	return l, nil
}

// logKind names the records a findings log holds in its manifest, so an
// observation writer or reader refuses one.
const logKind = "findings"

// recordConfig is the record log in dir as a reader opens it. A findings log
// is of the segments kind: no key selects another until a second kind
// exists.
func recordConfig(dir string) recordlog.Config {
	return recordlog.Config{Kind: recordlog.KindSegments, Location: dir, LogKind: logKind,
		Bounds: recordlog.Bounds{MaxLineBytes: MaxLineBytes}}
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
	keys, pending index
	bound         binding
	// open says a finding was read that no report has closed yet.
	open   bool
	number int
}

func (v *visitor) line(line []byte) error {
	v.number++
	rec, err := v.keys.read(v.pending, line, false)
	if err != nil {
		return fmt.Errorf("%w: line %d of the segments not pruned: %w", ErrDamaged, v.number, err)
	}
	if v.bound.refuses(rec) {
		return fmt.Errorf("%w: %w: line %d of the segments not pruned", ErrDamaged, ErrBinding, v.number)
	}
	v.open = rec.GetSuperviseReport() == nil
	if !v.open {
		v.keys.add(v.pending)
		clear(v.pending)
	}
	return nil
}

// binding is the tenant and project a log is bound to.
type binding struct{ tenant, project string }

// refuses reports whether r is of another tenant or project than b. A
// record of neither kind is refused too: a log of segments holds no header.
func (b binding) refuses(r *findingv1alpha1.Record) bool {
	if f := r.GetFindingRecord(); f != nil {
		return f.GetTenantId() != b.tenant || f.GetProjectId() != b.project
	}
	rep := r.GetSuperviseReport()
	return rep == nil || rep.GetTenantId() != b.tenant || rep.GetProjectId() != b.project
}

// Write appends the findings the log does not hold yet, then report, in one
// append that is durable before Write returns; the report is the commit
// point. A finding whose id and verdict the log or an earlier one of findings
// holds is not appended: a duplicate when its content is the same, a
// conflict when it is not, and the write commits all the same. The report
// written is a copy of report with findings_written set to the findings
// appended.
//
// A finding or a report this log will not write, or none for report,
// refuses the whole call as ErrRecord; one of another tenant or project than
// the log as ErrBinding; and an append past the log's byte bound as
// recordlog.ErrBudget, until an operator prunes. None of them writes
// anything. A log whose live segment changed under it, or that a seal left
// part way, refuses this write and every later one.
func (l *Log) Write(ctx context.Context, findings []*findingv1alpha1.FindingRecord, report *findingv1alpha1.SuperviseReport) (Result, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case l.rl == nil:
		return Result{}, ErrClosed
	case l.failed != nil:
		return Result{}, l.failed
	}
	b, err := l.keys.fresh(findings)
	if err != nil {
		return Result{}, err
	}
	line, err := reportLine(report, b.found.Written)
	if err != nil {
		return Result{}, err
	}
	for i, f := range findings {
		if l.bound.refuses(&findingv1alpha1.Record{Record: &findingv1alpha1.Record_FindingRecord{FindingRecord: f}}) {
			return Result{}, fmt.Errorf("%w: finding %d of the write", ErrBinding, i)
		}
	}
	if l.bound.refuses(&findingv1alpha1.Record{Record: &findingv1alpha1.Record_SuperviseReport{SuperviseReport: report}}) {
		return Result{}, fmt.Errorf("%w: the report of the write", ErrBinding)
	}
	if err := l.rl.Append(ctx, append(b.lines, line...)); err != nil {
		if errors.Is(err, recordlog.ErrFailed) {
			l.failed = err
		}
		return Result{}, err
	}
	l.keys.add(b.added)
	return b.found, nil
}

// reportLine encodes a copy of report with written as its findings written.
func reportLine(report *findingv1alpha1.SuperviseReport, written int) ([]byte, error) {
	if report == nil {
		return nil, fmt.Errorf("%w: no report", ErrRecord)
	}
	r, ok := proto.Clone(report).(*findingv1alpha1.SuperviseReport)
	if !ok {
		return nil, fmt.Errorf("%w: the report does not copy", ErrRecord)
	}
	r.FindingsWritten = uint64(written) //nolint:gosec // G115: a count is never negative
	line, err := marshalLine(&findingv1alpha1.Record{Record: &findingv1alpha1.Record_SuperviseReport{SuperviseReport: r}})
	if err != nil {
		return nil, fmt.Errorf("%w: the report: %w", ErrRecord, err)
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
