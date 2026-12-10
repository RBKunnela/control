package reviewlog

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/guardana/control/internal/recordlog"
	"github.com/guardana/control/internal/reviewlog/review"
	"github.com/guardana/control/internal/segmentlog"
)

// LogKind names the records a reviews log holds in its manifest, so a reader
// or writer of another kind refuses one.
const LogKind = "reviews"

// The bounds a log opens with when its Config gives none. Past MaxBytes an
// append is refused with recordlog.ErrBudget, and as a reviews log is never
// pruned, the log takes no more reviews.
const (
	DefaultSegmentBytes int64 = 8 << 20
	DefaultMaxBytes     int64 = 1 << 30
)

// Error is a refusal by this package, matched with errors.Is.
type Error string

func (e Error) Error() string { return string(e) }

// The refusals.
const (
	// ErrDamaged is a log a line of which is no review this format reads, is
	// of another tenant or project than the log, is of another authority
	// than its first line, or makes a revision its target's earlier lines do
	// not lead to.
	ErrDamaged Error = "reviewlog: the log is damaged"
	// ErrBinding is a review of another tenant or project than the log.
	ErrBinding Error = "reviewlog: a review of another tenant or project than the log"
	// ErrConflict is a review over a revision its target has moved past:
	// another review was written over the same base first.
	ErrConflict Error = "reviewlog: the target is past the revision the review was written over"
	// ErrUnknownBase is a review over a revision the log does not hold.
	ErrUnknownBase Error = "reviewlog: the log does not hold the revision the review was written over"
	// ErrClosed is a call on a log that was closed.
	ErrClosed Error = "reviewlog: the log is closed"
	// ErrLocked is a log another writer holds.
	ErrLocked Error = "reviewlog: another writer holds the log"
	// ErrSigned is a claim, or a review signed under another roster, written
	// to a log whose reviews are signed under a roster.
	ErrSigned Error = "reviewlog: the log holds reviews signed under a roster, and a review written to it is signed under the same roster"
	// ErrClaimed is a signed review written to a log of claims: no operator
	// signs over a revision nobody vouched for.
	ErrClaimed Error = "reviewlog: the log holds claimed reviews, and a signed review starts a log of its own"
	// ErrPruned is a log whose manifest names a pruned segment. No command
	// prunes a reviews log, as a review's revision needs every review before
	// it.
	ErrPruned Error = "reviewlog: segments of the log were pruned, and a review's revision needs every review before it"
)

// Config is what a log opens with.
type Config struct {
	// Dir is the log's directory, created mode 0700 when absent.
	Dir string
	// Tenant and Project bind the log and every review it takes.
	Tenant, Project string
	// LogID is the id a log Open makes is named by, of the form NewLogID
	// draws, and any other is refused; empty draws one. A log that exists
	// keeps its own.
	LogID string
	// SegmentBytes and MaxBytes bound a live segment before it is sealed and
	// the whole log; both zero are the defaults.
	SegmentBytes, MaxBytes int64
	// Now dates seals; nil is the system clock.
	Now func() time.Time
}

// Log appends reviews to a reviews log, held until Close.
type Log struct {
	mu              sync.Mutex
	rl              recordlog.Log
	heads           map[string]head
	bound           binding
	tenant, project string
	failed          error
}

// head is a target's latest revision in a log and the digest of its line.
type head struct {
	revision int64
	digest   string
}

// binding is the authority every review of a log is written under, as its
// first review was: a claim, or a roster's, named by its issuer. Its zero
// value is a log that holds no review yet.
type binding struct {
	kind   review.AuthorityKind
	issuer string
}

func bindingOf(a review.Authority) binding {
	if a.Kind == review.AuthorityRoster {
		return binding{kind: a.Kind, issuer: a.Issuer}
	}
	return binding{kind: a.Kind}
}

// admit refuses a review under a unless the log holds no review yet or a is
// of the log's own authority.
func (b binding) admit(a review.Authority) error {
	got := bindingOf(a)
	switch {
	case b == binding{} || got == b:
		return nil
	case b.kind == review.AuthorityRoster && got.kind == review.AuthorityRoster:
		return fmt.Errorf("%w: the log's reviews are signed under %s, and this one under %s", ErrSigned, strconv.Quote(b.issuer), strconv.Quote(got.issuer))
	case b.kind == review.AuthorityRoster:
		return fmt.Errorf("%w: the log's reviews are signed under %s, and this one is a claim", ErrSigned, strconv.Quote(b.issuer))
	}
	return ErrClaimed
}

// Open opens the log in cfg.Dir and holds it until Close, making it when the
// directory holds none; a log another writer holds is ErrLocked. Every line
// is read, and the open is refused as ErrDamaged when one is no review, is
// of another tenant or project, is of another authority than the first, or
// makes a revision its target's earlier lines do not lead to. A log one of
// whose segments was pruned is ErrPruned, one bound to another tenant or
// project recordlog.ErrBinding, and one of another kind
// recordlog.ErrLogKind.
func Open(cfg Config) (*Log, error) {
	if cfg.Dir == "" || cfg.Tenant == "" || cfg.Project == "" {
		return nil, fmt.Errorf("%w: a reviews log is a directory bound to a tenant and a project", recordlog.ErrConfig)
	}
	id, err := logIDOf(cfg)
	if err != nil {
		return nil, err
	}
	v := &visitor{heads: map[string]head{}, first: map[string]int64{}, tenant: cfg.Tenant, project: cfg.Project}
	rc := recordConfig(cfg.Dir)
	rc.Tenant, rc.Project, rc.LogID, rc.Visit, rc.Now = cfg.Tenant, cfg.Project, id, v.line, cfg.Now
	rc.Bounds.SegmentBytes, rc.Bounds.MaxBytes = cfg.SegmentBytes, cfg.MaxBytes
	if rc.Bounds.SegmentBytes == 0 && rc.Bounds.MaxBytes == 0 {
		rc.Bounds.SegmentBytes, rc.Bounds.MaxBytes = DefaultSegmentBytes, DefaultMaxBytes
	}
	if rc.Now == nil {
		rc.Now = time.Now
	}
	rl, err := segmentlog.Open(rc, segmentlog.Options{OpenLive: openLive})
	if errors.Is(err, segmentlog.ErrLocked) {
		return nil, fmt.Errorf("%w: %w", ErrLocked, err)
	}
	if err != nil {
		return nil, err
	}
	if prunedAny(rl.Manifest()) {
		return nil, errors.Join(ErrPruned, rl.Close())
	}
	if err := v.firstHold(); err != nil {
		return nil, errors.Join(err, rl.Close())
	}
	return &Log{rl: rl, heads: v.heads, bound: v.bound, tenant: cfg.Tenant, project: cfg.Project}, nil
}

// recordConfig is the log in dir as its writer and readers open it.
func recordConfig(dir string) recordlog.Config {
	return recordlog.Config{Kind: recordlog.KindSegments, Location: dir, LogKind: LogKind,
		Bounds: recordlog.Bounds{MaxLineBytes: review.MaxLineBytes}}
}

// logIDOf is the id cfg makes a new log with: its own, which must have the
// form NewLogID draws, or one drawn now.
func logIDOf(cfg Config) (string, error) {
	if cfg.LogID == "" {
		return NewLogID()
	}
	digits, ok := strings.CutPrefix(cfg.LogID, "log-")
	if !ok || len(digits) != 32 || strings.Trim(digits, "0123456789abcdef") != "" {
		return "", fmt.Errorf("%w: a reviews log id is \"log-\" and 32 lowercase hex digits", recordlog.ErrConfig)
	}
	return cfg.LogID, nil
}

// NewLogID draws the id of a new reviews log: "log-" and 32 lowercase hex
// digits of system randomness.
func NewLogID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("drawing the log id: %w", err)
	}
	return "log-" + hex.EncodeToString(b[:]), nil
}

// prunedAny reports whether m names a pruned segment or dropped tombstones.
func prunedAny(m recordlog.Manifest) bool {
	_, pruned := m.Counts()
	return pruned > 0 || m.Dropped > 0
}

// visitor reads the lines of a log as its writer opens it.
type visitor struct {
	heads           map[string]head
	first           map[string]int64
	bound           binding
	tenant, project string
	number          int
}

func (v *visitor) line(raw []byte) error {
	_, err := v.judge(raw)
	return err
}

// judge reads raw, a whole line with its newline, as the next line of the
// log.
func (v *visitor) judge(raw []byte) (review.Line, error) {
	v.number++
	l, err := review.ParseLine(raw[:len(raw)-1])
	if err != nil {
		return review.Line{}, fmt.Errorf("%w: line %d: %w", ErrDamaged, v.number, err)
	}
	r := l.Review
	if r.Tenant != v.tenant || r.Project != v.project {
		return review.Line{}, fmt.Errorf("%w: %w: line %d", ErrDamaged, ErrBinding, v.number)
	}
	if err := v.bound.admit(l.Authority); err != nil {
		return review.Line{}, fmt.Errorf("%w: line %d: %w", ErrDamaged, v.number, err)
	}
	v.bound = bindingOf(l.Authority)
	target := r.Target.ID()
	h, known := v.heads[target]
	switch {
	case known && r.Revision != h.revision+1:
		return review.Line{}, fmt.Errorf("%w: line %d makes revision %d of a target at revision %d",
			ErrDamaged, v.number, r.Revision, h.revision)
	case !known:
		v.first[target] = r.Revision
	}
	v.heads[target] = head{revision: r.Revision, digest: l.Digest}
	return l, nil
}

// firstHold refuses a target whose first review the log holds makes a
// revision past 1.
func (v *visitor) firstHold() error {
	for target, rev := range v.first {
		if rev != 1 {
			return fmt.Errorf("%w: the first review of %s the log holds makes revision %d", ErrDamaged, strconv.Quote(target), rev)
		}
	}
	return nil
}

// Head is the latest revision of target the log holds, and false when it
// holds none.
func (l *Log) Head(target string) (int64, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	h, ok := l.heads[target]
	return h.revision, ok
}

// Base is the digest of the line revision rev of target is written over, as
// review.LineDigest takes it, and empty for revision 1 of a target the log
// holds no review of. It refuses a revision Append would refuse as
// ErrConflict or ErrUnknownBase.
func (l *Log) Base(target string, rev int64) (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.base(target, rev); err != nil {
		return "", err
	}
	return l.heads[target].digest, nil
}

// Append appends one review's line, as review.MarshalLine writes it, in one
// append that is durable before Append returns. It refuses, writing nothing:
// a line review.ParseLine refuses, as review.ErrMalformed; a review of
// another tenant or project than the log, as ErrBinding; a claim, or a
// review signed under another roster, in a log of reviews signed under a
// roster, as ErrSigned, and a signed review in a log of claims, as
// ErrClaimed; a revision its target has already reached, as ErrConflict; and
// a revision over a base the log does not hold, as ErrUnknownBase. The first
// review a log takes binds it to its authority. An append past the log's
// byte bound is recordlog.ErrBudget.
func (l *Log) Append(ctx context.Context, line []byte) (review.Line, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case l.rl == nil:
		return review.Line{}, ErrClosed
	case l.failed != nil:
		return review.Line{}, l.failed
	case len(line) == 0 || line[len(line)-1] != '\n':
		return review.Line{}, review.ErrMalformed
	}
	parsed, err := review.ParseLine(line[:len(line)-1])
	if err != nil {
		return review.Line{}, err
	}
	r := parsed.Review
	if r.Tenant != l.tenant || r.Project != l.project {
		return review.Line{}, ErrBinding
	}
	if err := l.bound.admit(parsed.Authority); err != nil {
		return review.Line{}, err
	}
	target := r.Target.ID()
	if err := l.base(target, r.Revision); err != nil {
		return review.Line{}, err
	}
	if err := l.rl.Append(ctx, line); err != nil {
		if errors.Is(err, recordlog.ErrFailed) {
			l.failed = err
		}
		return review.Line{}, err
	}
	l.heads[target] = head{revision: r.Revision, digest: parsed.Digest}
	l.bound = bindingOf(parsed.Authority)
	return parsed, nil
}

// base refuses revision rev of target unless the log holds its base.
func (l *Log) base(target string, rev int64) error {
	h, known := l.heads[target]
	switch {
	case known && rev == h.revision+1:
		return nil
	case known && rev <= h.revision:
		return fmt.Errorf("%w: revision %d of %s, which is at revision %d", ErrConflict, rev, strconv.Quote(target), h.revision)
	case known:
		return fmt.Errorf("%w: revision %d of %s, which is at revision %d", ErrUnknownBase, rev, strconv.Quote(target), h.revision)
	case rev == 1:
		return nil
	}
	return fmt.Errorf("%w: revision %d of %s, which the log holds no review of", ErrUnknownBase, rev, strconv.Quote(target))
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
