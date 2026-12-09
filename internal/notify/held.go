package notify

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/approvals"
)

// viewSuffix names the projection beside a record in an approvals
// directory, whose absence the entry itself reports.
const viewSuffix = ".view.json"

// writable judges an entry for this account; a test stands in for another
// account with its own.
var writable = writableHere

// ids are a process's effective and real user and group ids.
type ids struct{ euid, uid, egid, gid int }

// processIDs reads this process's ids; a test stands in for another
// identity with its own.
var processIDs = func() ids { return ids{os.Geteuid(), os.Getuid(), os.Getegid(), os.Getgid()} }

// readHeld refuses an approvals directory this account may write, or holding
// an entry it may write, then lists the directory read-only and returns the
// reader each hold is judged again through before its notice. Under the
// directory authority write access is the approval authority, which a
// notifier must not hold.
func readHeld(ctx context.Context, dir string) (*approvals.Reader, approvals.Listing, error) {
	if err := checkNotWritable(dir); err != nil {
		return nil, approvals.Listing{}, err
	}
	r, err := approvals.OpenReader(dir)
	if err != nil {
		return nil, approvals.Listing{}, fmt.Errorf("the approvals directory %s: %w", dir, err)
	}
	l, err := r.List(ctx)
	if err != nil {
		return nil, approvals.Listing{}, fmt.Errorf("the approvals directory %s: %w", dir, errors.Join(err, r.Close()))
	}
	return r, l, nil
}

// checkIdentity refuses, naming dir, a process whose write access the judge
// cannot tell: root, which may write anything, and a set-id process, which
// access(2) judges by its real ids rather than the effective ones it writes
// with. The judge reads the mode bits and access(2) under equal ids, so a
// capability such as CAP_DAC_OVERRIDE, or an ACL access(2) does not apply,
// can still grant a write it does not see.
func checkIdentity(dir string) error {
	p := processIDs()
	switch {
	case p.euid == 0:
		return fmt.Errorf("%w: %s: this process runs as root", ErrHeldWritable, dir)
	case p.euid != p.uid || p.egid != p.gid:
		return fmt.Errorf("%w: %s: this process's effective and real ids differ", ErrHeldWritable, dir)
	}
	return nil
}

// checkNotWritable refuses, naming the path, a process checkIdentity
// refuses, a directory this account may write, or a regular file or
// directory in it this account may write.
func checkNotWritable(dir string) error {
	if err := checkIdentity(dir); err != nil {
		return err
	}
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("the approvals directory: %w", err)
	}
	if err := judgeNotWritable(dir, info); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("the approvals directory: %w", err)
	}
	for _, e := range entries {
		if !e.Type().IsRegular() && !e.IsDir() {
			continue
		}
		path := filepath.Join(dir, e.Name())
		info, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("the approvals directory: %w", err)
		}
		if err := judgeNotWritable(path, info); err != nil {
			return err
		}
	}
	return nil
}

func judgeNotWritable(path string, info os.FileInfo) error {
	can, err := writable(path, info)
	switch {
	case err != nil:
		return fmt.Errorf("%w: %s: %w", ErrHeldWritable, path, err)
	case can:
		return fmt.Errorf("%w: %s", ErrHeldWritable, path)
	}
	return nil
}

// heldCalls delivers each pending, unexpired call of the listing that the
// held list has not marked. A plane that did not hold the directory when it
// was listed, or holds it no longer when this phase starts or before a
// notice is sent, is one Failure and nothing more is announced: an answer
// may wait in the plane's inbox, and the next start closes every call it
// held. A name the listing could not read is a Failure, and so is a listing
// it could not finish; so is a pending call whose projection is missing or
// names another approval or digest, since the notice's tool and principal
// come from it.
func (d *deliveries) heldCalls(ctx context.Context, l approvals.Listing) error {
	d.sum.HeldRead = true
	if !l.PlaneRunning {
		d.failed(d.o.HeldDir, ErrPlaneStopped)
		return nil
	}
	if err := d.planeStillRuns(ctx); err != nil {
		return stopped(err)
	}
	records := 0
	for _, p := range l.Problems {
		if strings.HasSuffix(p.Name, viewSuffix) {
			continue
		}
		records++
		d.failed(p.Name, fmt.Errorf("%w: %w", ErrHeld, p.Err))
	}
	if !l.Complete && records == 0 {
		d.failed(d.o.HeldDir, fmt.Errorf("%w: the listing stopped before the last record", ErrHeld))
	}
	for _, e := range l.Entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := d.heldCall(ctx, e); err != nil {
			return stopped(err)
		}
	}
	return nil
}

// errHeldStopped ends the held phase after its Failure was recorded.
var errHeldStopped = errors.New("the held calls stopped")

func stopped(err error) error {
	if errors.Is(err, errHeldStopped) {
		return nil
	}
	return err
}

// planeStillRuns asks whether a plane holds the directory now. When none
// does, or the question cannot be answered, it records one Failure naming
// the directory and returns errHeldStopped.
func (d *deliveries) planeStillRuns(ctx context.Context) error {
	running, err := d.reader.PlaneRunning(ctx)
	switch {
	case err != nil && ctx.Err() != nil:
		return ctx.Err()
	case err != nil:
		d.failed(d.o.HeldDir, fmt.Errorf("%w: %w", ErrHeld, err))
	case !running:
		d.failed(d.o.HeldDir, ErrPlaneStopped)
	default:
		return nil
	}
	return errHeldStopped
}

// heldCall delivers one entry of the listing when it is still due, judging
// it again from its record as it stands right before the notice is made, so
// a call answered, expired or gone since the listing gets nothing.
func (d *deliveries) heldCall(ctx context.Context, e approvals.Entry) error {
	if !d.due(e.Record) {
		return nil
	}
	k := HeldKey(e.Record.ApprovalID)
	if d.s.held.keys[k] {
		d.sum.AlreadyDelivered++
		return nil
	}
	rec, due, err := d.reread(ctx, k, e.Record.ApprovalID)
	if err != nil || !due {
		return err
	}
	a, v := rec.Approval, e.View
	if v == nil || v.ApprovalID != rec.ApprovalID || v.ActionDigest != a.GetActionDigest() {
		d.failed(k, fmt.Errorf("%w: its projection is missing or names another approval", ErrHeld))
		return nil
	}
	line, err := MarshalNotice(Notice{
		Source: SourceHeld, TenantID: rec.Tenant, ProjectID: rec.Project,
		ApprovalID: rec.ApprovalID, ActionDigest: a.GetActionDigest(), ToolName: v.Action, Principal: v.Principal,
		ExpiresAt: a.GetExpiresAt().AsTime().UTC().Format(expiresLayout),
	})
	if err != nil {
		d.failed(k, fmt.Errorf("%w: %w", ErrHeld, err))
		return nil
	}
	if err := d.planeStillRuns(ctx); err != nil {
		return err
	}
	return d.send(ctx, d.s.held, k, line)
}

// reread reads the record of approvalID, keyed k, as it stands now and
// reports whether it is still due, counting an answered or gone record and
// recording one that cannot be read as a Failure.
func (d *deliveries) reread(ctx context.Context, k, approvalID string) (approvals.Record, bool, error) {
	rec, err := d.reader.Held(ctx, approvalID)
	switch {
	case errors.Is(err, approvals.ErrApprovalAnswered):
		d.sum.Answered++
	case errors.Is(err, approvals.ErrNoApproval):
		d.sum.Gone++
	case err != nil && ctx.Err() != nil:
		return approvals.Record{}, false, ctx.Err()
	case err != nil:
		d.failed(k, fmt.Errorf("%w: %w", ErrHeld, err))
	default:
		return rec, d.due(rec), nil
	}
	return approvals.Record{}, false, nil
}

// due counts a record that is answered, or expired at this reading of the
// clock, and reports whether it is neither.
func (d *deliveries) due(rec approvals.Record) bool {
	a := rec.Approval
	switch {
	case a.GetState() != controlv1.ApprovalState_APPROVAL_STATE_PENDING:
		d.sum.Answered++
		return false
	case a.GetExpiresAt() == nil || !d.o.Now().Before(a.GetExpiresAt().AsTime()):
		d.sum.Expired++
		return false
	}
	return true
}
