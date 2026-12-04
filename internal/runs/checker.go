package runs

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"time"
)

// Checker is a handle on a runs directory that answers whether a token is
// good and writes nothing: no state, lock, carried close or first admission,
// and no lock another handle waits on.
//
// The zero value is not a directory. A token of the right form it answers
// AnswerUnknown.
type Checker struct {
	p *Plane
}

// Answer is what Check says of a token. The zero value is AnswerUnknown.
type Answer uint8

const (
	// AnswerUnknown is a token that could not be judged.
	AnswerUnknown Answer = iota
	// AnswerBad is a token judged and refused.
	AnswerBad
	// AnswerGood is a token of an open run of the tenant and project asked.
	AnswerGood
)

// OpenChecker opens dir as OpenPlane does, refusing what it refuses.
func OpenChecker(dir string) (*Checker, error) {
	p, err := OpenPlane(dir)
	if err != nil {
		return nil, err
	}
	return &Checker{p: p}, nil
}

// OpenSignedChecker opens a signed layout as OpenSignedPlane does, with o's
// judge and owner: state/ has to be this user's, so on a signed layout only
// the plane's account checks a token.
func OpenSignedChecker(dir string, o SignedOptions) (*Checker, error) {
	p, err := OpenSignedPlane(dir, o)
	if err != nil {
		return nil, err
	}
	return &Checker{p: p}, nil
}

// Close releases the handle. A later call answers ErrClosed.
func (c *Checker) Close() error {
	if c == nil || c.p == nil || c.p.d == nil {
		return ErrClosed
	}
	if c.p.st == c.p.d || c.p.st == nil {
		return c.p.d.close()
	}
	return errors.Join(c.p.d.close(), c.p.st.close())
}

// Check answers whether token is good for tenant and project at now: a
// record of its run whose secret's hash it matches in constant time, of that
// tenant and project, not closed, and unexpired at now, where an expiry equal
// to now is expired. On a signed layout the record has to be taken by the
// judge and is refused as the plane's resolve refuses it: an open record of a
// run whose close state/ holds, and a child the plane never admitted below a
// close it carried or a closed ancestor's record the walk reads. A refusal is
// a *Refusal: AnswerUnknown with CauseUnreadable where the directory, a
// record, a judge or state/ could not answer, or this process may not write
// the directory the plane writes in, and AnswerBad with any other cause. A
// record of another tenant or project is AnswerBad before the judge is
// asked, so a judge scoped to the tenant asked does not make it unknown.
func (c *Checker) Check(ctx context.Context, token, tenant, project string, now time.Time) (Answer, error) {
	switch r := c.check(ctx, token, tenant, project, now); {
	case r == nil:
		return AnswerGood, nil
	case r.Cause == CauseUnreadable:
		return AnswerUnknown, r
	default:
		return AnswerBad, r
	}
}

func (c *Checker) check(ctx context.Context, token, tenant, project string, now time.Time) *Refusal {
	if token == "" {
		return refuse(CauseMissing, nil)
	}
	id, secret, err := parseToken(token)
	if err != nil {
		return refuse(CauseMalformed, err)
	}
	if c == nil || c.p == nil {
		return refuse(CauseUnreadable, ErrClosed)
	}
	end, err := c.p.begin(ctx)
	if err != nil {
		return refuse(CauseUnreadable, err)
	}
	defer end()
	stored, r := c.read(id, secret, tenant, project)
	if r != nil {
		return r
	}
	if r := c.standing(ctx, stored); r != nil {
		return r
	}
	if now.IsZero() || !now.Before(stored.Record.ExpiresAt) {
		return refuse(CauseExpired, nil)
	}
	if err := c.p.admissible(stored.Record); err != nil {
		return refuse(CauseUnreadable, err)
	}
	return nil
}

// read is the record of run id when secret is its secret and the run is of
// tenant and project.
func (c *Checker) read(id string, secret []byte, tenant, project string) (SignedRecord, *Refusal) {
	stored, err := c.p.d.readStored(id)
	rec := stored.Record
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return SignedRecord{}, refuse(CauseUnknown, nil)
	case err != nil:
		return SignedRecord{}, refuse(CauseUnreadable, err)
	case !secretMatches(secret, rec.SecretSHA256):
		return SignedRecord{}, refuse(CauseUnknown, nil)
	case rec.Who.TenantID != tenant || rec.Who.ProjectID != project:
		return SignedRecord{}, refuse(CauseIdentity, nil)
	}
	return stored, nil
}

// standing is the plane's standing and its walk above a child, reading what
// the plane would write: a close is refused, never carried.
func (c *Checker) standing(ctx context.Context, stored SignedRecord) *Refusal {
	p, rec := c.p, stored.Record
	if p.signed {
		if _, err := judgeRecord(ctx, stored, p.records, p.judge); err != nil {
			return refuse(CauseUnreadable, err)
		}
	}
	if rec.Closed() {
		return refuse(CauseClosed, nil)
	}
	if err := p.notReplayed(rec); err != nil {
		return closedOrUnreadable(err)
	}
	if err := p.parentStands(ctx, rec, carryNothing); err != nil {
		return closedOrUnreadable(err)
	}
	return nil
}

func carryNothing(string) error { return nil }

// admissible refuses a directory the plane writes in, the unsigned directory
// or state/, that this process may not write: a signed admission writes there,
// and on an unsigned layout, where Resolve writes nothing, a call whose result
// would raise the root's state is blocked before ACTION_STARTED when that raise
// cannot write. It also reads, on a signed layout, what the plane's admission
// reads of the run's root: its lock file, and for a child its state, which is
// refused where it is gone and its lock file is not.
func (p *Plane) admissible(rec Record) error {
	if err := p.st.writable(); err != nil {
		return err
	}
	if !p.signed {
		return nil
	}
	if _, err := p.st.root.Lstat(rec.Root + lockSuffix); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("the state of %s: %w", rec.Root, err)
	}
	if rec.Parent == "" {
		return nil
	}
	_, err := p.readState(rec.Root)
	return err
}

// writable asks the kernel, by name, whether this process may write the
// directory, then holds the name to the directory opened, so the answer is
// never another directory's. access(2) reads the directory's mode, owner and
// mount, and no file in it.
func (d *dir) writable() error {
	if err := mayWrite(d.name); err != nil {
		return fmt.Errorf("%s cannot be written: %w", clip(d.name), err)
	}
	return d.judge()
}
