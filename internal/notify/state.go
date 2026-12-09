package notify

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/guardana/control/internal/files"
)

const (
	markerName    = "notify-state"
	markerBody    = "notify-state 1\n"
	lockName      = "lock"
	deliveredName = "delivered.jsonl"
	digestName    = "log-first-line.sha256"
	throughName   = "log-read-through"

	heldMarkerName    = "notify-held-state"
	heldMarkerBody    = "notify-held-state 1\n"
	heldDeliveredName = "held-delivered.jsonl"
)

// forbidden is the permission bits neither the state directory nor a file
// in it may have: the delivered list says what one account was told.
const forbidden fs.FileMode = 0o077

// state is one state directory, held under its lock for one run. digest is
// the hex SHA-256 of what names the findings log: a log of segments' id, or
// a single-file log's first line, newline included; it is empty while the
// log the state started on held no record. through is the last sealed
// segment of that log a run read through, zero before one did. held is the
// held calls' own list, beside the findings' and never mixed with it, nil
// when the run reads no held call.
type state struct {
	root     *os.Root
	lock     *os.File
	findings *delivered
	held     *delivered
	digest   string
	through  int
	ops      fileOps
}

// delivered is one source's list of delivered keys, open for appending.
type delivered struct {
	rule keyRule
	file *os.File
	size int64
	keys map[string]bool
}

// openState judges and holds the state in dir for findings alone.
func openState(dir string, init bool, ops fileOps) (*state, error) {
	return openStates(dir, init, false, ops)
}

// openStates judges and holds the state in dir, with the held calls' list
// too when held. Init starts each list asked for that has no marker, and is
// ErrInitialised when every one has; without it a missing marker is
// ErrNotInitialised and nothing is created.
func openStates(dir string, init, held bool, ops fileOps) (*state, error) {
	root, err := openDir(dir)
	if err != nil {
		return nil, err
	}
	s := &state{root: root, ops: ops}
	if err := s.open(init, held); err != nil {
		return nil, errors.Join(err, s.close())
	}
	return s, nil
}

func (s *state) open(init, held bool) error {
	startFindings, startHeld, err := s.toStart(init, held)
	if err != nil {
		return err
	}
	if err := s.takeLock(init); err != nil {
		return err
	}
	if startFindings {
		if err := s.start(); err != nil {
			return err
		}
	}
	if startHeld {
		if err := s.startHeld(); err != nil {
			return err
		}
	}
	if err := s.readDigest(); err != nil {
		return err
	}
	if err := s.readThroughMark(); err != nil {
		return err
	}
	if s.findings, err = s.openList(deliveredName, findingKeys); err != nil {
		return err
	}
	if held {
		s.held, err = s.openList(heldDeliveredName, heldKeys)
	}
	return err
}

// toStart says which lists init starts. Without init each list asked for
// must carry its marker. With it, a list whose marker stands is not started
// again, and its marker is read as one this package writes when another list
// is started beside it.
func (s *state) toStart(init, held bool) (startFindings, startHeld bool, err error) {
	if !init {
		return false, false, s.started(held)
	}
	findingsStood, err := s.stands(markerName)
	if err != nil {
		return false, false, err
	}
	heldStood := false
	if held {
		if heldStood, err = s.stands(heldMarkerName); err != nil {
			return false, false, err
		}
	}
	switch {
	case findingsStood && (!held || heldStood):
		return false, false, ErrInitialised
	case findingsStood:
		err = s.checkMarker(markerName, markerBody)
	case heldStood:
		err = s.checkMarker(heldMarkerName, heldMarkerBody)
	}
	return !findingsStood, held && !heldStood, err
}

// started refuses a list asked for whose marker is missing or is not one
// this package writes.
func (s *state) started(held bool) error {
	if err := s.checkMarker(markerName, markerBody); err != nil {
		return err
	}
	if !held {
		return nil
	}
	if err := s.checkMarker(heldMarkerName, heldMarkerBody); err != nil {
		return fmt.Errorf("the held calls' list: %w", err)
	}
	return nil
}

// stands reports whether an entry stands at name.
func (s *state) stands(name string) (bool, error) {
	_, err := s.root.Lstat(name)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	}
	return false, err
}

func (s *state) close() error {
	var errs []error
	for _, l := range []*delivered{s.findings, s.held} {
		if l != nil {
			errs = append(errs, l.file.Close())
		}
	}
	if s.lock != nil {
		errs = append(errs, s.lock.Close())
	}
	return errors.Join(append(errs, s.root.Close())...)
}

func (s *state) checkMarker(name, want string) error {
	body, err := s.readSmall(name, int64(len(want)))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return ErrNotInitialised
	case err != nil:
		return err
	case string(body) != want:
		return fmt.Errorf("%w: %s is not a marker this package writes", ErrState, name)
	}
	return nil
}

// takeLock holds the lock file for the run. Init creates it; a started
// state without one is damaged.
func (s *state) takeLock(init bool) error {
	f, err := s.openIn(lockName, os.O_RDWR)
	if init && errors.Is(err, fs.ErrNotExist) {
		f, err = s.root.OpenFile(lockName, os.O_RDWR|os.O_CREATE|os.O_EXCL|openFlags, 0o600)
	}
	if err != nil {
		return err
	}
	s.lock = f
	return lock(f)
}

// start writes an empty delivered list and an unbound digest, then the
// marker, so a state is started only once both are on disk.
func (s *state) start() error {
	switch _, err := s.root.Lstat(markerName); {
	case err == nil:
		return ErrInitialised
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}
	if err := files.ReplaceIn(s.root, deliveredName, nil, 0o600); err != nil {
		return err
	}
	if err := files.ReplaceIn(s.root, digestName, nil, 0o600); err != nil {
		return err
	}
	return s.createMarker(markerName, markerBody)
}

// startHeld writes an empty held calls' list, then its marker.
func (s *state) startHeld() error {
	switch _, err := s.root.Lstat(heldMarkerName); {
	case err == nil:
		return ErrInitialised
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}
	if err := files.ReplaceIn(s.root, heldDeliveredName, nil, 0o600); err != nil {
		return err
	}
	return s.createMarker(heldMarkerName, heldMarkerBody)
}

func (s *state) createMarker(name, body string) error {
	if err := files.CreateNoReplaceIn(s.root, name, []byte(body), 0o600); err != nil {
		if errors.Is(err, files.ErrExists) {
			return ErrInitialised
		}
		return err
	}
	return nil
}

func (s *state) readDigest() error {
	body, err := s.readSmall(digestName, 2*sha256.Size+1)
	if err != nil {
		return err
	}
	if len(body) == 0 {
		return nil
	}
	d, ok := strings.CutSuffix(string(body), "\n")
	if !ok || !lowerHex(d, 2*sha256.Size) {
		return fmt.Errorf("%w: %s is not a digest this package writes", ErrState, digestName)
	}
	s.digest = d
	return nil
}

// maxThroughDigits bounds the mark: no segment number of a log has more.
const maxThroughDigits = 19

// readThroughMark reads the mark a run left. A state no run marked, as one
// started before the mark was kept, has read through no segment.
func (s *state) readThroughMark() error {
	body, err := s.readSmall(throughName, maxThroughDigits+1)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return err
	}
	d, ok := strings.CutSuffix(string(body), "\n")
	n, perr := strconv.Atoi(d)
	if !ok || perr != nil || n <= 0 || strconv.Itoa(n) != d {
		return fmt.Errorf("%w: %s is not a mark this package writes", ErrState, throughName)
	}
	s.through = n
	return nil
}

// notAhead refuses a mark past through, the log's last sealed segment: a
// state ahead of its log would count a later prune of segments it never
// read as read.
func (s *state) notAhead(through int) error {
	if s.through <= through {
		return nil
	}
	return fmt.Errorf("%w: it is ahead of its log: %s names segment %d and the log is sealed through %d; "+
		"start a new, empty state directory with init, which delivers every alert again", ErrState, throughName, s.through, through)
}

// readThrough records that a run read the log through segment n, when that
// is past the mark.
func (s *state) readThrough(n int) error {
	if n <= s.through {
		return nil
	}
	if err := files.ReplaceIn(s.root, throughName, []byte(strconv.Itoa(n)+"\n"), 0o600); err != nil {
		return err
	}
	s.through = n
	return nil
}

// checkLog refuses a findings log whose identity, as deliveries.all names
// it, is not the one the state recorded, and records it when the state has
// none yet.
func (s *state) checkLog(id []byte) error {
	sum := sha256.Sum256(id)
	got := hex.EncodeToString(sum[:])
	switch {
	case s.digest == got:
		return nil
	case s.digest != "":
		return ErrOtherLog
	}
	if err := files.ReplaceIn(s.root, digestName, []byte(got+"\n"), 0o600); err != nil {
		return err
	}
	s.digest = got
	return nil
}

// openList reads the delivered list name of rule's keys and cuts a tail a
// torn mark left.
func (s *state) openList(name string, rule keyRule) (*delivered, error) {
	f, err := s.openIn(name, os.O_RDWR|os.O_APPEND)
	if err != nil {
		return nil, err
	}
	l, err := readList(f, rule)
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return l, nil
}

func readList(f *os.File, rule keyRule) (*delivered, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > MaxDeliveredBytes {
		return nil, fmt.Errorf("%w: %d bytes, limit %d", ErrTooLarge, info.Size(), MaxDeliveredBytes)
	}
	data := make([]byte, info.Size())
	if _, err := io.ReadFull(io.NewSectionReader(f, 0, info.Size()), data); err != nil {
		return nil, err
	}
	keys, end, err := parseDelivered(data, rule)
	if err != nil {
		return nil, err
	}
	if end < len(data) {
		if err := errors.Join(f.Truncate(int64(end)), f.Sync()); err != nil {
			return nil, err
		}
	}
	l := &delivered{rule: rule, file: f, size: int64(end), keys: make(map[string]bool, len(keys))}
	for _, k := range keys {
		l.keys[k] = true
	}
	return l, nil
}

// room refuses a mark that would take the list past its bound, so it is
// asked before the program runs and a delivery is never left unmarkable.
func (l *delivered) room(key string) error {
	if n := l.size + int64(len(keyLine(key))); n > MaxDeliveredBytes {
		return fmt.Errorf("%w: a mark would take it to %d bytes, limit %d", ErrTooLarge, n, MaxDeliveredBytes)
	}
	return nil
}

// mark appends key to l and forces it to disk. A failure leaves the key
// unmarked, or marked and not known to be on disk; either way the next run
// delivers that record again at most.
func (s *state) mark(l *delivered, key string) error {
	line := keyLine(key)
	n, err := s.ops.write(l.file, line)
	if err == nil && n != len(line) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = s.ops.sync(l.file)
	}
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrMark, key, err)
	}
	l.size += int64(n)
	l.keys[key] = true
	return nil
}

// openIn opens name in the state, refusing anything but a regular file of
// this account that the group and others cannot reach. A root follows a link
// that stays inside the directory whatever the open's flags say, so a link is
// refused by its directory entry, and the descriptor has to be the file that
// entry named.
func (s *state) openIn(name string, flag int) (*os.File, error) {
	before, err := s.root.Lstat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("%w: %s is missing: %w", ErrState, name, err)
	case err != nil:
		return nil, err
	case !before.Mode().IsRegular():
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrState, name)
	}
	f, err := s.root.OpenFile(name, flag|openFlags, 0)
	if err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err == nil && !os.SameFile(before, after) {
		err = fmt.Errorf("%w: another file stood at %s when it was opened", ErrState, name)
	}
	if err == nil {
		err = judge(after)
	}
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

// readSmall reads name whole, refusing one longer than limit bytes.
func (s *state) readSmall(name string, limit int64) ([]byte, error) {
	f, err := s.openIn(name, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err = errors.Join(err, f.Close()); err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%w: %s is longer than this package writes it", ErrState, name)
	}
	return b, nil
}

// openDir opens dir and refuses it unless it is a directory of this account
// that the group and others cannot reach, with no link at its name. The open
// that refuses the link and the root are two opens of one path, so the root
// has to be the directory that was judged.
func openDir(dir string) (*os.Root, error) {
	// A trailing separator would make the open follow a link at the name.
	dir = filepath.Clean(dir)
	d, err := files.OpenDir(dir)
	if err != nil {
		return nil, fmt.Errorf("%w: the directory: %w", ErrState, err)
	}
	judged, err := d.Stat()
	if err = errors.Join(err, d.Close()); err != nil {
		return nil, err
	}
	if err := judge(judged); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	opened, err := root.Stat(".")
	if err == nil && !os.SameFile(judged, opened) {
		err = fmt.Errorf("%w: another directory stood at the name when it was opened", ErrState)
	}
	if err != nil {
		return nil, errors.Join(err, root.Close())
	}
	return root, nil
}

func judge(info fs.FileInfo) error {
	if perm := info.Mode().Perm(); perm&forbidden != 0 {
		return fmt.Errorf("%w: %w: mode %04o", ErrStateMode, files.ErrMode, perm)
	}
	if err := files.CheckOwnedBy(info, os.Geteuid()); err != nil {
		return fmt.Errorf("%w: %w", ErrOwner, err)
	}
	return nil
}
