package listenerauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/guardana/control/pkg/contract"
)

// FileVersion is the token file's first line.
const FileVersion = "listener-tokens/v1alpha1"

// The token file's bounds: its lines, the format line included, its bytes,
// and the bytes of one principal id.
const (
	MaxLines        = 1024
	MaxFileBytes    = 256 << 10
	MaxPrincipalLen = 256
)

// expiryLayout is a line's expiry: UTC, to the second, nothing else.
const expiryLayout = "2006-01-02T15:04:05Z"

const digestPrefix = "sha256:"

// Line is one token line: the principal a token names, the SHA-256 of that
// token and the instant from which the line no longer authenticates.
type Line struct {
	PrincipalID string
	Digest      [32]byte
	Expires     time.Time
}

// Parse reads a token file's text: the format line, then one line per token
// of a principal id, the token's digest and its expiry, separated by one
// space, every line ending in a newline. A principal may have several lines;
// a digest given twice is ErrDuplicate, and anything else this format does
// not hold is ErrFormat. No refusal spells a digest.
func Parse(raw []byte) ([]Line, error) {
	if len(raw) > MaxFileBytes {
		return nil, fmt.Errorf("%w: more than %d bytes", ErrFormat, MaxFileBytes)
	}
	body, ok := bytes.CutSuffix(raw, []byte("\n"))
	if !ok {
		return nil, fmt.Errorf("%w: the last line has no newline", ErrFormat)
	}
	text := strings.Split(string(body), "\n")
	switch {
	case len(text) > MaxLines:
		return nil, fmt.Errorf("%w: more than %d lines", ErrFormat, MaxLines)
	case text[0] != FileVersion:
		return nil, fmt.Errorf("%w: the first line is not %s", ErrFormat, FileVersion)
	case len(text) == 1:
		return nil, fmt.Errorf("%w: no token line", ErrFormat)
	}
	lines := make([]Line, 0, len(text)-1)
	first := make(map[[32]byte]int, len(text)-1)
	for i, t := range text[1:] {
		at := i + 2
		l, err := parseLine(t)
		if err != nil {
			return nil, fmt.Errorf("%w: line %d: %w", ErrFormat, at, err)
		}
		if prior, seen := first[l.Digest]; seen {
			return nil, fmt.Errorf("%w: lines %d and %d", ErrDuplicate, prior, at)
		}
		first[l.Digest] = at
		lines = append(lines, l)
	}
	return lines, nil
}

func parseLine(t string) (Line, error) {
	fields := strings.Split(t, " ")
	if len(fields) != 3 {
		return Line{}, fmt.Errorf("%d fields separated by one space, want 3: a principal id, a digest and an expiry", len(fields))
	}
	id, digest, expiry := fields[0], fields[1], fields[2]
	if len(id) > MaxPrincipalLen {
		return Line{}, fmt.Errorf("the principal id is %d bytes, more than %d", len(id), MaxPrincipalLen)
	}
	if err := contract.CheckID(id); err != nil {
		return Line{}, fmt.Errorf("the principal id: %w", err)
	}
	var l Line
	l.PrincipalID = id
	hexDigits, ok := strings.CutPrefix(digest, digestPrefix)
	if !ok || len(hexDigits) != 2*len(l.Digest) || strings.ToLower(hexDigits) != hexDigits {
		return Line{}, fmt.Errorf("the digest is not %s and 64 lower-case hex digits", digestPrefix)
	}
	if _, err := hex.Decode(l.Digest[:], []byte(hexDigits)); err != nil {
		return Line{}, fmt.Errorf("the digest is not %s and 64 lower-case hex digits", digestPrefix)
	}
	if l.Digest == sha256.Sum256(nil) {
		return Line{}, fmt.Errorf("the digest is the SHA-256 of the empty token, which no request may present")
	}
	expires, err := time.Parse(expiryLayout, expiry)
	if err != nil || expires.Format(expiryLayout) != expiry {
		return Line{}, fmt.Errorf("the expiry is not YYYY-MM-DDTHH:MM:SSZ")
	}
	l.Expires = expires
	return l, nil
}

// TokenFile is the authenticator of KindTokenFile over the lines it was
// given, which it never reads again.
type TokenFile struct {
	lines      []Line
	principals int
	clock      func() time.Time
	compare    func(a, b []byte) int
	refusals   atomic.Uint64
}

var _ Authenticator = (*TokenFile)(nil)

// New is the authenticator over lines, judging each line's expiry by clock.
func New(lines []Line, clock func() time.Time) (*TokenFile, error) {
	if clock == nil {
		return nil, ErrNoClock
	}
	if len(lines) == 0 {
		return nil, fmt.Errorf("%w: no token line", ErrFormat)
	}
	names := make(map[string]bool, len(lines))
	for _, l := range lines {
		names[l.PrincipalID] = true
	}
	return &TokenFile{lines: append([]Line(nil), lines...), principals: len(names), clock: clock, compare: subtle.ConstantTimeCompare}, nil
}

// Authenticate compares the token's digest with every line's, whichever
// matches, so the time it takes does not tell where a line stands. A token
// no line names, the empty token and a token whose line's expiry has come are
// Refused; a call whose context is done is Unavailable.
func (t *TokenFile) Authenticate(ctx context.Context, bearer string) Answer {
	if ctx.Err() != nil {
		return Answer{}
	}
	sum := sha256.Sum256([]byte(bearer))
	found := -1
	for i := range t.lines {
		if t.compare(sum[:], t.lines[i].Digest[:]) == 1 {
			found = i
		}
	}
	if bearer == "" || found < 0 || !t.clock().Before(t.lines[found].Expires) {
		t.refusals.Add(1)
		return Answer{State: Refused}
	}
	l := t.lines[found]
	return Answer{State: Authenticated, PrincipalID: l.PrincipalID, Expires: l.Expires}
}

// Names reports whether a line of t names the principal id and has not
// expired at now.
func (t *TokenFile) Names(id string, now time.Time) bool {
	for _, l := range t.lines {
		if l.PrincipalID == id && now.Before(l.Expires) {
			return true
		}
	}
	return false
}

// LineOf is the number of the first line of t naming the principal id,
// counted in the file Parse read with the format line as line 1, and false
// when no line names it.
func (t *TokenFile) LineOf(id string) (int, bool) {
	for i, l := range t.lines {
		if l.PrincipalID == id {
			return i + 2, true
		}
	}
	return 0, false
}

// Status names the kind, the distinct principals of the lines and the
// tokens refused so far.
func (t *TokenFile) Status() Status {
	return Status{Kind: KindTokenFile, Principals: t.principals, Refusals: t.refusals.Load()}
}
