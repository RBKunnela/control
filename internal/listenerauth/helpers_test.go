package listenerauth_test

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/guardana/control/internal/listenerauth"
)

// noon is the clock every test judges an expiry by unless it says otherwise.
var noon = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

func fixed(at time.Time) func() time.Time { return func() time.Time { return at } }

// digestOf is the line spelling of token's SHA-256, computed here and not by
// the package under test.
func digestOf(token string) string {
	sum := sha256.Sum256([]byte(token))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// file is a token file of the format line and lines, each ending in a newline.
func file(lines ...string) []byte {
	return []byte(strings.Join(append([]string{"listener-tokens/v1alpha1"}, lines...), "\n") + "\n")
}

// line is one token line of principal for token, expiring at expires.
func line(principal, token, expires string) string {
	return principal + " " + digestOf(token) + " " + expires
}

// sample is a file naming alice twice, for a rotation, and bob once.
func sample() []byte {
	return file(
		line("alice", "alice-first", "2026-07-01T00:00:00Z"),
		line("alice", "alice-second", "2026-08-01T00:00:00Z"),
		line("bob", "bob-only", "2026-06-01T12:00:01Z"),
	)
}

func authenticator(t *testing.T, raw []byte, clock func() time.Time) *listenerauth.TokenFile {
	t.Helper()
	lines, err := listenerauth.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	a, err := listenerauth.New(lines, clock)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return a
}
