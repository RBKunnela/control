package listenerauth_test

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/guardana/control/internal/listenerauth"
	"github.com/guardana/control/pkg/contract"
)

// FuzzParse: no input panics the reader, every refusal is ErrFormat or
// ErrDuplicate, and a file it accepts holds lines within every bound, of
// distinct digests, that spell back to the bytes it read.
func FuzzParse(f *testing.F) {
	for _, seed := range [][]byte{
		sample(),
		file(line("alice", "a", "2026-07-01T00:00:00Z"), line("bob", "a", "2026-07-01T00:00:00Z")),
		file("alice " + digestOf("a")),
		file(line("alice", "a", "2026-07-01T00:00:00+01:00")),
		[]byte("listener-tokens/v1alpha1\r\n"),
		file(line("é", "a", "9999-12-31T23:59:59Z")),
		[]byte(""),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		lines, err := listenerauth.Parse(raw)
		if err != nil {
			if !errors.Is(err, listenerauth.ErrFormat) && !errors.Is(err, listenerauth.ErrDuplicate) {
				t.Fatalf("a refusal outside the two sentinels: %v", err)
			}
			return
		}
		if len(raw) > listenerauth.MaxFileBytes || len(lines) == 0 || len(lines) >= listenerauth.MaxLines {
			t.Fatalf("accepted %d bytes in %d lines", len(raw), len(lines))
		}
		if back := spellBack(t, lines); back != string(raw) {
			t.Fatalf("read %q, spells back %q", raw, back)
		}
	})
}

// spellBack is the file lines spell, failing the case on an id out of bound
// or a digest given twice.
func spellBack(t *testing.T, lines []listenerauth.Line) string {
	t.Helper()
	seen := map[[32]byte]bool{}
	spelled := []string{listenerauth.FileVersion}
	for _, l := range lines {
		if len(l.PrincipalID) > listenerauth.MaxPrincipalLen || contract.CheckID(l.PrincipalID) != nil {
			t.Fatalf("accepted the id %q", l.PrincipalID)
		}
		if seen[l.Digest] {
			t.Fatal("accepted one digest twice")
		}
		seen[l.Digest] = true
		spelled = append(spelled, l.PrincipalID+" sha256:"+hex.EncodeToString(l.Digest[:])+" "+l.Expires.UTC().Format(time.RFC3339))
	}
	return strings.Join(spelled, "\n") + "\n"
}
