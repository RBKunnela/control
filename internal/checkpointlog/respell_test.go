package checkpointlog

import (
	"bytes"
	"crypto/ed25519"
	"regexp"
	"slices"
	"testing"

	"github.com/guardana/control/internal/checkpointfile"
	"github.com/guardana/control/internal/evidence/checkpoint"
)

// respelled is line with a space after its opening brace: the same envelope
// in other bytes.
func respelled(t *testing.T, line []byte) []byte {
	t.Helper()
	out := bytes.Replace(line, []byte(`{"payloadType":`), []byte(`{ "payloadType":`), 1)
	if bytes.Equal(out, line) {
		t.Fatalf("no payloadType to respell in %q", line)
	}
	return out
}

// TestARespelledCheckpointIsADuplicate: the same envelope in other bytes is a
// duplicate, read so again after an open, and the spelling the log holds
// stays the one it took first.
func TestARespelledCheckpointIsADuplicate(t *testing.T) {
	collector := collectorOf(planeA)
	dir := spoolDir(t)
	lines := chain(t, planeA, 2)
	l := openAt(t, dir, collector)
	appendAll(t, l, lines)
	if got, err := l.Keep(t.Context(), respelled(t, lines[1])); err != nil || got != KeptDuplicate {
		t.Errorf("a respelled second: Keep = %v, %v; want a duplicate", got, err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	again := openAt(t, dir, collector)
	defer func() { _ = again.Close() }()
	if got, err := again.Keep(t.Context(), respelled(t, lines[0])); err != nil || got != KeptDuplicate {
		t.Errorf("a respelled first after an open: Keep = %v, %v; want a duplicate", got, err)
	}
	p, err := ReadAfter(dir, 0, 10)
	if err != nil || !slices.EqualFunc(p.Lines, lines, bytes.Equal) {
		t.Errorf("the log holds %d lines, %v; want the two spellings it took first", len(p.Lines), err)
	}
}

// TestAnotherSignatureOrKeyIdAtAHeldSequenceIsAFork: what the comparison
// reads is the payload, the key id and the signature, so a line that differs
// from a held one in its signature alone, or in its key id alone, is a fork.
func TestAnotherSignatureOrKeyIdAtAHeldSequenceIsAFork(t *testing.T) {
	lines := chain(t, planeA, 2)
	env, err := checkpointfile.ParseEnvelope(lines[1])
	if err != nil {
		t.Fatal(err)
	}
	cp, err := checkpoint.Decode(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	resigned, _, err := checkpointfile.Sign(cp, other)
	if err != nil {
		t.Fatal(err)
	}
	keyid := regexp.MustCompile(`"keyid":"[^"]+"`)
	renamed := keyid.ReplaceAll(lines[1], []byte(`"keyid":"another-key"`))
	for name, line := range map[string][]byte{"another signature": resigned, "another key id": renamed} {
		t.Run(name, func(t *testing.T) {
			if bytes.Equal(line, lines[1]) {
				t.Fatal("the line is the held one")
			}
			l := openAt(t, spoolDir(t), collectorOf(planeA))
			defer func() { _ = l.Close() }()
			appendAll(t, l, lines)
			if got, err := l.Keep(t.Context(), line); err != nil || got != KeptFork {
				t.Errorf("Keep = %v, %v; want a fork", got, err)
			}
		})
	}
}
