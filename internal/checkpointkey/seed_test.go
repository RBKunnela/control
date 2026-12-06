package checkpointkey_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/guardana/control/internal/checkpointkey"
	"github.com/guardana/control/internal/policykey"
)

var key = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x5a}, ed25519.SeedSize))

// TestASeedLineReadsAsItsKey: the line FormatSeed writes reads back as the
// key, with and without its newline, and is 44 characters and a newline.
func TestASeedLineReadsAsItsKey(t *testing.T) {
	raw := checkpointkey.FormatSeed(key)
	if len(raw) != checkpointkey.MaxFileBytes || raw[len(raw)-1] != '\n' {
		t.Fatalf("the seed file is %q", raw)
	}
	for _, in := range [][]byte{raw, bytes.TrimSuffix(raw, []byte("\n"))} {
		got, err := checkpointkey.ParseSeed(in)
		if err != nil || !got.Equal(key) {
			t.Errorf("ParseSeed(%q) = %v", in, err)
		}
	}
}

// TestAnythingButOneSeedLineIsRefused: a policy key file, a seed with a
// second newline, a carriage return, padding bits set, no padding, a seed
// one byte short or one or two long, the whole private key, and a line with
// a space are each refused for their format.
func TestAnythingButOneSeedLineIsRefused(t *testing.T) {
	pem, err := policykey.MarshalPrivate(key)
	if err != nil {
		t.Fatal(err)
	}
	line := bytes.TrimSuffix(checkpointkey.FormatSeed(key), []byte("\n"))
	stray := bytes.Clone(line)
	stray[len(stray)-2] = 'b'
	cases := map[string][]byte{
		"a policy key file":   pem,
		"two newlines":        append(bytes.Clone(line), '\n', '\n'),
		"a carriage return":   append(bytes.Clone(line), '\r', '\n'),
		"padding bits set":    stray,
		"no padding":          bytes.TrimRight(line, "="),
		"31 bytes":            []byte(base64.StdEncoding.EncodeToString(key.Seed()[:31])),
		"33 bytes":            []byte(base64.StdEncoding.EncodeToString(append(key.Seed(), 1))),
		"34 bytes":            []byte(base64.StdEncoding.EncodeToString(append(key.Seed(), 1, 2))),
		"64 bytes":            []byte(base64.StdEncoding.EncodeToString(key)),
		"a space inside":      append(append(bytes.Clone(line[:20]), ' '), line[21:]...),
		"a raw 32-byte seed":  key.Seed(),
		"the empty file":      nil,
		"a line break inside": append(append(bytes.Clone(line[:20]), '\n'), line[20:]...),
	}
	for name, raw := range cases {
		if _, err := checkpointkey.ParseSeed(raw); !errors.Is(err, checkpointkey.ErrFormat) {
			t.Errorf("%s: ParseSeed = %v, want ErrFormat", name, err)
		}
	}
}

// TestASeedLineIsNoPolicyKey: the policy key reader refuses a checkpoint
// key file, so neither reader opens the other's.
func TestASeedLineIsNoPolicyKey(t *testing.T) {
	if _, err := policykey.ParsePrivate(checkpointkey.FormatSeed(key)); err == nil {
		t.Error("ParsePrivate opened a checkpoint key file")
	}
}
