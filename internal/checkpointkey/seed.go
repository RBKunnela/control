// Package checkpointkey reads and writes the checkpoint key: one line, the
// 32-byte Ed25519 seed in standard padded base64. The format is its own so
// that no approver's key file, a PEM PKCS#8 block, opens as one, and so that
// the plane's binary can sign checkpoints holding no private-key parser but
// this one.
package checkpointkey

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
)

// The names keygen gives the two halves of a checkpoint key.
const (
	PrivateFile = "checkpoint.key"
	PublicFile  = "checkpoint.pub"
)

// seedLineBytes is the length of the seed's base64, without its newline.
const seedLineBytes = 44

// MaxFileBytes bounds a checkpoint key file: the seed line and its newline.
const MaxFileBytes = seedLineBytes + 1

// ErrFormat is a file that is not one seed line: another key format, a PEM
// block among them, or a line that does not re-encode to itself.
var ErrFormat = errors.New("checkpointkey: not a checkpoint key, which is one line holding a 32-byte Ed25519 seed in standard padded base64")

// FormatSeed is the file a checkpoint key is kept in: the seed of key in
// standard padded base64 and a newline.
func FormatSeed(key ed25519.PrivateKey) []byte {
	out := make([]byte, 0, MaxFileBytes)
	out = base64.StdEncoding.AppendEncode(out, key.Seed())
	return append(out, '\n')
}

// ParseSeed reads what FormatSeed writes, with or without the newline, and
// nothing else: the standard decoder skips line breaks and takes stray
// padding bits, so a line is taken only when it re-encodes to itself.
func ParseSeed(raw []byte) (ed25519.PrivateKey, error) {
	line := bytes.TrimSuffix(raw, []byte("\n"))
	if bytes.HasPrefix(line, []byte("-----BEGIN ")) {
		return nil, fmt.Errorf("%w; this is PEM armour", ErrFormat)
	}
	if len(line) != seedLineBytes {
		return nil, ErrFormat
	}
	seed := make([]byte, ed25519.SeedSize+2)
	defer clear(seed)
	n, err := base64.StdEncoding.Decode(seed, line)
	if err != nil || n != ed25519.SeedSize {
		return nil, ErrFormat
	}
	again := make([]byte, 0, seedLineBytes)
	again = base64.StdEncoding.AppendEncode(again, seed[:n])
	if !bytes.Equal(again, line) {
		return nil, ErrFormat
	}
	return ed25519.NewKeyFromSeed(seed[:n]), nil
}
