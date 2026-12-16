package checkpointfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/guardana/control/internal/brand"
	"github.com/guardana/control/internal/evidence/checkpoint"
	"github.com/guardana/control/pkg/contract"
)

const (
	// AnchorFormat names the checkpoint anchor.
	AnchorFormat = brand.OTelNamespace + ".checkpoint-anchor"
	// AnchorVersion is the one version this tree writes and reads.
	AnchorVersion = "1.0"
	anchorMajor   = "1"

	// MaxAnchorPlanes bounds an anchor's planes, as a verification bounds
	// its expected planes.
	MaxAnchorPlanes = checkpoint.MaxPlanes
	// MaxAnchorEnvelopes bounds the envelopes one plane's sequence holds in
	// an anchor: more than one is a fork.
	MaxAnchorEnvelopes = 16
	// MaxAnchorBytes bounds the anchor document: room for every plane's
	// envelopes at their bound many times over, and little enough for a
	// reader in any language to hold the document decoded.
	MaxAnchorBytes = 4 << 20
)

// ErrAnchor is a checkpoint anchor this package does not write or read. Its
// text names the member at fault, never what it holds, and the version when
// it is one this reader does not read.
var ErrAnchor = errors.New("checkpointfile: not a checkpoint anchor")

// AnchorPlane is one plane as an anchor is written: the plane, tenant and
// project, its newest sequence, every envelope line held at it, and the
// prune mark, when HasPruneMark, the highest sequence of the plane a prune
// removed.
type AnchorPlane struct {
	Plane, Tenant, Project string
	Sequence               uint64
	Envelopes              [][]byte
	PrunedThrough          uint64
	HasPruneMark           bool
}

// anchorEnd closes the planes, the document and its line.
const anchorEnd = "]}\n"

var (
	anchorMembers      = []string{"format", "version", "planes"}
	anchorPlaneMembers = []string{"plane_id", "tenant_id", "project_id", "sequence", "envelopes", "pruned_through"}
)

// WriteAnchor writes the anchor of planes as one JSON document and a line
// end: its members in a fixed order, the planes in their order, which must
// be strictly ascending by plane id, and each envelope line as it is given.
// It refuses no plane or more than MaxAnchorPlanes, a plane, tenant or
// project that is not an identifier, a plane holding no envelope or more
// than MaxAnchorEnvelopes, a sequence of 0, an envelope line ParseEnvelope
// refuses, and a document past MaxAnchorBytes.
func WriteAnchor(w io.Writer, planes []AnchorPlane) error {
	if len(planes) == 0 || len(planes) > MaxAnchorPlanes {
		return fmt.Errorf("%w: %d planes; an anchor holds 1 to %d", ErrAnchor, len(planes), MaxAnchorPlanes)
	}
	var buf bytes.Buffer
	buf.WriteString(`{"format":`)
	if err := writeString(&buf, AnchorFormat); err != nil {
		return err
	}
	buf.WriteString(`,"version":`)
	if err := writeString(&buf, AnchorVersion); err != nil {
		return err
	}
	buf.WriteString(`,"planes":[`)
	prev := ""
	for i, p := range planes {
		if i > 0 && p.Plane <= prev {
			return fmt.Errorf("%w: planes not in strictly ascending order of plane_id", ErrAnchor)
		}
		if i > 0 {
			buf.WriteByte(',')
		}
		prev = p.Plane
		if err := writeAnchorPlane(&buf, p); err != nil {
			return fmt.Errorf("%w: plane %d: %w", ErrAnchor, i+1, err)
		}
		if buf.Len()+len(anchorEnd) > MaxAnchorBytes {
			return fmt.Errorf("%w: past %d bytes", ErrAnchor, MaxAnchorBytes)
		}
	}
	buf.WriteString(anchorEnd)
	_, err := w.Write(buf.Bytes())
	return err
}

func writeAnchorPlane(buf *bytes.Buffer, p AnchorPlane) error {
	for _, id := range []string{p.Plane, p.Tenant, p.Project} {
		if err := contract.CheckID(id); err != nil {
			return errors.New("a plane, tenant or project that is not an identifier")
		}
	}
	if p.Sequence == 0 || len(p.Envelopes) == 0 || len(p.Envelopes) > MaxAnchorEnvelopes {
		return fmt.Errorf("a sequence of 0, or not 1 to %d envelopes", MaxAnchorEnvelopes)
	}
	for _, m := range []struct{ name, value string }{{`{"plane_id":`, p.Plane}, {`,"tenant_id":`, p.Tenant}, {`,"project_id":`, p.Project}} {
		buf.WriteString(m.name)
		if err := writeString(buf, m.value); err != nil {
			return err
		}
	}
	buf.WriteString(`,"sequence":` + strconv.FormatUint(p.Sequence, 10) + `,"envelopes":`)
	if err := writeEnvelopes(buf, p.Envelopes); err != nil {
		return err
	}
	if p.HasPruneMark {
		if p.PrunedThrough >= p.Sequence {
			return fmt.Errorf("%w: plane %s: pruned_through %d is not below its sequence %d", ErrAnchor, p.Plane, p.PrunedThrough, p.Sequence)
		}
		buf.WriteString(`,"pruned_through":` + strconv.FormatUint(p.PrunedThrough, 10))
	}
	buf.WriteByte('}')
	return nil
}

// writeEnvelopes writes envelope lines as a JSON list, refusing one that does
// not parse.
func writeEnvelopes(buf *bytes.Buffer, lines [][]byte) error {
	buf.WriteByte('[')
	for i, line := range lines {
		if _, err := ParseEnvelope(line); err != nil {
			return fmt.Errorf("envelope %d: %w", i+1, err)
		}
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.Write(line)
	}
	buf.WriteByte(']')
	return nil
}

// writeString writes s as a JSON string without HTML escaping.
func writeString(buf *bytes.Buffer, s string) error {
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return err
	}
	buf.Truncate(buf.Len() - 1)
	return nil
}

// ReadAnchor reads raw as one checkpoint anchor of version 1.0: at most
// MaxAnchorBytes, one JSON object of exactly format, version and planes,
// each member once and none null; 1 to MaxAnchorPlanes planes strictly
// ascending by plane id, each of exactly plane_id, tenant_id, project_id,
// sequence, envelopes and an optional pruned_through; identifiers, a
// sequence from 1, plain decimal counts, and 1 to MaxAnchorEnvelopes
// envelopes ParseEnvelope reads. It checks no signature and reads no
// payload: the verifier holds the anchor to its signed payloads.
func ReadAnchor(raw []byte) (*checkpoint.Anchor, error) {
	if len(raw) > MaxAnchorBytes {
		return nil, fmt.Errorf("%w: past %d bytes", ErrAnchor, MaxAnchorBytes)
	}
	top, err := anchorTop(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAnchor, err)
	}
	var planes []json.RawMessage
	if json.Unmarshal(top["planes"], &planes) != nil || len(planes) == 0 || len(planes) > MaxAnchorPlanes {
		return nil, fmt.Errorf("%w: planes: not a list of 1 to %d", ErrAnchor, MaxAnchorPlanes)
	}
	out := &checkpoint.Anchor{}
	for i, rawPlane := range planes {
		p, err := readAnchorPlane(rawPlane)
		if err == nil && i > 0 && p.Plane <= out.Planes[i-1].Plane {
			err = errors.New("plane_id: not after the plane before it")
		}
		if err != nil {
			return nil, fmt.Errorf("%w: plane %d: %w", ErrAnchor, i+1, err)
		}
		out.Planes = append(out.Planes, p)
	}
	return out, nil
}

// anchorTop is the anchor's top-level members, its format and version
// checked.
func anchorTop(raw []byte) (members, error) {
	top, err := object(raw, anchorMembers, anchorMembers)
	if err != nil {
		return nil, err
	}
	if f, err := top.str("format"); err != nil || f != AnchorFormat {
		return nil, fmt.Errorf("format: not %s", AnchorFormat)
	}
	v, err := top.str("version")
	if err != nil {
		return nil, err
	}
	return top, anchorVersion(v)
}

// anchorVersion refuses every version but 1.0, naming a version of
// MAJOR.MINOR shape: another major, or a minor of 1 this reader does not
// know.
func anchorVersion(v string) error {
	major, minor, ok := strings.Cut(v, ".")
	switch {
	case !ok || !decimal(major) || !decimal(minor):
		return errors.New("version: not MAJOR.MINOR")
	case major != anchorMajor:
		return fmt.Errorf("version %s: major %s is not one this reader reads", v, major)
	case v != AnchorVersion:
		return fmt.Errorf("version %s: a minor this reader does not know; it reads %s", v, AnchorVersion)
	}
	return nil
}

func readAnchorPlane(raw []byte) (checkpoint.Anchored, error) {
	m, err := object(raw, anchorPlaneMembers, anchorPlaneMembers[:5])
	if err != nil {
		return checkpoint.Anchored{}, err
	}
	var p checkpoint.Anchored
	for _, id := range []struct {
		name string
		to   *string
	}{{"plane_id", &p.Plane}, {"tenant_id", &p.Tenant}, {"project_id", &p.Project}} {
		if *id.to, err = m.str(id.name); err != nil || !spelledExactly(m[id.name]) || contract.CheckID(*id.to) != nil {
			return checkpoint.Anchored{}, fmt.Errorf("%s: not an identifier", id.name)
		}
	}
	if p.Sequence, err = m.count("sequence"); err != nil || p.Sequence == 0 {
		return checkpoint.Anchored{}, errors.New("sequence: not a count from 1")
	}
	if _, ok := m["pruned_through"]; ok {
		if p.PrunedThrough, err = m.count("pruned_through"); err != nil {
			return checkpoint.Anchored{}, err
		}
		if p.PrunedThrough >= p.Sequence {
			return checkpoint.Anchored{}, errors.New("pruned_through: not below the anchored sequence")
		}
		p.HasPruneMark = true
	}
	if p.Envelopes, err = anchorEnvelopes(m["envelopes"]); err != nil {
		return checkpoint.Anchored{}, err
	}
	return p, nil
}

// spelledExactly reports whether raw, a JSON string the decoder accepted,
// decodes without a replacement: encoding/json turns a byte that is not
// UTF-8 and the escape of a lone surrogate into U+FFFD, so two spellings
// would name one identifier.
func spelledExactly(raw []byte) bool {
	if !utf8.Valid(raw) {
		return false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		hi, ok := escaped(raw[i:])
		switch {
		case !ok:
			i++
			continue
		case !utf16.IsSurrogate(hi):
			i += 5
			continue
		}
		lo, ok := escaped(raw[i+6:])
		if hi >= 0xDC00 || !ok || lo < 0xDC00 || lo > 0xDFFF {
			return false
		}
		i += 11
	}
	return true
}

// escaped is the code unit of the \uXXXX escape raw starts with, and
// false when raw starts with no such escape.
func escaped(raw []byte) (rune, bool) {
	if len(raw) < 6 || raw[0] != '\\' || raw[1] != 'u' {
		return 0, false
	}
	n, err := strconv.ParseUint(string(raw[2:6]), 16, 16)
	return rune(n), err == nil
}

func anchorEnvelopes(raw json.RawMessage) ([]checkpoint.Envelope, error) {
	var lines []json.RawMessage
	if json.Unmarshal(raw, &lines) != nil || len(lines) == 0 || len(lines) > MaxAnchorEnvelopes {
		return nil, fmt.Errorf("envelopes: not a list of 1 to %d", MaxAnchorEnvelopes)
	}
	out := make([]checkpoint.Envelope, 0, len(lines))
	for i, line := range lines {
		env, err := ParseEnvelope(line)
		if err != nil {
			return nil, fmt.Errorf("envelope %d: %w", i+1, err)
		}
		out = append(out, env)
	}
	return out, nil
}
