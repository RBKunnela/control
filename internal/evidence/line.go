package evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
)

// LinkPrefix names the algorithm of a prev_event_digest. A later algorithm
// takes another prefix; what this one means never changes (ADR-0096).
const LinkPrefix = "sha256:"

var (
	// ErrLink reports a link that is not LinkPrefix and 64 lower-case hex
	// digits.
	ErrLink = errors.New("evidence: malformed link")

	// ErrSeal reports an event a Builder will not seal: not the last one it
	// made, sealed already, or one whose predecessor has no line it sealed.
	ErrSeal = errors.New("evidence: the event cannot be sealed")

	// ErrNotCanonical reports a line that reads as an event and is not the
	// bytes EncodeJSONL writes for that event.
	ErrNotCanonical = errors.New("evidence: the line is not the codec's spelling of its event")
)

// LineDigest is the link to line, an evidence line without its line end:
// LinkPrefix and the lower-case hex SHA-256 of exactly those bytes.
func LineDigest(line []byte) string {
	sum := sha256.Sum256(line)
	return LinkPrefix + hex.EncodeToString(sum[:])
}

// CheckLink refuses a link that is neither empty nor spelled as LineDigest
// spells one.
func CheckLink(link string) error {
	if link == "" {
		return nil
	}
	digits, ok := bytes.CutPrefix([]byte(link), []byte(LinkPrefix))
	if !ok || len(digits) != 2*sha256.Size {
		return fmt.Errorf("%w: not %s and %d hex digits", ErrLink, LinkPrefix, 2*sha256.Size)
	}
	for _, c := range digits {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return fmt.Errorf("%w: a digit that is not lower-case hex", ErrLink)
		}
	}
	return nil
}

// Line is one evidence line and the event it holds. The bytes are what every
// hop stores and sends and what the next event's link digests; the event is
// read from them and serves only to admit, label or filter the line. The zero
// Line holds nothing and every sink refuses it.
type Line struct {
	event *controlv1.Event
	raw   []byte
	// chainStart and position place a sealed line in its chain: the digest
	// of the chain's ACTION_PROPOSED line and the line's place from 1. A
	// line no Builder sealed into a chain has neither.
	chainStart string
	position   uint64
}

// Event is the event the line holds. It is shared: a caller reads it and
// never changes it.
func (l Line) Event() *controlv1.Event { return l.event }

// Bytes is the line without its line end. It is shared and clipped, so an
// append to it copies; a caller never writes into it.
func (l Line) Bytes() []byte { return l.raw[:len(l.raw):len(l.raw)] }

// Digest is the link the next event of the same request carries to this line.
func (l Line) Digest() string { return LineDigest(l.raw) }

// ChainStart is the digest of the ACTION_PROPOSED line that starts the chain
// this line was sealed in, empty for a line of no chain its Builder knows.
func (l Line) ChainStart() string { return l.chainStart }

// Position is the line's place in its chain from 1, its ACTION_PROPOSED's
// being 1, and 0 for a line of no chain its Builder knows.
func (l Line) Position() uint64 { return l.position }

// ParseLine reads raw, one evidence line without its line end, as a Line that
// keeps those bytes. It refuses what DecodeJSONL refuses, and also a line
// that no hop could keep byte for byte and still hand every reader one line:
// a line end or a carriage return in it, a rune EncodeJSONL escapes left raw,
// or a JSON null, which the codec reads as an absent member and an export
// reads as malformed. It keeps a spelling another encoder chose, as a spool
// an earlier build wrote holds; CheckCanonical says whether the line is the
// codec's own. The bytes are copied.
func ParseLine(raw []byte) (Line, error) {
	if len(raw) > MaxLineBytes {
		return Line{}, fmt.Errorf("%w: %d bytes, limit %d", ErrLineTooLong, len(raw), MaxLineBytes)
	}
	if bytes.ContainsAny(raw, "\r\n") {
		return Line{}, fmt.Errorf("%w: a line end inside the line", ErrMalformedLine)
	}
	var escaped bytes.Buffer
	escapeLine(&escaped, raw)
	if !bytes.Equal(escaped.Bytes(), raw) {
		return Line{}, fmt.Errorf("%w: a rune the encoder escapes is raw", ErrMalformedLine)
	}
	event, err := decodeLine(raw)
	if err != nil {
		return Line{}, err
	}
	if HoldsNull(raw) {
		return Line{}, fmt.Errorf("%w: a null", ErrMalformedLine)
	}
	return Line{event: event, raw: bytes.Clone(raw)}, nil
}

// CheckCanonical refuses, with ErrNotCanonical, a line whose bytes are not
// the ones EncodeJSONL writes for the event it holds. Only such a line reads
// the same to a reader that keys on member names or trims a line before it
// digests it. The refusal names nothing the line holds.
func CheckCanonical(l Line) error {
	if l.event == nil {
		return fmt.Errorf("%w: %w", ErrNotCanonical, ErrNoEvent)
	}
	var buf bytes.Buffer
	if err := EncodeJSONL(&buf, []*controlv1.Event{l.event}); err != nil {
		return fmt.Errorf("%w: the codec cannot write its event", ErrNotCanonical)
	}
	if !bytes.Equal(bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}), l.raw) {
		return ErrNotCanonical
	}
	return nil
}

// HoldsNull reports whether JSON holds a null, which protojson reads as an
// absent member.
func HoldsNull(line []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(line))
	for {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		if tok == nil {
			return true
		}
	}
}

// Seal stamps event's link and encodes it as the line a sink stores. event is
// the last one this Builder made, after its producer cleared what it does not
// record and before any sink saw it; its prev_event_digest becomes the digest
// of the line Seal last returned, empty for the trail's first, and the next
// event links to the line returned here.
//
// The links of ids and of digests stay one sequence: Seal refuses, with
// ErrSeal, an event that is not the last this Builder made, the same message
// and not an equal one, one sealed already, and every event once one was made
// and never sealed, so no event links to a line other than the one sealed
// before it. A line that cannot be encoded advances nothing, and every event
// after it is refused for that reason. A line sealed and then refused by a sink still
// advances the link, as prev_event_id advances when the event is built: the
// next event names, by id and by digest, the line nobody stored.
func (b *Builder) Seal(event *controlv1.Event) (Line, error) {
	switch {
	case event == nil:
		return Line{}, fmt.Errorf("%w: %w", ErrSeal, ErrNilEvent)
	case event != b.last:
		return Line{}, fmt.Errorf("%w: not the last event this builder made", ErrSeal)
	case !b.pending:
		return Line{}, fmt.Errorf("%w: sealed already", ErrSeal)
	case b.skipped:
		return Line{}, fmt.Errorf("%w: an event before it has no line", ErrSeal)
	case event.GetRequestId() != b.ids.RequestID || event.GetProjectId() != b.ids.ProjectID ||
		event.GetTenantId() != b.ids.TenantID:
		return Line{}, fmt.Errorf("%w: the event names another trail", ErrSeal)
	}
	sealed := proto.CloneOf(event)
	sealed.PrevEventDigest = b.link
	var buf bytes.Buffer
	if err := EncodeJSONL(&buf, []*controlv1.Event{sealed}); err != nil {
		return Line{}, err
	}
	raw := bytes.Clone(bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}))
	event.PrevEventDigest = b.link
	digest := LineDigest(raw)
	b.advanceChain(sealed, digest)
	b.pending, b.link = false, digest
	return Line{event: sealed, raw: raw, chainStart: b.chainStart, position: b.count}, nil
}

// advanceChain counts the line of sealed, whose digest is digest, in its
// chain: an ACTION_PROPOSED linking to nothing starts one at 1, and any
// other line of a known chain takes the next place. A proposal that links to
// a line starts none, so the Builder knows no chain after it.
func (b *Builder) advanceChain(sealed *controlv1.Event, digest string) {
	switch {
	case sealed.GetKind() == controlv1.EventKind_EVENT_KIND_ACTION_PROPOSED && b.link == "":
		b.chainStart, b.count = digest, 1
	case sealed.GetKind() == controlv1.EventKind_EVENT_KIND_ACTION_PROPOSED:
		b.chainStart, b.count = "", 0
	case b.chainStart != "":
		b.count++
	}
}
