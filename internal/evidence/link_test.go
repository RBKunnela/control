package evidence_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/evidence"
)

// linkTo is the link to line as ADR-0096 spells it, computed here rather than
// taken from the package under test.
func linkTo(line []byte) string {
	sum := sha256.Sum256(line)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// mustSeal seals event on b and fails the test when it cannot.
func mustSeal(t *testing.T, b *evidence.Builder, event *controlv1.Event) evidence.Line {
	t.Helper()
	line, err := b.Seal(event)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	return line
}

// TestEachSealedLineLinksToTheLineSealedBeforeIt: the first line carries no
// link, every later one the digest of the bytes of the one before it, and
// the line holds that link as its encoding writes it and reads back as the
// event it was sealed from.
func TestEachSealedLineLinksToTheLineSealedBeforeIt(t *testing.T) {
	b, err := evidence.NewBuilder(testIDs(), modeEnforce, stubClock(), stubIDs("a"))
	if err != nil {
		t.Fatal(err)
	}
	made := []func() *controlv1.Event{
		func() *controlv1.Event { return b.Proposed(&controlv1.ActionEnvelope{RequestId: "req-from-builder"}) },
		func() *controlv1.Event { return b.Decided(&controlv1.Decision{DecisionLatencyUs: 1 << 62}) },
		func() *controlv1.Event { return b.Started("exec-1") },
		func() *controlv1.Event { return b.Completed(&controlv1.ActionResult{}) },
	}
	var lines []evidence.Line
	for i, build := range made {
		event := build()
		line := mustSeal(t, b, event)
		want := ""
		if i > 0 {
			want = linkTo(lines[i-1].Bytes())
		}
		if got := line.Event().GetPrevEventDigest(); got != want {
			t.Errorf("line %d links to %q, want %q", i, got, want)
		}
		if event.GetPrevEventDigest() != want {
			t.Errorf("the event sealed as line %d carries %q, not its line's link", i, event.GetPrevEventDigest())
		}
		expectLineSpellsItsLink(t, i, line, want)
		lines = append(lines, line)
	}
}

// expectLineSpellsItsLink holds line i to its link as its encoding spells
// it, to its digest, to one line, and to reading back as itself.
func expectLineSpellsItsLink(t *testing.T, i int, line evidence.Line, want string) {
	t.Helper()
	if want != "" && !bytes.Contains(line.Bytes(), []byte(`"prevEventDigest":"`+want+`"`)) {
		t.Errorf("line %d does not spell its link: %s", i, line.Bytes())
	}
	if line.Digest() != linkTo(line.Bytes()) || bytes.ContainsAny(line.Bytes(), "\r\n") {
		t.Errorf("line %d: digest %s over %q", i, line.Digest(), line.Bytes())
	}
	back, err := evidence.ParseLine(line.Bytes())
	if err != nil || !proto.Equal(back.Event(), line.Event()) || !bytes.Equal(back.Bytes(), line.Bytes()) {
		t.Errorf("line %d does not read back as itself: %v", i, err)
	}
}

// TestSealRefusesAnEventItCannotLinkTruly: a line is sealed only for the last
// event its Builder made, once, and never once an event was made and not
// sealed; each refusal leaves the link where it was. A clone of the last event
// is not the last event.
func TestSealRefusesAnEventItCannotLinkTruly(t *testing.T) {
	newBuilder := func() *evidence.Builder {
		b, err := evidence.NewBuilder(testIDs(), modeEnforce, stubClock(), stubIDs("a"))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	b := newBuilder()
	first := b.Proposed(nil)
	firstLine := mustSeal(t, b, first)
	second := b.Decided(nil)
	cases := map[string]*controlv1.Event{
		"nil":                     nil,
		"an earlier event":        first,
		"a clone of the last one": proto.CloneOf(second),
	}
	for name, event := range cases {
		if _, err := b.Seal(event); !errors.Is(err, evidence.ErrSeal) {
			t.Errorf("%s: Seal = %v, want ErrSeal", name, err)
		}
	}
	secondLine := mustSeal(t, b, second)
	if got := secondLine.Event().GetPrevEventDigest(); got != linkTo(firstLine.Bytes()) {
		t.Errorf("after the refusals the line links to %q, want the first line's", got)
	}
	if _, err := b.Seal(second); !errors.Is(err, evidence.ErrSeal) {
		t.Errorf("sealing the same event twice = %v, want ErrSeal", err)
	}

	expectAnotherTrailRefused(t, newBuilder)

	skipping := newBuilder()
	mustSeal(t, skipping, skipping.Proposed(nil))
	skipping.Decided(nil)
	if at := skipping.Position(); at.LastLineDigest != "" {
		t.Errorf("Position after an event with no line = %+v, want no digest", at)
	}
	next := skipping.Started("exec-1")
	if _, err := skipping.Seal(next); !errors.Is(err, evidence.ErrSeal) {
		t.Errorf("Seal after an event that was never sealed = %v, want ErrSeal", err)
	}
	if at := skipping.Position(); at.LastLineDigest != "" {
		t.Errorf("Position after a skipped line = %+v, want no digest", at)
	}
}

// expectAnotherTrailRefused holds Seal to refusing the last event once its
// tenant, project or request is not the Builder's, stamping nothing and
// leaving the link where it was: the same event, named back, links to the
// line before it.
func expectAnotherTrailRefused(t *testing.T, newBuilder func() *evidence.Builder) {
	t.Helper()
	for name, field := range map[string]func(*controlv1.Event) *string{
		"another tenant":  func(e *controlv1.Event) *string { return &e.TenantId },
		"another project": func(e *controlv1.Event) *string { return &e.ProjectId },
		"another request": func(e *controlv1.Event) *string { return &e.RequestId },
	} {
		b := newBuilder()
		first := mustSeal(t, b, b.Proposed(nil))
		event := b.Decided(nil)
		own := *field(event)
		*field(event) = own + "-other"
		if _, err := b.Seal(event); !errors.Is(err, evidence.ErrSeal) {
			t.Errorf("%s: Seal = %v, want ErrSeal", name, err)
		}
		if event.GetPrevEventDigest() != "" {
			t.Errorf("%s: the refused event was stamped with %q", name, event.GetPrevEventDigest())
		}
		*field(event) = own
		if got := mustSeal(t, b, event).Event().GetPrevEventDigest(); got != linkTo(first.Bytes()) {
			t.Errorf("%s: after the refusal the line links to %q, want the first line's", name, got)
		}
	}
}

// TestALineThatCannotBeEncodedAdvancesNothing: an event the codec refuses has
// no line, so the link stays and every later event is refused rather than
// linked past the gap.
func TestALineThatCannotBeEncodedAdvancesNothing(t *testing.T) {
	at := baseTime()
	clock := func() time.Time { return at }
	b, err := evidence.NewBuilder(testIDs(), modeEnforce, clock, stubIDs("a"))
	if err != nil {
		t.Fatal(err)
	}
	first := mustSeal(t, b, b.Proposed(nil))
	at = time.Date(10000, time.January, 1, 0, 0, 0, 0, time.UTC)
	unencodable := b.Decided(nil)
	if _, err := b.Seal(unencodable); err == nil || errors.Is(err, evidence.ErrSeal) {
		t.Fatalf("Seal of an event timed after 9999 = %v, want the codec's refusal", err)
	}
	if unencodable.GetPrevEventDigest() != "" {
		t.Errorf("a refused event was stamped with %q", unencodable.GetPrevEventDigest())
	}
	if got := b.Position().LastLineDigest; got != "" {
		t.Errorf("Position after a line that was never encoded names %q", got)
	}
	at = baseTime()
	if _, err := b.Seal(b.Blocked(nil)); !errors.Is(err, evidence.ErrSeal) {
		t.Errorf("Seal past a line that was never encoded = %v, want ErrSeal", err)
	}
	if first.Event().GetPrevEventDigest() != "" {
		t.Errorf("the first line links to %q", first.Event().GetPrevEventDigest())
	}
}

// TestALineASinkRefusedIsStillTheLinkOfTheNext: sealing is what advances the
// link, as building advances prev_event_id, so the event after a line nobody
// stored names that line by id and by digest alike.
func TestALineASinkRefusedIsStillTheLinkOfTheNext(t *testing.T) {
	b, err := evidence.NewBuilder(testIDs(), modeEnforce, stubClock(), stubIDs("a"))
	if err != nil {
		t.Fatal(err)
	}
	mustSeal(t, b, b.Proposed(nil))
	refused := mustSeal(t, b, b.Decided(nil))
	next := mustSeal(t, b, b.Blocked(nil))
	if next.Event().GetPrevEventId() != refused.Event().GetEventId() ||
		next.Event().GetPrevEventDigest() != linkTo(refused.Bytes()) {
		t.Errorf("the next event links to %q by id and %q by digest, want the refused line %q, %q",
			next.Event().GetPrevEventId(), next.Event().GetPrevEventDigest(), refused.Event().GetEventId(), linkTo(refused.Bytes()))
	}
}

// TestAResumeGoesOnFromTheDigestItWasHanded: Position names the digest of the
// last line, Resume links its first line to it, an empty one links that line
// to nothing and the line after it to that line, and a digest not spelled as
// a link is refused.
func TestAResumeGoesOnFromTheDigestItWasHanded(t *testing.T) {
	first, err := evidence.NewBuilder(testIDs(), modeEnforce, stubClock(), stubIDs("a"))
	if err != nil {
		t.Fatal(err)
	}
	mustSeal(t, first, first.Proposed(nil))
	mustSeal(t, first, first.Decided(nil))
	requested := mustSeal(t, first, first.ApprovalRequested(nil))
	at := first.Position()
	if at.LastEventID != "a-3" || at.LastLineDigest != linkTo(requested.Bytes()) {
		t.Fatalf("Position = %+v, want a-3 and the digest of its line", at)
	}
	resumed, err := evidence.Resume(testIDs(), modeEnforce, stubClock(), stubIDs("b"), at)
	if err != nil {
		t.Fatal(err)
	}
	decided := mustSeal(t, resumed, resumed.ApprovalDecided(nil))
	if decided.Event().GetPrevEventDigest() != linkTo(requested.Bytes()) || decided.Event().GetPrevEventId() != "a-3" {
		t.Errorf("the resumed line links to %q, %q", decided.Event().GetPrevEventId(), decided.Event().GetPrevEventDigest())
	}

	before := at
	before.LastLineDigest, before.ChainStartDigest, before.EventCount = "", "", 0
	unlinked, err := evidence.Resume(testIDs(), modeEnforce, stubClock(), stubIDs("c"), before)
	if err != nil {
		t.Fatal(err)
	}
	expired := mustSeal(t, unlinked, unlinked.ApprovalExpired(nil))
	blocked := mustSeal(t, unlinked, unlinked.Blocked(nil))
	if expired.Event().GetPrevEventDigest() != "" || blocked.Event().GetPrevEventDigest() != linkTo(expired.Bytes()) {
		t.Errorf("a resume with no digest linked %q then %q", expired.Event().GetPrevEventDigest(), blocked.Event().GetPrevEventDigest())
	}

	expectMalformedLinksRefused(t, at)
}

// expectMalformedLinksRefused holds Resume and CheckLink to refusing every
// misspelling of at's digest, and CheckLink to accepting the digest itself.
func expectMalformedLinksRefused(t *testing.T, at evidence.Position) {
	t.Helper()
	good := at.LastLineDigest
	for name, link := range map[string]string{
		"upper-case hex":   strings.ToUpper(good),
		"no prefix":        strings.TrimPrefix(good, "sha256:"),
		"another prefix":   "sha512:" + strings.TrimPrefix(good, "sha256:"),
		"a digit short":    good[:len(good)-1],
		"a digit too many": good + "0",
		"a letter past f":  good[:len(good)-1] + "g",
	} {
		bad := at
		bad.LastLineDigest = link
		if b, err := evidence.Resume(testIDs(), modeEnforce, stubClock(), stubIDs("d"), bad); b != nil || !errors.Is(err, evidence.ErrInvalidInput) ||
			!strings.Contains(err.Error(), "LastLineDigest") {
			t.Errorf("%s: Resume = %v, %v; want ErrInvalidInput naming LastLineDigest", name, b, err)
		}
		if err := evidence.CheckLink(link); !errors.Is(err, evidence.ErrLink) {
			t.Errorf("%s: CheckLink = %v, want ErrLink", name, err)
		}
	}
	if err := evidence.CheckLink(good); err != nil {
		t.Errorf("CheckLink of a digest LineDigest wrote = %v", err)
	}
}

// peerLine is an event as another encoder spells it: members in another
// order, whitespace between them, a 64-bit integer as a number, an escaped
// ASCII letter and fewer fraction digits than this build writes.
const peerLine = `{ "schemaVersion":"1.0", "tenantId":"tenant-1", "projectId":"proj-1", "requestId":"req-\u0031",` +
	` "kind":"EVENT_KIND_POLICY_DECIDED", "eventId":"peer-1", "occurredAt":"2026-09-09T12:00:00.12Z",` +
	` "decision":{"decisionLatencyUs":9223372036854775807, "schemaVersion":"1.0"} }`

// TestParseLineKeepsAPeersBytes: a line another encoder wrote is kept as it
// was, though this build would spell the same event otherwise.
func TestParseLineKeepsAPeersBytes(t *testing.T) {
	line, err := evidence.ParseLine([]byte(peerLine))
	if err != nil {
		t.Fatalf("ParseLine = %v", err)
	}
	if string(line.Bytes()) != peerLine {
		t.Errorf("ParseLine kept %s", line.Bytes())
	}
	ev := line.Event()
	if ev.GetRequestId() != "req-1" || ev.GetDecision().GetDecisionLatencyUs() != 9223372036854775807 ||
		ev.GetOccurredAt().GetNanos() != 120000000 {
		t.Errorf("the line read as %v", ev)
	}
	var again bytes.Buffer
	if err := evidence.EncodeJSONL(&again, []*controlv1.Event{ev}); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(bytes.TrimSuffix(again.Bytes(), []byte{'\n'}), line.Bytes()) {
		t.Fatal("this build spells the peer's event the same way; the case examines nothing")
	}
	raw := []byte(peerLine)
	kept, err := evidence.ParseLine(raw)
	if err != nil {
		t.Fatal(err)
	}
	raw[0] = 'x'
	if kept.Bytes()[0] != '{' {
		t.Error("ParseLine kept the caller's buffer rather than a copy")
	}
}

// TestCheckCanonicalRefusesAPeersSpelling: the line ParseLine keeps from
// another encoder is refused as not the codec's spelling, naming nothing it
// holds, and so is a Line holding nothing.
func TestCheckCanonicalRefusesAPeersSpelling(t *testing.T) {
	peer, err := evidence.ParseLine([]byte(peerLine))
	if err != nil {
		t.Fatal(err)
	}
	if err := evidence.CheckCanonical(peer); !errors.Is(err, evidence.ErrNotCanonical) || strings.Contains(err.Error(), "req-") {
		t.Errorf("CheckCanonical of the peer's line = %v, want ErrNotCanonical naming nothing it holds", err)
	}
	if err := evidence.CheckCanonical(evidence.Line{}); !errors.Is(err, evidence.ErrNotCanonical) {
		t.Errorf("CheckCanonical of the zero Line = %v, want ErrNotCanonical", err)
	}
}

// TestParseLineRefusesWhatNoHopCanKeep: a line end, a carriage return, a
// rune the encoder escapes left raw, a null, a line over the bound, and
// whatever DecodeJSONL refuses.
func TestParseLineRefusesWhatNoHopCanKeep(t *testing.T) {
	base := `{"eventId":"e-1","requestId":"req-1"}`
	over := `{"eventId":"` + strings.Repeat("x", evidence.MaxLineBytes) + `"}`
	cases := map[string]struct {
		line string
		want error
	}{
		"a line end":           {base + "\n", evidence.ErrMalformedLine},
		"two lines":            {base + "\n" + base, evidence.ErrMalformedLine},
		"a carriage return":    {base + "\r", evidence.ErrMalformedLine},
		"a raw line separator": {strings.Replace(base, "e-1", "e-\u20281", 1), evidence.ErrMalformedLine},
		"a raw bidi control":   {strings.Replace(base, "e-1", "e-\u202e1", 1), evidence.ErrMalformedLine},
		"a raw C1 control":     {strings.Replace(base, "e-1", "e-\u00851", 1), evidence.ErrMalformedLine},
		"a null":               {strings.Replace(base, `"requestId"`, `"runId":null,"requestId"`, 1), evidence.ErrMalformedLine},
		"blank":                {"   ", evidence.ErrMalformedLine},
		"empty":                {"", evidence.ErrMalformedLine},
		"an unknown member":    {strings.Replace(base, `"requestId"`, `"extra":1,"requestId"`, 1), evidence.ErrMalformedLine},
		"two objects":          {base + base, evidence.ErrMalformedLine},
		"over the bound":       {over, evidence.ErrLineTooLong},
	}
	for name, c := range cases {
		if got, err := evidence.ParseLine([]byte(c.line)); !errors.Is(err, c.want) || got.Event() != nil {
			t.Errorf("%s: ParseLine = %v, %v; want %v", name, got.Event(), err, c.want)
		}
	}
	if _, err := evidence.ParseLine([]byte(base)); err != nil {
		t.Errorf("the base line was refused: %v", err)
	}
	escaped := strings.Replace(base, "e-1", `e-\u2028`, 1)
	if _, err := evidence.ParseLine([]byte(escaped)); err != nil {
		t.Errorf("a line separator written as its escape was refused: %v", err)
	}
	at := `{"eventId":"` + strings.Repeat("x", evidence.MaxLineBytes-len(`{"eventId":""}`)) + `"}`
	if _, err := evidence.ParseLine([]byte(at)); err != nil || len(at) != evidence.MaxLineBytes {
		t.Errorf("a line of exactly the bound (%d bytes) = %v", len(at), err)
	}
}
