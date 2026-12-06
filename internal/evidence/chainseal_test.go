package evidence_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/guardana/control/internal/evidence"
)

// TestEachLineNamesItsChainAndPosition: the ACTION_PROPOSED line starts a
// chain at position 1 and every later line of its Builder carries that
// start and its own position, a line a sink refused counted too, since the
// next line links past it.
func TestEachLineNamesItsChainAndPosition(t *testing.T) {
	b, err := evidence.NewBuilder(testIDs(), modeEnforce, stubClock(), stubIDs("a"))
	if err != nil {
		t.Fatal(err)
	}
	proposed := mustSeal(t, b, b.Proposed(nil))
	start := linkTo(proposed.Bytes())
	if proposed.ChainStart() != start || proposed.Position() != 1 {
		t.Fatalf("the proposal names chain %q at %d, want %q at 1", proposed.ChainStart(), proposed.Position(), start)
	}
	decided := mustSeal(t, b, b.Decided(nil))
	blocked := mustSeal(t, b, b.Blocked(nil))
	for i, line := range []evidence.Line{decided, blocked} {
		if line.ChainStart() != start || line.Position() != uint64(i+2) {
			t.Errorf("line %d names chain %q at %d, want %q at %d", i+2, line.ChainStart(), line.Position(), start, i+2)
		}
	}
	at := b.Position()
	if at.ChainStartDigest != start || at.EventCount != 3 || at.LastLineDigest != linkTo(blocked.Bytes()) {
		t.Errorf("Position = %+v, want chain %q, 3 events and the last line's digest", at, start)
	}
}

// TestALineNotAfterAProposalNamesNoChain: a Builder whose first line is not
// an ACTION_PROPOSED with an empty link starts no chain, and none of its
// lines names one.
func TestALineNotAfterAProposalNamesNoChain(t *testing.T) {
	b, err := evidence.NewBuilder(testIDs(), modeEnforce, stubClock(), stubIDs("a"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []evidence.Line{mustSeal(t, b, b.Decided(nil)), mustSeal(t, b, b.Blocked(nil))} {
		if line.ChainStart() != "" || line.Position() != 0 {
			t.Errorf("a line of no chain names %q at %d", line.ChainStart(), line.Position())
		}
	}
	if at := b.Position(); at.ChainStartDigest != "" || at.EventCount != 0 {
		t.Errorf("Position = %+v names a chain", at)
	}
}

// TestAResumeCountsOnFromItsPosition: a resume handed a chain start and a
// count goes on counting in that chain; one handed none, as a position from
// before the count holds, names no chain until a later proposal.
func TestAResumeCountsOnFromItsPosition(t *testing.T) {
	first, err := evidence.NewBuilder(testIDs(), modeEnforce, stubClock(), stubIDs("a"))
	if err != nil {
		t.Fatal(err)
	}
	proposed := mustSeal(t, first, first.Proposed(nil))
	mustSeal(t, first, first.Decided(nil))
	mustSeal(t, first, first.ApprovalRequested(nil))
	at := first.Position()
	resumed, err := evidence.Resume(testIDs(), modeEnforce, stubClock(), stubIDs("b"), at)
	if err != nil {
		t.Fatal(err)
	}
	expired := mustSeal(t, resumed, resumed.ApprovalExpired(nil))
	if expired.ChainStart() != linkTo(proposed.Bytes()) || expired.Position() != 4 {
		t.Errorf("the resumed line names chain %q at %d, want the proposal's at 4", expired.ChainStart(), expired.Position())
	}

	old := at
	old.ChainStartDigest, old.EventCount = "", 0
	unchained, err := evidence.Resume(testIDs(), modeEnforce, stubClock(), stubIDs("c"), old)
	if err != nil {
		t.Fatal(err)
	}
	if line := mustSeal(t, unchained, unchained.ApprovalExpired(nil)); line.ChainStart() != "" || line.Position() != 0 {
		t.Errorf("a resume with no chain names %q at %d", line.ChainStart(), line.Position())
	}
}

// TestResumeRefusesAChainItCannotCountOn: a chain start without a count, a
// count without a start, a start not spelled as a link, a count without a
// last line, and a count of one whose start is not the last line are each
// refused, naming the field.
func TestResumeRefusesAChainItCannotCountOn(t *testing.T) {
	good := evidence.Position{LastEventID: "a-3", LastLineDigest: linkTo([]byte("x")),
		ChainStartDigest: linkTo([]byte("y")), EventCount: 3}
	if _, err := evidence.Resume(testIDs(), modeEnforce, stubClock(), stubIDs("b"), good); err != nil {
		t.Fatalf("a whole position is refused: %v", err)
	}
	for name, edit := range map[string]func(*evidence.Position){
		"a start and no count":        func(p *evidence.Position) { p.EventCount = 0 },
		"a count and no start":        func(p *evidence.Position) { p.ChainStartDigest = "" },
		"a start that is no link":     func(p *evidence.Position) { p.ChainStartDigest = "sha256:x" },
		"a count and no last line":    func(p *evidence.Position) { p.LastLineDigest = "" },
		"one event, another last one": func(p *evidence.Position) { p.EventCount = 1 },
	} {
		bad := good
		edit(&bad)
		b, err := evidence.Resume(testIDs(), modeEnforce, stubClock(), stubIDs("b"), bad)
		if b != nil || !errors.Is(err, evidence.ErrInvalidInput) || !strings.Contains(err.Error(), "Position.") {
			t.Errorf("%s: Resume = %v, %v; want ErrInvalidInput naming the position", name, b, err)
		}
	}
	one := good
	one.EventCount, one.ChainStartDigest = 1, good.LastLineDigest
	if _, err := evidence.Resume(testIDs(), modeEnforce, stubClock(), stubIDs("b"), one); err != nil {
		t.Errorf("one event whose start is its last line is refused: %v", err)
	}
}
