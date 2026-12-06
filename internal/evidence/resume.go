package evidence

import (
	"fmt"
	"strings"
	"time"

	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/pkg/contract"
)

// Position is where a trail stands: the event_id of its last event, which the
// next event links to, the digest of that event's line, which the next event's
// prev_event_digest carries, and the execution its ACTION_STARTED named, if
// one has, which the event that closes the action stamps. An empty
// LastLineDigest links the next event to nothing, as a plane before the link
// left it.
type Position struct {
	LastEventID    string
	ExecutionID    string
	LastLineDigest string
	// ChainStartDigest and EventCount name the chain the trail stands in: the
	// digest of its ACTION_PROPOSED line and its events so far, that one
	// included. Both are empty for a trail whose chain this Builder never
	// knew, as a position kept before the count left it.
	ChainStartDigest string
	EventCount       uint64
}

// Position returns where this Builder's trail stands, so a request held for an
// approval, or one whose plane restarts, can be resumed with Resume. Its
// LastLineDigest is empty when the last event was never sealed, since no line
// of that event exists to link to.
func (b *Builder) Position() Position {
	at := Position{LastEventID: b.prev, ExecutionID: b.started}
	if !b.pending && !b.skipped {
		at.LastLineDigest = b.link
		at.ChainStartDigest, at.EventCount = b.chainStart, b.count
	}
	return at
}

// Resume returns a Builder that continues the trail of ids from at, linking its
// first event to at.LastEventID and closing the action with at.ExecutionID.
// Its first event's line links to at.LastLineDigest, empty or not.
// It refuses everything NewBuilder refuses, an empty LastEventID, which
// resumes nothing, either identifier over contract.MaxStringBytes, which
// ValidateChain refuses on the next event, and a LastLineDigest CheckLink
// refuses. Only the caller can tell whether at
// is the truth about that trail: a resume from an older position writes a
// fork, and ValidateChain reports it as a link that does not join.
func Resume(
	ids IDs, mode controlv1.EnforcementMode, clock func() time.Time, newID func() string, at Position,
) (*Builder, error) {
	b, err := NewBuilder(ids, mode, clock, newID)
	var problems []string
	if err != nil {
		problems = append(problems, strings.TrimPrefix(err.Error(), ErrInvalidInput.Error()+": "))
	}
	// Held to the bound only: newID and Started are not held to the
	// identifier rule, so a resume must not refuse what the trail holds.
	if at.LastEventID == "" {
		problems = append(problems, "Position.LastEventID is empty")
	}
	for _, field := range [...]struct{ name, value string }{
		{"Position.LastEventID", at.LastEventID},
		{"Position.ExecutionID", at.ExecutionID},
	} {
		if len(field.value) > contract.MaxStringBytes {
			problems = append(problems, fmt.Sprintf("%s is %d bytes, over %d", field.name, len(field.value), contract.MaxStringBytes))
		}
	}
	if err := CheckLink(at.LastLineDigest); err != nil {
		problems = append(problems, "Position.LastLineDigest: "+strings.TrimPrefix(err.Error(), ErrLink.Error()+": "))
	}
	problems = append(problems, chainProblems(at)...)
	if len(problems) > 0 {
		return nil, fmt.Errorf("%w: %s", ErrInvalidInput, strings.Join(problems, ", "))
	}
	b.prev, b.started = at.LastEventID, at.ExecutionID
	b.link = at.LastLineDigest
	b.chainStart, b.count = at.ChainStartDigest, at.EventCount
	return b, nil
}

// chainProblems is what is wrong with at's chain: a start and a count come
// together, the start spelled as a link, after a last line, and a chain of one
// event starts at that event.
func chainProblems(at Position) []string {
	switch {
	case at.ChainStartDigest == "" && at.EventCount == 0:
		return nil
	case at.ChainStartDigest == "" || at.EventCount == 0:
		return []string{"Position.ChainStartDigest and Position.EventCount are not both set"}
	case CheckLink(at.ChainStartDigest) != nil:
		return []string{"Position.ChainStartDigest is not a link"}
	case at.LastLineDigest == "":
		return []string{"Position.EventCount is set and Position.LastLineDigest is empty"}
	case at.EventCount == 1 && at.ChainStartDigest != at.LastLineDigest:
		return []string{"Position.EventCount is 1 and Position.ChainStartDigest is not the last line"}
	}
	return nil
}
