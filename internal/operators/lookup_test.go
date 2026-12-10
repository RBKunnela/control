package operators_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/guardana/control/internal/operators"
	"github.com/guardana/control/internal/trust"
)

func lookup(t testing.TB, r trust.Roster, b operators.Bounds) *operators.Lookup {
	t.Helper()
	l, err := operators.NewLookup(r, b)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// TestALookupAnswersWhetherTheRosterNamesTheKey: a key the roster names at
// any level is named, a key it does not name is unknown, each from the
// roster's id and digest, and a roster that does not answer and the zero
// lookup are unavailable from no roster; each answer is for the key asked
// about.
func TestALookupAnswersWhetherTheRosterNamesTheKey(t *testing.T) {
	w := newWorld(t, standard())
	digest := digestOf(rosterBody(t, 1, standard()))
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	cases := []struct {
		name   string
		roster trust.Roster
		ctx    context.Context
		key    string
		state  trust.State
		cause  operators.Cause
	}{
		{"alice, who operates", w.roster, t.Context(), "alice", trust.StateKey, operators.CauseNone},
		{"bob, who reads A", w.roster, t.Context(), "bob", trust.StateKey, operators.CauseNone},
		{"a key the roster does not name", w.roster, t.Context(), "zed", trust.StateUnknownKey, operators.CauseNone},
		{"an ended context", w.roster, ended, "alice", trust.StateUnavailable, operators.CauseCanceled},
		{"a roster that is unavailable", &fakeRoster{answer: trust.Unavailable(trust.CauseExpired)}, t.Context(), "alice",
			trust.StateUnavailable, operators.CauseRosterUnavailable},
	}
	for _, c := range cases {
		got := lookup(t, c.roster, operators.Bounds{}).LookupKey(c.ctx, public(c.key))
		if got.State() != c.state || got.Cause() != c.cause || got.KeyID() != idOf(c.key) {
			t.Errorf("%s = %d %q for %q, want %d %q for %q", c.name, got.State(), got.Cause(), got.KeyID(), c.state, c.cause, idOf(c.key))
		}
		issuer, at := "roster/roster-a", digest
		if c.state == trust.StateUnavailable {
			issuer, at = "", ""
		}
		if got.Issuer() != issuer || got.RosterDigest() != at {
			t.Errorf("%s is answered by %q at %q, want %q at %q", c.name, got.Issuer(), got.RosterDigest(), issuer, at)
		}
	}
	var zero operators.KeyLookup
	if zero.State() != trust.StateUnavailable || zero.KeyID() != "" || zero.Issuer() != "" || zero.RosterDigest() != "" {
		t.Errorf("the zero lookup = %d for %q from %q at %q", zero.State(), zero.KeyID(), zero.Issuer(), zero.RosterDigest())
	}
}

// TestALookupAnswersFromTheRosterItHoldsNow: after the roster is replaced,
// the same key is answered from the new roster's digest.
func TestALookupAnswersFromTheRosterItHoldsNow(t *testing.T) {
	w := newWorld(t, standard())
	l := lookup(t, w.roster, operators.Bounds{})
	before := l.LookupKey(t.Context(), public("zed"))
	w.write(t, 2, standard())
	after := l.LookupKey(t.Context(), public("zed"))
	if after.State() != trust.StateUnknownKey || after.RosterDigest() != digestOf(rosterBody(t, 2, standard())) || after.RosterDigest() == before.RosterDigest() {
		t.Errorf("zed after the roster moved to serial 2 = %d at %q, before at %q", after.State(), after.RosterDigest(), before.RosterDigest())
	}
}

// TestALookupHoldsItsCallsToOneBound: the in-flight limit is the lookup's,
// not each call's, so a call while an earlier one still holds the only slot
// is busy, and both causes are counted.
func TestALookupHoldsItsCallsToOneBound(t *testing.T) {
	stuck := &fakeRoster{release: make(chan struct{}), deaf: true}
	defer close(stuck.release)
	l := lookup(t, stuck, operators.Bounds{Timeout: 20 * time.Millisecond, InFlight: 1})
	if got := l.LookupKey(t.Context(), public("alice")); got.State() != trust.StateUnavailable || got.Cause() != operators.CauseLate {
		t.Errorf("the first call = %d %q, want late", got.State(), got.Cause())
	}
	if got := l.LookupKey(t.Context(), public("alice")); got.State() != trust.StateUnavailable || got.Cause() != operators.CauseBusy {
		t.Errorf("a call while the first holds its slot = %d %q, want busy", got.State(), got.Cause())
	}
	if s := l.Status(); s.Kind != "roster" || s.Counts[operators.CauseLate] != 1 || s.Counts[operators.CauseBusy] != 1 {
		t.Errorf("Status = %+v", s)
	}
}

// TestALookupStopsWaitingWhenItsCallerDoes: a roster that ignores its
// context does not hold the caller past the caller's own deadline.
func TestALookupStopsWaitingWhenItsCallerDoes(t *testing.T) {
	stuck := &fakeRoster{release: make(chan struct{}), deaf: true}
	defer close(stuck.release)
	l := lookup(t, stuck, operators.Bounds{Timeout: operators.MaxTimeout})
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if got := l.LookupKey(ctx, public("alice")); got.State() != trust.StateUnavailable || got.Cause() != operators.CauseCanceled {
		t.Errorf("a call whose caller gave up = %d %q, want canceled", got.State(), got.Cause())
	}
}

func TestTheLookupsConfigurationIsChecked(t *testing.T) {
	w := newWorld(t, standard())
	cases := []struct {
		name   string
		roster trust.Roster
		bounds operators.Bounds
	}{
		{"no roster", nil, operators.Bounds{}},
		{"a timeout past MaxTimeout", w.roster, operators.Bounds{Timeout: operators.MaxTimeout + time.Second}},
		{"more calls than MaxInFlight", w.roster, operators.Bounds{InFlight: operators.MaxInFlight + 1}},
	}
	for _, c := range cases {
		if _, err := operators.NewLookup(c.roster, c.bounds); !errors.Is(err, operators.ErrConfig) {
			t.Errorf("%s = %v, want ErrConfig", c.name, err)
		}
	}
	if _, err := operators.NewLookup(w.roster, operators.Bounds{Timeout: operators.MaxTimeout, InFlight: operators.MaxInFlight}); err != nil {
		t.Errorf("the bounds at their limits: %v", err)
	}
}

// TestALookupNotBuiltByNewLookupAnswersUnavailable: the zero value and a nil
// lookup answer that the roster is unavailable instead of panicking.
func TestALookupNotBuiltByNewLookupAnswersUnavailable(t *testing.T) {
	var zero operators.Lookup
	var none *operators.Lookup
	for name, l := range map[string]*operators.Lookup{"the zero value": &zero, "nil": none} {
		got := l.LookupKey(t.Context(), make([]byte, 32))
		if got.State() != trust.StateUnavailable || got.Cause() != operators.CauseRosterUnavailable {
			t.Errorf("%s: state %v cause %q, want unavailable and %q", name, got.State(), got.Cause(), operators.CauseRosterUnavailable)
		}
		if st := l.Status(); len(st.Counts) != 0 {
			t.Errorf("%s: status counts %v, want none", name, st.Counts)
		}
	}
}
