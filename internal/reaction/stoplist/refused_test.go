package stoplist

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/guardana/control/internal/reaction"
)

// A plane whose route the reader refused serves Unknown for that refusal on
// every read, though its directory holds a list a route would serve.
func TestARefusedPollerServesUnknownOverAServableList(t *testing.T) {
	dir := listDir(t, stoppingList(t))
	clock := &settable{now: clock0}
	if served := openOn(t, dir, clock, nil).Current(); served.State() == reaction.Unknown {
		t.Fatalf("the list under a route: %s (%s); want a state a route serves", served.Cause(), served.Detail())
	}
	p, err := Refused(Options{Dir: dir, Interval: poll, Clock: clock.read}, reaction.ErrRouteRetired)
	if err != nil {
		t.Fatalf("Refused: %v", err)
	}
	for _, s := range []reaction.Snapshot{p.Current(), p.Poll()} {
		if s.State() != reaction.Unknown || s.Cause() != reaction.CauseVersion ||
			!strings.Contains(s.Detail(), "route sign") || !strings.Contains(s.Detail(), "stops init") {
			t.Errorf("a refused route's snapshot: %s, %q (%s); want Unknown, %q naming route sign and stops init",
				s.State(), s.Cause(), s.Detail(), reaction.CauseVersion)
		}
	}
	clock.set(clock0.Add(10 * poll))
	if s := p.Poll(); s.State() != reaction.Unknown || !s.ReadAt().Equal(clock0.Add(10*poll)) {
		t.Errorf("a later read: %s at %s; want Unknown at its clock", s.State(), s.ReadAt())
	}
	if st := p.Stats(); st.Polls != 3 || st.Failed[reaction.CauseVersion] != 3 {
		t.Errorf("stats %+v; want 3 reads, each failed for %q", st, reaction.CauseVersion)
	}
	runEndsWithItsContext(t, p)
}

func runEndsWithItsContext(t *testing.T, p *Poller) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.Run(ctx); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not end with its context")
	}
}

func TestRefusedNeedsARefusalADirectoryAClockAndAnInterval(t *testing.T) {
	dir := listDir(t, stoppingList(t))
	clock := (&settable{now: clock0}).read
	for _, c := range []struct {
		o   Options
		why error
	}{
		{Options{Dir: dir, Interval: poll, Clock: clock}, nil},
		{Options{Interval: poll, Clock: clock}, reaction.ErrRouteRetired},
		{Options{Dir: dir, Clock: clock}, reaction.ErrRouteRetired},
		{Options{Dir: dir, Interval: poll}, reaction.ErrRouteRetired},
	} {
		if p, err := Refused(c.o, c.why); !errors.Is(err, ErrOptions) || p != nil {
			t.Errorf("Refused(%+v, %v) = %v, %v; want ErrOptions", c.o, c.why, p, err)
		}
	}
	if _, err := Refused(Options{Dir: dir, Interval: poll, Clock: clock}, reaction.ErrRouteRetired); err != nil {
		t.Errorf("the control, every option given: %v", err)
	}
}
