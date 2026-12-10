package main

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/guardana/control/internal/policykey"
	"github.com/guardana/control/internal/policystate"
	"github.com/guardana/control/internal/trust"
)

// judged is the trust flags history judges signatures with: tr's roster,
// root key and roster floor.
func (tr signedReviewTree) judged() []string {
	return tr.judgedBy(tr.trust.roster, tr.trust.floor)
}

// judgedBy is the trust flags naming roster and floor, with tr's root key.
func (tr signedReviewTree) judgedBy(roster, floor string) []string {
	return []string{"--roster", roster, "--root-key", tr.trust.rootKey, "--roster-floor", floor}
}

// takeIntoFloor raises tr's floor to the roster file as it stands, as the
// plane's writing roster port does when it takes it.
func (tr signedReviewTree) takeIntoFloor(t *testing.T) {
	t.Helper()
	roster, err := trust.Open(t.Context(), trust.Config{Kind: trust.KindFile, Root: seeded(0x7e).Public().(ed25519.PublicKey),
		RosterID: "roster-a", Path: tr.trust.roster, FloorDir: tr.trust.floor, Clock: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	if s := roster.Status(t.Context()); s.Health != trust.HealthUsable {
		t.Fatalf("the writing roster port did not take the roster: %+v", s)
	}
}

// newRosterFloor makes an authority floor in tr's directory, named name,
// for the roster id, at no serial yet, and returns its path.
func newRosterFloor(t *testing.T, tr signedReviewTree, name, id string) string {
	t.Helper()
	dir := filepath.Join(tr.dir, name)
	if code, _, stderr := invoke(t, "operators", "floor", "init", "--roster-id", id, dir); code != exitOK {
		t.Fatalf("operators floor init %s: %d %q", id, code, stderr)
	}
	return dir
}

// TestHistoryRefusesARosterBelowItsFloor: alice signs under serial 1, and
// serial 2, which the plane takes into the floor, revokes her key. History
// under serial 2 does not authenticate her review; the copy of serial 1 kept
// from before, which still names her key, is refused below the floor and
// prints nothing, and so it is under a floor at no serial, which would
// refuse no older roster.
func TestHistoryRefusesARosterBelowItsFloor(t *testing.T) {
	tr := newSignedReviewTree(t)
	stale := filepath.Join(tr.dir, "roster-serial-1.json")
	raw, err := os.ReadFile(tr.trust.roster)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stale, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := tr.signedReview(t, "alice", "0"); code != exitOK {
		t.Fatal(out, errOut)
	}
	digest := writeRosterNaming(t, tr.trust.roster, "roster-a", 2, "dave", "dave", "acme", "orders")
	if _, err := policystate.RaiseAuthority(t.Context(), tr.trust.floor, "roster-a", 2, digest); err != nil {
		t.Fatal(err)
	}
	alice := policykey.KeyID(publicHalf(signedKey("alice")))
	historyNotAuthenticated(t, tr, "history under serial 2", tr.reviews, tr.judged(), "roster roster-a names no key "+alice)

	code, out, errOut := tr.history(t, tr.judgedBy(stale, tr.trust.floor)...)
	wantStatus(t, "history under the stale serial 1", code, exitUsage, out, errOut,
		"--roster "+stale+": the roster port refused it under --roster-floor "+tr.trust.floor+": roster_below_floor")
	if out != "" {
		t.Errorf("history under a roster below its floor printed reviews: %q", out)
	}

	fresh := newRosterFloor(t, tr, "fresh-floor", "roster-a")
	code, out, errOut = tr.history(t, tr.judgedBy(stale, fresh)...)
	wantStatus(t, "history under serial 1 and a floor at no serial", code, exitUsage, out, errOut,
		"--roster "+stale+": the roster port refused it under --roster-floor "+fresh+": floor_no_serial: the floor holds no serial "+
			"of roster roster-a, so it refuses no older roster")
	if out != "" {
		t.Errorf("history under a floor at no serial printed reviews: %q", out)
	}
}

// TestHistoryRefusesAFloorItCannotUse: a floor directory that is not there,
// one made for another roster id, and a roster of the floor's serial with
// another digest each refuse the command, which prints nothing.
func TestHistoryRefusesAFloorItCannotUse(t *testing.T) {
	tr := newSignedReviewTree(t)
	if code, out, errOut := tr.signedReview(t, "alice", "0"); code != exitOK {
		t.Fatal(out, errOut)
	}
	forked := filepath.Join(tr.dir, "roster-forked.json")
	writeReviewRoster(t, forked, "roster-a", 1, "globex", "orders")
	for name, c := range map[string]struct {
		roster, floor, says string
	}{
		"a floor not there":            {tr.trust.roster, filepath.Join(tr.dir, "no-floor"), "floor_unavailable"},
		"a floor of another roster id": {tr.trust.roster, newRosterFloor(t, tr, "floor-z", "roster-z"), "floor_unavailable"},
		"another digest of its serial": {forked, tr.trust.floor, "roster_forked"},
	} {
		t.Run(name, func(t *testing.T) {
			code, out, errOut := tr.history(t, tr.judgedBy(c.roster, c.floor)...)
			wantStatus(t, name, code, exitUsage, out, errOut, "the roster port refused it under --roster-floor "+c.floor+": "+c.says)
			if out != "" {
				t.Errorf("%s: history printed reviews: %q", name, out)
			}
		})
	}
	code, out, errOut := tr.history(t, tr.judged()...)
	wantStatus(t, "history under the floor's own roster", code, exitOK, out, errOut, "alice, authenticated now")
}

// TestHistoryTakesTheRosterRootKeyAndFloorTogether: history takes the
// roster, the root key and the roster floor all three or none; one or two
// of them are a usage error, though all three or none print the history.
func TestHistoryTakesTheRosterRootKeyAndFloorTogether(t *testing.T) {
	tr := newSignedReviewTree(t)
	if code, out, errOut := tr.signedReview(t, "alice", "0"); code != exitOK {
		t.Fatal(out, errOut)
	}
	roster := []string{"--roster", tr.trust.roster}
	rootKey := []string{"--root-key", tr.trust.rootKey}
	floor := []string{"--roster-floor", tr.trust.floor}
	for name, args := range map[string][]string{
		"the roster":                 roster,
		"the root key":               rootKey,
		"the floor":                  floor,
		"the roster and root key":    append(append([]string{}, roster...), rootKey...),
		"the roster and floor":       append(append([]string{}, roster...), floor...),
		"the root key and the floor": append(append([]string{}, rootKey...), floor...),
	} {
		t.Run(name, func(t *testing.T) {
			code, out, errOut := tr.history(t, args...)
			wantStatus(t, "history with only "+name, code, exitUsage, out, errOut, "--roster, --root-key and --roster-floor all three or none")
		})
	}
	code, out, errOut := tr.history(t, tr.judged()...)
	wantStatus(t, "history with all three", code, exitOK, out, errOut, "alice, authenticated now")
	code, out, errOut = tr.history(t)
	wantStatus(t, "history with none", code, exitOK, out, errOut, "alice, signed, not verified now",
		"(signed saying serial 1); give --roster, --root-key and --roster-floor to verify it")
	if strings.Contains(out, "authenticated now") {
		t.Errorf("history with no roster shows a signature as authenticated: %q", out)
	}
}
