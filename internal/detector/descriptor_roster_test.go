package detector_test

import (
	"context"
	"testing"

	"github.com/guardana/control/internal/detector"
	"github.com/guardana/control/internal/operators"
	"github.com/guardana/control/internal/trust"
)

// TestAPermissionIsOfTheRosterThatAuthenticated: alice's authentication
// under one roster, beside an admin's detector permission for her key that
// another roster or another subject minted, is not permitted, and beside one
// her roster minted at another serial is unknown; one roster's own pair is
// admitted.
func TestAPermissionIsOfTheRosterThatAuthenticated(t *testing.T) {
	aliceOperates := signedRoster(t, "roster-a", 2, rosterEntry("alice", "alice", "operate"))
	malloryAdmin := signedRoster(t, "roster-b", 1, rosterEntry("alice", "mallory", "admin"))
	aliceAdminB := signedRoster(t, "roster-b", 2, rosterEntry("alice", "alice", "admin"))
	malloryAdminA := signedRoster(t, "roster-a", 2, rosterEntry("alice", "mallory", "admin"))
	aliceAdminOlder := signedRoster(t, "roster-a", 1, rosterEntry("alice", "alice", "admin"))
	aliceAdmin := signedRoster(t, "roster-a", 2, rosterEntry("alice", "alice", "admin"))
	raw, env := operatorSigned(t, "alice", descriptorBody())
	who := operatorTrust(t, aliceOperates, operators.ActDetector, env).Operator
	if who.State() != operators.AuthAuthenticated || who.Issuer() != "roster/roster-a" || who.Subject() != "alice" {
		t.Fatalf("alice's authentication: %d %q %q", who.State(), who.Issuer(), who.Subject())
	}
	permits := map[string]trust.Roster{"roster-b's mallory": malloryAdmin, "roster-b's alice": aliceAdminB,
		"roster-a's mallory": malloryAdminA, "the older roster-a's alice": aliceAdminOlder, "roster-a's admin alice": aliceAdmin}
	perm := map[string]operators.Permission{}
	for name, r := range permits {
		own := operatorTrust(t, r, operators.ActDetector, env)
		if own.Permission.State() != operators.PermPermitted || own.Permission.Grant().Level != trust.LevelAdmin {
			t.Fatalf("%s permission is not an admin's: %d %q", name, own.Permission.State(), own.Permission.Cause())
		}
		if a := detector.Verify(raw, own, reader()); a.State() != detector.StateAdmitted {
			t.Fatalf("%s own pair: %s", name, a.State())
		}
		perm[name] = own.Permission
	}
	grantedToWho := detector.Trust{Operator: who, Permission: authorizeAs(t, aliceAdminB, who)}
	cases := []struct {
		name  string
		trust detector.Trust
		want  detector.State
	}{
		{"another roster's permission for another subject", detector.Trust{Operator: who, Permission: perm["roster-b's mallory"]}, detector.StateNotPermitted},
		{"another roster's permission for the same subject", detector.Trust{Operator: who, Permission: perm["roster-b's alice"]}, detector.StateNotPermitted},
		{"another roster's grant to this authentication", grantedToWho, detector.StateNotPermitted},
		{"the same roster's permission for another subject", detector.Trust{Operator: who, Permission: perm["roster-a's mallory"]}, detector.StateNotPermitted},
		{"a permission minted under an older serial", detector.Trust{Operator: who, Permission: perm["the older roster-a's alice"]}, detector.StateUnknown},
	}
	for _, c := range cases {
		c.trust.DetectorKey = detectorKeyOf(t, aliceOperates, env.Payload)
		if a := detector.Verify(raw, c.trust, reader()); a.State() != c.want {
			t.Errorf("%s: %s, want %s", c.name, a.State(), c.want)
		}
	}
	matched := operatorTrust(t, aliceAdmin, operators.ActDetector, env)
	if a := detector.Verify(raw, matched, reader()); a.State() != detector.StateAdmitted {
		t.Errorf("roster-a's own pair at its serial: %s, want admitted", a.State())
	}
}

// TestADetectorKeyIsNoKeyTheRosterNames: an administrator's descriptor
// naming as the detector's key the key of any operator the roster names, at
// any level, is malformed, and a key the roster names nowhere is admitted.
func TestADetectorKeyIsNoKeyTheRosterNames(t *testing.T) {
	r := signedRoster(t, "roster-a", 1, rosterEntry("carol", "carol", "admin"), rosterEntry("dave", "dave", "admin"),
		rosterEntry("alice", "alice", "operate"), rosterEntry("erin", "erin", "read"))
	for _, key := range []string{"dave", "alice", "erin"} {
		raw, env := operatorSigned(t, "carol", with(descriptorBody(), map[string]any{"public_key": formatPublic(key)}))
		tr := operatorTrust(t, r, operators.ActDetector, env)
		if tr.DetectorKey.State() != trust.StateKey {
			t.Fatalf("the roster's answer on %s's key: %d %q", key, tr.DetectorKey.State(), tr.DetectorKey.Cause())
		}
		if a := detector.Verify(raw, tr, reader()); a.State() != detector.StateMalformed {
			t.Errorf("%s's key as the detector's: %s, want malformed", key, a.State())
		}
	}
	raw, env := operatorSigned(t, "carol", descriptorBody())
	if a := detector.Verify(raw, operatorTrust(t, r, operators.ActDetector, env), reader()); a.State() != detector.StateAdmitted {
		t.Errorf("acme's key, which the roster does not name: %s, want admitted", a.State())
	}
}

// TestADetectorKeyNeedsTheRostersAnswerOnIt: beside a valid authentication
// and permission, no answer, an unavailable answer, or the answer on
// another key that the roster does not name is unknown, never admitted; so
// is a valid authentication and key answer beside no permission.
func TestADetectorKeyNeedsTheRostersAnswerOnIt(t *testing.T) {
	r := rosterOf(t)
	raw, env := operatorSigned(t, "carol", descriptorBody())
	tr := operatorTrust(t, r, operators.ActDetector, env)
	if a := detector.Verify(raw, tr, reader()); a.State() != detector.StateAdmitted {
		t.Fatalf("carol's descriptor: %s", a.State())
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	l, err := operators.NewLookup(r, operators.Bounds{})
	if err != nil {
		t.Fatal(err)
	}
	answers := map[string]operators.KeyLookup{
		"no answer":                    {},
		"a roster that did not answer": l.LookupKey(ended, public("acme")),
		"the answer on another key":    l.LookupKey(t.Context(), public("zed")),
	}
	if answers["the answer on another key"].State() != trust.StateUnknownKey {
		t.Fatalf("zed's key: %d", answers["the answer on another key"].State())
	}
	for name, k := range answers {
		noAnswer := tr
		noAnswer.DetectorKey = k
		if a := detector.Verify(raw, noAnswer, reader()); a.State() != detector.StateUnknown {
			t.Errorf("%s: %s, want unknown", name, a.State())
		}
	}
	noPermission := tr
	noPermission.Permission = operators.Permission{}
	if a := detector.Verify(raw, noPermission, reader()); a.State() != detector.StateUnknown {
		t.Errorf("no permission: %s, want unknown", a.State())
	}
}

// authorizeAs is the detector act over t1/A authorized for who by an
// authorizer over r.
func authorizeAs(t *testing.T, r trust.Roster, who operators.Authentication) operators.Permission {
	t.Helper()
	authz, err := operators.NewAuthorizer("", r, operators.Bounds{})
	if err != nil {
		t.Fatal(err)
	}
	return authz.Authorize(t.Context(), who, operators.Request{Act: operators.ActDetector, Tenant: "t1", Project: "A"})
}

// TestAKeyAnswerIsOfTheRosterThatAuthenticated: beside carol's authentication
// and permission under roster-a at serial 2, the answer that the roster names
// no such key, on the detector key that roster-a gives alice, is unknown when
// it came from another roster, from roster-a at an older serial, or from
// another roster-a document at serial 2; roster-a's own answer refuses the
// key, and its own answer on a key it does not name admits.
func TestAKeyAnswerIsOfTheRosterThatAuthenticated(t *testing.T) {
	ra := signedRoster(t, "roster-a", 2, rosterEntry("carol", "carol", "admin"), rosterEntry("alice", "alice", "operate"))
	others := map[string]trust.Roster{
		"roster-b, which does not name alice":       signedRoster(t, "roster-b", 1, rosterEntry("dave", "dave", "admin")),
		"roster-a at serial 1, which did not":       signedRoster(t, "roster-a", 1, rosterEntry("carol", "carol", "admin")),
		"another roster-a at serial 2, which not":   signedRoster(t, "roster-a", 2, rosterEntry("carol", "carol", "admin")),
		"roster-a at serial 3, alice removed again": signedRoster(t, "roster-a", 3, rosterEntry("carol", "carol", "admin")),
	}
	raw, env := operatorSigned(t, "carol", with(descriptorBody(), map[string]any{"public_key": formatPublic("alice")}))
	tr := operatorTrust(t, ra, operators.ActDetector, env)
	if a := detector.Verify(raw, tr, reader()); a.State() != detector.StateMalformed {
		t.Fatalf("alice's key under roster-a's own answer: %s, want malformed", a.State())
	}
	for name, r := range others {
		other := tr
		other.DetectorKey = detectorKeyOf(t, r, env.Payload)
		if other.DetectorKey.State() != trust.StateUnknownKey {
			t.Fatalf("%s on alice's key: %d %q", name, other.DetectorKey.State(), other.DetectorKey.Cause())
		}
		if a := detector.Verify(raw, other, reader()); a.State() != detector.StateUnknown {
			t.Errorf("%s: %s, want unknown", name, a.State())
		}
	}
	raw, env = operatorSigned(t, "carol", descriptorBody())
	if a := detector.Verify(raw, operatorTrust(t, ra, operators.ActDetector, env), reader()); a.State() != detector.StateAdmitted {
		t.Errorf("acme's key under roster-a's own answers: %s, want admitted", a.State())
	}
}

// TestAPermissionIsOfTheRosterDocumentThatAuthenticated: two roster-a
// documents at one serial, one where alice operates and one where she
// administers, do not combine; a permission from a document of the
// authenticating roster with other content is unknown, so that the caller
// asks again at one roster, while a permission for another subject stays not
// permitted. Each document's own answers admit.
func TestAPermissionIsOfTheRosterDocumentThatAuthenticated(t *testing.T) {
	operates := signedRoster(t, "roster-a", 2, rosterEntry("alice", "alice", "operate"))
	administers := signedRoster(t, "roster-a", 2, rosterEntry("alice", "alice", "admin"))
	raw, env := operatorSigned(t, "alice", descriptorBody())
	who := operatorTrust(t, operates, operators.ActDetector, env).Operator
	mixed := detector.Trust{Operator: who, Permission: authorizeAs(t, administers, who), DetectorKey: detectorKeyOf(t, operates, env.Payload)}
	if p := mixed.Permission; p.State() != operators.PermPermitted || p.Grant().Level != trust.LevelAdmin || p.RosterSerial() != who.RosterSerial() {
		t.Fatalf("the admin document's permission: %d %q at serial %d", p.State(), p.Cause(), p.RosterSerial())
	}
	if a := detector.Verify(raw, mixed, reader()); a.State() != detector.StateUnknown {
		t.Errorf("an operate authentication beside an admin permission at one id and serial: %s, want unknown", a.State())
	}
	if a := detector.Verify(raw, operatorTrust(t, administers, operators.ActDetector, env), reader()); a.State() != detector.StateAdmitted {
		t.Errorf("the admin document's own answers: %s, want admitted", a.State())
	}
	same := detector.Trust{Operator: operatorTrust(t, administers, operators.ActDetector, env).Operator}
	same.Permission, same.DetectorKey = mixed.Permission, mixed.DetectorKey
	if a := detector.Verify(raw, same, reader()); a.State() != detector.StateUnknown {
		t.Errorf("the admin document's authentication beside the other document's key answer: %s, want unknown", a.State())
	}
}

// TestARefreshBetweenTheAnswersIsUnknown: a roster refreshed between carol's
// authentication and her authorization, with nothing about her changed,
// leaves the descriptor unknown, never not permitted; a permission the
// refreshed roster gives her key under another subject stays not permitted,
// and each roster's own answers admit.
func TestARefreshBetweenTheAnswersIsUnknown(t *testing.T) {
	before := signedRoster(t, "roster-a", 2, rosterEntry("carol", "carol", "admin"))
	after := signedRoster(t, "roster-a", 3, rosterEntry("carol", "carol", "admin"))
	renamed := signedRoster(t, "roster-a", 3, rosterEntry("carol", "mallory", "admin"))
	raw, env := operatorSigned(t, "carol", descriptorBody())
	for name, r := range map[string]trust.Roster{"before": before, "after": after, "renamed": renamed} {
		if a := detector.Verify(raw, operatorTrust(t, r, operators.ActDetector, env), reader()); a.State() != detector.StateAdmitted {
			t.Fatalf("the roster %s, its own answers: %s", name, a.State())
		}
	}
	who := operatorTrust(t, before, operators.ActDetector, env).Operator
	key := detectorKeyOf(t, before, env.Payload)
	cases := []struct {
		name  string
		trust detector.Trust
		want  detector.State
	}{
		{"a permission after the refresh", detector.Trust{Operator: who, Permission: authorizeAs(t, after, who), DetectorKey: key}, detector.StateUnknown},
		{"a key answer after the refresh", detector.Trust{Operator: who, Permission: authorizeAs(t, before, who),
			DetectorKey: detectorKeyOf(t, after, env.Payload)}, detector.StateUnknown},
		{"a permission for another subject after the refresh", detector.Trust{Operator: who,
			Permission: operatorTrust(t, renamed, operators.ActDetector, env).Permission, DetectorKey: key}, detector.StateNotPermitted},
		{"the control, one roster throughout", detector.Trust{Operator: who, Permission: authorizeAs(t, before, who), DetectorKey: key},
			detector.StateAdmitted},
	}
	for _, c := range cases {
		if a := detector.Verify(raw, c.trust, reader()); a.State() != c.want {
			t.Errorf("%s: %s, want %s", c.name, a.State(), c.want)
		}
	}
}
