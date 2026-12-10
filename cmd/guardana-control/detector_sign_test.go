package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/guardana/control/internal/detector"
	"github.com/guardana/control/internal/policykey"
	"github.com/guardana/control/internal/policystate"
)

// TestDetectorSignSignsWhatAnImportAdmits: the route key's envelope reads as
// the descriptor written, whose digest the command prints; the descriptor
// admits under the route key and no other.
func TestDetectorSignSignsWhatAnImportAdmits(t *testing.T) {
	tr := newImportTree(t, nil)
	code, stdout, stderr := invoke(t, "detector", "sign", "--key", tr.routeKey, "--out", tr.descriptor, tr.doc)
	if code != exitOK || stderr != "" {
		t.Fatalf("detector sign: %d %q", code, stderr)
	}
	for _, want := range []string{"detector_id: acme-scan\n", "tenant: acme\n", "project: orders\n", "serial: 3\n",
		"digest: " + digestOfDescriptor(t, tr.descriptor) + "\n", "key_id: " + policykey.KeyID(publicHalf(seeded(0x52))) + "\n"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout %q lacks %q", stdout, want)
		}
	}
	raw, err := os.ReadFile(tr.descriptor)
	if err != nil {
		t.Fatal(err)
	}
	r := detector.Reader{Tenant: "acme", Project: "orders", Now: time.Now()}
	if a := detector.Verify(raw, detector.Trust{RouteKey: publicHalf(seeded(0x52))}, r); a.State() != detector.StateAdmitted {
		t.Errorf("under the route key: %v", a.State())
	}
	if a := detector.Verify(raw, detector.Trust{RouteKey: publicHalf(seeded(0x53))}, r); a.State() != detector.StateUnknownKey {
		t.Errorf("under another key: %v", a.State())
	}
}

// TestDetectorSignRefusesWhatVerifyWouldRefuse: a document that is no
// descriptor, one naming a signer member, one whose detector key signs it,
// one for the built-in detector and an output path holding something else
// each write nothing and exit 1; an operator the roster does not make admin
// is refused the same way, and dave's signature is the control.
func TestDetectorSignRefusesWhatVerifyWouldRefuse(t *testing.T) {
	tr := newSignedImport(t)
	daves, err := os.ReadFile(tr.descriptor)
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(tr.dir, "other.txt")
	writeFixture(t, other, "not an envelope\n")
	cases := map[string]struct {
		changes map[string]any
		args    []string
		want    string
	}{
		"no serial":                 {map[string]any{"serial": nil}, nil, "not a detector descriptor"},
		"an unknown member":         {map[string]any{"color": "red"}, nil, "not a detector descriptor"},
		"the built-in detector":     {map[string]any{"detector_id": detector.Builtin}, nil, "not a detector descriptor"},
		"expiry before validity":    {map[string]any{"expires_at": "2000-01-01T00:00:00Z"}, nil, "not a detector descriptor"},
		"a keyId member":            {map[string]any{"keyId": "k"}, nil, "names keyId"},
		"its own detector key":      {map[string]any{"public_key": policykey.FormatPublic(publicHalf(seeded(0x52)))}, nil, "the key that signs it"},
		"an output of another kind": {nil, []string{"--key", tr.routeKey, "--out", other}, "is not a detector descriptor's envelope"},
		"an operator, not admin":    {nil, []string{"--key", tr.keys["alice"], "--out", tr.descriptor, "--roster", tr.roster, "--root-key", tr.rootKey}, "admin level"},
		"no operator":               {nil, []string{"--key", tr.keys["mallory"], "--out", tr.descriptor, "--roster", tr.roster, "--root-key", tr.rootKey}, "admin level"},
		"an operator's detector key": {map[string]any{"public_key": policykey.FormatPublic(publicHalf(signedKey("alice")))},
			[]string{"--key", tr.keys["dave"], "--out", tr.descriptor, "--roster", tr.roster, "--root-key", tr.rootKey}, "speak for no operator"},
	}
	for name, c := range cases {
		tr.writeDoc(t, c.changes)
		args := c.args
		if args == nil {
			args = []string{"--key", tr.routeKey, "--out", tr.descriptor}
		}
		code, _, stderr := invoke(t, append(append([]string{"detector", "sign"}, args...), tr.doc)...)
		if code != exitFail || !strings.Contains(stderr, c.want) {
			t.Errorf("%s: %d %q, want 1 naming %q", name, code, stderr, c.want)
		}
		if now, err := os.ReadFile(tr.descriptor); err != nil || string(now) != string(daves) {
			t.Errorf("%s: the descriptor was replaced", name)
		}
	}
	if code, _, stderr := invoke(t, "detector", "sign", "--key", tr.routeKey, tr.doc); code != exitUsage {
		t.Errorf("no --out: %d %q, want 2", code, stderr)
	}
	if code, _, stderr := invoke(t, "detector", "sign", "--key", tr.routeKey, "--out", tr.descriptor, "--roster", tr.roster, tr.doc); code != exitUsage {
		t.Errorf("a roster without a root key: %d %q, want 2", code, stderr)
	}
	tr.writeDoc(t, nil)
	if code, _, stderr := invoke(t, "detector", "sign", "--key", tr.keys["dave"], "--out", tr.descriptor,
		"--roster", tr.roster, "--root-key", tr.rootKey, tr.doc); code != exitOK {
		t.Errorf("dave's signature, the control: %d %q", code, stderr)
	}
}

// TestDetectorSignRefusesADescriptorPastItsWindow: at now, a descriptor
// expiring at now is refused and one expiring a second later signed; one
// whose not_before is its expires_at is refused and one valid for a second
// signed. A refusal writes nothing.
func TestDetectorSignRefusesADescriptorPastItsWindow(t *testing.T) {
	tr := newImportTree(t, nil)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339) }
	for _, c := range []struct {
		name, notBefore, expiresAt string
		want                       string
	}{
		{"expiring at now", at(-time.Hour), at(0), "has expired"},
		{"expiring a second after now", at(-time.Hour), at(time.Second), ""},
		{"valid for no time", at(time.Hour), at(time.Hour), "not a detector descriptor"},
		{"valid for a second", at(time.Hour - time.Second), at(time.Hour), ""},
	} {
		tr.writeDoc(t, map[string]any{"not_before": c.notBefore, "expires_at": c.expiresAt})
		before, err := os.ReadFile(tr.descriptor)
		if err != nil {
			t.Fatal(err)
		}
		var stdout, stderr strings.Builder
		code := detectorSign(detectorSignArgs{key: tr.routeKey, out: tr.descriptor}, tr.doc, now, &stdout, &stderr)
		after, err := os.ReadFile(tr.descriptor)
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case c.want == "" && (code != exitOK || !strings.Contains(stdout.String(), "expires_at: "+c.expiresAt)):
			t.Errorf("%s: %d %q %q, want it signed", c.name, code, stdout.String(), stderr.String())
		case c.want != "" && (code != exitFail || !strings.Contains(stderr.String(), c.want) || string(after) != string(before)):
			t.Errorf("%s: %d %q, want 1 naming %q and nothing written", c.name, code, stderr.String(), c.want)
		}
	}
}

// TestStateInitStartsADetectorFloor: the floor names the detector, tenant
// and project and holds no serial and no sequence; a detector id out of
// form, the built-in detector and a missing tenant are refused, and the
// detector id is refused for another kind.
func TestStateInitStartsADetectorFloor(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	code, stdout, stderr := invoke(t, "policy", "state", "init", "--kind", "detector", "--detector-id", "acme-scan",
		"--tenant", "acme", "--project", "orders", dir)
	if code != exitOK || !strings.Contains(stdout, "floor: no descriptor serial, no batch sequence") {
		t.Fatalf("policy state init: %d %q %q", code, stdout, stderr)
	}
	f, err := policystate.ReadDetectorOf(t.Context(), dir)
	if err != nil || f.Detector != "acme-scan" || f.Tenant != "acme" || f.Project != "orders" || f.Serial != 0 || f.Sequence != 0 {
		t.Errorf("the floor = %+v, %v", f, err)
	}
	for name, args := range map[string][]string{
		"an id out of form":     {"--kind", "detector", "--detector-id", "Acme Scan", "--tenant", "acme", "--project", "orders"},
		"the built-in detector": {"--kind", "detector", "--detector-id", detector.Builtin, "--tenant", "acme", "--project", "orders"},
		"no tenant":             {"--kind", "detector", "--detector-id", "acme-scan", "--project", "orders"},
		"a detector of a route": {"--kind", "route", "--route-id", "r", "--detector-id", "acme-scan"},
	} {
		d := filepath.Join(t.TempDir(), "state")
		if code, _, stderr := invoke(t, append(append([]string{"policy", "state", "init"}, args...), d)...); code == exitOK {
			t.Errorf("%s: %d %q", name, code, stderr)
		}
		if _, err := os.Stat(d); err == nil {
			t.Errorf("%s: a floor was made", name)
		}
	}
}
