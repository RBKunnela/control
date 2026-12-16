package observe_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1"
	"github.com/guardana/control/internal/observe"
	"google.golang.org/protobuf/proto"
)

// olderMinors is one record of every 0.x minor, each calling for that minor
// by its members.
func olderMinors() map[string]*observev1.Record {
	doubted := fixtureReport()
	doubted.SchemaVersion, doubted.DoubtedRunIds = "0.2", []string{runN(1)}
	return map[string]*observev1.Record{
		"0.1 observation": obsRecord(fixtureObservation()),
		"0.1 report":      reportRecord(fixtureReport()),
		"0.2 report":      reportRecord(doubted),
		"0.3 connection":  obsRecord(fixtureConnection()),
		"0.3 refusals":    reportRecord(fixtureRefusals()),
		"0.4 process":     obsRecord(fixtureProcess()),
		"0.5 records":     obsRecord(fixtureRecordsObservation()),
	}
}

func setVersion(r *observev1.Record, v string) {
	if o := r.GetObservation(); o != nil {
		o.SchemaVersion = v
		return
	}
	r.GetImportReport().SchemaVersion = v
}

// TestA10LineCarriesTheMembersOfEveryOlderMinor: each record of an older
// minor, its version alone changed to 1.0, is written and read back, and its
// line differs from the older one in the version only.
func TestA10LineCarriesTheMembersOfEveryOlderMinor(t *testing.T) {
	for name, older := range olderMinors() {
		was, err := observe.MarshalLine(older)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		r := proto.CloneOf(older)
		setVersion(r, "1.0")
		line, err := observe.MarshalLine(r)
		if err != nil {
			t.Errorf("%s at 1.0: MarshalLine: %v", name, err)
			continue
		}
		v := strings.SplitN(name, " ", 2)[0]
		if want := bytes.Replace(was, []byte(`"schemaVersion":"`+v+`"`), []byte(`"schemaVersion":"1.0"`), 1); !bytes.Equal(line, want) {
			t.Errorf("%s at 1.0:\n got %s\nwant %s", name, line, want)
		}
		back, err := observe.UnmarshalLine(line)
		if err != nil || !proto.Equal(back, r) {
			t.Errorf("%s at 1.0 reads back as %v, %v", name, back, err)
		}
	}
}

// TestAnOlderRecordAndIts10CopyAreOneTestimony: the digest leaves the
// version out, so a record a 0.22 log holds and the 1.0 copy a later import
// writes are a duplicate, not a conflict; any other member still counts.
func TestAnOlderRecordAndIts10CopyAreOneTestimony(t *testing.T) {
	for name, older := range olderMinors() {
		o := older.GetObservation()
		if o == nil {
			continue
		}
		c := proto.CloneOf(o)
		c.SchemaVersion = "1.0"
		if got, want := observe.ContentDigest(c), observe.ContentDigest(o); got != want || got == "" {
			t.Errorf("%s: the 1.0 copy's digest %q, the original's %q", name, got, want)
		}
		c.Subject.Name += "x"
		if observe.ContentDigest(c) == observe.ContentDigest(o) {
			t.Errorf("%s: a 1.0 copy with another subject name keeps the digest", name)
		}
	}
	// Computed by hand from the 0.5 fixture with its version, receipt and
	// descriptor digest cleared, not by ContentDigest.
	o := fixtureRecordsObservation()
	o.SchemaVersion, o.ReceivedTime, o.Source.DescriptorSha256 = "", nil, ""
	if got, want := observe.ContentDigest(fixtureRecordsObservation()), sha256Hex(t, o); got != want {
		t.Errorf("ContentDigest(0.5 fixture) = %s, want %s", got, want)
	}
}

func TestMajorOneKeepsATableOfMinors(t *testing.T) {
	cases := []struct {
		v     string
		newer bool
		want  string // "" accepts; otherwise a word the refusal carries
	}{
		{"1.0", false, ""},
		{"1.1", true, `minor "1.1"`},
		{"1.9", true, `minor "1.9"`},
		{"1.10", true, `minor "1.10"`},
		{"1.01", false, "malformed"},
		{"2.0", false, `major "2.0"`},
		{"10.0", false, `major "10.0"`},
		{"0.6", false, `minor "0.6"`},
	}
	for _, c := range cases {
		if got := observe.NewerMinor(c.v); got != c.newer {
			t.Errorf("NewerMinor(%q) = %t, want %t", c.v, got, c.newer)
		}
		err := observe.CheckVersion(c.v)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("CheckVersion(%q) = %v, want nil", c.v, err)
		case c.want != "" && (!errors.Is(err, observe.ErrVersion) || !strings.Contains(err.Error(), c.want)):
			t.Errorf("CheckVersion(%q) = %v, want ErrVersion saying %s", c.v, err, c.want)
		}
	}
	if observe.SchemaVersion10 != "1.0" {
		t.Errorf("SchemaVersion10 = %q, want 1.0", observe.SchemaVersion10)
	}
}

func sha256Hex(t *testing.T, o *observev1.Observation) string {
	t.Helper()
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
