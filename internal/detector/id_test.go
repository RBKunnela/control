package detector_test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/guardana/control/internal/detector"
)

// lengthPrefixed is SHA-256 over each part after its length as sixteen hex
// digits decoded, built apart from the package's own hash.
func lengthPrefixed(t *testing.T, parts ...string) string {
	t.Helper()
	var spelled string
	for _, p := range parts {
		spelled += fmt.Sprintf("%016x", len(p)) + hex.EncodeToString([]byte(p))
	}
	raw, err := hex.DecodeString(spelled)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return "fnd-" + hex.EncodeToString(sum[:16])
}

func TestTheDetectorIDHashesItsDomainAndEveryMember(t *testing.T) {
	got := detector.ID("acme-scan", "t1", "A", "run-1", "SECRET_IN_ARGS", "3", []string{"tool", "upstream"})
	want := lengthPrefixed(t, "finding-id:detector:1", "acme-scan", "t1", "A", "run-1", "SECRET_IN_ARGS", "3", "tool", "upstream")
	if got != want {
		t.Fatalf("ID = %s, want %s", got, want)
	}
}

func TestTheBuiltinIDHashesSupervisesDomain(t *testing.T) {
	got := detector.BuiltinID("t1", "A", "run-1", "refund", "2", "REPEATED_DENIAL", "2", []string{"issue_refund", "pay"})
	want := lengthPrefixed(t, "finding-id:1", "t1", "A", "run-1", "refund", "2", "REPEATED_DENIAL", "2", "issue_refund", "pay")
	if got != want {
		t.Fatalf("BuiltinID = %s, want %s", got, want)
	}
}

// TestEachMemberMovesTheID: a change to any one member, a field moved
// across a boundary, or the other domain gives another id.
func TestEachMemberMovesTheID(t *testing.T) {
	base := []string{"acme-scan", "t1", "A", "run-1", "R", "1", "x"}
	id := func(f []string) string { return detector.ID(f[0], f[1], f[2], f[3], f[4], f[5], f[6:]) }
	seen := map[string]string{id(base): "base"}
	for i := range base {
		f := append([]string(nil), base...)
		f[i] += "'"
		if prior, dup := seen[id(f)]; dup {
			t.Errorf("member %d changed and the id is %s's", i, prior)
		}
		seen[id(f)] = fmt.Sprint("member ", i)
	}
	shifted := detector.ID("acme-scan", "t1", "A", "run-1", "R", "1", []string{"x", ""})
	if _, dup := seen[shifted]; dup {
		t.Errorf("an empty anchor field added kept an id")
	}
	if detector.ID("t1", "A", "run-1", "p", "1", "R", []string{"1"}) == detector.BuiltinID("t1", "A", "run-1", "p", "1", "R", "1", nil) {
		t.Errorf("the two domains give one id over one sequence of strings")
	}
}
