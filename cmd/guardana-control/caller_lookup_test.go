package main

import (
	"fmt"
	"slices"
	"testing"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
)

// TestTheCallersLookedUpAreEachWellFormedIDOnceInOrder: a connection's
// caller is looked up once, in order, unless it is malformed, known, or the
// line holds no connection.
func TestTheCallersLookedUpAreEachWellFormedIDOnceInOrder(t *testing.T) {
	const a, b, known = "run-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "run-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "run-cccccccccccccccccccccccccccccccc"
	var obs []*observev1.Observation
	for _, caller := range []string{a, b, a, known, "-", "", "RUN-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "10.0.0.5:4711"} {
		obs = append(obs, &observev1.Observation{Connection: &observev1.Connection{Caller: caller}})
	}
	obs = append(obs, &observev1.Observation{})
	if got := connectionCallers(obs, map[string]bool{known: true}); !slices.Equal(got, []string{b, a}) {
		t.Errorf("connectionCallers = %v, want %v", got, []string{b, a})
	}
}

// TestNoMoreThan256CallersAreLookedUp: of 257 ids each on record, the first
// 256 are looked up and found; the last is never asked about. An id the
// lookup does not find is left out.
func TestNoMoreThan256CallersAreLookedUp(t *testing.T) {
	ids := make([]string, 257)
	for i := range ids {
		ids[i] = fmt.Sprintf("run-%032x", i)
	}
	for _, n := range []int{256, 257} {
		var asked []string
		got := recordedOf(ids[:n], func(id string) bool { asked = append(asked, id); return true })
		if !slices.Equal(got, ids[:256]) || !slices.Equal(asked, ids[:256]) {
			t.Errorf("%d ids: %d found of %d asked, want the first 256 of each", n, len(got), len(asked))
		}
	}
	got := recordedOf(ids[:3], func(id string) bool { return id != ids[1] })
	if !slices.Equal(got, []string{ids[0], ids[2]}) {
		t.Errorf("recordedOf = %v, want the two found", got)
	}
}
