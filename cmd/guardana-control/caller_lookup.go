package main

import (
	"context"
	"errors"
	"slices"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	"github.com/guardana/control/internal/observe"
	"github.com/guardana/control/internal/runs"
)

// MaxCallerLookups bounds the runs one command looks up by the callers its
// egress sources' connections name. An id past it is not looked up, so no
// record shows that its connections are another run's.
const MaxCallerLookups = 256

// connectionCallers is each distinct well-formed run id that a connection in
// obs names as its caller, but those in known, in order.
func connectionCallers(obs []*observev1.Observation, known map[string]bool) []string {
	seen := map[string]bool{}
	for _, o := range obs {
		c := o.GetConnection().GetCaller()
		if o.GetConnection() != nil && observe.ValidRunID(c) && !known[c] {
			seen[c] = true
		}
	}
	ids := make([]string, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// recordedOf is those of the first MaxCallerLookups ids that lookup finds a
// record of.
func recordedOf(ids []string, lookup func(string) bool) []string {
	var out []string
	for _, id := range ids[:min(len(ids), MaxCallerLookups)] {
		if lookup(id) {
			out = append(out, id)
		}
	}
	return out
}

// recordedCallers is those of ids whose record the runs directory dir holds,
// read under the same layout rules and, on a signed layout, judged by the
// same roster as the supervised run's: a record absent, unreadable, refused
// or pruned is none.
func recordedCallers(dir string, read runsReadFlags, ids []string) ([]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	admin, err := openRuns(runs.OpenAdmin, dir)
	if err != nil {
		return nil, refusedInput("runs", dir, err)
	}
	if err := read.apply(admin); err != nil {
		return nil, refusedInput("runs", dir, errors.Join(err, admin.Close()))
	}
	out := recordedOf(ids, func(id string) bool {
		ctx, cancel := context.WithTimeout(context.Background(), runsLockWait)
		defer cancel()
		_, err := admin.Lookup(ctx, id)
		return err == nil
	})
	if err := admin.Close(); err != nil {
		return nil, refusedInput("runs", dir, err)
	}
	return out, nil
}
