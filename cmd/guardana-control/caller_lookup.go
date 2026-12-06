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
	return lookUpCallers(dir, read, ids, func(string, runs.Record, error) {})
}

// callerWindows is the window of each of the first MaxCallerLookups of ids,
// read as recordedCallers reads them: the window of an id whose record is
// absent, unreadable, refused or pruned is not Readable, and an id past the
// bound has none. It opens dir, and judges its layout by read, even for no
// id. A record that is there but was not read is named on read's note.
func callerWindows(dir string, read runsReadFlags, ids []string) (map[string]observe.RunWindow, error) {
	out := map[string]observe.RunWindow{}
	_, err := lookUpCallers(dir, read, ids, func(id string, r runs.Record, err error) {
		if err != nil && !errors.Is(err, runs.ErrNoRun) {
			read.note.unread(id, err)
		}
		w := observe.RunWindow{ID: id}
		if err == nil && r.ID == id {
			w = observe.RunWindow{ID: id, Tenant: r.Who.TenantID, Project: r.Who.ProjectID, OpenedAt: r.OpenedAt,
				ExpiresAt: r.ExpiresAt, ClosedAt: r.ClosedAt, Closed: r.Closed(), Readable: true}
		}
		out[id] = w
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// lookUpCallers opens the runs directory dir under the layout rules and the
// roster read gives, looks up the first MaxCallerLookups of ids, hands each
// to take with its record or the error that kept it, and returns those found.
func lookUpCallers(dir string, read runsReadFlags, ids []string, take func(id string, r runs.Record, err error)) ([]string, error) {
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
		r, err := admin.Lookup(ctx, id)
		take(id, r, err)
		return err == nil
	})
	if err := admin.Close(); err != nil {
		return nil, refusedInput("runs", dir, err)
	}
	return out, nil
}
