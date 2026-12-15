package formatcompat

import (
	"context"
	"errors"

	"github.com/guardana/control/internal/attempts"
	"github.com/guardana/control/internal/hookbridge"
	"github.com/guardana/control/internal/runs"
	"github.com/guardana/control/internal/scenario"
)

func runFormats() map[string]format {
	return map[string]format{
		"Runs directory marker and root state": {read: readRuns},
		"Run record":                           {read: readRuns},
		"Hook bridge handles":                  {read: readHandles, nameless: map[string]string{"major": "the store answers every entry it cannot take with hookbridge.ErrEntry alone"}},
		"Hook profile": {
			read:  func(path string) error { _, err := hookbridge.ReadProfileFile(path); return err },
			names: map[string]error{"kind": hookbridge.ErrProfileVersion},
		},
		"Scenario": {
			read:  func(path string) error { _, err := scenario.ReadFile(path); return err },
			names: map[string]error{"kind": scenario.ErrKind},
		},
		"Attempt manifest": {
			read:  func(path string) error { _, _, err := attempts.ReadManifestFile(path); return err },
			names: map[string]error{"kind": attempts.ErrKind},
		},
		"Attempt report":             {writeOnly: "the attempts command writes the report and nothing in the tree reads it back"},
		"Signed run record":          {gap: "a signed record names the absolute records/ directory it was written in, and its reader judges every record by a plane's roster", gapRead: "`3.x`"},
		"Signed run record envelope": {gap: "read only inside a signed runs directory, which has no fixture yet", gapRead: unversioned},
		"Enforcement API":            {gap: "versioned by its URL path, not by its data; the receiver and the client read no file", gapRead: "`v1alpha1`"},
	}
}

// readRuns lists a runs directory as the operator's commands do, every
// record decoded.
func readRuns(dir string) (err error) {
	a, err := runs.OpenAdmin(context.Background(), dir)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, a.Close()) }()
	_, err = a.List(context.Background(), fixtureBound)
	return err
}

// fixtureHandle names the one entry a handles fixture holds.
var fixtureHandle = [3]string{"tok", "sess", "call"}

// readHandles claims the fixture's entry as the bridge's second hook does.
func readHandles(dir string) (err error) {
	s, err := hookbridge.OpenStore(dir)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	_, err = s.Claim(fixtureHandle[0], fixtureHandle[1], fixtureHandle[2])
	return err
}
