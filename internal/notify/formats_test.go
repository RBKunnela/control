package notify

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/guardana/control/internal/formatcompat"
)

// The state directory's fixtures, which internal/formatcompat requires and
// only this package can open, run by formatcompat's rule: each read- one
// opens as a run's state, each refuse- one is refused.
func TestTheStateDirectoryFixturesReadAndRefuse(t *testing.T) {
	dir := filepath.Join("..", "..", "testdata/formats/notify-state-directory")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	problems, ran := formatcompat.Run(dir, formatcompat.Reader{
		Read: func(path string) error {
			s, err := openState(path, false, osOps)
			if err != nil {
				return err
			}
			return errors.Join(err, s.close())
		},
		Nameless: map[string]string{"major": "the state answers a marker of any other body with ErrState alone"},
	})
	for _, p := range problems {
		t.Error(p)
	}
	if ran != len(entries) || ran < 2 {
		t.Errorf("%d of the %d fixtures ran", ran, len(entries))
	}
}
