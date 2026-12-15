package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/guardana/control/internal/formatcompat"
)

// The fixtures of the two formats only this command reads, run through its
// readers by formatcompat's rule; internal/formatcompat holds every other
// format's and requires these directories.
func TestTheCommandsFormatFixturesReadAndRefuse(t *testing.T) {
	for dir, r := range map[string]formatcompat.Reader{
		"testdata/formats/policy-test-case": {Read: func(path string) error {
			raw, err := os.ReadFile(path) //nolint:gosec // G304: a fixture formatcompat staged
			if err != nil {
				return err
			}
			_, err = readCase(raw)
			return err
		}},
		"testdata/formats/procedure-test-cases": {
			Read: func(path string) error {
				_, err := readCasesFile(filepath.Join(path, "cases.json"))
				return err
			},
			Member: "schema_version",
		},
	} {
		t.Run(filepath.Base(dir), func(t *testing.T) {
			at := filepath.Join("..", "..", dir)
			entries, err := os.ReadDir(at)
			if err != nil {
				t.Fatal(err)
			}
			problems, ran := formatcompat.Run(at, r)
			for _, p := range problems {
				t.Error(p)
			}
			if ran != len(entries) || ran < 2 {
				t.Errorf("%d of the %d fixtures ran", ran, len(entries))
			}
		})
	}
}
