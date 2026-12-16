package findinglog

import (
	"bufio"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/guardana/control/internal/formatcompat"
)

// The finding records' fixtures, which internal/formatcompat requires and
// only this package can read line by line, run by formatcompat's rule: each
// line of a read- fixture reads as a line of a log does, and each refuse-
// fixture is refused naming the version it plants.
func TestTheRecordFixturesReadAndRefuse(t *testing.T) {
	dir := filepath.Join("..", "..", "testdata/formats/finding-records-and-log")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	problems, ran := formatcompat.Run(dir, formatcompat.Reader{Read: readRecordLines})
	for _, p := range problems {
		t.Error(p)
	}
	if ran != len(entries) || ran < 2 {
		t.Errorf("%d of the %d fixtures ran", ran, len(entries))
	}
}

// readRecordLines reads each line of the file at path as a line of a
// findings log, held to the writer's form and its record's version.
func readRecordLines(path string) error {
	b, err := os.ReadFile(path) //nolint:gosec // G304: a fixture of this repository
	if err != nil {
		return err
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, MaxLineBytes+1), MaxLineBytes+1)
	lines := 0
	for ; sc.Scan(); lines++ {
		if _, err := unmarshalLine(sc.Bytes()); err != nil {
			return err
		}
	}
	if err := sc.Err(); err != nil || lines > 0 {
		return err
	}
	return errors.New("no line to read")
}
