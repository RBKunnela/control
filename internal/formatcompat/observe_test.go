package formatcompat

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1"
	"github.com/guardana/control/internal/coverage"
	"github.com/guardana/control/internal/ingest"
	"github.com/guardana/control/internal/ingest/egresslog"
	"github.com/guardana/control/internal/ingest/otelgenai"
	"github.com/guardana/control/internal/observe"
)

func observeFormats() map[string]format {
	return map[string]format{
		"Observation records and log":         {read: readObservationLines},
		"Source descriptor":                   {read: bytesOf(func(b []byte) error { _, err := ingest.ReadDescriptor(b); return err })},
		"OpenTelemetry GenAI spans, imported": {read: importWith(otelgenai.Import)},
		"Egress access log, imported":         {read: importWith(egresslog.Import)},
		"Observation export":                  {writeOnly: "observe export writes it and nothing in the tree reads it back"},
		"Coverage inventory": {
			read:   bytesOf(func(b []byte) error { _, err := coverage.ReadInventory(b); return err }),
			member: "schema_version",
		},
		"Coverage lines": {read: bytesOf(func(b []byte) error { _, err := coverage.ReadJSONLines(bytes.NewReader(b)); return err })},
	}
}

// readObservationLines reads each line of a log as a reader of the log does,
// strictly and with every member held to its record's version.
func readObservationLines(path string) error {
	b, err := os.ReadFile(path) //nolint:gosec // G304: a fixture of this repository
	if err != nil {
		return err
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, observe.MaxLineBytes+1), observe.MaxLineBytes+1)
	lines := 0
	for ; sc.Scan(); lines++ {
		if _, err := observe.UnmarshalLine(sc.Bytes()); err != nil {
			return err
		}
	}
	if err := sc.Err(); err != nil || lines > 0 {
		return err
	}
	return errors.New("no line to read")
}

// importWith imports a fixture directory's input.jsonl under its
// descriptor.json as observe import does. An importer counts a line it
// refuses instead of failing, so a batch that refused a line, or holds no
// observation, is a refusal too.
func importWith[B egresslog.Batch | otelgenai.Batch](imp func(io.Reader, *observev1.SourceDescriptor, string, time.Time) (B, error)) func(string) error {
	return func(dir string) error {
		raw, err := os.ReadFile(filepath.Join(dir, "descriptor.json")) //nolint:gosec // G304: a fixture of this repository
		if err != nil {
			return err
		}
		desc, err := ingest.ReadDescriptor(raw)
		if err != nil {
			return err
		}
		in, err := os.ReadFile(filepath.Join(dir, "input.jsonl")) //nolint:gosec // G304: a fixture of this repository
		if err != nil {
			return err
		}
		b, err := imp(bytes.NewReader(in), desc, observe.DescriptorSHA256(raw), time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
		if err != nil {
			return err
		}
		return imported(ingest.Batch(b))
	}
}

// imported refuses a batch that refused a line or holds no observation.
func imported(b ingest.Batch) error {
	switch refused := b.Report.GetCounts().GetRefused(); {
	case refused != 0:
		return fmt.Errorf("the import refused %d line(s)", refused)
	case len(b.Observations) == 0:
		return errors.New("the import holds no observation")
	}
	return nil
}
