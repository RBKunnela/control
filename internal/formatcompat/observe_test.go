package formatcompat

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"time"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	"github.com/guardana/control/internal/coverage"
	"github.com/guardana/control/internal/ingest"
	"github.com/guardana/control/internal/ingest/egresslog"
	"github.com/guardana/control/internal/ingest/otelgenai"
	"github.com/guardana/control/internal/observe"
)

func observeFormats() map[string]format {
	return map[string]format{
		"Observation records and log": {read: readObservationLines, names: map[string]error{"major": observe.ErrVersion, "version": observe.ErrVersion}},
		"Source descriptor": {
			read:  bytesOf(func(b []byte) error { _, err := ingest.ReadDescriptor(b); return err }),
			names: map[string]error{"major": observe.ErrVersion, "version": observe.ErrVersion},
		},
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
	for sc.Scan() {
		if _, err := observe.UnmarshalLine(sc.Bytes()); err != nil {
			return err
		}
	}
	return sc.Err()
}

// importWith imports a fixture directory's input.jsonl under its
// descriptor.json as observe import does.
func importWith[B any](imp func(io.Reader, *observev1.SourceDescriptor, string, time.Time) (B, error)) func(string) error {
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
		_, err = imp(bytes.NewReader(in), desc, observe.DescriptorSHA256(raw), time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
		return err
	}
}
