package checkpointfile_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/guardana/control/internal/checkpointfile"
	"github.com/guardana/control/internal/evidence/checkpoint"
	"github.com/guardana/control/internal/trailfile"
)

// padFirst is export with its first line padded with JSON white space
// before its closing brace to n bytes, its line end not counted.
func padFirst(export string, n int) string {
	first, rest, _ := strings.Cut(export, "\n")
	body := strings.TrimSuffix(first, "}")
	return body + strings.Repeat(" ", n-len(first)) + "}\n" + rest
}

// TestTheEvidenceReaderHoldsItsLineBound: a valid header of exactly
// MaxEvidenceLineBytes reads; one byte more is refused for its length.
func TestTheEvidenceReaderHoldsItsLineBound(t *testing.T) {
	file, _ := trailOf(t, 2)
	g := exported(t, file, trailfile.Query{Limit: 10})
	if _, err := checkpointfile.ReadEvidenceExport(strings.NewReader(padFirst(g, checkpointfile.MaxEvidenceLineBytes)), 10); err != nil {
		t.Errorf("a line of %d bytes: %v", checkpointfile.MaxEvidenceLineBytes, err)
	}
	_, err := checkpointfile.ReadEvidenceExport(strings.NewReader(padFirst(g, checkpointfile.MaxEvidenceLineBytes+1)), 10)
	if !errors.Is(err, checkpointfile.ErrEvidence) || !strings.Contains(err.Error(), "past") {
		t.Errorf("a line of %d bytes: %v, want refused for its length", checkpointfile.MaxEvidenceLineBytes+1, err)
	}
}

// TestTheEvidenceReaderHoldsItsEventLimit: as many events as the limit read.
func TestTheEvidenceReaderHoldsItsEventLimit(t *testing.T) {
	file, _ := trailOf(t, 2)
	g := exported(t, file, trailfile.Query{Limit: 10})
	if x, err := checkpointfile.ReadEvidenceExport(strings.NewReader(g), 2); err != nil || len(x.Events) != 2 {
		t.Errorf("two events, limit 2: %v", err)
	}
	if _, err := checkpointfile.ReadEvidenceExport(strings.NewReader(g), 1); !errors.Is(err, checkpointfile.ErrEvidence) {
		t.Errorf("two events, limit 1: %v, want ErrEvidence", err)
	}
}

func checkpointExport(t *testing.T) string {
	t.Helper()
	var b strings.Builder
	if err := checkpointfile.WriteExport(&b, checkpointfile.ExportHeader{Log: "log"}, signedLines(t, 2), whole(2)); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// TestTheCheckpointExportReaderHoldsItsLineBound: a valid header of exactly
// MaxExportLineBytes reads; one byte more is refused for its length.
func TestTheCheckpointExportReaderHoldsItsLineBound(t *testing.T) {
	g := checkpointExport(t)
	if _, _, _, err := checkpointfile.ReadExport(strings.NewReader(padFirst(g, checkpointfile.MaxExportLineBytes)), 2); err != nil {
		t.Errorf("a line of %d bytes: %v", checkpointfile.MaxExportLineBytes, err)
	}
	_, _, _, err := checkpointfile.ReadExport(strings.NewReader(padFirst(g, checkpointfile.MaxExportLineBytes+1)), 2)
	if !errors.Is(err, checkpointfile.ErrExport) || !strings.Contains(err.Error(), "past") {
		t.Errorf("a line of %d bytes: %v, want refused for its length", checkpointfile.MaxExportLineBytes+1, err)
	}
}

// TestTheCheckpointExportReaderHoldsTheLogBound: a log of MaxLogBytes reads,
// one byte more is refused.
func TestTheCheckpointExportReaderHoldsTheLogBound(t *testing.T) {
	g := checkpointExport(t)
	for n, ok := range map[int]bool{checkpointfile.MaxLogBytes: true, checkpointfile.MaxLogBytes + 1: false} {
		in := strings.Replace(g, `"log":"log"`, `"log":"`+strings.Repeat("l", n)+`"`, 1)
		h, _, _, err := checkpointfile.ReadExport(strings.NewReader(in), 2)
		switch {
		case ok && (err != nil || len(h.Log) != n):
			t.Errorf("a log of %d bytes: %v", n, err)
		case !ok && (!errors.Is(err, checkpointfile.ErrExport) || !strings.Contains(err.Error(), "log")):
			t.Errorf("a log of %d bytes: %v, want refused for its log", n, err)
		}
	}
}

// TestParseEnvelopeHoldsTheKeyIDBound: a key id of MaxKeyIDBytes reads, one
// byte more is refused.
func TestParseEnvelopeHoldsTheKeyIDBound(t *testing.T) {
	line, _, err := checkpointfile.Sign(sample(1, ""), key)
	if err != nil {
		t.Fatal(err)
	}
	g := string(line)
	head, tail := g[:strings.Index(g, `"keyid":"`)+len(`"keyid":"`)], g[strings.Index(g, `","sig":"`):]
	for n, ok := range map[int]bool{checkpoint.MaxKeyIDBytes: true, checkpoint.MaxKeyIDBytes + 1: false} {
		env, err := checkpointfile.ParseEnvelope([]byte(head + strings.Repeat("k", n) + tail))
		switch {
		case ok && (err != nil || len(env.KeyID) != n):
			t.Errorf("a key id of %d bytes: %v", n, err)
		case !ok && (!errors.Is(err, checkpointfile.ErrEnvelope) || !strings.Contains(err.Error(), "keyid")):
			t.Errorf("a key id of %d bytes: %v, want refused for its key id", n, err)
		}
	}
}
