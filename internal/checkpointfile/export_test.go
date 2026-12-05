package checkpointfile_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/guardana/control/internal/brand"
	"github.com/guardana/control/internal/checkpointfile"
	"github.com/guardana/control/internal/evidence"
)

func signedLines(t *testing.T, n int) [][]byte {
	t.Helper()
	var out [][]byte
	prev := ""
	for i := range n {
		line, digest, err := checkpointfile.Sign(sample(uint64(i+1), prev), key)
		if err != nil {
			t.Fatal(err)
		}
		out, prev = append(out, line), digest
	}
	return out
}

func TestTheCheckpointExportReadsBackAsWritten(t *testing.T) {
	lines := signedLines(t, 3)
	var buf bytes.Buffer
	if err := checkpointfile.WriteExport(&buf, checkpointfile.ExportHeader{Log: "/srv/collector/checkpoints", PrunedBefore: 2}, lines); err != nil {
		t.Fatal(err)
	}
	first := strings.SplitN(buf.String(), "\n", 2)[0]
	if want := `{"type":"header","format":"` + brand.OTelNamespace + `.checkpoint-export","version":"0.1","log":"/srv/collector/checkpoints","pruned_before":2}`; first != want {
		t.Errorf("header %s, want %s", first, want)
	}
	h, envs, err := checkpointfile.ReadExport(&buf, 3)
	if err != nil {
		t.Fatal(err)
	}
	if h.Log != "/srv/collector/checkpoints" || h.PrunedBefore != 2 || len(envs) != 3 {
		t.Fatalf("read %+v and %d envelopes", h, len(envs))
	}
	for i, env := range envs {
		want, _ := checkpointfile.ParseEnvelope(lines[i])
		if !bytes.Equal(env.Payload, want.Payload) || !bytes.Equal(env.Sig, want.Sig) || env.KeyID != want.KeyID {
			t.Errorf("envelope %d does not read back", i)
		}
	}
}

func TestTheCheckpointExportReaderRefuses(t *testing.T) {
	lines := signedLines(t, 2)
	var buf bytes.Buffer
	if err := checkpointfile.WriteExport(&buf, checkpointfile.ExportHeader{Log: "log"}, lines); err != nil {
		t.Fatal(err)
	}
	g := buf.String()
	header := strings.SplitN(g, "\n", 2)[0] + "\n"
	for name, c := range map[string]struct {
		in    string
		limit int
	}{
		"empty":        {"", 2},
		"no header":    {g[len(header):], 2},
		"other major":  {strings.Replace(g, `"version":"0.1"`, `"version":"1.0"`, 1), 2},
		"other format": {strings.Replace(g, "checkpoint-export", "evidence-export", 1), 2},
		"cut short":    {g[:len(g)-1], 2},
		"two headers":  {header + g, 2},
		"blank line":   {header + "\n" + g[len(header):], 2},
		"other type":   {strings.Replace(g, `{"type":"checkpoint"`, `{"type":"trailer"`, 1), 2},
		"over limit":   {g, 1},
		"too long":     {header + strings.Repeat(" ", checkpointfile.MaxExportLineBytes+1) + "\n", 2},
		"bad envelope": {strings.Replace(g, `"keyid":"`, `"keyid":1,"x":"`, 1), 2},
	} {
		if _, _, err := checkpointfile.ReadExport(strings.NewReader(c.in), c.limit); !errors.Is(err, checkpointfile.ErrExport) {
			t.Errorf("%s: %v, want ErrExport", name, err)
		}
	}
	if _, envs, err := checkpointfile.ReadExport(strings.NewReader(header), 2); err != nil || len(envs) != 0 {
		t.Errorf("a header alone: %v, %d envelopes", err, len(envs))
	}
}

// TestTheReadBoundTakesTheLongestEnvelope: a record whose envelope is at the
// line bound reads; the bound is the envelope's and the wrapper's.
func TestTheReadBoundTakesTheLongestEnvelope(t *testing.T) {
	if checkpointfile.MaxExportLineBytes <= evidence.MaxLineBytes+len(`{"type":"checkpoint","envelope":}`) {
		t.Errorf("the read bound %d leaves no room for the wrapper around a %d-byte envelope",
			checkpointfile.MaxExportLineBytes, evidence.MaxLineBytes)
	}
}
