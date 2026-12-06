package checkpointfile_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/guardana/control/internal/brand"
	"github.com/guardana/control/internal/checkpointfile"
	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/evidence/checkpoint"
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

// whole is what a whole export of n checkpoints after none says at its end.
func whole(n int) checkpointfile.ExportTrailer {
	return checkpointfile.ExportTrailer{EndReached: true, Next: uint64(n)} //nolint:gosec // G115: a small test count
}

// TestTheCheckpointExportReadsBackAsWritten: the header names the log, the
// pruned count and the position the export starts after; the trailer, the
// last line, says whether the log's end was reached and where the next
// export starts.
func TestTheCheckpointExportReadsBackAsWritten(t *testing.T) {
	lines := signedLines(t, 3)
	var buf bytes.Buffer
	h := checkpointfile.ExportHeader{Log: "/srv/collector/checkpoints", PrunedBefore: 2, After: 4}
	if err := checkpointfile.WriteExport(&buf, h, lines, checkpointfile.ExportTrailer{Next: 7}); err != nil {
		t.Fatal(err)
	}
	all := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if want := `{"type":"header","format":"` + brand.OTelNamespace + `.checkpoint-export","version":"0.1","log":"/srv/collector/checkpoints","pruned_before":2,"after":4}`; all[0] != want {
		t.Errorf("header %s, want %s", all[0], want)
	}
	if want := `{"type":"trailer","end_reached":false,"next":7}`; len(all) != 5 || all[4] != want {
		t.Errorf("%d lines, the last %s; want 5, the last %s", len(all), all[len(all)-1], want)
	}
	got, envs, tr, err := checkpointfile.ReadExport(&buf, 3)
	if err != nil {
		t.Fatal(err)
	}
	if got != h || len(envs) != 3 || tr != (checkpointfile.ExportTrailer{Next: 7}) {
		t.Fatalf("read %+v, %d envelopes, %+v", got, len(envs), tr)
	}
	readsBack(t, envs, lines)
}

func readsBack(t *testing.T, envs []checkpoint.Envelope, lines [][]byte) {
	t.Helper()
	for i, env := range envs {
		want, _ := checkpointfile.ParseEnvelope(lines[i])
		if !bytes.Equal(env.Payload, want.Payload) || !bytes.Equal(env.Sig, want.Sig) || env.KeyID != want.KeyID {
			t.Errorf("envelope %d does not read back", i)
		}
	}
}

// TestAnEmptyWholeExportEndsInItsTrailer: a log holding no checkpoint still
// exports a trailer that says its end was reached.
func TestAnEmptyWholeExportEndsInItsTrailer(t *testing.T) {
	var buf bytes.Buffer
	if err := checkpointfile.WriteExport(&buf, checkpointfile.ExportHeader{}, nil, whole(0)); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(buf.String(), "\n"+`{"type":"trailer","end_reached":true,"next":0}`+"\n") {
		t.Errorf("an empty whole export: %q", buf.String())
	}
}

func TestTheCheckpointExportReaderRefuses(t *testing.T) {
	lines := signedLines(t, 2)
	var buf bytes.Buffer
	if err := checkpointfile.WriteExport(&buf, checkpointfile.ExportHeader{Log: "log"}, lines, whole(2)); err != nil {
		t.Fatal(err)
	}
	g := buf.String()
	header := strings.SplitN(g, "\n", 2)[0] + "\n"
	trailer := `{"type":"trailer","end_reached":true,"next":2}` + "\n"
	body := strings.TrimSuffix(g, trailer)
	if body == g {
		t.Fatalf("the export does not end in %q: %q", trailer, g)
	}
	record := strings.SplitN(g[len(header):], "\n", 2)[0] + "\n"
	for name, c := range map[string]struct {
		in    string
		limit int
	}{
		"empty":                       {"", 2},
		"no header":                   {g[len(header):], 2},
		"other major":                 {strings.Replace(g, `"version":"0.1"`, `"version":"1.0"`, 1), 2},
		"other format":                {strings.Replace(g, "checkpoint-export", "evidence-export", 1), 2},
		"no after":                    {strings.Replace(g, `,"after":0`, ``, 1), 2},
		"after not a count":           {strings.Replace(g, `"after":0`, `"after":-1`, 1), 2},
		"cut short":                   {g[:len(g)-1], 2},
		"no trailer":                  {body, 2},
		"a header alone":              {header, 2},
		"a record after the trailer":  {g + record, 2},
		"two trailers":                {g + trailer, 2},
		"a trailer of another member": {body + `{"type":"trailer","end_reached":true,"next":2,"more":1}` + "\n", 2},
		"a trailer without next":      {body + `{"type":"trailer","end_reached":true}` + "\n", 2},
		"a null end_reached":          {body + `{"type":"trailer","end_reached":null,"next":2}` + "\n", 2},
		"end_reached not a flag":      {body + `{"type":"trailer","end_reached":1,"next":2}` + "\n", 2},
		"next not a count":            {body + `{"type":"trailer","end_reached":true,"next":"2"}` + "\n", 2},
		"a trailer with an envelope":  {strings.Replace(g, `{"type":"checkpoint"`, `{"type":"trailer"`, 1), 2},
		"two headers":                 {header + g, 2},
		"blank line":                  {header + "\n" + g[len(header):], 2},
		"other type":                  {strings.Replace(g, `{"type":"checkpoint"`, `{"type":"note"`, 1), 2},
		"over limit":                  {g, 1},
		"too long":                    {header + strings.Repeat(" ", checkpointfile.MaxExportLineBytes+1) + "\n", 2},
		"bad envelope":                {strings.Replace(g, `"keyid":"`, `"keyid":1,"x":"`, 1), 2},
	} {
		if _, _, _, err := checkpointfile.ReadExport(strings.NewReader(c.in), c.limit); !errors.Is(err, checkpointfile.ErrExport) {
			t.Errorf("%s: %v, want ErrExport", name, err)
		}
	}
	if _, envs, tr, err := checkpointfile.ReadExport(strings.NewReader(header+`{"type":"trailer","end_reached":true,"next":0}`+"\n"), 2); err != nil || len(envs) != 0 || !tr.EndReached {
		t.Errorf("a header and a trailer alone: %v, %d envelopes, %+v", err, len(envs), tr)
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
