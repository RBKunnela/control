package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/guardana/control/adapters/otel"
	evidencev1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/evidence/v1alpha1"
	"github.com/guardana/control/internal/checkpointfile"
	"github.com/guardana/control/internal/checkpointlog"
)

// signedCheckpoints is n chained checkpoints of plane-a for tenant and
// project, signed by testCheckpointKey.
func signedCheckpoints(t *testing.T, tenant, project string, n int) [][]byte {
	t.Helper()
	var out [][]byte
	prev := ""
	for i := range n {
		cp := &evidencev1alpha1.Checkpoint{PlaneId: "plane-a", TenantId: tenant, ProjectId: project,
			Sequence: uint64(i + 1), PrevCheckpointDigest: prev,
			IssuedAt: timestamppb.New(time.Date(2026, time.March, 1, 12, i, 0, 0, time.UTC))}
		line, digest, err := checkpointfile.Sign(cp, testCheckpointKey)
		if err != nil {
			t.Fatal(err)
		}
		out, prev = append(out, line), digest
	}
	return out
}

// otlpRecords is a request of one record per body, each marked as type.
func otlpRecords(t *testing.T, recordType string, bodies ...[]byte) []byte {
	t.Helper()
	var records []any
	for _, b := range bodies {
		rec := map[string]any{"severityNumber": "SEVERITY_NUMBER_INFO", "severityText": "INFO",
			"body": map[string]any{"stringValue": string(b)}}
		if recordType != "" {
			rec["attributes"] = []any{map[string]any{"key": otel.RecordTypeKey, "value": map[string]any{"stringValue": recordType}}}
		}
		records = append(records, rec)
	}
	body, err := json.Marshal(map[string]any{"resourceLogs": []any{map[string]any{
		"scopeLogs": []any{map[string]any{"logRecords": records}}}}})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// TestACollectorKeepsEachCheckpointAsItArrived: the collector's checkpoint
// log holds every line sent, byte for byte and once, beside its trail; a
// checkpoint of another tenant, a marked evidence line, another record type
// and an envelope whose payload is no checkpoint are refused and keep nothing.
func TestACollectorKeepsEachCheckpointAsItArrived(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "trail")
	c := startCollect(t, dir)
	lines := signedCheckpoints(t, "tenant-1", "proj-1", 3)
	for _, body := range [][]byte{otlpRecords(t, "checkpoint", lines[:2]...), otlpRecords(t, "checkpoint", lines[1:]...)} {
		if status := c.post(t, body); status != http.StatusOK {
			t.Fatalf("a request of checkpoints was answered %d: %s", status, c.stderr.String())
		}
	}
	evidenceLine := liveSegmentLine(t)
	for name, body := range map[string][]byte{
		"another tenant":          otlpRecords(t, "checkpoint", signedCheckpoints(t, "acme", "proj-1", 1)...),
		"a marked evidence line":  otlpRecords(t, "checkpoint", evidenceLine),
		"another record type":     otlpRecords(t, "seal", lines[0]),
		"a payload no checkpoint": otlpRecords(t, "checkpoint", notACheckpoint(t, lines[0])),
	} {
		if status := c.post(t, body); status != http.StatusBadRequest {
			t.Errorf("%s was answered %d", name, status)
		}
	}
	c.stop(t)
	if got := collectedCheckpointLines(t, dir); !slices.EqualFunc(got, lines, bytes.Equal) {
		t.Fatalf("the collector kept %d checkpoints, not the 3 lines sent", len(got))
	}
	status, h, n, _ := exportCheckpoints(t, "trail", "checkpoints", dir)
	if status != exitOK || h.PrunedBefore != 0 || n != 3 {
		t.Errorf("the collector's export: exit %d, %+v, %d envelopes", status, h, n)
	}
}

// collectedCheckpointLines is every checkpoint line of the log beside the trail in dir.
func collectedCheckpointLines(t *testing.T, dir string) [][]byte {
	t.Helper()
	p, err := checkpointlog.ReadAfter(dir, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	return p.Lines
}

// exportCheckpoints runs args and reads the checkpoint export it wrote: its
// status, header, envelope count and standard error.
func exportCheckpoints(t *testing.T, args ...string) (int, checkpointfile.ExportHeader, int, string) {
	t.Helper()
	var out, errs bytes.Buffer
	status := run(t.Context(), args, &out, &errs)
	h, envs, _, err := checkpointfile.ReadExport(&out, 10)
	if err != nil {
		t.Fatalf("%v exited %d and wrote no export: %v: %s", args, status, err, errs.String())
	}
	return status, h, len(envs), errs.String()
}

// notACheckpoint is line, an envelope, with a payload that decodes as no
// checkpoint.
func notACheckpoint(t *testing.T, line []byte) []byte {
	t.Helper()
	var env map[string]any
	if err := json.Unmarshal(line, &env); err != nil {
		t.Fatal(err)
	}
	env["payload"] = base64.StdEncoding.EncodeToString([]byte(`{"planeId":"plane-a","sequence":"0"}`))
	out, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// liveSegmentLine is one evidence line of the fixture's tenant-1.
func liveSegmentLine(t *testing.T) []byte {
	t.Helper()
	line := proposalChain(t, "req-1", 1)[0].Bytes()
	return bytes.ReplaceAll(bytes.ReplaceAll(line, []byte(`"acme"`), []byte(`"tenant-1"`)), []byte(`"orders"`), []byte(`"proj-1"`))
}

// keepLog keeps lines in a checkpoint log of acme's orders beside dir.
func keepLog(t *testing.T, dir string, lines [][]byte) {
	t.Helper()
	l, err := checkpointlog.Open(checkpointlog.Config{Dir: dir, Binding: checkpointlog.Binding{Tenant: "acme", Project: "orders"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range lines {
		if _, err := l.Append(t.Context(), line); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestTrailCheckpointsSaysWhenMoreFollow: an export cut at its limit exits
// 1 naming the cursor to go on from, saying it is not whole and the most a
// whole export holds, and its trailer says the same; the rest, exported
// after that cursor, names it in its header and reaches the end.
func TestTrailCheckpointsSaysWhenMoreFollow(t *testing.T) {
	dir := t.TempDir()
	keepLog(t, dir, signedCheckpoints(t, "acme", "orders", 3))
	status, h, n, errs := exportCheckpoints(t, "trail", "checkpoints", "--limit", "2", dir)
	if status != exitFail || !saysNotWhole(errs, "--after 2") || n != 2 || h.After != 0 {
		t.Fatalf("a cut export exited %d holding %d after %d: %s", status, n, h.After, errs)
	}
	if status, h, n, errs := exportCheckpoints(t, "trail", "checkpoints", dir, "--after", "2"); status != exitOK || n != 1 ||
		h.After != 2 || errs != "" {
		t.Fatalf("the rest exited %d holding %d after %d: %s", status, n, h.After, errs)
	}
	var out bytes.Buffer
	if status := run(t.Context(), []string{"trail", "checkpoints", "--limit", "2", dir}, &out, &bytes.Buffer{}); status != exitFail ||
		!strings.HasSuffix(out.String(), `{"type":"trailer","end_reached":false,"next":2}`+"\n") {
		t.Fatalf("a cut export exited %d and ends %q", status, out.String()[max(0, out.Len()-80):])
	}
}

// saysNotWhole reports whether a cut export's note names the cursor to go on
// from, says the export is not whole and names the most a whole one holds.
func saysNotWhole(errs, cursor string) bool {
	return strings.Contains(errs, cursor) && strings.Contains(errs, "not whole") &&
		strings.Contains(errs, strconv.Itoa(checkpointlog.MaxExportLimit))
}

// TestTrailCheckpointsRefusesItsUsageErrors: a cursor that is no count, a
// flag of another subcommand and anything but one directory are usage errors.
func TestTrailCheckpointsRefusesItsUsageErrors(t *testing.T) {
	dir := t.TempDir()
	for name, args := range map[string][]string{
		"a cursor no count": {"trail", "checkpoints", "--after", "v1:abc", dir},
		"export's flag":     {"trail", "checkpoints", "--request", "r", dir},
		"no directory":      {"trail", "checkpoints"},
		"two directories":   {"trail", "checkpoints", dir, dir},
	} {
		if status := run(t.Context(), args, &bytes.Buffer{}, &bytes.Buffer{}); status != exitUsage {
			t.Errorf("%s exited %d", name, status)
		}
	}
}
