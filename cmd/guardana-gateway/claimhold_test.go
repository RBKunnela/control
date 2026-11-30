package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"hash/crc32"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/guardana/control/internal/gateway"
)

// rewriteRecord replaces each pair's first text with its second inside one
// framed record, each exactly once, and frames the body again, as a writer of
// the directory would.
func rewriteRecord(t *testing.T, path string, edits ...[2]string) {
	t.Helper()
	framed, err := os.ReadFile(path) //nolint:gosec // G304: the test's own temporary directory
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	if len(framed) <= recordHeader || string(framed[:len(recordMagic)]) != recordMagic {
		t.Fatalf("%s is not a framed record", path)
	}
	body := framed[recordHeader:]
	for _, e := range edits {
		if n := bytes.Count(body, []byte(e[0])); n != 1 {
			t.Fatalf("%s holds %q %d times, want once", path, e[0], n)
		}
		body = bytes.Replace(body, []byte(e[0]), []byte(e[1]), 1)
	}
	out := make([]byte, recordHeader, recordHeader+len(body))
	copy(out, recordMagic)
	binary.BigEndian.PutUint32(out[len(recordMagic):], uint32(len(body))) //nolint:gosec // G115: a test record is a few hundred bytes
	binary.BigEndian.PutUint32(out[len(recordMagic)+4:], crc32.Checksum(body, crc32.MakeTable(crc32.Castagnoli)))
	if err := os.WriteFile(path, append(out, body...), 0o600); err != nil {
		t.Fatalf("writing %s: %v", path, err)
	}
}

// TestADirectoryClaimOfAnotherHoldIsUnreadable: a plane of acme/orders lost
// a hold, and the answered record filed under its approval id names another
// tenant, another project, as another plane's operator files it for a hold of
// theirs under the same ids, the signed authority, or nothing, as a 2.0
// record. None is an answer the plane can judge: the reconciliation closes
// the hold APPROVAL_STATE_UNKNOWN and counts an answer of another hold. The
// record as the approver filed it closes APPROVAL_NOT_RESUMED.
func TestADirectoryClaimOfAnotherHoldIsUnreadable(t *testing.T) {
	for _, c := range []struct {
		name   string
		edits  [][2]string
		closes string
	}{
		{"the hold's own", nil, "APPROVAL_NOT_RESUMED"},
		{"another tenant", [][2]string{{`"tenant":"acme"`, `"tenant":"globex"`}}, "APPROVAL_STATE_UNKNOWN"},
		{"another project", [][2]string{{`"project":"orders"`, `"project":"billing"`}}, "APPROVAL_STATE_UNKNOWN"},
		{"the signed authority", [][2]string{{`"authority":"directory"`, `"authority":"signed"`}}, "APPROVAL_STATE_UNKNOWN"},
		{"a 2.0 record", [][2]string{
			{`"schema_version":"2.1"`, `"schema_version":"2.0"`},
			{`,"authority":"directory","tenant":"acme","project":"orders"`, ``},
		}, "APPROVAL_STATE_UNKNOWN"},
	} {
		t.Run(c.name, func(t *testing.T) {
			tr := newTree(t)
			records, holds := tr.fileProvider(t)
			lostHold(t, records, holds, time.Now().Add(50*time.Second))
			answerLost(t, records)
			rewriteRecord(t, filepath.Join(records, lostApproval+".1-answered.rec"), c.edits...)

			p := tr.plane(t)
			if r := p.pipeline.Reconcile(context.Background()); r.Closed != 1 {
				t.Fatalf("the reconciliation settled %+v, want the one lost hold closed", r)
			}
			stats := p.pipeline.Stats()
			if stats.Blocks[c.closes] != 1 || len(stats.Blocks) != 1 {
				t.Errorf("the lost hold closed as %v, want one %s", stats.Blocks, c.closes)
			}
			other := uint64(0)
			if c.edits != nil {
				other = 1
			}
			if got := stats.Answers[gateway.AnswerOtherHold]; got != other {
				t.Errorf("the plane counted %d answer(s) of another hold, want %d", got, other)
			}
		})
	}
}
