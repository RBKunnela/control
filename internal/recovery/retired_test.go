package recovery_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/guardana/control/internal/canon"
	"github.com/guardana/control/internal/policy/bundle"
	"github.com/guardana/control/internal/policykey"
	"github.com/guardana/control/internal/reaction"
	"github.com/guardana/control/internal/reaction/stoplist"
	"github.com/guardana/control/internal/recovery"
)

// retiredRouteFile is a v1alpha1 route of the plane's tenant, signed by the
// plane's route key.
func retiredRouteFile(t *testing.T) []byte {
	t.Helper()
	rule := stopRoute.Rules()[0]
	doc, err := canon.Canonicalize(map[string]any{
		"kind": "reaction-route/v1alpha1", "route_id": "refunds", "serial": 2, "tenant_id": "acme", "scope": "run",
		"lift_public_key": base64.StdEncoding.EncodeToString(liftKey.Public().(ed25519.PublicKey)),
		"rules": []any{map[string]any{"procedure_id": "refund", "version": "1", "digest": rule.ProcedureDigest,
			"rule_id": "STEP_OUTSIDE_PROCEDURE", "rule_version": "1", "expires_seconds": 3600}},
	})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := bundle.SignBytesAs(reaction.RoutePayloadType, doc, routeKey)
	if err != nil {
		t.Fatal(err)
	}
	file, err := reaction.MarshalRouteFile(reaction.Envelope{PayloadType: reaction.RoutePayloadType, Payload: doc,
		Signatures: []reaction.Signature{{KeyID: policykey.KeyID(routeKey.Public().(ed25519.PublicKey)), Signature: sig}}})
	if err != nil {
		t.Fatal(err)
	}
	return file
}

// retiredList is a 1.0 list: a header under the plane's route and a stop of
// run-a.
func retiredList(t *testing.T) []byte {
	t.Helper()
	rule := stopRoute.Rules()[0]
	return []byte(`{"kind":"header","list_id":"lst-0123456789abcdef0123456789abcdef","route_digest":"` + stopRoute.Digest() +
		`","route_id":"refunds","route_serial":1,"version":"1.0"}` + "\n" +
		`{"created_at":"2026-10-06T11:59:00Z","entry_id":"` + reaction.EntryID("f-a") + `","expires_at":"2026-10-06T12:59:00Z",` +
		`"finding_id":"f-a","kind":"stop","procedure_digest":"` + rule.ProcedureDigest + `","procedure_id":"refund",` +
		`"procedure_version":"1","rule_id":"STEP_OUTSIDE_PROCEDURE","rule_version":"1","run_id":"run-a","tenant_id":"acme","version":"1.0"}` + "\n")
}

// TestRestoreRefusesARetiredRouteAndList: a restore refuses before its first
// write, naming the commands that replace them, a plane whose route is a
// v1alpha1 route and a backup whose list is a 1.0 list; the plane and backup
// it is built from restore.
func TestRestoreRefusesARetiredRouteAndList(t *testing.T) {
	t.Run("the control", func(t *testing.T) {
		p, dir, _ := stopsPlane(t)
		if err := os.Remove(p.path("stops/" + stoplist.FileName)); err != nil {
			t.Fatal(err)
		}
		if _, err := recovery.Restore(t.Context(), p.cfg, dir, restoreAt); err != nil {
			t.Fatalf("Restore: %v", err)
		}
	})
	for _, c := range []struct {
		name string
		// path and raw replace a file of the plane after its backup, or
		// before a second one when backup is set.
		path   string
		raw    func(t *testing.T) []byte
		backup bool
		want   error
		names  []string
	}{
		{"a v1alpha1 route", "route/route.json", retiredRouteFile, false, reaction.ErrRouteRetired, []string{"route sign", "stops init"}},
		{"a 1.0 list in the backup", "stops/" + stoplist.FileName, retiredList, true, reaction.ErrListRetired, []string{"stops init"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, dir, _ := stopsPlane(t)
			writeFile(t, p.path(c.path), c.raw(t))
			if c.backup {
				dir = filepath.Join(t.TempDir(), "retired")
				if _, err := recovery.Backup(t.Context(), p.cfg, dir, t0); err != nil {
					t.Fatalf("Backup: %v", err)
				}
			}
			if err := os.Remove(p.path("stops/" + stoplist.FileName)); err != nil {
				t.Fatal(err)
			}
			before := tree(t, p.root)
			_, err := recovery.Restore(t.Context(), p.cfg, dir, restoreAt)
			if !errors.Is(err, c.want) {
				t.Fatalf("Restore: %v, want %v", err, c.want)
			}
			for _, n := range c.names {
				if !strings.Contains(err.Error(), n) {
					t.Errorf("Restore: %v names no %s", err, n)
				}
			}
			if after := tree(t, p.root); fmt.Sprint(after) != fmt.Sprint(before) {
				t.Fatal("a refused restore changed the plane's tree")
			}
		})
	}
}
