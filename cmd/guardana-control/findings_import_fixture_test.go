package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/detector"
	"github.com/guardana/control/internal/policy"
	"github.com/guardana/control/internal/policy/bundle"
	"github.com/guardana/control/internal/policykey"
	"google.golang.org/protobuf/encoding/protojson"
)

// Fixtures for detector sign and findings import. The detector acme-scan is
// admitted to tenant acme and project orders; its key is seeded with 'd',
// the route key with 'R' as the stops fixtures seed it.

const (
	importPackDigest = "sha256:5555555555555555555555555555555555555555555555555555555555555555"
	importRun        = "run-0123456789abcdef0123456789abcdef"
)

func detectorKey() ed25519.PrivateKey { return seeded(0x64) }

// importTree is an owner-only directory holding the route key pair, a
// descriptor document and its signed envelope, a detector floor directory
// and the path of the detector findings log, not made yet.
type importTree struct {
	dir, routeKey, routePub string
	doc, descriptor         string
	state, findings         string
	descriptorDigest        string
}

func newImportTree(t *testing.T, changes map[string]any) importTree {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: an owner-only directory, which the owner must enter
		t.Fatal(err)
	}
	tr := importTree{dir: dir, routeKey: filepath.Join(dir, "route-key", policykey.PrivateFile),
		routePub: filepath.Join(dir, "route-key", policykey.PublicFile), doc: filepath.Join(dir, "descriptor.json"),
		descriptor: filepath.Join(dir, "descriptor.signed"), state: filepath.Join(dir, "state"), findings: filepath.Join(dir, "findings")}
	if err := policykey.WriteKeyPair(filepath.Dir(tr.routeKey), seeded(0x52)); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := invoke(t, "policy", "state", "init", "--kind", "detector", "--detector-id", "acme-scan",
		"--tenant", "acme", "--project", "orders", tr.state); code != exitOK {
		t.Fatalf("policy state init: %d %q", code, stderr)
	}
	tr.writeDoc(t, changes)
	if code, _, stderr := invoke(t, "detector", "sign", "--key", tr.routeKey, "--out", tr.descriptor, tr.doc); code != exitOK {
		t.Fatalf("detector sign: %d %q", code, stderr)
	}
	tr.descriptorDigest = digestOfDescriptor(t, tr.descriptor)
	return tr
}

// descriptorDoc is the members of a descriptor admitting acme-scan to
// acme/orders, deterministic at most, at serial 3, from an hour ago for a
// day, with each of changes set, or removed where its value is nil.
func descriptorDoc(changes map[string]any) map[string]any {
	now := time.Now().UTC().Truncate(time.Second)
	m := map[string]any{
		"kind": detector.DescriptorKind, "detector_id": "acme-scan",
		"public_key": policykey.FormatPublic(publicHalf(detectorKey())), "highest_source": "FINDING_SOURCE_DETERMINISTIC",
		"rule_pack": map[string]any{"pack_id": "acme-rules", "version": "7", "digest": importPackDigest},
		"tenant_id": "acme", "project_id": "orders", "serial": 3,
		"not_before": now.Add(-time.Hour).Format(time.RFC3339), "expires_at": now.Add(24 * time.Hour).Format(time.RFC3339),
	}
	for k, v := range changes {
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
	}
	return m
}

func (tr importTree) writeDoc(t *testing.T, changes map[string]any) {
	t.Helper()
	raw, err := json.MarshalIndent(descriptorDoc(changes), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, tr.doc, string(raw))
}

// digestOfDescriptor is the digest of the descriptor in the envelope at
// path, as a batch names it: sha256 over its body, computed here.
func digestOfDescriptor(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the test's own file
	if err != nil {
		t.Fatal(err)
	}
	env, err := policykey.ParseEnvelope(raw, detector.MaxDescriptorFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(env.Payload)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// outsideRecord is a finding of acme-scan under rule about importRun, of
// source and verdict, naming the descriptor digest, under the id of its
// members.
func outsideRecord(digest, rule string, source controlv1.FindingSource, verdict controlv1.FindingVerdict) *findingv1alpha1.FindingRecord {
	anchor := []string{"req-1"}
	return &findingv1alpha1.FindingRecord{
		SchemaVersion: "0.4", TenantId: "acme", ProjectId: "orders", Escalation: findingv1alpha1.Escalation_ESCALATION_ALERT,
		Refs: []*findingv1alpha1.Reference{{Ref: &findingv1alpha1.Reference_Event{Event: &findingv1alpha1.EventRef{EventId: "evt-1", RequestId: "req-1", RunId: importRun}}}},
		Finding: &controlv1.Finding{FindingId: detector.ID("acme-scan", "acme", "orders", importRun, rule, "1", anchor), RuleId: rule, RuleVersion: "1",
			Severity: controlv1.FindingSeverity_FINDING_SEVERITY_HIGH, Verdict: verdict, RunId: importRun, Source: source},
		Detector: &findingv1alpha1.DetectorRef{DetectorId: "acme-scan", Version: "1", DescriptorDigest: digest,
			RulePack: &findingv1alpha1.RulePackRef{PackId: "acme-rules", Version: "7", Digest: importPackDigest}},
		Anchor: anchor,
	}
}

func (tr importTree) heuristic(rule string) *findingv1alpha1.FindingRecord {
	return outsideRecord(tr.descriptorDigest, rule, controlv1.FindingSource_FINDING_SOURCE_HEURISTIC, controlv1.FindingVerdict_FINDING_VERDICT_SUSPECTED)
}

// batchBody is the members of batch seq of findings under the tree's
// descriptor, with each of changes set.
func (tr importTree) batchBody(t *testing.T, seq int64, findings []*findingv1alpha1.FindingRecord, changes map[string]any) map[string]any {
	t.Helper()
	items := make([]json.RawMessage, 0, len(findings))
	for _, f := range findings {
		raw, err := protojson.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		items = append(items, raw)
	}
	m := map[string]any{"kind": detector.BatchKind, "tenant_id": "acme", "project_id": "orders",
		"descriptor_digest": tr.descriptorDigest, "sequence": seq, "findings": items}
	maps.Copy(m, changes)
	return m
}

// signedBatch is body signed with key as a batch envelope.
func signedBatch(t *testing.T, body map[string]any, key ed25519.PrivateKey) []byte {
	t.Helper()
	payload, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := bundle.SignBytesAs(detector.BatchPayloadType, payload, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := policykey.MarshalEnvelope(policy.StatementEnvelope{PayloadType: detector.BatchPayloadType, Payload: payload,
		Signatures: []policy.StatementSignature{{KeyID: policykey.KeyID(publicHalf(key)), Signature: sig}}}, detector.MaxBatchFileBytes+1)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// batch writes batch seq of findings, signed by the detector, and returns
// its path.
func (tr importTree) batch(t *testing.T, seq int64, findings ...*findingv1alpha1.FindingRecord) string {
	t.Helper()
	return tr.batchFile(t, "batch-"+strconv.FormatInt(seq, 10), signedBatch(t, tr.batchBody(t, seq, findings, nil), detectorKey()))
}

func (tr importTree) batchFile(t *testing.T, name string, raw []byte) string {
	t.Helper()
	path := filepath.Join(tr.dir, name+".json")
	writeFixture(t, path, string(raw))
	return path
}

// importArgs are the words of an import of the batch at path under the
// route key.
func (tr importTree) importArgs(batch string) []string {
	return []string{"findings", "import", "--batch", batch, "--descriptor", tr.descriptor, "--findings", tr.findings,
		"--state", tr.state, "--public-key", tr.routePub}
}

func (tr importTree) importBatch(t *testing.T, batch string) (int, string, string) {
	t.Helper()
	return invoke(t, tr.importArgs(batch)...)
}

// snapshot is every file under the findings directory and the state
// directory, by path, with its bytes.
func (tr importTree) snapshot(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, root := range []string{tr.findings, tr.state} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			switch {
			case os.IsNotExist(err) && path == root:
				return nil
			case err != nil:
				return err
			case d.IsDir():
				out[path] = "dir"
				return nil
			}
			b, err := os.ReadFile(path) //nolint:gosec // G304: the test's own file
			out[path] = string(b)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
}
