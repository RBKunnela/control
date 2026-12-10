package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/guardana/control/internal/canon"
	"github.com/guardana/control/internal/detector"
	"github.com/guardana/control/internal/policy"
	"github.com/guardana/control/internal/policy/bundle"
	"github.com/guardana/control/internal/policykey"
	"github.com/guardana/control/internal/trust"
)

// signedImport is an import tree on a signed layout: a roster the root key
// seeded with '~' signed, in which dave administers acme/orders, alice
// operates there and mallory is no operator, each with a key file, and an
// authority floor of the roster's own.
type signedImport struct {
	importTree
	roster, rootKey, floor string
	keys                   map[string]string
}

func newSignedImport(t *testing.T) signedImport {
	t.Helper()
	tr := signedImport{importTree: newImportTree(t, nil), keys: map[string]string{}}
	tr.roster, tr.rootKey, tr.floor = filepath.Join(tr.dir, "roster.json"), filepath.Join(tr.dir, "root.pub"), filepath.Join(tr.dir, "roster-floor")
	for _, name := range []string{"dave", "alice", "mallory"} {
		keyDir := filepath.Join(tr.dir, "key-"+name)
		if err := policykey.WriteKeyPair(keyDir, signedKey(name)); err != nil {
			t.Fatal(err)
		}
		tr.keys[name] = filepath.Join(keyDir, policykey.PrivateFile)
	}
	writeFixture(t, tr.rootKey, policykey.FormatPublic(publicHalf(seeded(0x7e)))+"\n")
	tr.writeRoster(t, 1)
	if code, _, stderr := invoke(t, "operators", "floor", "init", "--roster-id", "roster-a", tr.floor); code != exitOK {
		t.Fatalf("operators floor init: %d %q", code, stderr)
	}
	if code, _, stderr := invoke(t, "detector", "sign", "--key", tr.keys["dave"], "--out", tr.descriptor,
		"--roster", tr.roster, "--root-key", tr.rootKey, tr.doc); code != exitOK {
		t.Fatalf("detector sign as dave: %d %q", code, stderr)
	}
	tr.descriptorDigest = digestOfDescriptor(t, tr.descriptor)
	return tr
}

// writeRoster writes roster-a at serial, naming dave as admin and alice as
// operator of acme/orders, signed by the root key.
func (tr signedImport) writeRoster(t *testing.T, serial int) {
	t.Helper()
	var entries []any
	for name, level := range map[string]string{"dave": "admin", "alice": "operate"} {
		pub := publicHalf(signedKey(name))
		entries = append(entries, map[string]any{"keyId": policykey.KeyID(pub), "alg": "ed25519", "role": "operator", "subject": name,
			"publicKey": policykey.FormatPublic(pub), "grants": []any{map[string]any{"tenant": "acme", "project": "orders", "level": level}}})
	}
	source, err := canon.Canonicalize(map[string]any{"kind": trust.DocumentKind, "rosterId": "roster-a", "serial": serial, "keys": entries})
	if err != nil {
		t.Fatal(err)
	}
	env, _, err := trust.SignDocument(source, time.Now().UTC().Truncate(time.Second), time.Hour, seeded(0x7e))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := trust.MarshalFile(env)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tr.roster, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (tr signedImport) importArgs(batch string) []string {
	return []string{"findings", "import", "--batch", batch, "--descriptor", tr.descriptor, "--findings", tr.findings,
		"--state", tr.state, "--roster", tr.roster, "--root-key", tr.rootKey, "--roster-floor", tr.floor}
}

// signAs writes the tree's descriptor document as signer's envelope, naming
// signer's key, past detector sign's own refusals.
func (tr signedImport) signAs(t *testing.T, signer ed25519.PrivateKey) {
	t.Helper()
	members := descriptorDoc(map[string]any{"alg": "ed25519", "keyId": policykey.KeyID(publicHalf(signer))})
	raw, err := json.Marshal(members)
	if err != nil {
		t.Fatal(err)
	}
	body, err := canon.CanonicalizeJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := bundle.SignBytesAs(detector.DescriptorPayloadType, body, signer)
	if err != nil {
		t.Fatal(err)
	}
	out, err := policykey.MarshalEnvelope(policy.StatementEnvelope{PayloadType: detector.DescriptorPayloadType, Payload: body,
		Signatures: []policy.StatementSignature{{KeyID: policykey.KeyID(publicHalf(signer)), Signature: sig}}}, detector.MaxDescriptorFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, tr.descriptor, string(out))
	tr.descriptorDigest = digestOfDescriptor(t, tr.descriptor)
}

// countPorts counts the roster ports an import starts.
func countPorts(t *testing.T) *int {
	t.Helper()
	saved := openRoster
	t.Cleanup(func() { openRoster = saved })
	n := new(int)
	openRoster = func(ctx context.Context, c trust.Config) (trust.Roster, error) {
		*n++
		return saved(ctx, c)
	}
	return n
}

// TestAnOperatorSignedDescriptorAdmitsThroughOneRosterPort: the descriptor
// an administrator signed is admitted, and the authentication, the
// permission and the detector key are all asked of one roster port.
func TestAnOperatorSignedDescriptorAdmitsThroughOneRosterPort(t *testing.T) {
	tr := newSignedImport(t)
	ports := countPorts(t)
	code, stdout, stderr := invoke(t, tr.importArgs(tr.batch(t, 1, tr.heuristic("R1")))...)
	if code != exitOK || !strings.Contains(stdout, "imported batch 1 of detector acme-scan") {
		t.Fatalf("findings import: %d %q %q", code, stdout, stderr)
	}
	if *ports != 1 {
		t.Errorf("the import started %d roster ports, want 1", *ports)
	}
}

// TestARosterReplacedBetweenAnswersAdmitsAfterOneRetry: the roster is
// rewritten at a higher serial between the authentication and the other
// answers, so the first attempt's answers are of two documents and unknown;
// the second attempt asks the same port again and is admitted. With the
// retry bound at one attempt the same import is refused unknown.
func TestARosterReplacedBetweenAnswersAdmitsAfterOneRetry(t *testing.T) {
	tr := newSignedImport(t)
	ports := countPorts(t)
	saved := betweenAnswers
	t.Cleanup(func() { betweenAnswers = saved })
	var attempts []int
	betweenAnswers = func(attempt int) {
		attempts = append(attempts, attempt)
		if attempt == 0 {
			tr.writeRoster(t, 2+len(attempts))
		}
	}
	code, stdout, stderr := invoke(t, tr.importArgs(tr.batch(t, 1, tr.heuristic("R1")))...)
	if code != exitOK || len(attempts) != 2 || *ports != 1 {
		t.Fatalf("findings import: %d %q %q after attempts %v and %d ports", code, stdout, stderr, attempts, *ports)
	}

	attempts = nil
	betweenAnswers = func(attempt int) {
		attempts = append(attempts, attempt)
		tr.writeRoster(t, 10+len(attempts))
	}
	refusedImport(t, tr.importTree, "a roster replaced on every attempt", tr.importArgs(tr.batch(t, 2, tr.heuristic("R2"))), "descriptor unknown")
	if len(attempts) != admitRetries {
		t.Errorf("a roster replaced on every attempt was asked %d times, want %d", len(attempts), admitRetries)
	}
}

// TestASignedImportRefusesWhatTheRosterDoesNotVouchFor: a descriptor an
// operator who only operates signed, one no operator signed and one the
// route key signed are refused naming the descriptor's state; the import
// under dave's descriptor is the control.
func TestASignedImportRefusesWhatTheRosterDoesNotVouchFor(t *testing.T) {
	tr := newSignedImport(t)
	daves, err := os.ReadFile(tr.descriptor)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		signer ed25519.PrivateKey
		want   string
	}{
		"an operator, not an administrator": {signedKey("alice"), "descriptor not_permitted"},
		"no operator":                       {signedKey("mallory"), "descriptor unknown_key"},
	} {
		tr.signAs(t, c.signer)
		refusedImport(t, tr.importTree, name, tr.importArgs(tr.batch(t, 1, tr.heuristic("R1"))), c.want)
	}
	if code, _, stderr := invoke(t, "detector", "sign", "--key", tr.routeKey, "--out", tr.descriptor, tr.doc); code != exitOK {
		t.Fatalf("detector sign under the route key: %d %q", code, stderr)
	}
	tr.descriptorDigest = digestOfDescriptor(t, tr.descriptor)
	refusedImport(t, tr.importTree, "the route key's descriptor", tr.importArgs(tr.batch(t, 1, tr.heuristic("R1"))), "descriptor unknown_key")
	writeFixture(t, tr.descriptor, string(daves))
	tr.descriptorDigest = digestOfDescriptor(t, tr.descriptor)
	if code, _, stderr := invoke(t, tr.importArgs(tr.batch(t, 1, tr.heuristic("R1")))...); code != exitOK {
		t.Errorf("dave's descriptor, the control: %d %q", code, stderr)
	}
}

// TestFindingsImportRefusesAnIncompleteTrustAsUsage: no trust, both trusts
// and a signed trust missing a part are usage errors that exit 2.
func TestFindingsImportRefusesAnIncompleteTrustAsUsage(t *testing.T) {
	tr := newSignedImport(t)
	base := []string{"findings", "import", "--batch", tr.batch(t, 1, tr.heuristic("R1")), "--descriptor", tr.descriptor,
		"--findings", tr.findings, "--state", tr.state}
	for name, extra := range map[string][]string{
		"no trust":         nil,
		"both trusts":      {"--public-key", tr.routePub, "--roster", tr.roster, "--root-key", tr.rootKey, "--roster-floor", tr.floor},
		"no roster floor":  {"--roster", tr.roster, "--root-key", tr.rootKey},
		"no root key":      {"--roster", tr.roster, "--roster-floor", tr.floor},
		"a stray argument": {"--public-key", tr.routePub, "extra"},
	} {
		if code, _, stderr := invoke(t, append(append([]string{}, base...), extra...)...); code != exitUsage {
			t.Errorf("%s: exit %d %q, want 2", name, code, stderr)
		}
	}
	if code, _, stderr := invoke(t, append(append([]string{}, base...), "--public-key", tr.routePub)...); code != exitFail ||
		!strings.Contains(stderr, "descriptor unknown_key") {
		t.Errorf("the route key over an operator's descriptor, the control: %d %q", code, stderr)
	}
}
