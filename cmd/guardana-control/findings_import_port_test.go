package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	"github.com/guardana/control/internal/canon"
	"github.com/guardana/control/internal/detector"
	"github.com/guardana/control/internal/policy"
	"github.com/guardana/control/internal/policy/bundle"
	"github.com/guardana/control/internal/policykey"
	"github.com/guardana/control/internal/policystate"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

const detectorSuite = "../../testdata/ports/detector/cases.json"

// detectorRules are the rules this runner knows; a case of any other rule
// fails, so a rule added to the suite is never passed unread.
var detectorRules = []string{
	"descriptor-signer", "descriptor-window", "descriptor-scope", "descriptor-floor", "descriptor-detector",
	"batch-signer", "batch-scope", "batch-descriptor", "batch-sequence",
	"finding-cap", "finding-id", "finding-duplicate", "log-held", "bound-findings",
	"finding-string-bound", "finding-anchor-fields", "finding-identifier", "finding-refs-bound",
}

// portKeys are the suite's named keys, each seeded with one byte repeated.
var portKeys = map[string]byte{"route": 0x52, "detector": 0x64, "stranger": 0x73}

type portSigned struct {
	Signer  string          `json:"signer"`
	Members json.RawMessage `json:"members"`
	Repeat  int             `json:"repeat,omitempty"`
}

type portFloor struct {
	Serial   int64  `json:"serial"`
	Digest   string `json:"digest"`
	Sequence int64  `json:"sequence"`
}

type portWant struct {
	Refused  string `json:"refused,omitempty"`
	Imported int    `json:"imported,omitempty"`
}

type portCase struct {
	Rule       string       `json:"rule"`
	Case       string       `json:"case"`
	Control    bool         `json:"control,omitempty"`
	Now        string       `json:"now"`
	Descriptor portSigned   `json:"descriptor"`
	Floor      *portFloor   `json:"floor,omitempty"`
	Before     []portSigned `json:"before,omitempty"`
	Batch      portSigned   `json:"batch"`
	Want       *portWant    `json:"want"`
}

type portSuite struct {
	Port   string     `json:"port"`
	Format string     `json:"format"`
	About  string     `json:"about"`
	Cases  []portCase `json:"cases"`
}

func readDetectorSuite(t *testing.T) portSuite {
	t.Helper()
	raw, err := os.ReadFile(filepath.Clean(detectorSuite))
	if err != nil {
		t.Fatal(err)
	}
	var doc portSuite
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if doc.Port != "detector" || doc.Format != "0.1" || len(doc.Cases) == 0 {
		t.Fatalf("port %q format %q with %d cases", doc.Port, doc.Format, len(doc.Cases))
	}
	return doc
}

// TestTheImportPassesTheDetectorSuite runs every case of the suite through
// findings import under the route key, and fails on a case it did not run.
func TestTheImportPassesTheDetectorSuite(t *testing.T) {
	cases := readDetectorSuite(t).Cases
	ran := map[string]bool{}
	for _, c := range cases {
		id := c.Rule + "/" + c.Case
		if !slices.Contains(detectorRules, c.Rule) {
			t.Errorf("%s: rule %q is not one this runner knows", id, c.Rule)
			continue
		}
		if ran[id] {
			t.Errorf("%s: two cases share this id", id)
		}
		t.Run(id, func(t *testing.T) {
			if c.Want == nil || (c.Want.Refused == "") == (c.Want.Imported == 0) {
				t.Fatal("the case states no want, or both")
			}
			runPortCase(t, c)
		})
		ran[id] = true
	}
	for _, c := range cases {
		if id := c.Rule + "/" + c.Case; !ran[id] {
			t.Errorf("%s: not run", id)
		}
	}
	if len(ran) != len(cases) {
		t.Errorf("ran %d case(s) of %d", len(ran), len(cases))
	}
}

func runPortCase(t *testing.T, c portCase) {
	t.Helper()
	now, err := time.Parse(time.RFC3339, c.Now)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	a, digest := portSetUp(t, dir, c)
	importOne := func(i int, b portSigned) (int, string, string) {
		a.batch = filepath.Join(dir, fmt.Sprintf("batch-%d.json", i))
		writeFixture(t, a.batch, string(portBatch(t, b, digest)))
		var stdout, stderr bytes.Buffer
		code := findingsImport(context.Background(), a, clockAt(now), &stdout, &stderr)
		return code, stdout.String(), stderr.String()
	}
	for i, b := range c.Before {
		if code, _, stderr := importOne(i, b); code != exitOK {
			t.Fatalf("batch %d of before: %d %q", i, code, stderr)
		}
	}
	code, stdout, stderr := importOne(len(c.Before), c.Batch)
	if c.Want.Refused != "" {
		if code != exitFail || strings.Count(stderr, "\n") != 1 || !strings.Contains(stderr, "refused "+c.Want.Refused+", nothing written") {
			t.Errorf("exit %d %q, want 1 naming %q", code, stderr, c.Want.Refused)
		}
		return
	}
	if want := fmt.Sprintf(": %d finding(s) appended\n", c.Want.Imported); code != exitOK || !strings.Contains(stdout, want) {
		t.Errorf("exit %d %q %q, want 0 and %q", code, stdout, stderr, want)
	}
}

// portSetUp makes in dir the route key, the detector floor raised to the
// case's floor and the case's descriptor signed by its signer, and returns
// the import's arguments, its batch not named, and the descriptor's digest.
func portSetUp(t *testing.T, dir string, c portCase) (findingsImportArgs, string) {
	t.Helper()
	a := findingsImportArgs{descriptor: filepath.Join(dir, "descriptor.json"), findings: filepath.Join(dir, "findings"),
		state: filepath.Join(dir, "state"), publicKey: filepath.Join(dir, "route", policykey.PublicFile)}
	if err := policykey.WriteKeyPair(filepath.Dir(a.publicKey), portKey(t, "route")); err != nil {
		t.Fatal(err)
	}
	if err := policystate.InitDetector(t.Context(), a.state, policystate.DetectorScope{Detector: "acme-scan", Tenant: "acme", Project: "orders"}); err != nil {
		t.Fatal(err)
	}
	payload := canonicalMembers(t, keysNamed(t, c.Descriptor.Members))
	sum := sha256.Sum256(payload)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	writeFixture(t, a.descriptor, string(portEnvelope(t, detector.DescriptorPayloadType, payload, portKey(t, c.Descriptor.Signer))))
	if f := c.Floor; f != nil {
		floor := policystate.DetectorFloor{DetectorScope: policystate.DetectorScope{Detector: "acme-scan", Tenant: "acme", Project: "orders"},
			Serial: f.Serial, Digest: strings.ReplaceAll(f.Digest, "DESCRIPTOR_DIGEST", digest), Sequence: f.Sequence}
		if _, err := policystate.RaiseDetector(t.Context(), a.state, floor); err != nil {
			t.Fatal(err)
		}
	}
	return a, digest
}

func portKey(t *testing.T, name string) ed25519.PrivateKey {
	t.Helper()
	b, ok := portKeys[name]
	if !ok {
		t.Fatalf("no key named %q", name)
	}
	return seeded(b)
}

// keysNamed replaces each "KEY:<name>" string of raw with that key's public
// key.
func keysNamed(t *testing.T, raw json.RawMessage) json.RawMessage {
	t.Helper()
	for name := range portKeys {
		raw = bytes.ReplaceAll(raw, []byte(`"KEY:`+name+`"`), []byte(`"`+policykey.FormatPublic(publicHalf(portKey(t, name)))+`"`))
	}
	return raw
}

func canonicalMembers(t *testing.T, raw json.RawMessage) []byte {
	t.Helper()
	out, err := canon.CanonicalizeJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func portEnvelope(t *testing.T, payloadType string, payload []byte, key ed25519.PrivateKey) []byte {
	t.Helper()
	sig, err := bundle.SignBytesAs(payloadType, payload, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := policykey.MarshalEnvelope(policy.StatementEnvelope{PayloadType: payloadType, Payload: payload,
		Signatures: []policy.StatementSignature{{KeyID: policykey.KeyID(publicHalf(key)), Signature: sig}}}, detector.MaxBatchFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// portBatch is the batch b states as its signer's envelope, the descriptor
// digest filled in, each finding's id of its members computed, and its
// first finding repeated when b says how many it holds.
// portRecords reads items as finding records; with repeat, the first is
// repeated that many times, its rule suffixed by its index.
func portRecords(t *testing.T, items []json.RawMessage, repeat int) []*findingv1alpha1.FindingRecord {
	t.Helper()
	records := make([]*findingv1alpha1.FindingRecord, 0, len(items))
	for _, item := range items {
		f := &findingv1alpha1.FindingRecord{}
		if err := protojson.Unmarshal(item, f); err != nil {
			t.Fatal(err)
		}
		records = append(records, f)
	}
	if repeat == 0 {
		return records
	}
	out := make([]*findingv1alpha1.FindingRecord, 0, repeat)
	for i := range repeat {
		f := proto.CloneOf(records[0])
		f.Finding.RuleId += strconv.Itoa(i)
		out = append(out, f)
	}
	return out
}

func portBatch(t *testing.T, b portSigned, digest string) []byte {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(bytes.ReplaceAll(b.Members, []byte("DESCRIPTOR_DIGEST"), []byte(digest)), &m); err != nil {
		t.Fatal(err)
	}
	var items []json.RawMessage
	if err := json.Unmarshal(m["findings"], &items); err != nil {
		t.Fatal(err)
	}
	records := portRecords(t, items, b.Repeat)
	items = items[:0]
	for _, f := range records {
		g := f.GetFinding()
		rule := g.GetRuleId()
		switch id := g.GetFindingId(); {
		case strings.HasPrefix(id, "ID:"):
			rule = strings.TrimPrefix(id, "ID:")
			fallthrough
		case id == "":
			g.FindingId = detector.ID(f.GetDetector().GetDetectorId(), f.GetTenantId(), f.GetProjectId(), g.GetRunId(), rule, g.GetRuleVersion(), f.GetAnchor())
		}
		raw, err := protojson.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		items = append(items, raw)
	}
	list, err := json.Marshal(items)
	if err != nil {
		t.Fatal(err)
	}
	m["findings"] = list
	payload, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return portEnvelope(t, detector.BatchPayloadType, payload, portKey(t, b.Signer))
}
