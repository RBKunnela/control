package docscheck

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	enforcev1 "github.com/guardana/control/api/gen/go/guardana/control/enforce/v1"
	findingv1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1"
	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1"
	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/approvals"
	"github.com/guardana/control/internal/attempts"
	"github.com/guardana/control/internal/brand"
	"github.com/guardana/control/internal/canon"
	"github.com/guardana/control/internal/checkpointfile"
	"github.com/guardana/control/internal/coverage"
	"github.com/guardana/control/internal/detector"
	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/findinglog"
	"github.com/guardana/control/internal/hookbridge"
	"github.com/guardana/control/internal/ingest"
	"github.com/guardana/control/internal/ingest/egresslog"
	"github.com/guardana/control/internal/listenerauth"
	"github.com/guardana/control/internal/notify"
	"github.com/guardana/control/internal/observe"
	"github.com/guardana/control/internal/observelog"
	"github.com/guardana/control/internal/pause"
	"github.com/guardana/control/internal/policy/rules"
	"github.com/guardana/control/internal/policycompare"
	"github.com/guardana/control/internal/reaction"
	"github.com/guardana/control/internal/recovery"
	"github.com/guardana/control/internal/scenario"
	"github.com/guardana/control/internal/segmentlog"
	"github.com/guardana/control/internal/supervise"
	"github.com/guardana/control/internal/trailfile"
	"github.com/guardana/control/internal/trust"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// versionSpecs is every row the page must hold, keyed by its Format cell's
// text before the parentheses.
func versionSpecs() map[string]versionSpec {
	specs := map[string]versionSpec{
		wireRowKey: {
			owner:  "wire-contracts",
			stable: true,
			name:   func() string { return protoPackage(&controlv1.Event{}) },
			cites: []versionCite{
				{"internal/evidence/event.go#SchemaVersion", writes},
				{"internal/core/codes.go#schemaVersion", writes},
				{"adapters/mcp/translate.go#schemaVersion", writes},
				{"adapters/enforce/translate.go#schemaVersion", writes},
				{"internal/gateway/decisions.go#decisionSchemaVersion", writes},
				{"internal/gateway/decisions.go#approvalSchemaVersion", writes},
				{"internal/gateway/decisions.go#resultSchemaVersion", writes},
				{"internal/approvals/record.go#checkApprovalVersion/major", readsMajor},
			},
			refuses: func(v string) (bool, error) {
				return evidence.CheckEventVersion(&controlv1.Event{SchemaVersion: v}) != nil, nil
			},
		},
		"Evidence export": {
			owner: "evidence-export",
			name:  func() string { return trailfile.ExportFormat },
			cites: []versionCite{
				{"internal/trailfile/export.go#ExportVersion", writes},
				{"internal/coverage/export.go#exportMajor", readsMajor},
				{"internal/checkpointfile/evidence.go#evidenceMajor", readsMajor},
			},
			refuses: evidenceExportRefuses,
		},
		"Checkpoint export": {
			owner: "trail-checkpoints",
			name:  func() string { return checkpointfile.ExportFormat },
			cites: []versionCite{
				{"internal/checkpointfile/export.go#ExportVersion", writes},
				{"internal/checkpointfile/export.go#exportMajor", readsMajor},
			},
			refuses: checkpointExportRefuses,
		},
		"Checkpoint anchor": {
			owner: "trail-checkpoints",
			name:  func() string { return checkpointfile.AnchorFormat },
			cites: []versionCite{
				{"internal/checkpointfile/anchor.go#AnchorVersion", writes | reads},
				{"internal/checkpointfile/anchor.go#anchorMajor", readsMajor},
			},
			refuses: checkpointAnchorRefuses,
		},
		"Segment manifest": {
			owner: "trail-collector",
			name:  func() string { return segmentlog.ManifestFormat },
			cites: []versionCite{
				{"internal/segmentlog/manifest.go#ManifestVersion", writes | reads},
				{"internal/segmentlog/manifest.go#ManifestVersionNamed", writes | reads},
			},
		},
		"Policy document": {
			owner:  "policy-matcher",
			stable: true,
			cites:  []versionCite{{"internal/policy/rules/rules.go#apiVersion", reads}},
			refuses: func(v string) (bool, error) {
				_, _, err := rules.Parse([]byte(`{"apiVersion":` + strconv.Quote(v) + `,"bundle":{},"rules":[]}`))
				return errors.Is(err, rules.ErrAPIVersion), nil
			},
		},
		"Freshness statement": {
			owner:  "policy-matcher",
			stable: true,
			cites:  []versionCite{{"internal/policy/statement.go#StatementKind", writes | reads}},
		},
		"Trust roster": {
			owner: "trust-roster",
			cites: []versionCite{{"internal/trust/format.go#DocumentKind", writes | reads}},
			refuses: func(v string) (bool, error) {
				root := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
				_, _, err := trust.SignDocument([]byte(`{"kind":`+strconv.Quote(v)+`}`), time.Unix(0, 0).UTC(), time.Hour, root)
				return errors.Is(err, trust.ErrKind), nil
			},
		},
		"Notifier": {
			owner: "run-supervision",
			name:  func() string { return notify.NoticeKind },
			cites: []versionCite{{"internal/notify/notice.go#NoticeKind", writes | reads}},
			refuses: func(v string) (bool, error) {
				_, err := notify.ReadNotice([]byte(`{"kind":` + strconv.Quote(v) + `,"source":"finding"}`))
				var r *notify.NoticeRefusal
				return errors.As(err, &r) && r.Member == "kind", nil
			},
		},
		"Approval answer": {
			owner: "approval-authority",
			cites: []versionCite{{"internal/approvals/answer.go#AnswerKind", writes | reads}},
			refuses: func(v string) (bool, error) {
				body, err := approvals.MarshalAnswer(approvals.Answer{
					Alg: "ed25519", KeyID: "k", Tenant: "t", Project: "p", RequestID: "r", ApprovalID: "a",
					ActionDigest: "sha256:" + strings.Repeat("0", 64), BundleDigest: "sha256:" + strings.Repeat("1", 64),
					Decision: approvals.DecisionApprove, DecidedAt: time.Unix(0, 0).UTC(),
				})
				if err != nil {
					return false, err
				}
				probe := bytes.Replace(body, []byte(strconv.Quote(approvals.AnswerKind)), []byte(strconv.Quote(v)), 1)
				_, err = approvals.ReadAnswer(probe)
				return errors.Is(err, approvals.ErrAnswerKind), nil
			},
		},
		"Floor directories": {
			owner: "policy-floor",
			cites: []versionCite{
				{"internal/policystate/format.go#SchemaVersion", writes},
				{"internal/policystate/format.go#checkSchemaVersion/major", readsMajor},
			},
		},
		"State backup manifest": {
			owner: "backup-restore",
			cites: []versionCite{
				{"internal/recovery/manifest.go#ManifestVersion", writes},
				{"internal/recovery/manifest.go#unboundVersion", reads},
				{"internal/recovery/manifest.go#manifestMajor", readsMajor},
			},
			refuses: func(v string) (bool, error) {
				_, err := recovery.ParseManifest([]byte(`{"schema_version":` + strconv.Quote(v) + `,"kind":"state-backup","authority":"directory",` +
					`"tenant":"t","project":"p","taken_at":"2026-01-01T00:00:00Z","entries":[]}`))
				return errors.Is(err, recovery.ErrVersion), nil
			},
		},
		"Scenario": {
			owner: "scenario-runs",
			cites: []versionCite{{"internal/scenario/scenario.go#Kind", reads}},
			refuses: func(v string) (bool, error) {
				_, err := scenario.Read("probe.json", []byte(`{"kind":`+strconv.Quote(v)+`}`))
				return errors.Is(err, scenario.ErrKind), nil
			},
		},
		"Attempt manifest": {
			owner: "controlled-attempts",
			cites: []versionCite{{"internal/attempts/manifest.go#ManifestKind", reads}},
			refuses: func(v string) (bool, error) {
				_, err := attempts.ReadManifest([]byte(`{"kind":` + strconv.Quote(v) + `}`))
				return errors.Is(err, attempts.ErrKind), nil
			},
		},
		"Attempt report": {
			owner: "controlled-attempts",
			cites: []versionCite{{"internal/attempts/report.go#ReportKind", writes}},
		},
		"Pause file": {
			owner: "mcp-gateway",
			cites: []versionCite{
				{"internal/pause/document.go#SchemaVersion", writes | reads},
				{"internal/pause/document.go#carryVersion", reads},
				{"internal/pause/document.go#subsetVersion", reads},
				{"internal/pause/signed.go#SignedVersion", writes | reads},
				{"internal/pause/signed.go#upgradeVersion", reads},
			},
			refuses: func(v string) (bool, error) {
				if _, err := pause.Parse([]byte(`{"schema_version":` + strconv.Quote(v) + `,"tenant":"t","project":"p","entries":[]}`)); !errors.Is(err, pause.ErrVersion) {
					return false, nil
				}
				if _, _, err := pause.ReadUnsignedV2([]byte(`{"schema_version":` + strconv.Quote(v) + `,"entries":[]}`)); !errors.Is(err, pause.ErrVersion) {
					return false, nil
				}
				body := `{"alg":"ed25519","entries":[],"keyId":"k","project":"p","schema_version":` + strconv.Quote(v) + `,"serial":1,"tenant":"t"}`
				if _, err := pause.ParseSigned([]byte(body)); !errors.Is(err, pause.ErrVersion) {
					return false, nil
				}
				file := `{"payloadType":` + strconv.Quote(pause.PayloadType) + `,"payload":"` + base64.StdEncoding.EncodeToString([]byte(body)) +
					`","signatures":[{"keyid":"k","sig":"AAAA"}]}`
				_, err := pause.ReadSignedV3([]byte(file))
				return errors.Is(err, pause.ErrVersion), nil
			},
		},
		"Approvals directory": {
			owner: "approval-authority",
			cites: []versionCite{
				{"internal/approvals/record.go#SchemaVersion", writes},
				{"internal/approvals/record.go#legacyVersion", reads},
				{"internal/approvals/record.go#checkSchemaVersion/major", readsMajor},
			},
		},
		"Hold journal": {
			owner: "approval-authority",
			cites: []versionCite{
				{"internal/holdjournal/entry.go#SchemaVersion", writes},
				{"internal/holdjournal/entry.go#SchemaVersionNoLink", writes | reads},
				{"internal/holdjournal/journal.go#markerSchemaVersion", writes},
				{"internal/gateway/journal.go#holdEntrySchemaVersion", writes},
				{"internal/holdjournal/codec.go#checkSchemaVersion/major", readsMajor},
			},
		},
		"Spent ledger": {
			owner: "approval-authority",
			cites: []versionCite{
				{"internal/holdjournal/ledgercodec.go#LedgerSchemaVersion", writes},
				{"internal/holdjournal/codec.go#checkSchemaVersion/major", readsMajor},
			},
		},
		"Hook profile": {
			owner: "hook-bridge",
			cites: []versionCite{{"internal/hookbridge/profile.go#Kind", reads}},
			refuses: func(v string) (bool, error) {
				_, err := hookbridge.ParseProfile([]byte(`{"kind":` + strconv.Quote(v) + `}`))
				return errors.Is(err, hookbridge.ErrProfileVersion), nil
			},
		},
		"Hook bridge handles": {
			owner: "hook-bridge",
			cites: []versionCite{
				{"internal/hookbridge/store.go#entryVersion", writes},
				{"internal/hookbridge/store.go#parseEntry/major", readsMajor},
			},
		},
		"Runs directory marker and root state": {
			owner: "operator-runs",
			cites: []versionCite{
				{"internal/runs/strict.go#SchemaVersion", writes},
				{"internal/runs/strict.go#checkSchemaVersion/major", readsMajor},
			},
		},
		"Run record": {
			owner: "operator-runs",
			cites: []versionCite{
				{"internal/runs/strict.go#RecordVersion", writes},
				{"internal/runs/strict.go#checkRecordVersion/major", readsMajor},
			},
		},
		"Signed run record": {
			owner: "operator-runs",
			cites: []versionCite{
				{"internal/runs/signed.go#SignedRecordVersion", writes},
				{"internal/runs/signed.go#decodeSignedBody/major", readsMajor},
			},
		},
		"Enforcement API": {
			owner: "enforce-receiver",
			name:  func() string { return protoPackage(&enforcev1.AdmitRequest{}) },
			cites: []versionCite{
				{"adapters/enforce/adapter.go#APIVersion", writes | reads},
				{"internal/enforceclient/client.go#APIVersion", writes | reads},
			},
		},
		"Observation records and log": {
			owner: "observations",
			name:  func() string { return protoPackage(&observev1.Record{}) },
			cites: []versionCite{
				{"internal/observe/version.go#SchemaVersion", reads},
				{"internal/observe/version.go#SchemaVersion02", reads},
				{"internal/observe/version.go#SchemaVersion03", reads},
				{"internal/observe/version.go#SchemaVersion04", reads},
				{"internal/observe/version.go#SchemaVersion05", reads},
				{"internal/observe/version.go#SchemaVersion10", writes | reads},
				// The major whose minors table the reader keeps; the reader
				// takes two majors, so the probe checks what it reads.
				{"internal/observe/version.go#NewerMinor/major", 0},
			},
			refuses: func(v string) (bool, error) { return errors.Is(observe.CheckVersion(v), observe.ErrVersion), nil },
		},
		"Source descriptor": {
			owner: "observations",
			cites: []versionCite{
				{"internal/observe/version.go#descriptorSchema01", reads},
				{"internal/observe/version.go#descriptorSchema02", reads},
				{"internal/observe/version.go#descriptorSchema03", reads},
			},
			refuses: func(v string) (bool, error) {
				_, err := ingest.ReadDescriptor([]byte(`{"schema_version":` + strconv.Quote(v) + `}`))
				return errors.Is(err, observe.ErrVersion), nil
			},
		},
		"OpenTelemetry GenAI spans, imported": {
			owner: "observations",
			cites: []versionCite{
				{"internal/ingest/otelgenai/descriptor.go#ConventionVersion", reads},
				{"internal/ingest/otelgenai/descriptor.go#OTLPVersion", reads},
			},
		},
		"Egress access log, imported": {
			owner:   "observations",
			refuses: egressFormatRefuses,
		},
		"Observation export": {
			owner: "observations",
			name:  func() string { return observelog.ExportFormat },
			cites: []versionCite{{"internal/observelog/export.go#ExportVersion", writes}},
		},
		"Coverage inventory": {
			owner: "coverage-map",
			cites: []versionCite{{"internal/coverage/inventory.go#InventoryVersion", reads}},
			refuses: func(v string) (bool, error) {
				_, err := coverage.ReadInventory([]byte(`{"schema_version":` + strconv.Quote(v) + `,"paths":[]}`))
				return err != nil && strings.Contains(err.Error(), "schema_version"), nil
			},
		},
		"Procedure": {
			owner: "run-supervision",
			cites: []versionCite{
				{"internal/supervise/ruletable.go#ProcedureSchema01", reads},
				{"internal/supervise/ruletable.go#ProcedureSchema02", reads},
			},
			refuses: func(v string) (bool, error) {
				_, err := supervise.ReadProcedure([]byte(`{"schema_version":` + strconv.Quote(v) + `}`))
				return err != nil && strings.Contains(err.Error(), "schema_version is neither"), nil
			},
		},
		"Procedure test cases": {
			owner: "run-supervision",
			cites: []versionCite{{"cmd/" + brand.CLI + "/procedure_cases.go#casesSchema", reads}},
		},
		"Finding records and log": {
			owner: "run-supervision",
			name:  func() string { return protoPackage(&findingv1.Record{}) },
			cites: []versionCite{
				{"internal/supervise/evaluate.go#RecordSchemaVersion", writes},
				{"internal/findinglog/check.go#SchemaVersion01", reads},
				{"internal/findinglog/check.go#SchemaVersion02", reads},
				{"internal/findinglog/check.go#SchemaVersion03", reads},
				{"internal/findinglog/check.go#SchemaVersion04", reads},
				{"internal/findinglog/version.go#SchemaVersion10", writes | reads},
				// The majors the reader tells apart: major 1's minors table
				// and the majors it refuses by name.
				{"internal/findinglog/version.go#NewerMinor/major", 0},
				{"internal/findinglog/version.go#otherMajor/major", 0},
			},
		},
		"Rule pack": {
			owner: "run-supervision",
			cites: []versionCite{{"internal/supervise/rulepack.go#RulePackKind", writes}},
		},
		"Detector descriptor": {
			owner:   "outside-detectors",
			cites:   []versionCite{{"internal/detector/descriptor.go#DescriptorKind", reads}},
			refuses: descriptorKindRefuses,
		},
		"Detector batch": {
			owner: "outside-detectors",
			cites: []versionCite{{"internal/detector/batch.go#BatchKind", reads}},
		},
		"Finding review": {
			owner: "finding-review",
			cites: []versionCite{{"internal/reviewlog/review/review.go#Kind", writes | reads}},
		},
		"Coverage lines": {
			owner: "coverage-map",
			cites: []versionCite{{"internal/coverage/jsonlines.go#LinesKind", writes | reads}},
		},
		"Incident package": {
			owner: "finding-review",
			cites: []versionCite{{"internal/incident/format.go#Kind", writes | reads}},
		},
		"Incident preset": {
			owner: "finding-review",
			cites: []versionCite{{"internal/incident/preset.go#PresetKind", reads}},
		},
		"Health answer": {
			owner: "mcp-gateway",
			cites: []versionCite{{"cmd/" + brand.Gateway + "/health.go#healthSchema", writes}},
		},
		"Findings export": {
			owner: "run-supervision",
			name:  func() string { return findinglog.ExportFormat },
			cites: []versionCite{{"internal/findinglog/export.go#ExportVersion", writes}},
		},
		"Policy comparison report": {
			owner: "candidate-policy",
			cites: []versionCite{{"internal/policycompare/report.go#ReportKind", writes}},
		},
		"Policy case labels": {
			owner: "candidate-policy",
			cites: []versionCite{{"internal/policycompare/labels.go#LabelsKind", reads}},
			refuses: func(v string) (bool, error) {
				_, err := policycompare.ReadLabels([]byte(`{"kind":` + strconv.Quote(v) + `}`))
				return errors.Is(err, policycompare.ErrLabelsKind), nil
			},
		},
		"Listener token file": {
			owner: "listener-authenticator",
			cites: []versionCite{{"internal/listenerauth/tokens.go#FileVersion", reads}},
			refuses: func(v string) (bool, error) {
				_, err := listenerauth.Parse([]byte(v + "\nreader sha256:" + strings.Repeat("ab", 32) + " 2099-01-01T00:00:00Z\n"))
				return err != nil, nil
			},
		},
		"Reaction route": {
			owner: "run-stop",
			cites: []versionCite{
				{"internal/reaction/route.go#RouteKind", reads},
				{"internal/reaction/route2.go#SignedRouteKind", reads},
				{"internal/reaction/route3.go#SignedRouteKindV3", reads},
			},
			refuses: func(v string) (bool, error) {
				_, err := reaction.ParseRoute([]byte(`{"kind":` + strconv.Quote(v) + `}`))
				return errors.Is(err, reaction.ErrRouteKind) || errors.Is(err, reaction.ErrRouteRetired), nil
			},
		},
		"Stop list": {
			owner: "run-stop",
			cites: []versionCite{
				{"internal/reaction/line.go#ListVersion", writes | reads},
				{"internal/reaction/line.go#SignedListVersion", reads},
				{"internal/reaction/line.go#SignedListVersionV3", writes | reads},
			},
			refuses: func(v string) (bool, error) {
				_, err := reaction.ParseLine([]byte(`{"kind":"header","version":` + strconv.Quote(v) + `}`))
				return errors.Is(err, reaction.ErrLineVersion) || errors.Is(err, reaction.ErrListRetired), nil
			},
		},
		"Lift": {
			owner: "run-stop",
			cites: []versionCite{
				{"internal/reaction/lift.go#LiftKind", writes | reads},
				{"internal/reaction/lift2.go#SignedLiftKind", reads},
				{"internal/reaction/lift3.go#SignedLiftKindV3", writes | reads},
			},
		},
	}
	specs["`notify` state directory"] = versionSpec{
		owner: "run-supervision",
		cites: []versionCite{
			{"internal/notify/state.go#markerBody", writes | reads},
			{"internal/notify/state.go#heldMarkerBody", writes | reads},
		},
	}
	maps.Copy(specs, unversionedSpecs())
	return specs
}

// descriptorKindRefuses reads a descriptor whose every member but its kind
// is one the reader takes, so a refusal is the kind's.
func descriptorKindRefuses(v string) (bool, error) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	body, err := canon.Canonicalize(map[string]any{
		"kind": v, "detector_id": "d", "public_key": base64.StdEncoding.EncodeToString(key),
		"highest_source": "FINDING_SOURCE_MODEL", "tenant_id": "t", "project_id": "p", "serial": int64(1),
		"rule_pack":  map[string]any{"pack_id": "r", "version": "1", "digest": "sha256:" + strings.Repeat("0", 64)},
		"not_before": "2026-01-01T00:00:00Z", "expires_at": "2026-01-02T00:00:00Z",
	})
	if err != nil {
		return false, err
	}
	_, err = detector.ReadDescriptor(body)
	return err != nil, nil
}

func protoPackage(m interface {
	ProtoReflect() protoreflect.Message
}) string {
	return string(m.ProtoReflect().Descriptor().ParentFile().Package())
}

// evidenceExportRefuses reads a whole export golden with its header's
// version set to v. Anything but the version left as the golden has it, the
// golden is read, so a refusal is the version's.
func evidenceExportRefuses(v string) (bool, error) {
	golden, err := fs.ReadFile(os.DirFS(versionsRepoRoot()), versionsExportGolden)
	if err != nil {
		return false, err
	}
	header, rest, _ := bytes.Cut(golden, []byte("\n"))
	const written = `"version":"` + trailfile.ExportVersion + `"`
	if bytes.Count(header, []byte(written)) != 1 {
		return false, errors.New(versionsExportGolden + ": the header does not name the written version once")
	}
	header = bytes.Replace(header, []byte(written), []byte(`"version":`+strconv.Quote(v)), 1)
	_, err = coverage.ReadExport(bytes.NewReader(append(append(header, '\n'), rest...)))
	return err != nil, nil
}

const versionsExportGolden = "testdata/export/records.jsonl"

// checkpointExportRefuses reads a checkpoint export of no checkpoint whose
// header names version v, the only member changed.
func checkpointExportRefuses(v string) (bool, error) {
	var buf bytes.Buffer
	if err := checkpointfile.WriteExport(&buf, checkpointfile.ExportHeader{}, nil, checkpointfile.ExportTrailer{EndReached: true}); err != nil {
		return false, err
	}
	const written = `"version":"` + checkpointfile.ExportVersion + `"`
	if bytes.Count(buf.Bytes(), []byte(written)) != 1 {
		return false, errors.New("the checkpoint export's header does not name the written version once")
	}
	header := bytes.Replace(buf.Bytes(), []byte(written), []byte(`"version":`+strconv.Quote(v)), 1)
	_, _, _, err := checkpointfile.ReadExport(bytes.NewReader(header), 1)
	return err != nil, nil
}

// checkpointAnchorRefuses reads a one-plane anchor whose version is v, the
// only member changed.
func checkpointAnchorRefuses(v string) (bool, error) {
	raw, err := fs.ReadFile(os.DirFS(versionsRepoRoot()), versionsAnchorGolden)
	if err != nil {
		return false, err
	}
	const written = `"version":"` + checkpointfile.AnchorVersion + `"`
	if bytes.Count(raw, []byte(written)) != 1 {
		return false, errors.New(versionsAnchorGolden + ": the anchor does not name the written version once")
	}
	if _, err := checkpointfile.ReadAnchor(raw); err != nil {
		return false, fmt.Errorf("%s does not read as written: %w", versionsAnchorGolden, err)
	}
	_, err = checkpointfile.ReadAnchor(bytes.Replace(raw, []byte(written), []byte(`"version":`+strconv.Quote(v)), 1))
	return err != nil, nil
}

const versionsAnchorGolden = "testdata/trail-verify/anchor-at-the-newest/anchor.json"

// egressFormatRefuses reads the Envoy fixture's descriptor with its format
// set to v. The format is the only member changed, so a refusal is the
// format's.
func egressFormatRefuses(v string) (bool, error) {
	raw, err := fs.ReadFile(os.DirFS(versionsRepoRoot()), versionsEgressDescriptor)
	if err != nil {
		return false, err
	}
	const written = `"format": "` + egresslog.Format + `"`
	if bytes.Count(raw, []byte(written)) != 1 {
		return false, errors.New(versionsEgressDescriptor + ": the descriptor does not name the format once")
	}
	if _, err := ingest.ReadDescriptor(raw); err != nil {
		return false, fmt.Errorf("%s does not load as written: %w", versionsEgressDescriptor, err)
	}
	_, err = ingest.ReadDescriptor(bytes.Replace(raw, []byte(written), []byte(`"format": `+strconv.Quote(v)), 1))
	return err != nil, nil
}

const versionsEgressDescriptor = "internal/ingest/egresslog/testdata/envoy.descriptor.json"

// versionsRepoRoot is the repository root, three directories above this file.
func versionsRepoRoot() string {
	_, self, _, ok := runtime.Caller(0)
	if !ok {
		return ""
	}
	return filepath.Dir(filepath.Dir(filepath.Dir(self)))
}
