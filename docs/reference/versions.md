---
title: Format versions
summary: Every versioned file and message a user writes or reads, the version this tree writes, the versions it reads, and how stable each is.
type: reference
covers: [internal/evidence/*.go, internal/core/codes.go, adapters/mcp/translate.go, adapters/enforce/**, internal/gateway/decisions.go, internal/gateway/journal.go, internal/trailfile/export.go, internal/coverage/*.go, internal/policy/rules/rules.go, internal/policy/statement.go, internal/scenario/scenario.go, internal/supervise/*.go, cmd/guardana-control/procedure_cases.go, internal/findinglog/**, internal/observe/version.go, internal/ingest/*/descriptor.go, internal/observelog/export.go, internal/runs/s*.go, internal/reaction/**, internal/pause/*.go, internal/approvals/record.go, internal/holdjournal/**, internal/policystate/format.go, internal/hookbridge/**, internal/enforceclient/client.go, internal/policy/bundle/bundle.go, internal/spool/frame.go, internal/gatewayconfig/**, cmd/guardana-control/testcase.go, internal/*key/**, internal/notify/state.go, internal/checkpointfile/**]
generated: go test ./internal/docscheck -run TestVersionsPageIsTheCode
---

# Format versions

The `0.x` product makes no compatibility promise between minor releases
([CHANGELOG.md](../../CHANGELOG.md), [ADR-0008](../adr/0008-branching-and-release-policy.md)).
Each format has its own version. Readers reject unsupported versions,
including new major versions, without fallback
(invariant 3 in [AGENTS.md](../../AGENTS.md)).

## The formats

Owner is the [status.md](../status.md) component whose code defines the
format. Written is what this tree writes, `—` where only the operator or its
detector writes the file. Read is what this tree accepts: `1.x` is any minor of major 1, and
`—` means nothing here reads the format back. Both read unversioned where a
format carries no version. A `stable` format keeps its class rule below;
an `experimental` one may change in any release.
[status.md](../status.md) is the inventory.

| Format | Owner | Written | Read | Stability | Defined in |
| --- | --- | --- | --- | --- | --- |
| Wire messages (`guardana.control.v1`, `schema_version`) | `wire-contracts` | `1.0` | `1.x` | `stable` | [contracts.md](../contracts.md#schema-versioning) |
| Evidence export (`guardana.control.evidence-export`) | `evidence-export` | `1.1` | `1.x` | `experimental` | [contracts.md](../contracts.md#the-evidence-export) |
| Checkpoint export (`guardana.control.checkpoint-export`) | `trail-checkpoints` | `0.1` | `0.x` | `experimental` | [trail verification](../spec/trail-verification.md#the-checkpoint-export) |
| Checkpoint anchor (`guardana.control.checkpoint-anchor`) | `trail-checkpoints` | `1.0` | `1.0` | `experimental` | [trail verification](../spec/trail-verification.md#the-checkpoint-anchor) |
| Segment manifest (`guardana.control.segments`) | `trail-collector` | `0.1`, `0.2` | `0.1`, `0.2` | `experimental` | [ADR-0092](../adr/0092-the-observation-and-finding-logs-are-segment-logs-of-one-project.md) |
| Policy document (`apiVersion`) | `policy-matcher` | — | `agent-policy/v1alpha1` | `stable` | [policy-format.md](policy-format.md#the-document) |
| Freshness statement (`kind`) | `policy-matcher` | `agent-policy-freshness/v1alpha1` | `agent-policy-freshness/v1alpha1` | `stable` | [ADR-0038](../adr/0038-a-signed-freshness-statement-and-a-serial-floor.md) |
| Trust roster (`kind`) | `trust-roster` | `trust-roster/v1alpha1` | `trust-roster/v1alpha1` | `experimental` | [ADR-0071](../adr/0071-operators-are-named-by-a-signed-roster.md) |
| Approval answer (`kind`) | `approval-authority` | `approval-answer/v1alpha1` | `approval-answer/v1alpha1` | `experimental` | [ADR-0073](../adr/0073-an-approval-counts-only-as-the-plane-judges-it.md) |
| Floor directories (`schema_version`) | `policy-floor` | `1.0` | `1.x` | `experimental` | [cli.md](cli.md#guardana-control) |
| State backup manifest (`schema_version`) | `backup-restore` | `0.2` | `0.x` | `experimental` | [back up and restore a plane](../guides/back-up-and-restore-a-plane.md#what-a-backup-holds) |
| Scenario (`kind`) | `scenario-runs` | — | `agent-scenario/v1alpha1` | `experimental` | [scenario-format.md](scenario-format.md#the-document) |
| Attempt manifest (`kind`) | `controlled-attempts` | — | `attempt-manifest/v1alpha1` | `experimental` | [attempt-format.md](attempt-format.md#the-manifest) |
| Attempt report (`kind`) | `controlled-attempts` | `attempt-report/v1alpha1` | — | `experimental` | [attempt-format.md](attempt-format.md#the-report) |
| Pause file (`schema_version`) | `mcp-gateway` | `4`, `5` | `1`, `2`, `3`, `4`, `5` | `experimental` | [pausing calls](../concepts/enforcement-modes.md#pausing-calls) |
| Approvals directory (`schema_version`) | `approval-authority` | `2.1` | `2.x` | `experimental` | [approvals](../concepts/approvals-and-the-held-call.md#what-is-held-and-by-whom) |
| Hold journal (`schema_version`) | `approval-authority` | `1.0`, `1.1` | `1.x` | `experimental` | [approvals](../concepts/approvals-and-the-held-call.md#a-hold-the-plane-loses) |
| Spent ledger (`schema_version`) | `approval-authority` | `1.0` | `1.x` | `experimental` | [approvals](../concepts/approvals-and-the-held-call.md#an-approval-is-spent-once) |
| Hook profile (`kind`) | `hook-bridge` | — | `hook-profile/v1alpha1` | `experimental` | [runtime-profiles](../extending/runtime-profiles.md#the-profile) |
| Hook bridge handles (`version`) | `hook-bridge` | `1.0` | `1.x` | `experimental` | [runtime-profiles](../extending/runtime-profiles.md#what-the-bridge-does) |
| Runs directory marker and root state (`schema_version`) | `operator-runs` | `1.0` | `1.x` | `experimental` | [contracts.md](../contracts.md#the-runs-directory) |
| Run record (`schema_version`) | `operator-runs` | `2.0` | `2.x` | `experimental` | [contracts.md](../contracts.md#the-runs-directory) |
| Signed run record (`schema_version`) | `operator-runs` | `3.0` | `3.x` | `experimental` | [runs.md](runs.md#a-signed-runs-directory) |
| Observation records and log (`guardana.control.observe.v1`) | `observations` | `1.0` | `0.1`, `0.2`, `0.3`, `0.4`, `0.5`, `1.0` | `experimental` | [observations.md](observations.md#the-log) |
| Source descriptor (`schema_version`) | `observations` | — | `0.1`, `0.2`, `0.3` | `experimental` | [observations.md](observations.md#the-source-descriptor) |
| OpenTelemetry GenAI spans, imported | `observations` | — | conventions `1.41.0`, OTLP `1.11.1` | `experimental` | [observations.md](observations.md#what-an-import-keeps) |
| Egress access log, imported | `observations` | — | `json-lines` under the descriptor's mapping, no version of its own | `experimental` | [egress-access-log.md](egress-access-log.md#the-descriptor) |
| Observation export (`guardana.control.observation-export`) | `observations` | `0.2` | — | `experimental` | [observations.md](observations.md#commands) |
| Coverage inventory (`schema_version`) | `coverage-map` | — | `0.1` | `experimental` | [coverage.md](coverage.md#the-inventory) |
| Procedure (`schema_version`) | `run-supervision` | — | `0.1`, `0.2` | `experimental` | [supervision.md](supervision.md#the-procedure) |
| Procedure test cases (`schema_version`) | `run-supervision` | — | `0.1` | `experimental` | [test a procedure](../guides/test-a-procedure.md#2-write-a-case) |
| Finding records and log (`guardana.control.finding.v1`) | `run-supervision` | `1.0` | `0.1`, `0.2`, `0.3`, `0.4`, `1.0` | `experimental` | [findings.md](findings.md#the-finding-record-and-its-log) |
| Rule pack (`kind`) | `run-supervision` | `rule-pack/v1alpha1` | — | `experimental` | [findings.md](findings.md#the-finding-record-and-its-log) |
| Detector descriptor (`kind`) | `outside-detectors` | — | `detector-descriptor/v1alpha1` | `experimental` | [detectors.md](detectors.md#the-descriptor) |
| Detector batch (`kind`) | `outside-detectors` | — | `detector-batch/v1alpha1` | `experimental` | [detectors.md](detectors.md#a-batch) |
| Finding review (`kind`) | `finding-review` | `finding-review/v1alpha1` | `finding-review/v1alpha1` | `experimental` | [reviews.md](reviews.md#the-review-record) |
| Coverage lines (`kind`) | `coverage-map` | `coverage-lines/v1alpha1` | `coverage-lines/v1alpha1` | `experimental` | [incident.md](incident.md#coverage-lines) |
| Incident package (`kind`) | `finding-review` | `incident-package/v1alpha1` | `incident-package/v1alpha1` | `experimental` | [incident.md](incident.md#the-package-format) |
| Incident preset (`kind`) | `finding-review` | — | `incident-preset/v1alpha1` | `experimental` | [incident.md](incident.md#presets) |
| Findings export (`guardana.control.findings-export`) | `run-supervision` | `0.3` | — | `experimental` | [findings.md](findings.md#findings-export) |
| Notifier (`notifier/v1alpha1`) | `run-supervision` | `notifier/v1alpha1` | `notifier/v1alpha1` | `experimental` | [notices.md](notices.md) |
| Enforcement API (`guardana.control.enforce.v1`) | `enforce-receiver` | `v1` | `v1` | `experimental` | [contracts.md](../contracts.md#the-enforcement-api) |
| Reaction route (`kind`) | `run-stop` | — | `reaction-route/v1alpha2`, `reaction-route/v1alpha3`, `reaction-route/v1alpha4` | `experimental` | [contracts.md](../contracts.md#the-route) |
| Stop list (`version`) | `run-stop` | `3.0`, `4.0` | `2.0`, `3.0`, `4.0` | `experimental` | [contracts.md](../contracts.md#the-stop-list) |
| Lift (`kind`) | `run-stop` | `reaction-lift/v1alpha3`, `reaction-lift/v1alpha4` | `reaction-lift/v1alpha2`, `reaction-lift/v1alpha3`, `reaction-lift/v1alpha4` | `experimental` | [contracts.md](../contracts.md#the-lift) |
| Health answer (`schema`) | `mcp-gateway` | `3` | — | `experimental` | [run the gateway](../guides/run-the-gateway.md#6-read-the-health) |
| Policy comparison report (`kind`) | `candidate-policy` | `policy-comparison/v1alpha1` | — | `experimental` | [policy-compare.md](policy-compare.md#the-report) |
| Policy case labels (`kind`) | `candidate-policy` | — | `policy-case-labels/v1alpha1` | `experimental` | [policy-compare.md](policy-compare.md#the-labels-file) |
| Listener token file | `listener-authenticator` | — | `listener-tokens/v1alpha1` | `experimental` | [contracts.md](../contracts.md#the-listener-token-file) |
| Configuration file | `mcp-gateway` | unversioned | unversioned | `experimental` | [configuration.md](configuration.md) |
| Policy test case | `policy-cli` | unversioned | unversioned | `stable` | [write and test a policy](../guides/write-and-test-a-policy.md) |
| Private key file | `policy-keys` | unversioned | unversioned | `stable` | [ADR-0018](../adr/0018-keys-and-bundles-on-disk.md) |
| Signed envelope (DSSE JSON around the freshness statement, roster, approval answer, route, stop list header, lift and detector kinds) | `policy-keys` | unversioned | unversioned | `stable` | [contracts.md](../contracts.md#signed-files-and-their-project-checks) |
| Signed pause envelope | `mcp-gateway` | unversioned | unversioned | `experimental` | [pausing calls](../concepts/enforcement-modes.md#pausing-calls) |
| Signed run record envelope | `operator-runs` | unversioned | unversioned | `experimental` | [runs.md](runs.md#a-signed-runs-directory) |
| Checkpoint envelope | `trail-checkpoints` | unversioned | unversioned | `experimental` | [trail verification](../spec/trail-verification.md#the-checkpoint-export) |
| Public key line | `policy-keys` | unversioned | unversioned | `stable` | [ADR-0018](../adr/0018-keys-and-bundles-on-disk.md) |
| Checkpoint key file | `trail-checkpoints` | unversioned | unversioned | `experimental` | [sign a plane's trail](../guides/sign-a-planes-trail.md) |
| Evidence spool frames | `evidence-spool` | unversioned | unversioned | `experimental` | [ADR-0014](../adr/0014-evidence-spool-and-sinks.md) |
| `notify` state directory | `run-supervision` | `1` | `1` | `experimental` | [findings.md](findings.md#notify) |

The configuration file and a `policy test` case are refused whole for an
unknown key, including one a later release added. Each signed envelope names
its payload type. Spool frames have no cross-release readability guarantee.
A policy bundle file is the wire message `PolicyBundle`.

Which version a plane reads depends on its authority. 0.17 refuses each
format 0.18 writes under `signed`
([upgrade a plane](../guides/upgrade-a-plane-from-0-17.md)).

- Pause file: `4`, naming `plane_id`, under `signed`; `5`, naming tenant and
  project, elsewhere. A plane does not start on `1`, `2` or `3`; `pause init`
  and `state restore` carry `1` and `2` to `5`, and `pause sign` alone signs
  `3` again as `4`. 0.17 does not start on `4` (`3` alone under `signed`);
  0.19 does not start on `5` (`1` and `2` alone elsewhere).
- State backup manifest: `0.2` is written, naming `plane_id` under `signed`;
  any `0.x` is read, and a signed restore of a `0.1` manifest, which names no
  plane, says `plane not checked`. 0.17 restores `0.2` only where it names no
  plane, outside `signed`.
- Route: `reaction-route/v1alpha3`, naming `plane_id`, under `signed`;
  `v1alpha4` elsewhere. A `v1alpha2` route names no `plane_id`: every reader
  but `stops init --carry`, which judges the old list by it, refuses it, and
  the plane, `react`, `stops lift` and `stops list` suggest `route sign`.
- Stop list: `3.0` under `signed`, whose header `reaction-list-header/3.0`
  names `plane_id`; `4.0` elsewhere. A `2.0` list is refused, naming `stops
  init --carry`, which alone reads it and carries it into `3.0`.
- Lift: `reaction-lift/v1alpha3`, naming `plane_id`, scope and subject, under
  `signed`; `reaction-lift/v1alpha4` elsewhere. Only `stops init --carry` reads
  a `v1alpha2` lift.
- Health answer: schema `3` under every authority. Under `stops`,
  `health.socket` names `unheld_entries` and `unread_entries`, 0.17's
  `unheld_runs` and `unread_runs`.

A `1.0` list is not carried into `3.0`: start a new list, and `react` stops
again the findings that still may stop a run.

## What 0.23 changed

Observation and finding records move to `1.0`, the enforcement API to
`/enforce/v1/`, and the checkpoint payload to `guardana.control.evidence.v1`.
See [upgrade a plane from 0.22](../guides/upgrade-a-plane-from-0-22.md).

## Reading files an older release wrote

The classes ([ADR-0105](../adr/0105-every-format-names-its-owner-its-class-and-the-rule-an-upgrade-reads-it-by.md)):

1. **Numbered** (`major.minor`). A record uses the lowest minor in its
   major that defines its members. Readers refuse unsupported majors and
   unknown members in single documents. `observe export` and `findings export`
   count valid records of later `1.x` minors as `unsupported_version` gaps.
   [`guardana.control.v1` wire messages](../contracts.md#schema-versioning)
   accept higher minors when the fields are known.
2. **Kind-named** (`name/vN`). A change is a new kind, read beside the old;
   an unknown kind is refused, a retired one naming the command that
   carries it on.
3. **Unversioned.** A key keeps its meaning for the major; an unknown key is
   refused, a removed one naming its replacement.

- **Evidence export, runs directory marker and root states, hold journal,
  spent ledger and floor directories.** Any minor of major `1` is read.
  This includes floors for bundles, signers, trust rosters, routes, signed
  pause files and stop lists.
- **Stop list.** See its row above.
- **Approvals directory.** Any minor of major 2 is read. A 2.1 record names
  the authority holding it and the call's tenant and project; a 2.0 record
  names none of them and is read as held under `directory`. A 1.0 directory
  kept the plane's spent mark beside the answers, so it is refused: empty
  it; its holds expire within `approvals.ttl`.
- **Run record.** Any minor of major 2 is read, except in a signed runs directory's
  `records/`, which reads major 3 alone. A major 1 record names no
  project and is refused: open the run again
  ([runs.md](runs.md#runs-an-earlier-release-opened)).
- **Procedure.** A `0.1` document reads as before, with the same digest,
  rules and findings. Its records keep schema `0.1` unless the report names
  a source in doubt.
- **Finding log.** Segmented logs have a manifest `log_id` and no header.
  Readers still accept single files, including headerless files. Log readers
  and writers refuse a valid later `1.x` minor and name the version. An
  unknown member in a supported version is damage.
- **Findings export.** Cursors work only in their log. Segmented logs key
  cursors by `log_id` and segment. Cursors for pruned segments are refused as
  expired. Single-file cursors use the header's `log_id` or, without a header,
  the first line. The trailer's `identity` names the key type.
- **Observation records and the source descriptor.** Readers refuse `0.x`
  minors outside their tables. In `0.x` records, `0.5` names an
  `observation-records` source. Otherwise, `0.4` marks a process or a
  `host-process-events` import report. Version `0.3` adds connections,
  refusals by reason, callers dropped and source kind. Version `0.2` adds
  runs in doubt and `every_run_doubted` to import reports. Descriptors use
  `0.2` for egress access log mappings and `0.3` for host process mappings.
  Each `0.1` descriptor keeps its digest. In 0.14, `observe import` and
  `coverage` refuse logs with `0.3` lines as damaged. 0.20 refuses logs with
  `0.4` lines as damaged and `0.3` descriptors as unknown versions.
  `observe export` preserves log lines. Its exports can carry records at
  `0.1`, `0.2`, `0.3`, `0.4`, `0.5` and `1.0`. The 0.22 export counts `1.0`
  lines as `unsupported_version` gaps.

`internal/docscheck` holds the table to the code; `internal/formatcompat`
runs each fixture in `testdata/formats` through its format's reader.
