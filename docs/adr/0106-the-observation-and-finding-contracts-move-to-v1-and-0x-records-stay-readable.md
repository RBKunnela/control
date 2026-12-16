# ADR-0106: The observation and finding contracts move to v1, and 0.x records stay readable

Status: proposed
Date: 2026-12-14

Amends [ADR-0040](0040-observations-a-record-a-log-and-one-importer.md) and
[ADR-0045](0045-one-run-is-supervised-against-its-procedure.md), which gave
each contract its own package outside the v1 promise. Applies the numbered
rule in
[ADR-0105](0105-every-format-names-its-owner-its-class-and-the-rule-an-upgrade-reads-it-by.md).

## Context

Observations and findings live in the proto packages
`guardana.control.observe.v1alpha1` and `guardana.control.finding.v1alpha1`.
`buf breaking` ignores both. Observations carry a `schema_version` from
`0.1` to `0.5`, and findings carry one from `0.1` to `0.4`. Each record
takes the latest minor whose members it carries.

B31 requires each contract to move to v1 under its own ADR or stay outside
1.0. On 2026-12-12, the maintainer chose v1 for both in `0.23`. Supervision
and observation are targets for 1.0. Sensors and detectors outside the
project write these records, and their suites were published in `0.22`.

The content digest hashes the whole message, including `schema_version`.
Writing the same content under another version therefore causes a conflict:
`observe import` exits 1, `supervise` puts the observation in doubt, and
findings with the same content are reported as conflicts.

## Decision

1. Move the messages to `guardana.control.observe.v1` and
   `guardana.control.finding.v1` with the same field names, numbers and
   types. Remove the two `v1alpha1` packages. JSON records carry no
   package name. For the same record content, the JSON bytes differ only
   in `schema_version`. From `0.23` onward, `buf breaking` compares both
   v1 packages.

2. Write `schema_version` `1.0` on every observation and finding record.
   Observation `1.0` includes every member defined through `0.5`.
   Finding `1.0` includes every member defined through `0.4`.

3. Keep reading observation versions `0.1` through `0.5` and finding
   versions `0.1` through `0.4` with the same exact member checks for each
   minor, so existing logs stay readable as written. For major 1, readers
   follow ADR-0105 and use a table of known minors. Today it contains only
   `1.0`. A line of a later `1.x` minor is never read under `1.0`'s meaning
   and never reported as damage. A line is of a later minor only when it
   passes every check a `1.0` line passes except for unknown member names:
   one record of a kind this build knows, its version under `schemaVersion`
   alone, no repeated member, and the log's tenant and project. Any other
   line is damage, as before, so a new record kind needs a new major. For
   such a line, `observe export` and
   `findings export` count an `unsupported_version` gap and continue,
   `supervise` puts every run of the line's source in doubt, and
   `observe import`, `coverage`, the findings readers and the log writers
   refuse the log with an error naming the version. Readers refuse majors
   outside 0 and 1 and name the version. A log writer never cuts a complete
   line of a version it does not read from the log's tail: it refuses the
   log, naming the version, and leaves the bytes as they are.

4. Clear `schema_version` before hashing a record for its content digest.
   A `0.x` record and its `1.0` copy give the same digest, so re-importing
   the copy counts as a duplicate. Observation and finding IDs keep their
   existing derivations, which already exclude the version.

5. Declare observation records and finding records `stable` under
   ADR-0105 once their fixtures run in the format harness. The source
   descriptor, segment manifest, both exports, their cursors and the
   finding log header keep their versions and stay `experimental`; their
   owners' promotions decide them. The source descriptor digest still
   hashes the operator's bytes.

6. The TypeScript sensor and detector builders write `1.0`. Keep the
   sensor suite's `0.5` cases and the detector suite's `0.4` cases as
   upgrade reads, and add `1.0` cases to both. A `0.23` importer accepts
   `0.4` finding batches and `0.5` observation-records lines.

7. Upgrade the plane and its commands before an outside sensor or detector
   starts writing `1.0`: a `0.22` importer refuses a `1.0` sensor line and a
   `1.0` finding in a detector batch. After the first `1.0` line is written
   to a log, `0.22` refuses that log as damaged in `observe import`,
   `supervise`, `coverage`, `react`, `notify`, `findings import` and
   `findings export`. Its `observe export` counts each `1.0` line as an
   `unsupported_version` gap. Rolling back then requires the pre-upgrade
   backup or a new log.

## Security / compatibility impact

Decisions, the digests in `testdata/digest/`, reason codes and existing v1
wire messages stay the same. Readers still refuse unknown members in
supported versions and refuse majors outside 0 and 1. Clearing
`schema_version` from the content digest leaves every other member in the
hash, so records that differ in any other member remain distinct.

Under ADR-0105, a later change to either stable record requires a new minor
under major 1 with optional members, or a new major with a migration. A
reader that refuses a log for a later minor treats the log as a whole: it
names the version and stops, rather than reading around a line it cannot
judge.

## Alternatives considered

- Exclude both contracts from 1.0. Supervision at 1.0 would rest on
  contracts that may change in any release.
- Declare both contracts stable under their `v1alpha1` package names.
  An alpha name on a stable contract misleads its readers.
- Keep writing `0.5` and `0.4`. Those versions would label new records
  with the old contract.
- Rewrite existing logs to `1.0`. A rewrite would touch sealed segments
  whose sums other tools hold.

## Consequences

About 200 Go files change their imports in one mechanical change. The
upgrade guide states that the upgrade becomes one-way for each log after
its first `1.0` write: rolling back requires the pre-upgrade backup or a
new log. The observations, outside-detectors and finding-review components
can be promoted later under these contracts.

## Validation

- A `0.4` finding and its `1.0` copy give the same digest. A `0.5`
  observation and its `1.0` copy also give the same digest. Changing any
  other member gives a different digest.
- `0.23` reads a log written by `0.22`. Re-importing its records as `1.0`
  counts them as duplicates.
- A damaged line that names `1.1` (an empty body, a second version member,
  the proto spelling, another tenant) is damage, never a later minor. A
  complete `2.0` line after the last newline is refused and keeps its bytes.
- A `1.1` line is an `unsupported_version` gap in both exports, puts the
  source's runs in doubt in `supervise`, and causes a refusal naming `1.1`
  elsewhere, never damage. Readers refuse a `2.0` line with an error naming
  `2.0`.
- A cursor from a `0.22` export resumes after the upgrade. A sealed
  segment's sum is byte-identical after a `1.0` append.
- The probe plants a field renumbering in each v1 package and verifies
  that `buf breaking` rejects each one.
