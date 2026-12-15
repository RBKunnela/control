# ADR-0104: A component is promoted by a checklist whose evidence the gate resolves

Status: proposed
Date: 2026-12-12

Builds on
[ADR-0085](0085-the-1-0-bar-is-met-by-own-evidence-and-what-needs-outside-people-stays-not-met.md)
for the project's own evidence at 1.0,
[ADR-0066](0066-each-decision-about-authority-is-a-port.md) for authority
decisions as ports, and [ADR-0008](0008-branching-and-release-policy.md) for
branching and release policy.

## Context

[docs/status.md](../status.md) marks a component `implemented` when it exists
and a command in the repository exercises it, `experimental` when it exists
and can still change without a major version, or `planned`.

Across ten releases, from v0.12.0 (2026-10-16) to v0.22.0 (2026-12-12), no
component moved to `implemented`. The number of `implemented` rows stayed at
17, and `experimental` rows rose from 25 to 36. Step 1 of
[RELEASING.md](../../RELEASING.md) calls for documented readiness,
compatibility and security checks before promotion, but names none. The tests
check only the shape of an `implemented` row.

From 1.0, an incompatible change to an `implemented` component requires a
major version. Without named checks, readers cannot tell what a promotion
required.

## Decision

Move a component from `experimental` to `implemented` only when it meets all
seven checklist items, with evidence in the tree. At 1.0, `stable` on the
status page means exactly `implemented` under this checklist. ADR-0105 defines
stability for formats.

Add a `Promotion checklist:` block to the component's details in
`docs/status.md`. Name the evidence for each item.

- **`adversarial`** names tests that feed hostile input and assert a refusal
  under invariant 12.
- **`bounds`** names tests that exercise each stated bound at the input where
  it takes effect.
- **`fail-closed`** names tests that require a visible failure or an explicit
  unknown when policy, evidence or a needed service is missing.
- **`formats`** names every row in
  [docs/reference/versions.md](../reference/versions.md) whose Owner is the
  component. Each format must be `stable` under ADR-0105 and have its
  fixtures.
- **`docs`** names the pages that describe the component. A reviewer judges
  whether they agree with the code. A docs audit runs before each release.
- **`qualification`** names an integration's result file from a run against a
  pinned, independently maintained upstream. The file records the case-set
  digest and the commit used for the run.
- **`limits`** names the anchor where every known defect and limit is stated,
  or says `none known`.

Evidence is a directory and test name, a path, a row in `versions.md`, or
`n/a:` with a reason. `n/a` is allowed for `qualification` and for `formats`
on a row that owns no format. Only the Project group, the repository's own
tooling, may use it for `adversarial` and `fail-closed`. Any group may use it
for `bounds` when the component states no bound. Write the reason as `the
<subject> states no bound`. The reviewer checks that the row gives no bound.

A test in `internal/docscheck` resolves every block and requires one block per
`implemented` row. Each named test must be a top-level test function in the
named directory. `go test ./...` must run the package in that directory. Paths
through `testdata` or directories whose names start with `_` or `.` are
excluded. Citing a directory covers the tests in that directory. Citing a file
covers only the tests defined in that file. Text inside HTML comments is
ignored. Its file may have build constraints only for the operating system and
architecture. The test must be absent from `scripts/expected-skips.txt`.

Each named format row must exist and be `stable`. A component's row must name
every format for which `versions.md` lists that component as Owner, and may
also name a format another component owns that it reads or writes. Links and
paths must resolve. A qualification file must name the case-set digest as a
SHA-256 and the commit as a full hash, and every `n/a` must follow the rules
above. The report for the full `make test` run fails if a named test is absent
or did not pass. The negative controls require the gate to fail on each
planted case. The gate's own tests are evidence for the quality-gate row.
Skipping any of them fails `make test`, as with any evidence test.

For every promotion, a reviewer checks that each passing test asserts the
claim it supports. The reviewer also judges the hostile cases, verifies the
reasons for `n/a` and checks whether the limits are complete.

The gate applies to all existing `implemented` rows from this release. Report
any row with a gap to the maintainer, who has the gap closed or the row
demoted with its blocker named. A component that misses an item stays
`experimental`. Name the blocking item in its details.

If evidence for an `implemented` row stops resolving, the gate fails. In the
same change, restore the evidence or demote the row, and add a changelog line.

The maintainer froze scope on 2026-12-12. Until 1.0, work is limited to the
release-bar tasks, promotions under this record and the first integration set.
B16, B25, B37, B39, B41, B42, B44 and B45 move after 1.0.
[ROADMAP.md](../../ROADMAP.md) and [docs/backlog.md](../backlog.md) record the
freeze.

## Security / compatibility impact

This decision changes what a status label claims. Wire, digest, decision path
and plane behaviour are outside its scope. The gate fails if an evidence test
is skipped, excluded from the default run by a build tag, or absent from that
run. Promotion grants no additional authority. The enforcement API and hooks
are still described as cooperative after promotion.

## Alternatives considered

- Keep the release-time judgement in `RELEASING.md`. Ten releases promoted
  nothing, and the step gave no way to tell what was missing.
- Keep a separate evidence file per component. The docs rule forbids a second
  inventory beside `status.md`.
- Keep the evidence map in test code. Readers of the status page would miss
  it.
- Count tests by name. That would admit skipped, excluded and empty tests. The
  report checks that each named test passed in the full run. Review checks
  what it asserts.

## Consequences

Each promotion needs an evidence block and review. Each release reruns the
gate. The 17 existing `implemented` rows need blocks. Report any row whose
evidence cannot be filled in to the maintainer. Release notes count promotions
and closed release-bar items. New features are excluded from those counts.

## Validation

`TestImplementedRowsCarryTheirEvidence` checks `docs/status.md`.
`TestEvidenceGateRefusesWhatProvesNothing` uses one planted page per refusal.
Tests for the report's evidence flag cover skipped, failed, absent and
subtest-only evidence tests. The report checks whether the named test ran and
passed. Review checks whether it asserts the claim.
