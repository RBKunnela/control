# ADR-0103: An incident package states what it holds and what it does not

Status: accepted
Date: 2026-12-10

## Context

An operator needs to collect records for one finding, group or run. Some inputs
may be absent, pruned or incomplete, and some information is never stored. A
package needs to state its scope and the state of each input.

## Decision

1. Have `incident export` take one tenant, project and scope. The CLI reads the
   files and passes the inputs to the package writer. Write a metadata-only
   `incident-package/v1alpha1` package as JSON lines, with fields copied from an
   allowlist. Refuse records for another tenant or project. Coverage lines carry
   neither id and cannot be checked against the incident's tenant and project.
2. Mark each input `complete`, `gapped` or `missing`. List gaps reported by
   readers and refuse an export whose log read fails. For a supplied path, use
   `missing` only if the path does not exist. Always state `reaction_attempts`
   and `notification_delivery` missing.
3. Write records in fixed type order and count them in a trailer. Write nothing
   if the package exceeds 10,000 lines or 16 MiB. The same inputs produce the
   same bytes and digest. The writer reads no clock.
4. Accept `incident-preset/v1alpha1` documents that map requirements to record
   kinds. A requirement record gives the scope, records found, missing inputs
   and gapped inputs. The preset gives no verdict.
5. Give `coverage` a `jsonl` format with one `coverage-lines/v1alpha1` line per
   text row, in the same order, and a summary of rows, gaps and exit status.
   Keep the text exit status. Include only rows marked as gaps in the package.

## Security / compatibility impact

The export is an inspection and grants nothing. It omits proposal envelopes and
their captured arguments, finding recommendations, framework mappings, free
evidence references and resource anchors. It copies review roster fields as
written, omits review signatures and verifies neither signatures nor grants. A
package digest identifies its bytes and is no tamper evidence.

The package reader checks record order, counts, input states and record origins.
It refuses unknown or duplicate members and requires checkpoint records to be
stated `not verified`. It accepts a `checkpoints` input stated complete. This
release's CLI always states it missing.

A `0.21` build has neither `incident export` nor `coverage --format`. A rollback
to `0.21` leaves packages and coverage lines unread.

## Alternatives considered

- Reconstruct missing inputs. Rejected because reconstructed records cannot be
  stated as fact.
- Verify signatures and checkpoints in the export. Rejected for this release
  because the export is an inspection with no authority and the checkpoint
  reader is part of the plane.
- Let a preset score requirements. Rejected because a preset collects records
  and gives no judgment.

## Consequences

The CLI's checkpoint gap awaits a decision on whether to put a reader in the
gateway binary or move the envelope reader out of `internal/evidence`. The
package format can carry checkpoints stated `not verified`.

The TypeScript client reads packages and has no reader for coverage lines. The
incident port is published with Go and TypeScript runners.

## Validation

`internal/incident/package_test.go` checks the field allowlist, checks that
captured content is omitted and compares bytes and digests for repeated exports.
`internal/incident/purity_test.go` checks that the writer reads no clock.
`internal/incident/preset_test.go` checks preset refusals.
`cmd/guardana-control/incident_reviews_test.go` checks that a pruned reviews log
causes the export to fail.

`internal/incident/port_test.go` and `clients/typescript/test/incident.test.ts`
each run 49 package reader cases across fourteen rules.
`internal/incident/members_test.go` checks that every member name specified by
the format passes the member-name rule. `scripts/process-ports.txt` lists the
port as published.
