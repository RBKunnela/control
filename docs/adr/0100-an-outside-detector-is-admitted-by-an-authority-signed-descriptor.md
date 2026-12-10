# ADR-0100: An outside detector is admitted by an authority-signed descriptor

Status: accepted
Date: 2026-12-10

## Context

An outside detector is a program outside the product that finds deviations and
sends them as findings. The importer needs to verify which key may submit
findings for a tenant and project and the highest source those findings may
claim. The built-in detector is `supervise` (detector id `supervise`).

## Decision

1. The authority, not the detector, admits an outside detector by signing a
   `detector-descriptor/v1alpha1` document naming the detector id, its Ed25519
   public key, the highest finding source its findings may claim, its rule
   pack (id, version and digest), tenant, project, serial, `not_before` and
   `expires_at`. Outside `approvals.authority: signed` the route key signs it;
   on a signed layout a roster operator whose grant covers the scope signs it.
2. The detector signs a `detector-batch/v1alpha1` DSSE envelope
   (`application/vnd.agent-detector-batch.v1alpha1+json`) binding tenant,
   project, the descriptor's digest and a batch sequence to its findings.
   `findings import` verifies the descriptor and batch before writing, refuses
   any finding whose source ranks above the descriptor's cap, and computes and
   checks each outside finding id under `finding-id:detector:1` (while
   built-in findings keep `finding-id:1`).
3. A detector floor per detector, tenant and project keeps the highest
   descriptor serial and digest and the last accepted batch sequence. An
   import holds the floor's write lock from the read to the raise, and a
   batch's sequence must exceed the higher of the floor's sequence and the
   last import report in the log.
4. Accepted outside findings and an import report record are appended to a
   `detector-findings` segment log per tenant and project. `notify` and
   `findings export` read either log; `react --findings` refuses a
   `detector-findings` log and skips any finding whose detector is not
   `supervise`.

## Security / compatibility impact

`DETERMINISTIC` ranks over `HEURISTIC` over `MODEL`; zero and any number the
enum does not name rank as `MODEL`. A detector key cannot admit a finding
claiming a source above the authority-signed descriptor's cap.

Because the raise refuses a floor that moved or a sequence not above the
floor's, two logs under one floor never both take a batch. The log is trusted
only as far as whoever can write the findings directory: a forged import
report with a high sequence makes every lower batch a replay, which floor
reset cannot clear and which requires a new log. A floor lost and made again
starts at serial `0`, admitting an older unexpired descriptor again.

Finding records move to version `0.4`, adding `detector` and `anchor`.
`supervise` appends `0.4` records to an existing log; a `0.21` build refuses a
log holding a `0.4` record, so rolling back requires the pre-upgrade log
backup or a new log. `findings export` writes export version `0.3` with an
`import_report` line type, so consumers pinned to `0.2` must change.

## Alternatives considered

- Pin detector keys in the route and let the detector sign its own cap: a
  stolen key raises the cap, `react` is the only check, and the plane cannot
  hold it.
- Add a roster role `detector`: it needs a roster format change, does nothing
  for unsigned layouts, and older builds refuse the role.

## Consequences

The `detector-findings` log refuses built-in records, and `supervise`'s log
refuses outside records and import reports. In this release no outside finding
stops anything, and routes, stop lists and the plane do not change. An outside
stop later will require a new stop-list version and its own decision record,
with the stop line carrying the detector id and descriptor digest to be judged
where a stop is permitted.

`state backup` copies neither the detector floor nor the `detector-findings`
log; operators back up the floor directory with `cp -a` while no import runs
and the log with `log backup`.

## Validation

Table tests check the source rank over every pair, including unknown enum
numbers. Descriptor tests check refusal for each invalid state: malformed, bad
signature, unknown key, wrong scope, not permitted, below floor, serial
reused, not yet valid and expired.

Import tests run two logs under one floor in both orders and verify that a
forged import report raises no floor. `react` tests verify that an admitted
outside finding writes no stop, with `supervise` as control.

`cmd/guardana-control/findings_import_port_test.go` runs the conformance suite
in `testdata/ports/detector`; `scripts/process-ports.txt` lists the detector
port under `detector-batch/v1alpha1`, unpublished in this change.
