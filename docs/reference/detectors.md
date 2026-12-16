---
title: Outside detectors
summary: How an outside detector is admitted by an authority-signed descriptor, sends signed batches of findings, and where they land.
type: reference
covers: [internal/detector/**, cmd/guardana-control/findings_import.go, cmd/guardana-control/detector_sign.go, cmd/guardana-control/floorstate.go, internal/policystate/detector.go, internal/policystate/detectorhold.go, internal/findinglog/detector.go, testdata/ports/detector/**]
---

# Outside detectors

An outside detector is a program outside the product that finds deviations and
sends them as findings. The built-in detector is `supervise`, with detector id
`supervise`.

## The descriptor

The authority, not the detector, admits an outside detector with a signed
`detector-descriptor/v1alpha1` document. The document names the detector id,
the detector's Ed25519 public key, the highest finding source its findings may
claim, its rule pack (id, version and digest), tenant, project, serial,
`not_before` and `expires_at`.

A detector id is 1 to 64 bytes of lower-case ASCII letters, digits, `.`, `_`
and `-`, and is never `supervise`.

The source rank is `DETERMINISTIC` over `HEURISTIC` over `MODEL`. Zero and any
number the enum does not name rank as `MODEL`. A finding that claims a source
above its descriptor's cap is refused.

## Signing a descriptor

Outside `approvals.authority: signed`, the route key signs the descriptor. On
a signed layout, a roster operator whose grant covers the scope signs it.

```
guardana-control detector sign --key <file> --out <file>
    [--roster <f> --root-key <f>] <descriptor.json>
```

`detector sign` refuses a descriptor whose `expires_at` is not after now, or
whose `not_before` is not before `expires_at`.

## A batch

A batch is a `detector-batch/v1alpha1` DSSE envelope with payload type
`application/vnd.agent-detector-batch.v1alpha1+json`, signed by the detector's
key. It binds the tenant, project, descriptor digest and batch sequence to its
findings.

## `findings import`

```
guardana-control findings import --batch <file> --descriptor <file>
    --findings <dir> --state <dir>
    (--public-key <f> | --roster <f> --root-key <f> --roster-floor <dir>)
```

`findings import` first verifies the descriptor: its signature, scope, a
serial at or above the floor's, and its validity window. It then verifies the
batch signature with the admitted key and matches the tenant, project and
descriptor digest. The batch sequence must exceed the last accepted one, and
each finding must stay within the source cap and carry the derived id. Only
after all checks pass does the importer append the findings and an import
report record to the log and raise the floor.

The importer computes each outside finding's id under the domain
`finding-id:detector:1` over the detector id, tenant, project, run, rule id,
rule version and anchor. A supplied id that differs is refused, and the log's
checker computes the id again on read. Built-in findings keep ids under
`finding-id:1`.

The command exits `0` when the batch is imported, `1` on any refusal with
nothing written, and `2` on a usage error. A refused batch prints one line
naming why; no count of refused batches is kept.

## The detector floor

```
guardana-control policy state init --kind detector --detector-id <id>
    --tenant <id> --project <id> <dir>
```

The detector floor directory keeps the highest descriptor serial and digest
and the last accepted batch sequence for one detector, tenant and project. An
import holds the floor's write lock from the read to the raise, and the raise
refuses a floor that moved or a sequence that is not above the floor's, so two
logs under one floor never both take a batch.

A batch is judged against the higher of the floor's sequence and the last
import report in the log. The log is trusted only as far as whoever can write
the findings directory: a forged report with a high sequence makes every lower
batch a replay, and a reset cannot clear that; start a new log.

```
guardana-control policy state reset --kind detector --reason <text>
    --detector-id <id> --tenant <id> --project <id>
```

Reset sets a floor and records the reason. A floor lost and made again starts
at serial `0`, so an older descriptor that has not expired would be admitted
again.

`state backup` copies neither the detector floor nor the detector-findings
log: back up the floor directory with `cp -a` while no import runs, and the
log with `guardana-gateway log backup`
([back up and restore a log](../guides/back-up-and-restore-a-log.md)).

## The detector-findings log and what reads it

Imported findings go to their own segment log of kind `detector-findings` per
tenant and project. It refuses built-in records, and `supervise`'s log refuses
outside records and import reports. The import report records `imported_at`
(the import's time), not the newest finding's time; findings carry none.

`notify` and `findings export` read either log. `findings export` writes
export version `0.3`, which adds an `import_report` line type; a consumer
pinned to `0.2` must change. `react --findings` refuses a `detector-findings`
log and skips any finding whose detector is not `supervise`: in this release
no outside finding stops anything, and routes, stop lists and the plane do not
change.

Finding records are version `1.0`; a batch may also carry them at `0.4`,
which added `anchor` and `detector`; `detector`
records the detector id and version, the rule pack (id, version and digest),
and, for an outside detector, the descriptor digest. A finding of any other
version, a later minor such as `1.1` included, refuses its batch.

`supervise` appends `1.0` records to an existing log using its built-in rule
pack (`supervise`, version `1`, digest
`sha256:c94d925513cf923c3687ff5d0a411a90b268efd5ff4a19ef14d55420762d10ac`). A
`0.22` or earlier build refuses a log holding a `1.0` record as damaged;
rolling back needs the pre-upgrade backup of the log or a new log.

## Limits

A descriptor file is at most 32 KiB. A batch holds at most 512 findings, and
its envelope is at most 8 MiB. A log line is at most 64 KiB.

In an outside record, free strings (event and request ids, anchor, rule id and
version, and detector version) follow the contract's identifier rule, and ids
are at most 128 bytes. An anchor has at most 8 fields of at most 256 bytes,
and an outside record holds at most 32 references. Built-in records are
unchanged.

## The conformance suite

The conformance suite is `testdata/ports/detector`, run in Go by
`cmd/guardana-control/findings_import_port_test.go` and in TypeScript by
`clients/typescript/test/detector.test.ts`. `scripts/process-ports.txt` lists
the detector port under `detector-batch/v1alpha1` as published. [Detector port
cases](../../testdata/ports/detector/README.md)
