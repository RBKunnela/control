---
title: Observation records
summary: The descriptor of an observation record source, what its lines carry, how their ids are derived, and how refusals are counted.
type: reference
covers: [internal/ingest/obsrecords/**, internal/observe/records.go, internal/observe/kinds.go, testdata/ports/sensor/**, scripts/process-ports.txt]
---

# Observation records

An outside sensor, a program the operator runs, is the source of kind
`observation-records`. The sensor writes observation records as JSON lines
in the log's own form. The kind is `experimental`. [status.md](../status.md)
is the inventory and
[ADR-0099](../adr/0099-process-ports-are-programs-held-to-published-suites.md)
the record.

Use `observe import` to import the sensor's records.

```
guardana-control observe import --source <descriptor> --log <dir> <file>
```

## The descriptor

A descriptor of this kind is schema `0.1` and carries only the members
every kind shares (`schema_version`, `source_id`, `kind`, `trust`,
`sampling`, `heartbeat_seconds`, `tenant_id` and `project_id`). See the
[source descriptor](observations.md#the-source-descriptor).

The descriptor is unsigned, so the kind may not declare `TRUST_INDEPENDENT`.

## The line

Each line holds one `{"observation": {...}}` record of schema `0.5` or `1.0`.
The record's tenant and project must match the descriptor's. The record
names no run, and its basis is none.

The source id, trust, kind and descriptor digest come from the descriptor.
The received time comes from the importer. A line that states its source
or received time is refused.

A line is an ended span with stage `STAGE_COMPLETED` or `STAGE_FAILED`.
The id names the span, so a sensor writes one record per span when it
ends. The importer refuses every other stage.

The record has no content member. The strict decoder refuses content or
reasoning as unknown members. The importer also refuses a nonzero
`contentAttributesDropped` because it cannot check the count.

## The id

An observation's id is `obs-` and the first 32 lowercase hex digits of a
SHA-256 digest. The hash takes `observation-id:records:1`, then the tenant,
project and source ids, the trace id and the span id, in that order. Each
input is prefixed by its byte length in eight big-endian bytes.

The sensor supplies the id. The importer derives it and refuses a line
whose id differs.

## Bounds and refusals

The importer judges at most 65536 lines per import. It reads every later
line and refuses it as `over_batch`. It refuses lines over 65536 bytes,
excluding the newline, as `line_too_long`.

A refused line counts under the first reason that applies, in this order.

| Reason | Refused when |
| --- | --- |
| `over_batch` | the line is past the first 65536 lines |
| `line_too_long` | the line is over 65536 bytes, excluding its newline |
| `not_a_record` | the strict decoder cannot read the line as one record, including when a member is unknown, duplicate, null or default-spelled |
| `import_report` | the line is an import report |
| `schema_version` | the record's `schema_version` is neither `0.5` nor `1.0` |
| `source` | the line states its source |
| `received_time` | the line states its received time |
| `tenant` | the tenant differs from the descriptor's |
| `project` | the project differs from the descriptor's |
| `run` | the line holds a run id or a run basis other than none |
| `text` | a subject or error text is not printable text |
| `content_dropped` | `contentAttributesDropped` is nonzero |
| `stage` | the stage is neither `STAGE_COMPLETED` nor `STAGE_FAILED` |
| `observation_id` | the id differs from the one the importer derives |
| `record` | the codec refuses the completed record |

## The import report

The report holds only the importer's own counts (`read`, `observed`,
`refused` and `refused_by`). The importer writes the observations and the report at `1.0`.

## The sensor suite and the process-port manifest

The [sensor suite](../../testdata/ports/sensor/README.md) holds cases in
`testdata/ports/sensor/cases.json` for what the importer takes and what a
sensor must write. Each rule has a negative control.
`go test ./internal/ingest/obsrecords/` runs the suite in Go. A Go test covers
the 65536-line bound, whose input is too large for the suite.

To check an importer in another language, read every case, import its input,
and compare each record with `want.records` as a JSON value; fail on an
unknown rule and on any case not run.

`scripts/process-ports.txt` lists the sensor port as published with Go and
TypeScript runners. The TypeScript runner checks that each kept line matches
the line the builder writes, Go's observation id included. For stage, run, text, dropped-content
and record refusals, it checks the builder's reason. For other refusals, it
checks that the builder never writes the line. It leaves the import report's
byte count, first-line hash and times unchecked.
