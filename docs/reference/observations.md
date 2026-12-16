---
title: Observations
summary: The source descriptor and its kinds, what an import of OpenTelemetry GenAI spans keeps and drops, the observation log and its export.
type: reference
covers: [internal/observe/**, internal/observelog/**, internal/ingest/**, internal/lineexport/**, cmd/guardana-control/observe.go, api/proto/guardana/control/observe/**]
---

# Observations

An observation is what a source says an agent did: testimony, never a
decision. The plane never reads one, and nothing in it grants or refuses a
call ([ADR-0039](../adr/0039-many-channels-into-one-core.md)). The record is
`guardana.control.observe.v1`, written at `1.0` and read at `0.1` to `0.5`
and `1.0` ([ADR-0040](../adr/0040-observations-a-record-a-log-and-one-importer.md)).
It is `experimental`; [status.md](../status.md) is the inventory.

## The source descriptor

The stores' owner checks apply to each operator-supplied JSON source
descriptor. Members match exactly. Unknown or repeated members and `null`
are refused by name. `kind` selects the remaining members. A member of
another kind is refused
([ADR-0069](../adr/0069-an-egress-proxys-access-log-is-an-independent-sensor-on-a-kind-neutral-descriptor.md)).

| Kind | Its members | `TRUST_INDEPENDENT` | Names a run |
| --- | --- | --- | --- |
| `otel-genai-traces` | the four below | refused: the agent's own process writes the spans | yes |
| `egress-access-log` | `egress_access_log`, on [egress access log](egress-access-log.md) | allowed, unsigned | under `CALLER_BASIS_AUTHENTICATED` |
| `host-process-events` | `host_process_events`, on [host process events](host-process-events.md) | allowed, unsigned | no |
| `observation-records` | shared members only, on [observation records](observation-records.md) | refused (unsigned) | no |

| Member | Required | Value |
| --- | --- | --- |
| `schema_version` | yes | `0.2` exactly with `egress_access_log`, `0.3` exactly with `host_process_events`, `0.1` otherwise |
| `source_id` | yes | 1 to 128 characters of `A-Z a-z 0-9 . _ : -` |
| `kind` | yes | a kind above |
| `trust` | yes | `TRUST_SELF_REPORTED`, `TRUST_PLATFORM`, or `TRUST_INDEPENDENT` where the kind allows it |
| `convention` | `otel-genai-traces` | `{"name": "opentelemetry.gen_ai", "version": "1.41.0"}`; no other version is read |
| `otlp_version` | `otel-genai-traces` | `1.11.1` |
| `select.service_name` | `otel-genai-traces` | only spans from resources with this `service.name` are imported |
| `sampling` | no | `SAMPLING_COMPLETE` or `SAMPLING_PARTIAL`. Absent or unspecified means partial, printed as `sampled` by [coverage](coverage.md) |
| `heartbeat_seconds` | yes | 1 to 604800 seconds of silence before [coverage](coverage.md) finds the source's paths unknown |
| `tenant_id`, `project_id` | yes | as `source_id` |
| `run_attribute` | no | the span attribute that names a run; never a content attribute |

Text values may not hold a control or format character, nor be only
whitespace, nor pass 256 bytes.

## What an import keeps

Spans from the selected resource become observations for
`gen_ai.operation.name` values `execute_tool` (tool, `gen_ai.tool.name`),
`invoke_agent` or `create_agent` (agent, `gen_ai.agent.name`), or `chat`,
`generate_content`, `text_completion` or `embeddings` (model,
`gen_ai.request.model`). Other spans are skipped and counted as
`no_operation`, `unmapped_operation`, `operation:retrieval` or
`operation:invoke_workflow`.

Only these are copied: the operation, the name above, `gen_ai.provider.name`,
`server.address`, `error.type` and the run attribute. A copied string longer
than 256 bytes, made only of whitespace, or holding a control, format, line or
paragraph separator, private-use or noncharacter code point or U+FFFD, is dropped and
counted. A span's name and its status message are never copied.

| Field | From the span |
| --- | --- |
| `event_time` | its end time; absent when it has none, never the time it was read |
| `received_time` | the import's own clock reading, the same on every record of one import |
| `stage` | failed when the status is error or `error.type` is present, completed when it ended, unknown otherwise |
| `outcome.status` | the status as sent: unset, ok or error |
| `correlation.trace_id`, `span_id`, `parent_span_id` | the span's ids, lowercase hex as the gateway records a call's trace; a span with no trace or span id, or a zero or upper-case id, or a status code outside 0 to 2, is refused |
| `correlation.basis` | `BASIS_CLAIMED` when the run attribute holds `run-` and 32 lowercase hex digits, the form of a run an operator opened; any other value is dropped and counted, and the basis is `BASIS_NONE`. Whether the run exists is not checked |

## What an import drops

The importer keeps no content. It refuses
capture settings. It drops and counts content attributes
(`gen_ai.input.messages`, `gen_ai.output.messages`,
`gen_ai.system_instructions`, `gen_ai.tool.call.arguments`,
`gen_ai.tool.call.result`, `gen_ai.tool.definitions`, `gen_ai.prompt`,
`gen_ai.completion`) and unlisted `gen_ai.*` attributes on spans and their
events, and the report counts those the selected resource carries
elsewhere. The importer also drops and counts `gen_ai.request.model` on non-model spans.
It parses message parts only to count reasoning, counting and discarding
parts of type `reasoning` or `thinking`. Values other than arrays of messages
whose parts each name a type count as unparsed, never as none.

## The log

`observe import --log <dir>` creates or appends to a single-writer log. A
missing directory gets mode `0700`. Its parent must belong to this account or
root and be sticky if writable by group or others. The `segments.json` manifest
(`guardana.control.segments` version `0.2`) names `log_id`, kind `observations`,
tenant and project. The log has `live.jsonl`, sealed `segment-NNNNNNNN.jsonl`
files and `segments.lock`.

Segments seal past 64 MiB. An append past 1 GiB of unpruned segments is refused,
writing and pruning nothing. `guardana-gateway prune --through <n> <dir>`
removes sealed segments through `<n>` unless an import holds the log. The
descriptor that made the log binds its tenant and project. An import naming
others is refused (exit `2`); a record of others is damage.

Each line holds an observation or import report. Span ids derive from tenant,
project, source, trace and span. Connection ids derive from content. For
matching IDs in unpruned segments, import ignores receive time and descriptor
digest. Matching content is a duplicate and adds only a report. Import refuses
differing content as a conflict (exit `1`). Reimport rewrites pruned
observations. Import appends and syncs kept observations with one report last.
On reopening, import can truncate interrupted appends to the last complete
report and refuses logs with tails no interrupted append could leave. Import
refuses directories with `observations.jsonl` (exit `2`). Use a new `--log`
directory. Readers still read the file.

The report holds the source, descriptor SHA-256, receive time, input size
and first-line digest, every count above, and earliest and latest event
times. Last heard is the source's latest event time at or before report
receive time.

Refused spans were never written. Either conflicting copy may be false.
Each may hide a call of its claimed run. `doubted_run_ids` lists up to 64
such runs in ascending order. Kept copies without runs add none. A refused
copy without a run, a line refused before its spans are read, or a 65th run
sets `every_run_doubted` instead. A span report counting a refusal or conflict
without naming a run, as in `0.1`, doubts every run.
[Supervision](supervision.md#the-verdict) lists what a doubted run leaves
unchecked. Doubt and liveness come only from reports matching the source,
tenant, project and kind. `supervise` refuses a `--source` of another tenant
or project, a process source, or an egress source without authenticated
callers, independent trust or a mapped status.

A process observation names no run. A `host-process-events` import report
refuses `every_run_doubted` and `doubted_run_ids`. Its refused lines doubt
no runs.

`source.kind` names the kind, empty for `otel-genai-traces`. A log takes
one kind per source.

A `1.0` record may carry any member. A `0.x` record is `0.5` exactly when it
names `observation-records`, and `0.4` exactly when it carries a host process
event or names `host-process-events`. Otherwise, a connection, `refused_by`,
`callers_dropped` or a kind calls for `0.3`, a doubt member in a report calls
for `0.2`, and other records are `0.1`. The writer omits default-valued
members; readers refuse them and versions the members do not call for. A later
`1.x` minor's line, valid as `1.0` without its unknown members, is no damage:
export counts it as `unsupported_version`, `supervise` doubts its source's
runs, and other readers refuse the log by version. Another major is refused;
any other line is damage.

Doubt lasts for the log's life. Doubt about every run includes later runs.
After pruning, `coverage` calls the source's log not whole and
`supervise` doubts the source, leaving the rules it backs unchecked. Both exit
`1`. Only a new log clears both. Move the log directory away with no import
running. Until import creates a new log, `supervise` reports the source as never
heard.

## Commands

```
guardana-control observe import --source <descriptor> --log <dir> <file>
guardana-control observe export [--after <cursor>] [--limit <n>] [--max-bytes <n>] <log>
```

`import` loads the full input into memory (limit 256 MiB) and runs the kind's
importer ([access logs](egress-access-log.md), [host process
events](host-process-events.md), [observation records](observation-records.md)).
Spans use the OpenTelemetry collector's file export format, one OTLP/JSON
`TracesData` object per line. Bytes past the last newline wait for reimport.
Lines with unknown or repeated members, repeated attributes, `null`, string
enums, nesting past 32 or arrays over 262,144 elements are refused with their
spans. Lines over 16 MiB are refused. Imported, skipped and duplicate records
give `0`. Refusals or conflicts give `1`. Usage errors, refused descriptors or
logs, and failed writes give `2`. Refused writes after sync or failed closes
can leave imports recorded, so reimport counts duplicates.

`observe export <log>` exports one segment by the log's directory, not a
segment's path, or the single file by path. It refuses directories holding only
`observations.jsonl`. It writes unfiltered `guardana.control.observation-export`
`0.2` with the evidence export's shape and exit codes
([ADR-0035](../adr/0035-a-versioned-evidence-export-and-a-bounded-query.md)).
The header's `pruned_before` counts earlier pruned segments (`0` for single
files). `observation` and `import_report` records, gaps (`malformed`,
`unsupported_version`, `carriage_return`, `conflicting_observation_id`,
`too_long`, `partial_tail`), duplicates and a trailer with a resume cursor
follow. Segment cursors name `log_id`, segment number and first-line SHA-256.
Pruning a segment expires its cursors. Export treats cursors from other logs or
before log recreation as another file's. Either case gives exit `2`. Export
stops before records outside the log's tenant or project (exit `2`, no trailer).

It reads only this account's regular files without links, extra names or group
or other access. It reads through the last import report and rereads unfinished
appends from the end, outside `scanned_bytes`. They count as `tail_bytes` while
a writer holds the log or a `partial_tail` gap otherwise. Oversize inputs and
tails no writer leaves are read through the last newline. It judges later lines
individually, counting conflicting repeats as gaps.
