---
title: Upgrade a plane from 0.20
summary: Upgrade a plane, its collector and its operator commands from 0.20 to 0.21.
type: how-to
covers: [cmd/guardana-gateway/collect.go, internal/gatewayconfig/authorization.go, internal/gateway/admit.go, internal/holdjournal/entry.go, internal/ingest/proclog/descriptor.go, cmd/guardana-control/observe.go, internal/coverage/inventory.go, internal/supervise/evaluate.go, internal/findinglog/**, internal/observe/version.go, cmd/guardana-gateway/scenario.go, adapters/otel/receive.go, internal/evidence/line.go, internal/files/unswappable.go, cmd/guardana-control/coverage.go, internal/coverage/undeclared_process.go, internal/coverage/unseen.go, internal/coverage/refused.go, internal/coverage/coverage.go, internal/runs/tree.go, cmd/guardana-gateway/sibling.go, cmd/guardana-gateway/dev_page.go, cmd/guardana-gateway/export_credential.go, cmd/guardana-gateway/health_counters.go, cmd/guardana-gateway/checkpoints_run.go, internal/metrics/table.go, internal/gatewayconfig/fields.go, internal/segmentlog/segments.go, internal/spool/load.go]
---

# Upgrade a plane from 0.20

## When to use this

From 0.19, first follow [Upgrade a plane from 0.19](upgrade-a-plane-from-0-19.md)
with the 0.20 binaries. See [format versions](../reference/versions.md) and the
[CHANGELOG](../../CHANGELOG.md).

## Prerequisites

- Stop the plane, collector and any `observe import` or `supervise` writing
  the logs. Copy `gateway.yaml`. Use 0.20's `guardana-gateway log backup` for the
  collector trail and the observation and findings logs. 0.21 appends to
  the same logs. See
  [back up and restore a log](back-up-and-restore-a-log.md).
- Upgrade the collector first, then every other `guardana-gateway` and
  `guardana-control` binary together. In 0.20, `react`, `notify` and
  `findings export` refuse findings logs with an egress report as damaged.
  `observe import` and `coverage` refuse observation logs with process
  records as damaged. They reject process source descriptors with a parse
  error naming the unknown field `host_process_events`. For logs with
  process records, `observe export` reports gaps, exports the remaining
  records and exits `1`.

## Every plane

### 1. Upgrade the collector first

A 0.20 collector refuses checkpoints. Signing requires a 0.21 collector.

The 0.21 collector returns `400` for argument or result previews, redaction
profiles, JSON nulls and carriage returns. It returns `400` for raw
characters the encoder escapes or any mismatch with the plane's encoding
of the decoded event. Refusals quote no content. The plane clears
previews and redaction profiles before writing evidence. Only another
program sending to `collect` can trigger preview rejection.

The plane retries, then quarantines and counts refused records. The next
event still links to that record's line, which is missing at the collector.

### 2. Give each call its own request id

Reusing an open trail's id returns `INDETERMINATE` with reason
`INVALID_FIELD_VALUE` before any write. A trail stays open from first event
to closing record. A held trail left unclosed counts in
`held_trails_left_open` and reserves its id until the plane stops.

### 3. Check paths read under `TRUST_INDEPENDENT`

`observe import` walks egress and process input paths from `/`. It follows
symbolic links and checks each directory. A group- or world-writable
directory, such as a group-writable `/var/log`, needs the sticky bit.
Each path entry there must belong to root, the directory's owner or the
importing account.

There, the importer refuses files with a second name. It also refuses
input names that are symbolic links or end in a separator or a `.` or `..`
path element. Mode and owner checks ignore access control lists. Standard
error names the resolved directory and mode or both owner ids.

Rerun affected imports by hand after upgrading.

```sh
guardana-control observe import --source source.json --log observations input.jsonl
```

### 4. Rewrite `process` paths in coverage inventories

Set each `process` path's `name` to an absolute, clean executable path.
Repeat it in each source and omit `server_address`. `coverage` enforces
these rules.

Only observations of that executable from a live process source count.
`coverage` requires descriptors for every process source in the log.
See [`host-process-events`](../reference/host-process-events.md).

These rows make `coverage` exit `1`.

- A process source with a refused input line.
- An observed executable with no `process` path. `coverage` prints up to 256
  and counts the rest.
- `unseen process by` for a source never heard, past its heartbeat or heard
  in the future.

### 5. Split large run trees

`supervise` under `inherit` reads up to 190 runs per tree including the
root, down from 400. Under `separate`, it reads the run and up to 189
children. Larger trees give
`runs: the tree holds more runs than its bound: more than 190`.

### 6. Move the collector credential into a file (optional)

Set `export.authorization_file` or `GUARDANA_CONTROL_EXPORT_AUTHORIZATION_FILE`
to a file containing the `Authorization` header value. `run` and `doctor`
read it at startup.

```yaml
export:
  authorization_file: /srv/plane/collector.authorization
```

Use a regular file with one name, owned by root or the plane's account.
Allow no group or other permissions or access control list. Write one
nonblank printable ASCII line, up to 8 KiB. The reader strips one trailing
newline.

`run` and `doctor` refuse symbolic links, paths with a scheme prefix
such as `Bearer `, and a file alongside an `Authorization` header from
`export.headers` or its environment variable.

The file works under every `approvals.authority`. On a signed plane with
a root-owned `0644` config and no key in the environment, move the
`export.headers` credential to the file and rotate it.

Without a file or nonblank header, `doctor` warns and keeps its verdict
and exit status. At startup, `run` warns on standard error for each
`export.headers` key in a group- or world-readable config, naming the key,
file and mode. Warnings and refusals omit values.

### 7. Update scripts

- `guardana-gateway scenario` and the `dev` approval page drop variables
  starting with `GUARDANA_CONTROL_`, regardless of case, when running
  `guardana-control`.
- Health schema `3` gains `seal_failures`, `seal_failures_after_effect`,
  `seal_failures_abandoned` and `checkpoints`. `/metrics` gains
  `guardana_control_pipeline_seal_failures_total`,
  `guardana_control_pipeline_seal_failures_after_effect_total` and
  `guardana_control_pipeline_seal_failures_abandoned_total`. A seal failure
  counts as a refused append and halts material calls.
- A `SuperviseReport` with `egress` is finding schema `0.3`.

### 8. Sign the plane's trail (optional)

Set `plane_id`, a checkpoint key and a checkpoint floor. In
`guardana-gateway trail verify`, pre-signing requests read `unsealed`. See
[Sign a plane's trail](sign-a-planes-trail.md).

### 9. Start the plane

```sh
guardana-gateway doctor --config gateway.yaml
guardana-gateway run --config gateway.yaml
```

At each start, 0.21 closes open holds as lost (`APPROVAL_EXPIRED`), including holds from 0.20.

## Verify

Check that `doctor` exits `0` and checks read `ok`, apart from the warning
if no collector credential is set. Health shows schema `3` and zero seal
failures. With signing on, `checkpoints.integrity` reads `known`.
`trail verify` exits `3` for a whole export with pre-signing requests.
For exit `0`, verify an export of signed requests only.

## Roll back

Close every held request or let it expire before stopping 0.21. If a hold
remains open, restart 0.21 to close it as lost, then stop. With an open
hold in a `1.1` journal entry, 0.20 starts and reports the entry unreadable.
Health stays `ok` and shows `holds_unmeasured: 1` and
`reconcile_incomplete: true`. The request stays at `APPROVAL_REQUESTED`.
A retry gets a new hold.

Remove `export.authorization_file` and every `evidence.checkpoint_*` key.
Remove `plane_id` unless `approvals.authority` is `signed`. Unset
`GUARDANA_CONTROL_EXPORT_AUTHORIZATION_FILE` and every
`GUARDANA_CONTROL_EVIDENCE_CHECKPOINT_*` variable. Put the credential back
in `export.headers` or its environment variable.

Stop the 0.21 plane before rolling the collector back. Otherwise the collector
refuses checkpoints. The plane quarantines them, reports
`collector_refused` and never resends them.

0.21 `collect` creates `checkpoints` in its log directory at startup.
Move it out before 0.20 `collect`, `trail` or `trail export` reads the 0.21
trail.

Move the plane's `checkpoints` and `checkpoints.cursor` together out of
`evidence.dir` if present. The 0.20 spool refuses them. Keep both copies named
`checkpoints`. Pass the copy's parent directory to `trail checkpoints`.
After any `collector_refused`, verify from the plane's copy. The collector's
copy can miss quarantined checkpoints. Verification then reports a gap and
exits `1`.

Restore only the observation and findings logs from backup with 0.20's
`log restore`. Point 0.20 commands at those logs. Restoring the trail backup
drops every event written under 0.21.
