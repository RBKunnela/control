---
title: Sign a plane's trail
summary: Make a plane's checkpoint key and floor, turn signing on, watch its integrity, and verify the trail from the collector.
type: how-to
covers: [internal/checkpointer/**, internal/checkpointkey/**, internal/checkpointlog/**, cmd/guardana-gateway/checkpoints.go, cmd/guardana-gateway/checkpoints_run.go, cmd/guardana-gateway/doctor_checkpoints.go, cmd/guardana-gateway/trail_checkpoints.go, cmd/guardana-gateway/trail_anchor.go, cmd/guardana-control/keys.go, cmd/guardana-control/floorstate.go, internal/gatewayconfig/checkpoint.go]
---

# Sign a plane's trail

Check for changed, missing or reordered sealed events
([ADR-0096](../adr/0096-the-trail-is-hash-linked-and-sealed-by-signed-checkpoints.md)).

## Prerequisites

- A plane and collector running this release. A `0.20` collector refuses
  checkpoint records.
- The tenant and project IDs and the plane's `plane_id`.

## Steps

### 1. Make the key

Run this on the plane host.

```sh
guardana-control policy keygen --checkpoint --out /srv/plane/checkpoint
```

The command refuses an existing path and prints `key_id:` and
`public_key:`. It writes `checkpoint.key` (mode `0600`, one base64 Ed25519
seed line) and `checkpoint.pub` (the public key line). Keep `checkpoint.key`
on the plane host. Give `checkpoint.pub` to whoever runs
`trail verify --plane`.

Use a checkpoint-only key. The gateway refuses a PEM key from
`policy keygen`. The policy (`policy.key_id`, `policy.freshness_key_id` and
pinned keys), trust root and roster must name neither the checkpoint key
nor its negated twin, the other encoding the same seed can sign for.

### 2. Make the floor

```sh
guardana-control policy state init --kind checkpoint --plane-id <id> \
  --tenant <id> --project <id> /srv/plane/checkpoint-floor
```

The command refuses a plane ID that fails the configuration's `plane_id` rule.
The plane never creates its floor and signs nothing without it. A build
check confirms the gateway binary omits both operator commands' code.

### 3. Configure the plane

```yaml
plane_id: plane-1
evidence:
  checkpoint_key: /srv/plane/checkpoint/checkpoint.key
  checkpoint_floor_dir: /srv/plane/checkpoint-floor
  checkpoint_interval: 1m
```

`evidence.checkpoint_key` requires `plane_id` and
`evidence.checkpoint_floor_dir`. Choose a floor directory that is not equal
to, inside or a parent of `evidence.dir` or `approvals.hold_journal_dir`.
`evidence.checkpoint_interval` is optional, defaults to `1m` and accepts
`1s` to `1h`. Without the key, the gateway refuses the interval and floor
settings.

### 4. Check before starting

```sh
guardana-gateway doctor --config gateway.yaml
```

After `evidence`, the read-only `checkpoints` check prints the key ID, plane,
interval, floor sequence and highest log sequence. For absent logs, expect
`holds no checkpoint yet`. It fails on unusable keys, keys or twins named by
the policy or trust root, missing or unreadable floors, or logs `run` cannot
open. Causes include another plane, tenant or project binding (as after a
`plane_id` change), damaged tails, non-checkpoint lines and unreadable prune
records. `run` refuses log directories that are symlinks, allow group or other
access, belong to another account, or contain stray names or a second name for
`side.json`. If the log holds the floor's sequence with another digest, the
`checkpoints` check in `doctor` fails. `run` starts, signs nothing and reports
`floor_unreadable` with `degraded` health.
It checks the trust root like
`run`. Only the plane asks the roster, at start and before each checkpoint.

### 5. Start the plane

```sh
guardana-gateway run --config gateway.yaml
```

Signing runs off the decision path. A checkpoint is due at a clean stop or
once an event has been written and the interval has passed. The plane
appends it to `checkpoints` under `evidence.dir`, then raises its floor.
On restart, it resumes from the higher of the floor sequence and the highest
log sequence.

The exporter sends checkpoints as their own record type. It writes the
whole cursor to `checkpoints.cursor.tmp` in the spool directory, then
renames it to `checkpoints.cursor`. It refuses a hard-linked cursor.
A clean stop's checkpoint is sent before exit when time allows, else at the
next start.

The collector keeps the first line byte for byte in `checkpoints` under
its `--dir`. It accepts duplicates without writing them when their decoded
envelopes match (payload type, payload, key ID and signature), ignoring JSON
spacing and member order. It keeps a different payload or signature
for the same plane and sequence as a fork. A fork means the plane's key
signed two checkpoints at the same sequence.
The collector logs `checkpoint_duplicates=N` and warns with
`checkpoint_forks=N`. Counts reset on collector restart.

Before pruning the checkpoint log, `guardana-gateway prune` records each
plane's highest removed sequence in `side.json` beside `segments.json`.
The collector accepts resends of removed sequences at or below the mark,
even forks, without writing them. It warns with `checkpoint_pruned_resends=N`.
The plane's checkpoint log refuses its sequences at or below the mark.
The plane reports `append_failed`, keeps no checkpoint, leaves its floor
unchanged and retries each interval. This requires pruning to empty the log
and the floor to be below the mark.
Recover with `state restore` from a backup whose `floor/checkpoint` is at or
past the mark, or use a new `plane_id` and floor. Removing `side.json`
makes the plane re-sign sequences the collector already holds. The
collector reads them as forks.

### 6. Export and verify

Run these commands on the collector host.

```sh
guardana-gateway trail export --tenant <t> --project <p> /srv/collector > export-1.jsonl
guardana-gateway trail checkpoints /srv/collector > checkpoints.jsonl
guardana-gateway trail verify --export export-1.jsonl --checkpoints checkpoints.jsonl \
  --plane plane-1=checkpoint.pub --tenant <t> --project <p>
```

`trail checkpoints [--after <n>] [--limit <n>] <dir>` exports at most
100000 checkpoints. It exits `0` when complete and `1` when more follow,
naming the next `--after`. `trail export` also pages.

The `guardana.control.checkpoint-export` header (`0.1`) records `--after`
(default `0`) as `after`. The last line has this shape.

```text
{"type":"trailer","end_reached":<bool>,"next":<uint>}
```

The reader rejects exports missing a trailer or containing data after it.
Both verifiers require `after: 0` and `end_reached: true`. Partial exports
give exit `2`. Logs over 100000 checkpoints
cannot be verified.

`trail verify` exits `0` for only `verified`, `pruned` or `filtered`
requests with no chain fault. It exits `1` for `altered`, `truncated` or
a chain fault, `3` when `unsealed` requests remain without those faults, and
`2` for usage or input errors.
In `clients/python`, `python -m guardana_control.trail verify`
takes the same flags.

### 7. Keep an anchor elsewhere

On the collector's host, anchor each plane under its public key, and move
the file into place only on exit 0.

```sh
guardana-gateway trail anchor --plane plane-1=checkpoint.pub /srv/collector \
  > anchor.json.new && mv anchor.json.new anchor.json
```

Keep it off that host for `trail verify --anchor`. It covers the anchored
checkpoint onward. A prune past it reads `not_checkable`: take a new
anchor on the collector's host, never on the plane's.

## What the health causes mean

Health reports `checkpoints` as `off`, `known` or `unknown`, with causes.
With `unknown` integrity, the plane reports `degraded` and keeps serving.

| Cause | What happened |
| --- | --- |
| `key_unreadable` | The key file is unreadable or is not a seed line. |
| `key_trust_failed` | The key or twin is named, or the roster cannot answer. |
| `floor_unreadable` | The floor is missing, unreadable or cannot be raised. |
| `sign_failed` | Signing failed. |
| `append_failed` | The plane's checkpoint log refused the checkpoint or did not write it. |
| `collector_refused` | The collector refused a checkpoint three times. |
| `export_stalled` | Repeated checkpoint log read or send failures. |

The plane holds seals until trust passes, then signs them. Its log refuses
a second, different checkpoint at a sequence it already holds.

After three refusals the plane quarantines the checkpoint. A later
accepted checkpoint clears `collector_refused`. Send failures include
network errors, timeouts and `5xx` responses. `export_stalled` clears on
the next accepted send or when nothing remains to send. An idle log does
not set it.

`guardana_control_checkpoint_signing` reads `1` only while signing is active,
with the key and floor read, trust passing and no cause set.
`guardana_control_checkpoint_integrity_unknown` reads `0` for known integrity
and `1` per cause, labeled `cause`, for unknown integrity.

## Back up and restore

`state backup` copies `evidence.checkpoint_floor_dir` as `floor/checkpoint`.
A restore only raises the floor and refuses one from another plane, tenant
or project. State and trail log backups omit the separate checkpoint logs.
Keep an export from `trail checkpoints`.

`log backup` and `log restore` copy the checkpoint log's prune record,
`side.json`, and check it byte for byte. Restored collectors accept resends
of pruned sequences without writing them.

## What verification shows

With full exports and an uncompromised plane key, `checkpoint.pub` reveals
alteration, deletion or reordering of unpruned events the exported
checkpoints seal. Verification cannot detect events the plane never wrote
or wrote falsely, events after the newest checkpoint, or removal of the newest
checkpoints past an anchor together with the events after them.
Someone who controls the plane host and its key can defeat the check.
See [trail verification](../spec/trail-verification.md).
