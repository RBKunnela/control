---
title: Watch a plane without a collector
summary: Run the collector the gateway binary ships, point a plane at it with its credential, read each request's trail in the segments it writes, and prune them.
type: how-to
covers: [cmd/guardana-gateway/collect.go, cmd/guardana-gateway/trail.go, cmd/guardana-gateway/segments.go, adapters/otel/receive.go, adapters/otel/receiver.go, internal/trailfile/**, internal/recordlog/**, internal/segmentlog/**]
---

# Watch a plane without a collector

## When to use this

A plane exports its evidence to an OpenTelemetry collector and will not start
without `export.endpoint`. On a first run, or on a small plane you watch yourself, you may
have no collector. `guardana-gateway collect` is one: it
appends OTLP/HTTP log-record bodies byte-for-byte to trail segments. A
log-record body with argument or result previews, a redaction profile, a
carriage return, JSON `null` or raw characters the encoder escapes gets a
`400` response. So does a body that does not follow the plane's log-record
encoding. `guardana-gateway trail` reads the segments and prints one line per
request.
Both commands are `experimental`; [status.md](../status.md) is the inventory.

## Prerequisites

- A plane you can run ([run-the-gateway.md](run-the-gateway.md)).
- A parent directory owned by the account running `collect` or root. Group
  and other write access requires the sticky bit. `collect` creates the
  trail directory there with mode `0700` and its files with mode `0600`
  because events carry tenant and principal IDs. It refuses a symbolic
  link at the trail path.
- A credential file readable only by this account, containing 32 to 512
  printable ASCII bytes with no spaces.
- An existing socket directory (`/run/collector` below) owned by this
  account or root. Group and other write access requires the sticky bit.

## Steps

### 1. Make the credential

```sh
(umask 077 && od -An -N32 -tx1 /dev/urandom | tr -d ' \n' > collector.credential)
```

### 2. Start the collector

```sh
guardana-gateway collect --listen unix:///run/collector/logs.sock --dir trail/plane \
  --tenant acme --project orders --credential-file collector.credential
```

`--listen` accepts only a Unix socket. TCP support was removed in 0.17
([ADR-0080](../adr/0080-evidence-leaves-a-plane-over-a-unix-socket-or-tls.md)).
`collect` prints its listen URL, directory and plane keys. It runs until
Ctrl-C or `SIGTERM`, then waits up to ten seconds for in-flight requests.
Only one `collect` can hold a directory.

The directory can reopen only for its original tenant and project. A request
without the credential gets 401 before `collect` reads its body. A request
with an event for another tenant or project gets 400, and the plane
quarantines that record.

Appends go to `live.jsonl`. If the next append would exceed `--segment-bytes`
(default 64 MiB, at least the plane's largest request), `collect` seals the
file. `segments.json` records its line and byte counts and the digests of its
first and last lines. `collect` renames it to `segment-<n>.jsonl`. A request
gets 503 if its new records would push unpruned segments past `--max-bytes`
(default 1 GiB, at least twice the segment bound). An exact repeat or smaller
request still succeeds. `collect` never prunes to make room.

At open, `collect` reads every segment and rejects manifest mismatches and
unexpected filenames. A crash can leave `live.jsonl` without a final newline.
`collect` removes that last line only if it could start an evidence line. The
next `collect` or `prune` completes a seal or prune interrupted by a crash.
Do not change files while `collect` runs. It returns 503 until restarted if
the live segment is removed, renamed, cut or extended, or a repeated record's
line is removed or changed in any segment.

### 3. Point the plane at it

In the plane's configuration:

```yaml
export:
  endpoint: unix:///run/collector/logs.sock
  collector_uid: 1001     # the account collect runs as, which it printed
```

Set the header through the environment to keep the token out of `plane.yaml`.
The plane reads that file regardless of group or other read permissions.

```sh
export GUARDANA_CONTROL_EXPORT_HEADERS_AUTHORIZATION="Bearer $(cat collector.credential)"
guardana-gateway run --config plane.yaml
```

`http://` endpoints are refused at load. Use `https` for a collector on
another host. The header's credential is never printed. With a missing or
wrong credential, the plane gets 401, retries and blocks material calls when
its spool fills. `collect` logs the first refusal, then a count once a minute.

### 4. Read the trail

```sh
guardana-gateway trail trail/plane
```

```text
request=req-1 project=orders tenant=acme last=EVENT_KIND_ACTION_COMPLETED ok
request=req-2 project=orders tenant=acme last=EVENT_KIND_APPROVAL_REQUESTED open
trails 2: ok 1, open 1, failed 0, indeterminate 0; lines 7, repeated lines collapsed 0, bytes after the last newline 0; segments pruned 0
the check proves each chain's shape and not its integrity: a record altered to keep that shape passes it
```

Each line gives a request's last event and chain verdict across all unpruned
segments. `ok` means the action closed. `open` means it is in flight, held or
still missing its closing record. `failed` and `indeterminate` give reasons.
`trail` exits 1 for either verdict or if there is nothing to read. Bytes
after the last newline indicate a write in progress if `collect` holds the
directory, or damage and exit 1 otherwise. `trail` reads at most 100,000 lines.

### 5. Read across segments, and prune

```sh
guardana-gateway trail segments trail/plane
guardana-gateway prune --through 3 trail/plane
```

`trail export trail/plane` reads one segment. `end_reached` is true only at
the log's end. Otherwise, export again after `next_cursor` to read the next
segment. A pruned segment's cursor is refused as expired (exit 2). Passing a
segment file directly or through a symbolic link also exits 2. Export the
directory. Its header counts previously pruned segments.
`evidence-report -state` follows the log across segments.

`trail segments` prints the manifest, the log's kind and line bound, and
whether `collect` holds the log, exiting `1` if it cannot tell. It prints
`unknown` for the collector's byte bounds and budget refusals. `prune` writes
a tombstone for each sealed segment through the named one, then removes those
segments. Each tombstone records the segment's line count, byte count and
digests. `prune` unlinks a name only if it still refers to the file `prune`
read, though POSIX leaves a moment between check and unlink. Stop `collect`
first. `prune` refuses a directory `collect` holds. It also refuses to run
if the clock is earlier than a segment's seal. Live segments are never pruned.
`guardana-gateway log` copies a stopped log out and back:
[back up and restore a log](back-up-and-restore-a-log.md).

## What the collector promises

- **It answers only for what is on disk.** The collector appends each request
  and syncs the file before confirming acceptance. If a write fails, the
  plane gets 503 and retries.
- **Stopping it, or its bound, blocks; neither loses.** The plane spools
  evidence and blocks material calls with `EVIDENCE_UNAVAILABLE` when the
  spool reaches `evidence.max_bytes`. Restart the collector or prune to
  deliver all spooled evidence.
- **A record can arrive twice, and is written once.** The collector tracks
  every event ID in unpruned segments. It skips exact repeats across seals
  and restarts and refuses different lines with the same event ID.
- **A request it cannot read is refused**, with 400, 413 when too large or 415
  for an unsupported media type or encoding. The plane splits requests
  that get 400 or 413 down to one record and quarantines it. It retries
  requests that get 415. A truncated body gets 503 and is retried. A body
  that never arrives keeps the plane retrying until its spool fills.

## Limits

- Anyone who can read the credential file, or the plane's configuration, can
  write evidence into the trail, including a chain made up to pass the check.
- An event sent again after its segment was pruned is written again, and a
  trail whose first events were pruned fails the chain check.
- The plane sends the token only to a socket peer of `export.collector_uid`;
  any process of that account can take it.
- At 10,000 sealed segments a request that needs a seal is answered 503 until
  a prune; past that, each seal drops the oldest tombstone.
- `trail` checks each chain's shape (its links, order and identifiers), not
  its integrity. On a signed trail, `trail verify` detects a changed sealed event
  ([sign a plane's trail](sign-a-planes-trail.md)).
- The collector reads what this repository's exporter sends and nothing more:
  a member OTLP defines that the exporter never writes is refused.

Why it is built this way is
[ADR-0020](../adr/0020-a-trail-and-counters-without-a-collector.md) and
[ADR-0072](../adr/0072-the-collector-keeps-bounded-segments-of-one-project-behind-a-credential.md).
