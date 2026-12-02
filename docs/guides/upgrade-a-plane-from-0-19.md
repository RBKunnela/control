---
title: Upgrade a plane from 0.19
summary: Upgrade a plane's configuration, pause file, reaction route, stop list and observation and findings logs from 0.19 to 0.20.
type: how-to
covers: [cmd/guardana-gateway/doctor.go, cmd/guardana-gateway/doctor_upstreams.go, cmd/guardana-gateway/logcopy.go, cmd/guardana-gateway/listenerauth.go, cmd/guardana-gateway/reaction.go, cmd/guardana-control/pause.go, cmd/guardana-control/route.go, cmd/guardana-control/stops.go, cmd/guardana-control/observe.go, cmd/guardana-control/supervise.go, internal/gatewayconfig/ids.go, internal/pause/document.go, internal/reaction/route4.go, internal/observelog/readlog.go, internal/findinglog/errors.go, internal/notify/run.go, internal/approvals/record.go, internal/gateway/authority.go, internal/gateway/reconcile.go, internal/segmentlog/dir.go]
---

# Upgrade a plane from 0.19

## When to use this

Follow these steps in order to upgrade a plane from 0.19 to 0.20. Under
`approvals.authority: signed`, skip the steps marked outside `signed` and see
[a signed plane](#a-signed-plane). See
[format versions](../reference/versions.md) and the
[CHANGELOG](../../CHANGELOG.md). For a plane on 0.18, first follow
[upgrade a plane from 0.18](upgrade-a-plane-from-0-18.md) with the 0.19
binaries, since 0.20's `route sign` refuses the `reaction-route/v1alpha1`
route that guide signs.

## Prerequisites

- Stop the plane. For a roll back, copy `gateway.yaml`, the 0.19 pause file,
  both `v1alpha1` route files, the stop list directory, `reaction.floor_dir`
  and each `notify --state` directory. Keep the old observation and findings
  directories.
- Stop every 0.19 `collect` and `prune` before 0.20 uses the same log
  directory. 0.20 locks the directory and refuses a second 0.20 writer with
  `segmentlog: the directory is held by another writer`, but 0.19 takes only
  `segments.lock` and the live segment's lock, so `prune` beside `collect`
  can still fail while 0.19 runs.
- Outside `signed`, record the 0.19 stop list with the 0.19 binary before
  switching binaries. 0.20 refuses a `1.0` list.

```sh
guardana-control stops list --route route-signed.json \
  --public-key route.pub stops
```

`guardana-control state backup` skips logs. To copy a stopped log, run 0.20's
`log backup`. See [back up and restore a log](back-up-and-restore-a-log.md).

```sh
guardana-gateway log backup trail trail-backup
```

Optional: if `gateway.yaml` was readable and held the collector credential,
run `chmod 700` on the plane directory and create a new
`collector.credential`. Outside `signed`, remove `export.headers` and set
`GUARDANA_CONTROL_EXPORT_HEADERS_AUTHORIZATION` for `doctor` and `run` or in
the MCP client's `env`. Restart `collect` and the plane after upgrading.
Treat trail events received before as possibly another account's.

Optional: before setting `listener.authenticator.kind: token_file` on an MCP
HTTP listener outside `signed`, lift stops and remove pauses for
`listener.principal.id`, or `run` refuses to start. `state backup` never
copies the token file. See
[authenticate MCP callers](authenticate-mcp-callers.md).

## Every plane

### 1. Match the listener tenant

Leave `listener.principal.tenant_id` unset or equal to `tenant_id`. With
`pause.file` set, `tenant_id` and `project_id` must each fit in 256 bytes.

```sh
guardana-gateway doctor --config gateway.yaml
```

On a mismatch, `doctor` fails `configuration` naming
`listener.principal.tenant_id` and exits 1; `run` also refuses to load.

### 2. Rewrite the pause file

Outside `signed`, rewrite a version `1` or `2` pause file as its owner.

```sh
guardana-control pause init --tenant acme --project refunds pause.json
```

This rewrites it as version `5`, keeping its entries. With the old file,
`doctor` fails `pause` with `unknown version` and `run` exits 1 naming
`pause.file`.

### 3. Sign a `v1alpha4` route and start a `4.0` stop list

Outside `signed`, write a `reaction-route/v1alpha4` route: keep `route_id`,
raise `serial` above the route floor, add `project_id` and drop the
route-wide `scope`. Set each rule's `scope` to `run`; only `REPEATED_DENIAL`
version `2` may use `agent` or `principal`, with `expires_seconds` from `1m`
to `720h` ([reaction](../reference/reaction.md)). If you change `route_id`,
first run `policy state init --kind route --route-id <id> <dir>` and point
`reaction.floor_dir` at `<dir>`.

Sign the route and start the list in an empty directory (or move
`stops.jsonl` out), without `--carry`: nothing is carried from a `1.0` list.

```sh
guardana-control route sign --key route.key --out route-020.json route.json
mkdir -m 0700 stops-020
guardana-control stops init --route route-020.json \
  --public-key route.pub stops-020
```

Point `reaction.route` and `reaction.stops` at the new paths. `doctor` fails
`reaction` on either retired format: on a `v1alpha1` route the plane starts
with every call blocked `STOP_STATE_UNAVAILABLE`, and on a `v1alpha4` route
over a `1.0` list it refuses to start, naming `stops init`.

### 4. List each tool name once

Check for duplicate tool names across upstreams. `doctor` names each
duplicate, prints `unknown` for `upstreams` and exits 1. Outside `OBSERVE`, a
call to a duplicate name is blocked `ACTION_UNCLASSIFIED`.

### 5. Start an observation log

Per project, give `observe import --log` an empty `0700` directory the
running account owns (made if absent), in a parent that account or root
owns, sticky if group or others can write it. Any other directory, the old
single-file directory and another tenant's or project's log are refused
(exit 2).

```sh
guardana-control observe import --source source.json \
  --log observations-020 input.jsonl
```

`coverage`, `supervise` and `observe export` still read the old file, which
is exported by its file path (passing its directory exits 2).

```sh
guardana-control observe export observations/observations.jsonl
```

### 6. Start a findings log and notify state

Finish exporting the old `findings.jsonl`. Follow step 5's directory rules
for `supervise --findings`. Use that directory for `react` and `notify`.
Create an empty `0700` directory for `notify --state`. Use `--init` only on
the first run. `--init` redelivers all alerts in the new log and exits 2 if
state exists. Deduplicate exports by finding id and verdict.

```sh
guardana-control findings export --findings findings
# After supervise writes to findings-020:
mkdir -m 0700 notify-state-020
guardana-control notify --findings findings-020 --state notify-state-020 \
  --init -- ./post-alert
```

With the new log, 0.19 `notify` state binds if it never recorded a log.
Otherwise `notify` exits 2 before delivery with
`notify: the findings log is not the one this state delivers from`.

### 7. Have agents reissue held calls

Stopping the plane ends every 0.19 hold. At startup, `run` closes journaled
holds with `APPROVAL_NOT_RESUMED` (approved), `APPROVAL_REJECTED` (rejected),
`APPROVAL_EXPIRED` (unanswered or expired) or `APPROVAL_STATE_UNKNOWN`
(otherwise). Under `directory` and `signed`, spent approvals block identical
calls (`APPROVAL_ALREADY_USED`) until expiry. Under `directory` and `memory`,
answers must name the hold's tenant, project and authority `directory`.

### 8. Update scripts that read output

- Unsigned `pause list` and the console print a tenancy line first;
  `/api/state` gains `pause.tenancy`.
- `trail segments` adds a `kind=segments` line; on observation and findings
  logs, the first line adds `log_id` and `records` and the keys include the
  log id; an unknown writer state exits 1.
- Shared refusals in `collect`, `trail`, `trail export`, `trail segments` and
  `prune` use `recordlog:`; refusals specific to segments keep `segmentlog:`.
- `observe export` and `findings export` move from `0.1` to `0.2` with
  `pruned_before` in the header. For segmented findings logs, the trailer's
  `identity` is `log_id`. Both exit 2 on pruned segment cursors (retry
  without `--after`).
- The health answer, still schema `3`, gains `listener`.

### 9. Check principal stops and pauses on the enforcement API

On `listener.kind: enforce_api`, a call carries no principal. Any active
principal stop of the plane's tenant blocks every call `INDETERMINATE`
`STOP_STATE_UNAVAILABLE`, and any principal pause pauses every call. Remove
each principal pause meant for one principal. Outside `signed`, 0.19 held run
stops only, so a principal stop exists only once 0.20's `react` writes one.

```sh
guardana-control pause remove pause.json pause-entry-id
```

### 10. Replay findings and start the plane

Outside `signed`, replay the old findings into `stops-020`. Compare
`stops-020` with the recorded 0.19 list and lift again any stop lifted on the
old list.

```sh
guardana-control react --findings findings --runs runs \
  --route route-020.json --public-key route.pub --stops stops-020
guardana-control stops lift --route route-020.json --public-key route.pub \
  --key lift.key --run run-id stops-020
```

Run `doctor`, then start the plane.

```sh
guardana-gateway doctor --config gateway.yaml
guardana-gateway run --config gateway.yaml
```

## A signed plane

Keep the version `4` pause file, `reaction-route/v1alpha3` route and `3.0`
stop list; `v1alpha4` is refused. Keep `export.headers`: export headers set
through the environment and `token_file` are refused.

On `enforce_api`, a `3.0` list keeps the principal stops 0.19 wrote. Remove
each principal pause and lift each principal stop meant for one principal
with the operator's key:

```sh
guardana-control pause remove --key operator.key --roster roster.json \
  --root-key root.pub pause.json pause-entry-id
guardana-control stops lift --route route-signed.json --roster roster.json \
  --root-key root.pub --key operator.key --principal agent-client stops
```

## Verify

`doctor` exits 0 with every check line `ok`. Outside `signed`, `pause list`
prints the tenancy line first and `stops list` reads the `4.0` list.
`trail segments` on the new observation log shows `log_id` and
`records=observations`.

```sh
guardana-control pause list pause.json
guardana-control stops list --route route-020.json \
  --public-key route.pub stops-020
guardana-gateway trail segments observations-020
```

## Roll back

Stop the plane. Restore the configuration (0.19 refuses
`listener.authenticator.*`), the 0.19 pause file, both `v1alpha1` route files
and the `1.0` stop list directory. Without the old pause file, move the
version `5` file aside, run 0.19's `pause init <file>` and re-add every entry
with 0.19's `pause add`. Entries not re-added are lost. If the route floor
rose, make a fresh floor for the old `route_id` and set `reaction.floor_dir`
to it:

```sh
guardana-control policy state init --kind route \
  --route-id refunds route-floor-019
```

Point 0.19 commands at the old directories holding `observations.jsonl` and
`findings.jsonl`, and put back the old `notify --state` directories before
running 0.19's `notify`. A 0.19 writer on a log of segments writes a
single-file log beside the segments, which 0.20 reads as damage.
