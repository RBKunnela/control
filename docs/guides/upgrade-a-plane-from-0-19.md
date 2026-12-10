---
title: Upgrade a plane from 0.19
summary: Upgrade a plane's configuration, pause file, reaction route, stop list and observation and findings logs from 0.19 to 0.20.
type: how-to
covers: [cmd/guardana-gateway/doctor.go, cmd/guardana-gateway/doctor_upstreams.go, cmd/guardana-gateway/logcopy.go, cmd/guardana-gateway/listenerauth.go, cmd/guardana-gateway/reaction.go, cmd/guardana-control/pause.go, cmd/guardana-control/route.go, cmd/guardana-control/stops.go, cmd/guardana-control/observe.go, cmd/guardana-control/supervise.go, internal/gatewayconfig/ids.go, internal/pause/document.go, internal/reaction/route4.go, internal/observelog/readlog.go, internal/findinglog/errors.go, internal/notify/run.go, internal/approvals/record.go, internal/gateway/authority.go, internal/gateway/reconcile.go, internal/segmentlog/dir.go]
---

# Upgrade a plane from 0.19

## When to use this

Upgrade from 0.19 to 0.20 in this order. With `approvals.authority: signed`,
skip parts marked outside `signed` and complete [a signed plane](#a-signed-plane)
before startup in step 10. See
[format versions](../reference/versions.md) and the
[CHANGELOG](../../CHANGELOG.md). On 0.18, first use 0.19 binaries to follow
[upgrade a plane from 0.18](upgrade-a-plane-from-0-18.md). 0.20's `route sign`
refuses the `reaction-route/v1alpha1` route that guide signs.

## Prerequisites

- Stop the plane. For rollback, copy `gateway.yaml`, the 0.19 pause file,
  both `v1alpha1` route files, the stop list directory, `reaction.floor_dir`
  and each `notify --state` directory. Keep old observation and findings
  directories.
- Stop every 0.19 `collect` and `prune` before 0.20 uses their log directory.
  0.20 locks it and refuses another 0.20 writer with
  `segmentlog: the directory is held by another writer`. 0.19 takes only
  `segments.lock` and the live segment's lock, so `prune` can still fail
  alongside `collect`.
- Outside `signed`, record the stop list with the 0.19 binary before
  switching. 0.20 refuses a `1.0` list.

```sh
guardana-control stops list --route route-signed.json \
  --public-key route.pub stops
```

`guardana-control state backup` skips logs. Copy stopped logs with 0.20's
`log backup`. See [back up and restore a log](back-up-and-restore-a-log.md).

```sh
guardana-gateway log backup trail trail-backup
```

If a readable `gateway.yaml` held the collector credential, you can run
`chmod 700` on the plane directory and create a new `collector.credential`.
Outside `signed`, remove `export.headers` and set
`GUARDANA_CONTROL_EXPORT_HEADERS_AUTHORIZATION` for `doctor` and `run` or in
the MCP client's `env`. Restart `collect` and the plane after upgrading.
Treat earlier trail events as possibly from another account.

Outside `signed`, if an MCP HTTP listener uses
`listener.authenticator.kind: token_file`, remove pauses and lift stops 0.20
wrote for `listener.principal.id` before starting 0.20. `run` refuses to start
while either is active. `state backup` never copies the token file. See
[authenticate MCP callers](authenticate-mcp-callers.md).

## Every plane

### 1. Match the listener tenant

Leave `listener.principal.tenant_id` unset or equal to `tenant_id`. With
`pause.file` set, `tenant_id` and `project_id` must each fit in 256 bytes.

```sh
guardana-gateway doctor --config gateway.yaml
```

On mismatch, `doctor` fails `configuration`, names
`listener.principal.tenant_id` and exits 1. `run` refuses to load.

### 2. Rewrite the pause file

Outside `signed`, rewrite a version `1` or `2` pause file as its owner.

```sh
guardana-control pause init --tenant acme --project refunds pause.json
```

This writes version `5`, keeping all entries. With the old file,
`doctor` fails `pause` with `unknown version` and `run` exits 1 naming
`pause.file`.

### 3. Sign a `v1alpha4` route and start a `4.0` stop list

Outside `signed`, write a `reaction-route/v1alpha4` route with the same
`route_id`, a `serial` above the route floor, `project_id` and no route-wide
`scope`. Set each rule's `scope` to `run`. Only `REPEATED_DENIAL` version `2`
may use `agent` or `principal`, with `expires_seconds` from `60` to `2592000`
(one minute to 720 hours). See [reaction](../reference/reaction.md). If
`route_id` changes, first run `policy state init --kind route --route-id <id> <dir>`
and set `reaction.floor_dir` to `<dir>`.

Sign the route and start the list in an empty directory (or move
`stops.jsonl` out). Omit `--carry`. Nothing carries over from a `1.0` list.

```sh
guardana-control route sign --key route.key --out route-020.json route.json
mkdir -m 0700 stops-020
guardana-control stops init --route route-020.json \
  --public-key route.pub stops-020
```

Set `reaction.route` and `reaction.stops` to the new paths. `doctor` fails
`reaction` on either retired format. With a `v1alpha1` route, the plane starts
but blocks all calls with `STOP_STATE_UNAVAILABLE`. With a `v1alpha4` route
and `1.0` list, startup fails and names `stops init`.

### 4. List each tool name once

Check upstreams for duplicate tool names. `doctor` names each duplicate,
prints `unknown` for `upstreams` and exits 1. Outside `OBSERVE`, calls to
duplicate names are blocked with `ACTION_UNCLASSIFIED`.

### 5. Start an observation log

Per project, `observe import --log` creates a `0700` directory at a new path
or accepts an empty `0700` directory owned by the running account. The parent
must belong to that account or root and have the sticky bit if group or
others can write. Unrelated files, wrong ownership or mode, old single-file
logs and logs for another tenant or project cause exit 2.

```sh
guardana-control observe import --source source.json \
  --log observations-020 input.jsonl
```

`coverage`, `supervise` and `observe export` still read the old file. Export
by file path. Passing its directory exits 2.

```sh
guardana-control observe export observations/observations.jsonl
```

### 6. Start a findings log and notify state

Finish exporting the old `findings.jsonl`. Use a directory that meets step
5's rules for `supervise --findings`, `react` and `notify`. Create an empty
`0700` directory for `notify --state`. Use `--init` only on the first run. It
redelivers all alerts in the new log and exits 2 if state exists. Deduplicate
exports by finding id and verdict.

```sh
guardana-control findings export --findings findings
# After supervise writes to findings-020:
mkdir -m 0700 notify-state-020
guardana-control notify --findings findings-020 --state notify-state-020 \
  --init -- ./post-alert
```

0.19 `notify` state binds to the new log only if it never recorded one.
Otherwise `notify` exits 2 before delivery with
`notify: the findings log is not the one this state delivers from`.

### 7. Have agents reissue held calls

Stopping the plane ends every 0.19 hold. At startup, `run` closes journaled
holds with `APPROVAL_NOT_RESUMED` (approved), `APPROVAL_REJECTED` (rejected),
`APPROVAL_EXPIRED` (unanswered or expired) or `APPROVAL_STATE_UNKNOWN`
(otherwise). Under `directory` and `signed`, spent approvals block identical
calls (`APPROVAL_ALREADY_USED`) until expiry. With `approvals.authority` set to
`directory` or `memory`, answers require the hold's tenant, project and
authority `directory`.

### 8. Update scripts that read output

- Unsigned `pause list` and the console print the tenancy line first.
  `/api/state` gains `pause.tenancy`.
- `trail segments` adds a `kind=segments` line. For observation and findings
  logs, the first line gains `log_id` and `records`, and keys include the log
  id. Unknown writer state exits 1.
- Shared refusals in `collect`, `trail`, `trail export`, `trail segments` and
  `prune` use `recordlog:`. Segment-specific refusals keep `segmentlog:`.
- `observe export` and `findings export` move from `0.1` to `0.2`, adding
  `pruned_before` to the header. Segmented findings log trailers use `log_id`
  as `identity`. Both exit 2 on pruned segment cursors. Retry without
  `--after`.
- The schema `3` health answer gains `listener`.

### 9. Check principal stops and pauses on the enforcement API

On `listener.kind: enforce_api`, calls carry no principal. An active
principal stop for the plane's tenant blocks all calls with `INDETERMINATE`
`STOP_STATE_UNAVAILABLE`. Any principal pause pauses all calls. Remove
principal pauses meant for one principal. Outside `signed`, 0.19 held only run
stops. Principal stops exist only after 0.20's `react` writes them.

```sh
guardana-control pause remove pause.json pause-entry-id
```

### 10. Replay findings and start the plane

Outside `signed`, replay old findings into `stops-020`. Compare it with the
recorded 0.19 list and lift any stop already lifted there.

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

Keep the version `4` pause file, `reaction-route/v1alpha3` route, `3.0` stop
list and `export.headers`. The plane refuses `v1alpha4`, export headers from
the environment and `listener.authenticator.kind: token_file`.

On `enforce_api`, the `3.0` list keeps 0.19's principal stops. With the
operator's key, remove principal pauses and lift principal stops meant for
one principal.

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

Stop the plane. Restore `gateway.yaml` (0.19 refuses
`listener.authenticator.*`) and the 0.19 pause file. Outside `signed`, restore
the unsigned and signed `v1alpha1` route files and `1.0` stop list directory.
Under `signed`, restore the `v1alpha3` route and `3.0` stop list directory.
Without the old pause file, move version `5` aside. Run 0.19's
`pause init <file>`, then re-add every entry with its `pause add`. Omitted
entries are lost. If the route floor rose, create a fresh floor for the old
`route_id` and point `reaction.floor_dir` there.

```sh
guardana-control policy state init --kind route \
  --route-id refunds route-floor-019
```

Point 0.19 commands at the old directories for `observations.jsonl` and
`findings.jsonl`. Restore the old `notify --state` directories before running
0.19's `notify`. A 0.19 writer puts a single-file log beside existing
segments. 0.20 reads it as damage.
