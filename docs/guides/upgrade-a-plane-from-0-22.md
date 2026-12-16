---
title: Upgrade a plane from 0.22
summary: Upgrade a plane, its collector, its operator commands and its enforcement clients from 0.22 to 0.23, and roll back.
type: how-to
covers: [api/proto/guardana/control/observe/v1/**, api/proto/guardana/control/finding/v1/**, api/proto/guardana/control/enforce/v1/**, api/proto/guardana/control/evidence/v1/**, internal/observe/**, internal/observelog/**, internal/ingest/**, internal/findinglog/**, internal/supervise/record.go, internal/detector/**, cmd/guardana-control/findings*.go, cmd/guardana-control/observe.go, cmd/guardana-gateway/logcopy.go, internal/segmentlog/backup.go, adapters/enforce/**, internal/enforceclient/**, internal/hookbridge/**, clients/python/src/guardana_control/enforce/**, clients/typescript/src/client.ts, clients/typescript/src/sensor.ts, clients/typescript/src/detector.ts, cmd/guardana-gateway/trail*.go, internal/checkpointfile/**, internal/checkpointlog/**, internal/evidence/checkpoint/**]
---

# Upgrade a plane from 0.22

## When to use this

Follow these steps to upgrade a plane, its collector, its operator commands
and its enforcement clients from 0.22 to 0.23. For a plane on 0.21, first
follow [Upgrade a plane from 0.21](upgrade-a-plane-from-0-21.md) with the 0.22
binaries. See [format versions](../reference/versions.md) and the
[CHANGELOG](../../CHANGELOG.md).

## Prerequisites

- Stop the collector, the plane, and any `observe import`, `supervise`,
  `findings import`, `notify` and `react` runs.
- Use the 0.22 `guardana-gateway log backup` to back up each segmented
  observation and findings log, including detector findings logs. Keep each
  backup in a new directory outside its log. See
  [back up and restore a log](back-up-and-restore-a-log.md).

## Every plane

### 1. Upgrade the plane and its enforcement clients together

Upgrade each `guardana-gateway` and `guardana-control` binary. For a plane
that serves the enforcement API, upgrade every client while the plane is
stopped. This includes the Python `guardana-control` package, the TypeScript
client and `guardana-control hook`.

The enforcement API moves to `/enforce/v1/` and
`guardana.control.enforce.v1`. A call between a 0.22 client and a 0.23
plane, or a 0.23 client and a 0.22 plane, gets
`ERROR_CODE_UNSUPPORTED_VERSION`. The tool never runs (ADR-0107).

Run `guardana-gateway doctor --config <file>` with the 0.23 binary and check
for exit `0`. Start the collector, then the plane.

### 2. Update record consumers, then sensors and detectors

Observation and finding records move to `guardana.control.observe.v1` and
`guardana.control.finding.v1`. Writers set `schemaVersion` to `1.0`. The
0.23 log readers still accept observation records `0.1` through `0.5` and
finding records `0.1` through `0.4`. The content digests of observations and
findings leave out `schemaVersion` (ADR-0106).

Update `observe export` and `findings export` consumers to read `1.0` records
alongside the older records. The export versions are `0.2` for observations
and `0.3` for findings. Update Go imports to the generated packages in
`api/gen/go/guardana/control/observe/v1` and
`api/gen/go/guardana/control/finding/v1`.

Upgrade outside sensors and detectors after the plane and its import
commands. The 0.23 importers also accept `0.5` sensor lines and `0.4` batch
findings. The 0.22 `observe import` refuses a `1.0` sensor line.
The 0.22 `findings import` refuses a batch containing a `1.0` finding.

### 3. Update checkpoint imports

The checkpoint payload moves to `guardana.control.evidence.v1`. Every
signed byte stays the same. Checkpoints signed by 0.22 still verify, and
0.22 reads a 0.23 checkpoint export. If your Go code imports the generated
checkpoint package, point it to `api/gen/go/guardana/control/evidence/v1`
(ADR-0108).

### 4. Keep a checkpoint anchor elsewhere (optional)

On the collector's host, take an `experimental` anchor at the highest
sequence where the plane's public key verifies a checkpoint. After the
command exits `0`, keep the anchor off the collector's and plane's hosts.

```sh
guardana-gateway trail anchor --plane '<id>=<public-key-file>' \
  '<collector-dir>' > anchor.json
```

Pass `--anchor anchor.json` to `guardana-gateway trail verify` to check the
export against the anchor. See
[trail verification](../spec/trail-verification.md#the-checkpoint-anchor)
(ADR-0108).

## Verify

Run the log writers you use. Export each log with `observe export` or
`findings export`. Check that the new records carry `schemaVersion` `1.0`
and that your consumers read them alongside older records. For an
enforcement API plane, run a permitted tool call through each upgraded
client. For a plane that signs checkpoints, run `trail verify` on its
exports. If you supply an anchor, check for `matched` for each plane.

## Roll back

1. Stop the collector, the plane and all operator runs. Roll back the plane
   and every enforcement client together. Use the 0.22 sensor and detector
   formats before resuming imports.
2. After the first `1.0` write to an observation or findings log, 0.22 log
   readers refuse that log as damaged. The 0.22 `observe export` counts
   each `1.0` line as an `unsupported_version` gap. For each affected log,
   start a new log or restore its pre-upgrade backup with the 0.22 binary.
   Restore to a new directory outside the backup.

   ```sh
   guardana-gateway log restore '<backup>' '<new-dir>'
   ```
3. If the plane signs checkpoints, verify its exports with the 0.22
   `trail verify`. It reads the 0.23 checkpoint export. The `--anchor`
   option requires 0.23.
