---
title: Upgrade a plane from 0.21
summary: Upgrade a plane, its collector and its operator commands from 0.21 to 0.22, and roll back.
type: how-to
covers: [internal/findinglog/**, internal/supervise/record.go, cmd/guardana-control/findings.go, cmd/guardana-control/notify.go, internal/notify/state.go, cmd/guardana-gateway/segments.go, cmd/guardana-gateway/logcopy.go, internal/segmentlog/backup.go, adapters/mcp/**, internal/holdjournal/**]
---

# Upgrade a plane from 0.21

## When to use this

Follow these steps to upgrade a plane, its collector and its operator
commands from 0.21 to 0.22. For a plane on 0.20, first follow
[Upgrade a plane from 0.20](upgrade-a-plane-from-0-20.md) with the 0.21
binaries. See [format versions](../reference/versions.md) and the
[CHANGELOG](../../CHANGELOG.md).

## Prerequisites

- Approve or deny open holds before stopping the plane, or expect agents to
  retry. Stop the collector, the plane, and any `observe import`, `supervise`,
  `notify` and `react` runs before backing up. While the collector runs, `log
  backup` refuses the trail with `segmentlog: a writer holds the log, or whether
  one does is unknown; stop it before a copy: "<dir>"`.
- Use the 0.21 binary's `guardana-gateway log backup` to back up each
  findings log that `supervise` writes and each observation log. Copy
  `gateway.yaml`. Back up the trail if rollback must restore it. 0.21 reads
  what 0.22 appends to the trail. See
  [back up and restore a log](back-up-and-restore-a-log.md).
- Upgrade every `guardana-gateway` and `guardana-control` binary together.
  0.22 `supervise` appends version 0.4 finding records with `detector` and
  `anchor` members to the existing log. 0.21 `supervise`, `findings export`,
  `notify` and `react` then refuse the whole log with
  `findinglog: the log is damaged: line N, at byte B`. They exit `2`
  except for `react`, which exits `1`.

## Every plane

### 1. Start the collector, then the plane

Keep the 0.21 configuration. Run 0.22 `doctor` with it and check that every
line reads `ok` and the command exits `0`. Start the collector, then the plane.

### 2. Retry calls that were still held

The plane closes holds left open at shutdown on the next start
(`lost holds: 1 closed, ...`). Approving a closed hold's id fails with
`approvals: no approval for this binding; ...`. The agent's retry gets a
new hold. A used approval stays used. See
[approvals](../concepts/approvals-and-the-held-call.md).

### 3. Update consumers

- Update [findings](../reference/findings.md) consumers pinned to export version
  `0.2`. In 0.22, `findings export` writes version `0.3` with a new line type,
  `import_report`. It still reads the 0.21 lines and also reads
  `detector-findings` logs.
- Update MCP clients for go-sdk v1.9.1 behavior. On any transport with a
  protocol version before 2026-07-28 (such as 2025-11-25), requests before
  initialize except ping get JSON-RPC `-32600`. Adapter errors without a code
  reach agents as `-32603`. Both were `0`. On protocol 2026-07-28, every result
  carries `resultType`. The gateway's blocked, pending and `RUN_STOPPED` answers
  end with `"isError":true,"resultType":"complete"`.
- Result hashes cover library-encoded answers and can differ from 0.21 for
  the same answer with zero priority, explicit `structuredContent` null,
  `1e2` as written or an empty text resource. Action digests, the arguments
  hash and the approval binding are unchanged. An admitted `resources/read`
  always reaches the upstream. The HTTP transport never resends an upstream
  POST.
- Keep the 0.21 `notify` state. `notify` continues from it without redelivering.

### 4. Keep reviews logs out of prune jobs

Use backup and restore to copy reviews logs. `guardana-gateway prune` refuses
a reviews log with
`a reviews log is never pruned: a review's revision needs
every review before it`
and exits `1`.

### 5. Use new commands and options (optional)

- Use `notify --format notice`, `--webhook` and `--held`. See
  [notices](../reference/notices.md).
- Use `findings import`, `detector sign` and
  `policy state init --kind detector`. See
  [detectors](../reference/detectors.md).
- Use `findings review` and `findings history`. See
  [reviews](../reference/reviews.md).
- Use `incident export`. See [incident packages](../reference/incident.md).
- Use `coverage --format jsonl`. See [coverage](../reference/coverage.md).
- Use the TypeScript client.

## Verify

Check that `doctor` exits `0` and health is `ok`. Run `supervise` and check that
it appends to the findings log. Run `findings export` and check that it prints
`0.3`. Run `notify` and check that it reports no new deliveries for findings it
already sent. Verify the trail. Version 0.21 also verifies the trail 0.22
appends to.

## Roll back

1. Stop the collector, the plane and all operator runs. Use the 0.21 binaries
   with the configuration used by 0.22 if you added no 0.22-only options.
   Check that `doctor` exits `0`. The `notify` options are command flags.
2. Move the 0.22 findings log aside. Restore the pre-upgrade backup with the
   0.21 binary, or start a new log. Restore to a new directory outside the
   backup. If the destination exists, restore exits `1` with
   `segmentlog: a copy of a log goes only to a new directory outside it:
   "<dir>" exists`.

   ```sh
   guardana-gateway log restore <backup> <dir>
   ```

   Findings 0.22 wrote that are missing from the backup are lost to 0.21.
   Run `supervise` to recompute them from the trail and observations.
3. Keep the `notify` state directory 0.22 left. 0.21 `notify` then reports `<n>
   delivered, <m> already delivered`, counting the findings 0.22 sent as already
   delivered. The pre-upgrade state delivers them again. If 0.22 sealed a
   findings segment the restored log lacks, `notify` exits `2` with `notify: the
   state is damaged: it is ahead of its log: log-read-through names segment N
   and the log is sealed through M; start a new, empty state directory with
   init, which delivers every alert again`. Run `notify init` to start fresh and
   deliver every alert again.
4. Keep the trail, stop list and approvals. The 0.21 collector and `trail
   verify` accept the trail 0.22 appended to. A stop written by 0.22 blocks
   under 0.21 with `RUN_STOPPED`. Keep an observation log only if you imported
   no `observation-records` source into it. These imports write observation
   records with schema `0.5`. 0.21 reads only `0.1` to `0.4`, so its `observe
   import`, `observe export` and `coverage` commands refuse a log that holds a
   `0.5` record. If you imported such a source, use `log restore` to restore the
   pre-upgrade backup to a new directory, or start a new log.
5. Keep reviews logs, detector-findings logs and incident packages for 0.22.
   They have no 0.21 reader. Never run 0.21 `guardana-gateway prune` on a
   reviews log. 0.21 does not refuse a reviews log. 0.22 refuses a pruned
   reviews log. Start a new reviews log to recover.
6. 0.21 cannot read the detector formats added in 0.22, including
   `detector-descriptor/v1alpha1`, `detector-batch/v1alpha1`, the
   `detector-findings` log and its import report, and the detector floor
   directory. It also cannot read the new `notifier/v1alpha1` notices, the
   signed webhook, `finding-review/v1alpha1` in a `reviews` log,
   `incident-package/v1alpha1`, `incident-preset/v1alpha1` or
   `coverage-lines/v1alpha1`. 0.21 still reads the unchanged wire messages
   `1.0`, evidence export `1.1`, source descriptor `0.3`, hold journal `1.1`
   and checkpoint export `0.1`. It also reads the unchanged segment manifest,
   pause file, route, stop list, lift, approvals directory, spent ledger,
   existing floor directories, state backup manifest and health schema `3`.
