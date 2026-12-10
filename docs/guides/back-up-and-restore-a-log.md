---
title: Back up and restore a log
summary: Back up a stopped trail, observation log or findings log and restore it to a new directory.
type: how-to
covers: [cmd/guardana-gateway/logcopy.go, internal/segmentlog/backup.go, internal/segmentlog/source.go, internal/files/noreplace*.go]
---

# Back up and restore a log

Use the `experimental` commands `log backup` and `log restore` for a stopped
trail, observation log or findings log ([status.md](../status.md)).
`state backup` copies a plane's authority state and leaves its logs out
([back up and restore a plane](back-up-and-restore-a-plane.md),
[ADR-0078](../adr/0078-a-restore-only-raises.md),
[ADR-0092](../adr/0092-the-observation-and-finding-logs-are-segment-logs-of-one-project.md)).

## Prerequisites

- Stop `collect` for a trail, `guardana-control observe import` for an
  observation log, `supervise` for a findings log or `findings import` for a
  `detector-findings` log. Backup checks the
  directory, `segments.lock` and live segment locks without creating files.
  Refusal lines start with `guardana-gateway: log backup:` (or
  `log restore:`). Held locks print the first form; unknown state (such as
  missing `segments.lock`) prints the second.

  ```text
  segmentlog: a writer holds the log, or whether one does is unknown; stop it before a copy: "<dir>"
  segmentlog: a writer holds the log, or whether one does is unknown; stop it before a copy: "<dir>": recordlog: whether a writer holds the log is unknown
  ```

- The running account must own the source and its files. The parent must prevent
  replacement by another account. Both commands reject group or other write
  permissions on the source directory or its files. They also reject links,
  subdirectories, stray files and sealed segments missing from the manifest.
- Choose an absent destination outside the source.

  ```text
  segmentlog: a copy of a log goes only to a new directory outside it: "<path>" exists
  ```

Both commands read no configuration. They make paths absolute once from
`PWD`, even after `cd` through a link, clean them as text and quote them in
messages. Refusals exit `1`. Wrong arguments print usage and exit `2`.

```text
guardana-gateway log: back a log of segments up or restore it: guardana-gateway log {backup <dir> <dest>|restore <src> <dir>}
```

## Steps

1. Back up the trail.

   ```sh
   guardana-gateway log backup /srv/plane/trail /backups/trail-1
   ```

   It prints one line.

   ```text
   log backup: "<dir>" copied into "<dest>": tenant=<t> project=<p> log_id=<id or none> sealed=<n> pruned=<n> dropped=<n> live_lines=<n>
   ```

   Backup copies sealed segments, the live segment through its last whole
   line, then `segments.json`. File mode is `0600`, directory mode `0700`.

   A `log backup` of a trail skips its checkpoint log. Keep a checkpoint
   export as shown in [sign a plane's trail](sign-a-planes-trail.md).

2. Restore to a new directory.

   ```sh
   guardana-gateway log restore /backups/trail-1 /srv/plane/trail-restored
   ```

   `log restore:` prints the same fields for `<src>` and `<dir>`, with the
   restored counts. Restore refuses a source whose live segment ends in part
   of a line.

   Restore copies into `.<name>.restore-<random>` beside `<dir>`. It seals a
   live segment that holds a line as a writer does, adding one sealed segment
   and giving `live_lines=0`. The next write starts a new segment. Restore
   checks the copy, then renames it in one step that never replaces what
   stands at `<dir>`, an empty directory included.

   Restore requires `renameat2` with `RENAME_NOREPLACE` on Linux or
   `renameatx_np` with `RENAME_EXCL` on macOS. Without file system or
   platform support, it refuses. In the error below, `<cause>` is "invalid
   argument" (`EINVAL`) on Linux or macOS, "function not implemented" (Linux
   `ENOSYS`), "operation not supported" (Linux `EOPNOTSUPP` or macOS
   `ENOTSUP`) or the platform name (`runtime.GOOS`, such as `freebsd`)
   elsewhere.

   ```text
   files: this platform cannot rename a name only to one that is absent: <cause>
   ```

Both commands reopen the copy read-only under the source's tenant, project,
log id and kind. They use SHA-256 to compare each segment with the bytes
read. A mismatch removes the copy.

```text
segmentlog: the copy does not hold what the log held: <cause>
```

If syncing the parent fails once the copy is in place, the checked copy stays
and the command exits `1`.

```text
the copy is in place at "<path>" and checked, but its parent was not synced: <cause>
```

## What a restore does to cursors

A cursor from the time of the backup can resume if the restored log has the same
line at the cursor's segment and offset. The export header keeps
`pruned_before`. Resending a record the backup holds adds nothing; resending one
the restore lost writes it once.

Readers reject a cursor that points to a record the restore lost. Past the end
of a segment the restore sealed, trails report `the cursor is past the file's
last newline`, observations `the cursor is past the end of what the export
reads` and findings `the cursor is past the last committed write`. For a segment
the restored log does not hold, or one that begins with another line, trails and
observations report `the cursor is from another file` and findings `the cursor
is of another log`. Start again from a cursor the restored log issues, or from
none.

## Verify

`guardana-gateway trail segments /srv/plane/trail-restored` prints the
manifest for all three kinds. Observation and findings logs add
`log_id=<id> records=<kind>` to the first line.

Point `collect --dir`, or the configuration that names the log, at the
restored directory. To keep the old path, move the damaged log aside before
restoring to its name
([watch a plane without a collector](watch-a-plane-without-a-collector.md)).

## Limits

- Only `trail verify` detects trail tampering at rest, and only for events a
  signed checkpoint seals ([sign a plane's trail](sign-a-planes-trail.md)). The check compares the copy with the source it read.
  The manifest records each sealed segment's line and byte counts and first
  and last line digests, so a byte changed inside a sealed segment's middle
  line restores, and a line forged into a backup's live segment restores and
  is read as evidence. Keep backups where only the log's account writes.
- If you replace a backup's manifest with one for a different tenant, project or
  log ID, restore uses the replacement manifest's identifiers. Readers and
  writers then reject the log.
- A cursor still resumes where the restored log holds, at its segment and
  offset, a line byte for byte the one it read. Restore loses records written
  after the backup, and exports carry no gap marker.
- The seal stamps `sealed_at` from the restore's clock. If that clock runs
  ahead of the writer's, `prune` refuses the segment until the writer's clock
  passes it.
- A backup killed mid-copy leaves `<dest>` without `segments.json`, which
  restore refuses.

## Roll back

Remove the restored directory. Neither command writes its source. File bytes,
locks, modes, owners and modification times stay as they were. Reading source
files updates their access times. A refused restore removes its temporary
copy. A kill between copy and rename leaves an unreported full copy in
`.<name>.restore-<random>` beside `<dir>`, mode `0700`. Remove it by hand; a
later restore to `<dir>` works.
