# ADR-0092: The observation and finding logs are segment logs of one project

Status: accepted
Date: 2026-11-27

Amends [ADR-0040](0040-observations-a-record-a-log-and-one-importer.md) on how
observations are stored and [ADR-0078](0078-a-restore-only-raises.md) on what a
backup holds. Builds on
[ADR-0072](0072-the-collector-keeps-bounded-segments-of-one-project-behind-a-credential.md)
and [ADR-0091](0091-the-record-log-port-moves-to-its-consumers-with-a-read-interface.md).

Corrected: Beside `prune` and `trail segments`, `guardana-gateway log backup`
and `log restore` accept a log of any kind. No built-in command deduplicates
across an old file and the new log. A reader of both deduplicates observations
by id and findings by id and verdict. The 1 GiB budget is not new; automatic
sealing is. ADR-0078 is amended for log backup and restore. The contents of
`state backup` stay the same. The resumed-export test checks that the resumed
exports together write every record exactly once.

## Context

`observe import` appends to one file, `observations.jsonl`, and `supervise` to
one file, `findings.jsonl`. Each is bounded at 1 GiB, after which writes are
refused and the operator rotates the file by hand; no segment is sealed or
pruned, an export cursor never expires, and rotating the file is the only way
to drop old records.

One observation file can hold the sources of several tenants and projects.
The findings file starts with a header naming a random `log_id`; an export
cursor of one log is never read as a position in another because of it. Finding
ids are deterministic, so a log written again can start with the same first
line.

The evidence trail already keeps bounded segments of one project with a
manifest, pruned only by an operator (ADR-0072), and its export carries
`pruned_before`.

Neither log is in `state backup`, and none of the three logs is a configuration
key `state backup` could name.

## Decision

- Each log is a directory of segments under the record log port of ADR-0091,
  bound to one tenant and one project. `observe import` binds an observation log
  to its source descriptor's tenant and project and refuses a source of another.
  `supervise` binds the findings log to the project it supervises.
- The `guardana.control.segments` `0.2` manifest requires `log_id` and `kind`
  (`observations` or `findings`). Both are written when the log is made. A
  writer or reader of one kind refuses a log of the other. The evidence trail
  keeps `0.1` and is never converted. A trail reader refuses a `0.2` manifest.
  Only `guardana-gateway prune` and `trail segments` accept a log of any kind.
  Readers accept the `0.2` manifest in only one spelling. A directory that
  contains segment files no manifest names is damaged. Every reader refuses
  it, even when the old single file sits beside the segments.
- The bound refuses and nothing prunes on its own: an append past the log's byte
  bound is refused, and the operator prunes sealed segments with
  `guardana-gateway prune`, the command that prunes a trail directory today.
- Both the observation and findings exports use format `0.2`. The header
  names `pruned_before`. A cursor identifies its segment with a key that
  incorporates the log's `log_id`. A cursor from a pruned segment is refused
  as expired. A cursor from another log is refused as belonging to another
  file before it can select a position. If a record's tenant or project
  differs from the log's, the export stops before that record, exits 2, and
  writes no trailer.
- `coverage` and `supervise` refuse an export as whole while `pruned_before`
  is above zero, as `coverage` does for the trail. After a prune, `coverage`
  reads what is left and calls the source's log not whole (exit 1).
  `supervise` holds the source in doubt and skips the rules that depend on it
  (exit 1). `notify` keeps the number of the last sealed segment it read
  through and exits 1 if a prune removes a segment past that mark. It refuses
  a mark past the log's last sealed segment. `react` keeps no state and exits
  1 whenever its log has pruned segments.
- A resend after its segment was pruned is written again, as in the trail; the
  duplicate index covers the segments not pruned.
- The single-file form is still read and exported, never written: `observe
  import` and `supervise` refuse to append to it and name the directory option
  that replaces it.
- `guardana-gateway log backup <dir> <dest>` copies a log of any of the three
  kinds: it is refused while a writer holds the log and takes no lock file of
  its own; it copies the sealed segments, the live segment up to its last whole
  line and the manifest. `guardana-gateway log restore <src> <dir>` writes only
  into a directory that does not exist, checks the copy by opening it read-only,
  and then renames it into place. The logs stay outside `state backup`.

## Security / compatibility impact

A reader of a `0.1` export that refuses an unknown member fails loudly on a
`0.2` export, never misreads it. An existing observation or findings file can
no longer be appended to; the first import or supervise after the upgrade needs
a directory, and a record already in the old file is not deduplicated against
the new log, so consumers deduplicate by id across the two.

A restored log loses what came after its backup, and nothing in the export
marks that gap; a cursor taken after the backup is refused rather than read as
another position.

At the bound, imports and supervision stop writing until an operator prunes,
which errs on keeping evidence.

## Alternatives considered

- Keeping one file per log with a larger bound (the bound still ends in a
  manual rotation and a cursor that never expires).
- One observation log for every project (the port binds a log to one project,
  and the export could not say whose records it lacks).
- Adding the logs to `state backup` (it would tie a plane's configuration to
  directories other commands own).
- Pruning the oldest segment automatically at the bound (it would drop
  evidence nobody chose to drop).

## Consequences

The observation and finding logs gain rotation, a budget, cursor expiry and
an operator's prune, with the same commands as the trail; their consumers
update to export `0.2`.

## Validation

For observations and findings, as for the evidence trail, validation covers a
seal at the segment bound, a refusal at the log bound, and a prune by an
operator. A cursor from a pruned segment is refused as expired. Validation cuts
and resumes an export at every record and checks that each run writes every
record once. A duplicate across a seal and a reopen is written once. A cursor
from another log is refused. `log backup` is refused while a writer holds the
log. A restore requires an absent destination directory. A cursor taken after a
backup is refused after that backup is restored. The single file is read and
exported and is refused for appends. Validation also checks that observation and
findings consumers refuse each other's logs, that a trail reader refuses a `0.2`
manifest, and that readers refuse a directory of segments with no manifest, even
when the single file sits beside them. Validation checks that `coverage` and
`supervise` refuse to treat a pruned log as whole. It checks that `notify` exits
1 when a later prune removes a segment past its mark. It also checks that
`notify` refuses a mark past the log's last sealed segment and that `react`
exits 1 on a pruned log. An export stops before a record from another project.
The inspection purity tests cover the new readers and `log backup`.
