---
title: Findings
summary: The finding records and reports supervise writes to the findings log, and how react, notify and findings export read them.
type: reference
covers: [internal/findinglog/**, internal/notify/**, cmd/guardana-control/notify.go, cmd/guardana-control/findings.go, api/proto/guardana/control/finding/**]
---

# Findings

`supervise` writes finding records and reports to the findings log
([supervision](supervision.md)). `findings import` writes outside findings and
import reports to a `detector-findings` log
([outside detectors](detectors.md)). `notify` and `findings export` read either
log. `react` reads the findings log to turn confirmed findings into stops
([reaction](reaction.md)). It refuses `detector-findings` logs and skips
findings from detectors other than `supervise`. Both logs are `experimental`,
and no plane reads them.

## The finding record and its log

The finding record uses `guardana.control.finding.v1`, written at `1.0`,
which may carry any member of `0.1` to `0.4`; a single-file log's header
stays `0.2`. `findings export` counts a later `1.x` minor's line, valid as
`1.0` without its unknown members, as an `unsupported_version` gap; other
readers refuse its log by version, and any other such line is damage. A
`FindingRecord` holds the tenant, project, procedure (id, version and
digest), escalation and a `v1` finding with its id, rule, severity, verdict and
run. It references plane events and observations
([observations](observations.md)). Finding ids use `fnd-` plus 32 hex digits.
They depend on the run, procedure, rule and its version, and the finding's
subject. Reruns produce the same ids.

`supervise --findings <dir>` writes JSON Lines to `live.jsonl` and seals
segments as `segment-NNNNNNNN.jsonl`. The directory holds `segments.lock` and
the manifest `segments.json`. The `guardana.control.segments` `0.2` manifest
names the `log_id`, kind `findings`, and the creating run's tenant and project.
Findings readers and writers refuse other log kinds (exit `2`). The `log_id`
identifies the log, which has no header line. Every reader refuses a directory
with segment files that no `segments.json` names as damaged (exit `2`).

`supervise` requires an owner-only log directory and creates it with mode
`0700` if missing. The parent must belong to this account or `root` and have
the sticky bit if writable by the group or others. `supervise` seals a segment
past 64 MiB. It exits `2` without appending if a write would take the remaining
segments past 1 GiB.

If the run's tenant or project differs from the log's, `supervise` names the
run's tenant and project and exits `2`. It leaves an existing `findings.jsonl`
untouched and exits `2`. `react`, `notify` and `findings export` read either
form and never write to the single file.

`supervise` writes after reading the run's plane events or counting an egress
connection. With egress alone, it uses the run record's project. Each write
ends with a `SuperviseReport`. Readers take only writes a report closes.

`guardana-gateway prune --through <n> <dir>` removes sealed segments through
`<n>` and refuses to prune while `supervise` holds the log. The duplicate index
covers only remaining segments, so reruns write findings from pruned segments
as new. If any segments were pruned, `react` prints `findings log: <n>
segment(s) pruned, their findings not read` and exits `1`.

A `0.x` record is schema `0.2` exactly when it carries a member `0.2` added
and none that `0.3` or `0.4` added
([ADR-0047](../adr/0047-a-procedure-states-its-exceptions-resources-and-children.md)):

| Member | In `0.2` |
| --- | --- |
| `EventRef.run_id` | the run of each plane event cited |
| `FindingRecord.refs_left_out` | references cut past ten, doubtful ones kept; the verdict weighed all |
| `SuperviseReport.children` | the procedure's `children`, as `CHILDREN_MODE_INHERIT` or `_SEPARATE` |
| `SuperviseReport.run_tree` | each run's id and parent, the supervised run first, each other after its parent |
| `SuperviseReport.sources_in_doubt` | each `--source` unread (no id), unheard or silent |
| `LogHeader` | when present, the first line of a single-file `findings.jsonl` log, carrying a `log_id` of `log-` followed by 32 random hex digits |

The reader refuses an unknown schema, a member its schema lacks or one at
its default.

A record is schema `0.3` exactly when it carries `SuperviseReport.egress`
([ADR-0094](../adr/0094-an-egress-connection-names-its-run-through-the-proxys-authentication.md)).

| Member | In `0.3` |
| --- | --- |
| `SuperviseReport.egress` | one `EgressOfRun` per source, in input order |
| `EgressOfRun.source_id` | the source id |
| `attributed`, `outside_window`, `unknown_run`, `unnamed` | exact counts |
| `observation_id`, `host`, `port`, `event_time` | per listed connection |

The log refuses as damaged any record with over four egress entries, a repeated
source id or a list length other than the lesser of `attributed` and six. It
refuses duplicate connections, connections out of order by event time then
observation id, missing `source_id`, `observation_id`, `host` or `event_time`,
and ports above 65535. A source id must be 1 to 128 bytes and use only `A-Z`,
`a-z`, `0-9`, `.`, `_`, `:` and `-`. A host must be valid, use its canonical
spelling and be at most 253 bytes.

A record is schema `0.4` exactly when it sets `FindingRecord.detector`,
`FindingRecord.anchor` or `FindingRecord.supervised_run_id`
([ADR-0100](../adr/0100-an-outside-detector-is-admitted-by-an-authority-signed-descriptor.md)).
A `0.4` record always sets `detector`.

| Member | In `0.4` |
| --- | --- |
| `FindingRecord.detector` | `DetectorRef` with `detector_id` (`supervise` for the built-in detector), `version`, `descriptor_digest` (empty for the built-in detector) and `rule_pack` (`pack_id`, `version`, `digest`) |
| `FindingRecord.anchor` | strings the finding id hashes after the run and rule, empty for a finding about the run as a whole |
| `FindingRecord.supervised_run_id` | the supervised run the finding id hashes, set on every built-in detector record of schema `0.4` and on no other record |
| `ImportReport` | new line type, only in a `detector-findings` log, with `detector_id`, `descriptor_digest`, `descriptor_serial`, `batch_sequence`, `batch_digest`, `findings_written` and `imported_at` (the importer's clock) |

`supervise` and `findings import` write `1.0` records, also to a log of older
ones. A `0.22` or earlier build refuses logs with `1.0` records as damaged.
Rollback requires the pre-upgrade log backup or a new log.

## notify

```
guardana-control notify --findings <dir> --state <dir> [--init] [--timeout <duration>]
    [--format record|notice] [--held <dir>]
    ([--env <name>]... -- <program> [<arg>]... |
     --webhook <url> [--auth-file <file>] [--hmac-file <file>])
```

`notify` reads either log form. In log order, it sends each `alert` record as
one standard input line to the program after `--`, without a shell. It passes
only `PATH`, `HOME`, `LANG`, `LC_ALL`, `TMPDIR` and `USER` by default. `--env`
passes another variable and fails if it is unset. `notify` kills the program's
process group on timeout (default 30 s) and on exit. `--format notice` switches
record lines to notices. `--webhook` posts them, and `--held` adds held calls
([notices.md](notices.md)). With `--held`, a failing findings source does not
stop the held calls, and the run exits `1` unless a delivery mark failed to
reach disk or the run was interrupted. In either case, the held line says `held:
not judged`. `notify` exits `1` for a stopped plane and `2` for a refused
`--held` account. The held line prints `held: N answered, N expired, N gone,
left alone`, or `held: not judged` if held calls were not judged.

`notify` keys deliveries by finding id and verdict. It marks delivery only
after the program reads the whole line and exits `0`. It retries failures and
repeats deliveries left unmarked by a crash. Receivers drop keys they have seen.
New state replays delivered alerts.

`notify` locks its owner-only state while in use. `--init` creates state and
fails if it exists. State binds to a segmented log's manifest `log_id` even
if the log is empty and stays bound through pruning. For a single file, it
binds to the first line. `notify` refuses state from another log before delivery
(exit `2`). A single-file log counts as another log if the state's
`log-read-through` exceeds `0` or if the file is empty and the state is bound.
A new log needs an empty `--state` directory and `--init`.

For segmented logs, `log-read-through` records the last sealed segment read
through. `notify` updates it only after a run without errors or failed
deliveries. If any segment past the mark was pruned, it prints `pruned: <n>
segment(s) of the log, whose alerts were not read` and exits `1`. A new state
counts all pruned segments. If the mark exceeds the last sealed segment,
`notify` exits `2` without printing or delivering anything. Restart with a
new, empty `--state` directory and `--init` to deliver every alert again.

`notify` also exits `1` after a failed delivery, an interrupt, an unclosed write
that no writer holds, or a run that stops after a program ran. If it refuses
the state, log or `--env` before any program runs, it exits `2` without
printing. Otherwise it exits `0`.

## findings export

```
guardana-control findings export --findings <dir> [--after <cursor>] [--limit <n>]
    [--max-bytes <n>]
```

`findings export` reads either form of a findings log or a `detector-findings`
log. It writes JSON Lines in the evidence export format,
`guardana.control.findings-export` `0.3`
([ADR-0048](../adr/0048-one-run-drawn-as-a-page-and-findings-exported-with-a-cursor.md)).
It writes `header`, `finding_record`, `supervise_report`, `import_report`,
`gap`, `duplicate` and `trailer` records. Each `finding_record`,
`supervise_report` and `import_report` carries its log line. Consumers pinned
to `0.2` must change because `0.3` adds `import_report`.

The header's `file` names the starting file (`live.jsonl`,
`segment-NNNNNNNN.jsonl` or `findings.jsonl`) with `<dir>` made absolute.
Its `pruned_before` counts segments pruned before the first exported and is
`0` for a single file.

Like `notify`, the export reads without a lock through the last write a report
closes. An open write counts toward the trailer's `tail_bytes` or appears as a
gap if no writer holds the log. In segmented logs, the export stops before a
record from another tenant or project and exits `2` without a trailer.

The cursor format is unchanged. For segmented logs, the cursor uses the log id,
segment number and digest of the segment's first line. For single files, the
header's `log_id` or the first line identifies the log. The command rejects
cursors from pruned segments as expired and cursors from other logs, including
single-file cursors used with segmented logs. Both refusals exit `2`.

The trailer's `identity` is `log_id` for segmented logs and `log_id`, `content`
or `none` for single files. The command exits `0` for a complete export without
gaps, `1` for a complete export with gaps and `2` if it refuses or cuts short
the export.
