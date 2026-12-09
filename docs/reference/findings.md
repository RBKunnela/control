---
title: Findings
summary: The finding records and reports supervise writes to the findings log, and how react, notify and findings export read them.
type: reference
covers: [internal/findinglog/**, internal/notify/**, cmd/guardana-control/notify.go, cmd/guardana-control/findings.go, api/proto/guardana/control/finding/**]
---

# Findings

`supervise` writes finding records and reports to the findings log
([supervision](supervision.md)). `notify` and `findings export` read the log,
and `react` reads it to turn a confirmed finding into a stop
([reaction](reaction.md)). The log is `experimental`, and no plane reads it.

## The finding record and its log

The finding record uses `guardana.control.finding.v1alpha1`, outside the `v1`
promise. A `FindingRecord` holds the tenant, project, procedure (id, version and
digest), escalation and a `v1` finding with its id, rule, severity, verdict and
run. It also holds references to plane events and observations
([observations](observations.md)). The finding id is `fnd-` followed by 32 hex
digits. It depends on the run, the procedure, the rule and its version, and what
the finding is about, so a rerun produces the same ids.

`supervise --findings <dir>` writes JSON Lines to `live.jsonl` and seals
segments as `segment-NNNNNNNN.jsonl`. The directory holds `segments.lock` and
the manifest `segments.json`. The manifest uses `guardana.control.segments`
`0.2` and names the `log_id`, the kind `findings`, and the tenant and project of
the run that created the log; a reader or writer of findings refuses a log of
another kind (exit `2`). The `log_id` identifies the log, which has no header
line. A directory holding segment files that no `segments.json` names is
damaged, and every reader refuses it (exit `2`).

The log directory must be owner-only. `supervise` creates it with mode `0700` if
it is missing. The parent must belong to this account or `root`. If the group or
others can write to the parent, it must have the sticky bit set. `supervise`
seals a segment past 64 MiB. If a write would take the remaining segments past 1
GiB, `supervise` exits `2` without appending anything.

If the run's tenant or project differs from the log's, `supervise` names the
run's tenant and project and exits `2`. It also exits `2` if the directory holds
`findings.jsonl`, leaving it untouched. `react`, `notify` and `findings export`
can read either form and never write to the single file.

`supervise` writes after reading a plane event of the run or counting an egress
connection. With egress alone it takes the project from the run's record. It
ends each write with a `SuperviseReport`, and readers take only writes that a
report closes.

`guardana-gateway prune --through <n> <dir>` removes sealed segments through
`<n>` and refuses to prune while `supervise` holds the log. The duplicate index
covers only the remaining segments, so a rerun writes a finding from a pruned
segment as new. If any segments were pruned, `react` prints `findings log: <n>
segment(s) pruned, their findings not read` and exits `1`.

A record is schema `0.2` exactly when it carries a member `0.1` lacks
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

The log refuses as damaged a record with more than four egress entries, a
repeated source id or a list whose length differs from the lesser of
`attributed` and six. It refuses connections repeated or out of order by event
time then observation id, a missing `source_id`, `observation_id`, `host` or
`event_time`, and a port past 65535. A source id must be 1 to 128 bytes and use
only `A-Z`, `a-z`, `0-9`, `.`, `_`, `:` and `-`. A host must be valid, in its
one spelling and at most 253 bytes. The `0.20` readers (`react`, `notify`,
`findings export`) refuse a log holding a `0.3` record as damaged.

## notify

```
guardana-control notify --findings <dir> --state <dir> [--init] [--timeout <duration>]
    [--format record|notice] [--held <dir>]
    ([--env <name>]... -- <program> [<arg>]... |
     --webhook <url> [--auth-file <file>] [--hmac-file <file>])
```

`notify` reads either log form. It sends each `alert` record in log order as
one line on standard input to the program after `--`, without a shell. By
default it passes only `PATH`, `HOME`, `LANG`, `LC_ALL`, `TMPDIR` and `USER`;
`--env` passes another variable and is refused if unset. It kills the
program's process group at the timeout (default 30 s) and on exit. `--format
notice` hands notices instead of record lines, `--webhook` posts them, and
`--held` adds held calls ([notices.md](notices.md)). With `--held`, a failing
findings source does not stop the held calls, and the run exits `1`, except
when a delivery mark did not reach disk or the run was interrupted. In either
case, the held line says `held: not judged`. A stopped plane exits `1`; a
refused `--held` account exits `2`. A held line prints `held: N answered, N
expired, N gone, left alone`, or `held: not judged` when held calls were not
judged.

`notify` keys each delivery by finding id and verdict. It marks the delivery
only after the program reads the whole line and exits `0`. It retries failed
deliveries and repeats a delivery if it crashed before marking it. Receivers
drop keys they have seen. With a new state, `notify` delivers previously
delivered alerts again.

`notify` locks its owner-only state while in use. `--init` creates state and is
refused if state already exists. For a segmented log, the state binds to the
manifest's `log_id` even if the log is empty, and stays bound through pruning.
For a single file, it binds to the first line. `notify` refuses state from
another log with exit `2` before delivering anything. A single-file log counts
as another log under a state whose `log-read-through` mark is above `0`, and,
when it holds no line, under any state bound to a log. A new log needs an
empty `--state` directory and `--init`.

For a segmented log, `log-read-through` records the last sealed segment the run
read through. `notify` updates it only after a run with no error or failed
delivery. If any segment past that mark was pruned, it prints `pruned: <n>
segment(s) of the log, whose alerts were not read` and exits `1`. A new state
counts every pruned segment. If `log-read-through` names a segment past the
log's last sealed segment, `notify` exits `2` without printing or delivering
anything. Start again with a new, empty `--state` directory and `--init`, which
delivers every alert again.

`notify` also exits `1` after a failed delivery, an interrupt, an unclosed write
that no writer holds, or a run that stops after a program ran. It exits `2`
without printing anything if it refuses the state, log or `--env` before any
program runs. Otherwise it exits `0`.

## findings export

```
guardana-control findings export --findings <dir> [--after <cursor>] [--limit <n>]
    [--max-bytes <n>]
```

`findings export` reads either log form and writes JSON Lines in the evidence
export's shape, using `guardana.control.findings-export` `0.2`
([ADR-0048](../adr/0048-one-run-drawn-as-a-page-and-findings-exported-with-a-cursor.md)).
It writes `header`, `finding_record`, `supervise_report`, `gap`, `duplicate` and
`trailer` records. Each `finding_record` and `supervise_report` carries its log
line.

The header's `file` names the starting file (`live.jsonl`,
`segment-NNNNNNNN.jsonl` or `findings.jsonl`) in `<dir>` made absolute. Its `pruned_before`
counts segments pruned before the first one exported and is `0` for a single
file.

Like `notify`, the export reads without a lock through the last write a report
closes. An open write counts toward the trailer's `tail_bytes` or appears as a
gap if no writer holds the log. If a record in a segmented log belongs to
another tenant or project, the export stops before that record and exits `2`
without a trailer.

The cursor format is unchanged. For a segmented log, the cursor is keyed by the
log id, the segment number and the digest of the segment's first line. For a
single file, the header's `log_id` or the first line identifies the log. The
command rejects a cursor for a pruned segment as expired and rejects a cursor
from another log, including a single-file cursor used with a segmented log. Both
refusals exit `2`.

The trailer's `identity` is `log_id` for a segmented log. For a single file, it
is `log_id`, `content` or `none`. The command exits `0` for a complete export
without a gap, `1` for a complete export with a gap and `2` if it refuses or
cuts short the export.
