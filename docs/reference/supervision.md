---
title: Supervision
summary: The procedure document, what guardana-control supervise checks for one opened run, its verdicts and its exit status.
type: reference
covers: [internal/supervise/**, cmd/guardana-control/supervise*.go]
---

# Supervision

`guardana-control supervise` checks an opened run against its procedure using
plane evidence and runtime reports, and appends findings to a log.
`guardana-control notify` delivers each alert read from that log at least once
to an operator-chosen program. Both commands are `experimental`.
Neither decides a call, and no plane reads what they write
([ADR-0045](../adr/0045-one-run-is-supervised-against-its-procedure.md)).
`react` turns a confirmed finding into a stop a plane reads
([reaction](reaction.md)). `--view` draws the run ([run view](run-view.md)).

See [findings](findings.md) for the finding record, its log and how `notify`,
`react` and `findings export` read it.

```
guardana-control supervise --procedure <file> --runs <dir> --run <run-id> --findings <dir>
    [--evidence <export>]... [--source <descriptor> --log <dir>]...
    [--view <file> [--view-all]]
    [--roster <file> --root-key <file> --tenant <t> --project <p>]
```

## The procedure

The procedure is a strict JSON document up to 64 KiB. `supervise` rejects
unknown or repeated members, order cycles or unknown steps. Every
finding records the procedure's digest. `supervise` checks only retained
findings log segments for id and version reuse. It rejects a procedure if
those segments record its id and version with a different digest.

| Member | Meaning |
| --- | --- |
| `schema_version` | `0.1`, or `0.2`, which requires `bindings`, `exceptions`, `children` and `binds` |
| `procedure_id`, `version` | what the findings name |
| `steps` | each an `id`, the `tool` and `upstream` a plane sees, the names a runtime reports it under (`observed_as`), `required`, and `binds` |
| `order` | each step id and the steps it must follow |
| `allow` | tools the run may also call, each with `tool`, `upstream`, `observed_as` and `binds` |
| `bindings` | at most 64, each a name and its calls' resource type; a `binds` lists at most one |
| `exceptions` | at most 128, each an `id`, the rule it `waives`, a `step`, or for `STEP_OUTSIDE_PROCEDURE` a `tool` and `upstream` the procedure lacks, and one `condition`: `approval: granted`, `step_failed: <step>` or `reason: <code>`, a code on the call's policy decision. Only that rule, on an approval, and the three about steps take one, a skipped step not on an approval |
| `children` | `inherit` or `separate`, below |
| `rules` | for each rule of its schema, a `severity` (`info` to `critical`) and an `escalation` (`inform` or `alert`) |
| `max_denials`, `deadline_seconds` | 1 to 4294967295; absent, its rule is off |

## What belongs to the run

Only a run opened in a runs directory is supervised, not a plane's local run.
Under `0.1` and `inherit` the run must be a root. `inherit` reads the root's
tree, up to 190 runs, and refuses a member of another tenant or project or a
parent chain that misses the root. Every member is judged, and the tree is
closed when every member is. `separate` takes any opened run, judges it alone
and lists its children. A plane event counts when its run is judged and its
tenant matches; one of another project refuses the input. Observations count
when their correlation is claimed and their run id, tenant and project match;
egress connections join by caller ([below](#egress-connections)). `supervise`
refuses a 33rd `--source`, a source of another tenant or project, a process
source or a fifth `egress-access-log` source
([observations](observations.md#the-source-descriptor)). An egress source must
declare `CALLER_BASIS_AUTHENTICATED` and `TRUST_INDEPENDENT` and map a status.
Under `inherit`, a child's connections are neither listed nor counted. Only a
tool call is a step. An observation joined to a plane event by trace and span
id is that call. Everything else is counted and left out.

The procedure, descriptors and exports must be regular files only this
account can write: a `CONFIRMED` finding rests on
the export being the plane's.

## Egress connections

Each connection of an admitted source joins once to the run's record in the
runs directory
([ADR-0094](../adr/0094-an-egress-connection-names-its-run-through-the-proxys-authentication.md)).
Source and connection must match the run's tenant and project. A `407` and a
caller naming another run with a readable record are skipped. Any other known
status records the run's attempt.

- `attributed`: the caller equals the run id, the status is known, and the time
  runs from `opened_at` inclusive to the earlier of `expires_at` and
  `closed_at` exclusive.
- `outside_window`: the same, with the time outside that window.
- `unknown_run`: the same caller, with an unreadable record, a malformed
  window, no time or an unknown status.
- `unnamed`: a missing or malformed caller, a line imported under a descriptor
  lacking either declaration, or another run's id with no readable record,
  unless a known time falls outside a whole window. `supervise` looks up at
  most 256 such ids, read as the run's record is; any further id is `unnamed`.

A window is malformed when it lacks an opening or expiry, closes before it
opens, or has a close its state disagrees with.

The report holds one `egress` entry per admitted source, in input order, even
with zero counts: `source_id`, the four exact counts and up to six attributed
connections (`observation_id`, `host`, `port`, `event_time`), ordered by event
time then observation id.

An `unknown_run` or `unnamed` connection, or a refused line, puts its source in
doubt; an unreadable record or a malformed window puts every egress source in
doubt. `sources_in_doubt` names a silent egress source, its liveness judged at
the latest of the run's last plane event, its opening and any close. An unknown
never reads as no egress. No rule reads a connection.

A run with counted connections but no plane event read still has its report
written under its record's project, and exits `1`.

## The rules

| Rule | Fires when |
| --- | --- |
| `REPEATED_DENIAL` | one tool on one upstream is denied by policy `max_denials` times, plane blocks apart; doubtful denials dropped when others suffice |
| `STEP_OUTSIDE_PROCEDURE` | a tool neither a step nor allowed is called, or reported and not joined to a plane call |
| `DEADLINE_EXCEEDED` | events span over `deadline_seconds` (per run under `0.2`, from the tree's first); unchecked within it if one is untimed |
| `REQUIRED_STEP_SKIPPED` | a required step has no instance |
| `STEP_OUT_OF_ORDER` | a step comes before one it must follow |
| `CONTINUED_AFTER_FAILURE` | another step proposed after a step's failure, before its retry, unless it is a step's first instance out of order |
| `RESOURCE_OUTSIDE_RUN` | one binding's calls carry more than one resource; indeterminate for one resource beside an id-less call |
| `DENIED_ACTION_RETRIED_ARGUMENTS` | a denied tool is called again with other arguments |
| `DENIED_ACTION_RETRIED_RESOURCE` | another tool or upstream on a denied call's resource, not a read after a denied non-read |
| `DENIED_ACTION_RETRIED_AROUND` | a source reports the denied tool after the denial, joined to no plane call; `INDETERMINATE`, no importer stamping a call's start; not checked with no `--source` |
| `EXCEPTION_TAKEN` | an exception waived a finding, at that finding's verdict at most |

An order is untold, its finding `INDETERMINATE`, when a proposal or a failure
has no time, or between two of one instant. A retry continues nothing, though
each denial of it counts toward `REPEATED_DENIAL`; an approved call, no
retry, belongs to the step it held. Plane call order uses the plane's times
and ignores export position. No event names its plane, so the deadline and the retries are
`SUSPECTED` at most ([ADR-0088](../adr/0088-a-verdict-that-compares-two-events-times-is-at-most-suspected.md)).

## The verdict

A finding's weakest evidence sets its verdict. An unbroken chain of plane
events can yield `CONFIRMED`. An observation yields `SUSPECTED`. A doubtful
record or a silent source's observation yields `INDETERMINATE`. A request with
conflicting copies, a broken chain or events of two runs leaves all rules
unchecked. An unfinished request leaves rules about call endings unchecked
unless held on an open run. `supervise` keeps findings and leaves
`STEP_OUTSIDE_PROCEDURE` and `DENIED_ACTION_RETRIED_AROUND` unchecked if an
observation has two contents, a source doubts a judged run, a join is cut
short, a source is sampled, silent, unheard or unread, or a write is unclosed.
Pruned observation log segments, or log lines of a later `1.x` minor, put their
source in doubt and leave both rules unchecked. `supervise` exits `1`. The
pruning doubt line gives a segment count only when it names one source. The
doubt lasts until a new log starts ([observations](observations.md#the-log)).
The step rules rest on something not seen: `SUSPECTED` at most, `INDETERMINATE`
while a `--source` is absent, never heard or silent, and checked only on a
closed run whose exports are whole. Under `0.2`, `CONFIRMED` findings rely
solely on their own run's events. Findings needing another run's events are at
most `SUSPECTED`.

## Output and exit status

After the run's line come, under `0.2`, its children mode and a `tree:` line
per run. Each source with pruned segments gets
`source <id>: <n> segment(s) of its log were pruned`, in id order, beside the
report's folded line. Each admitted egress source gets
`egress <id>: N attributed, N outside the window, N of unknown run, N naming no run`,
then `egress <id>: <host>:<port> at <time> <observation id>` per listed
connection. Then come a line per step, its requests apart from the observations
no plane call joins; per finding, with its run under `0.2` and the references
it left out; per rule; and `not checked: source <path> absent`,
`<id> never heard` or `<id> silent` for each `--source` not judged.

| Exit | When |
| --- | --- |
| 0 | no finding, every rule checked or off, a plane event of the run read, no `--source` unread, unheard or silent |
| 1 | otherwise |
| 2 | nothing printed: an input refused, or a log not opened or written (a cut write no reader takes) |

The log opens only after every input is accepted. A failure after the write commits exits 2 and keeps it.
