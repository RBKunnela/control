---
title: Supervision
summary: The procedure document, what guardana-control supervise checks for one opened run, its verdicts and its exit status.
type: reference
covers: [internal/supervise/**, cmd/guardana-control/supervise*.go]
---

# Supervision

`guardana-control supervise` checks an opened run against its procedure using
plane evidence and runtime reports, and appends findings to a log.
`guardana-control notify` delivers each alert it reads from that log to a
program the operator chooses, at least once. Both commands are `experimental`.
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

The procedure is a strict JSON document of at most 64 KiB. `supervise` refuses
an unknown or repeated member, a cycle in the order or an unknown step. Every
finding records the procedure's digest. `supervise` checks only the segments
still in the findings log. It refuses a procedure if those segments contain the
same id and version under another digest.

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

Only a run opened in a runs directory is supervised, not a plane's local
run. Under `0.1` and `inherit` the run must be a root. `inherit` reads
the root's tree, up to 400 runs, and refuses a member of another tenant
or project or a parent chain that misses the root; every member is judged, and
the tree is closed when every member is. `separate` takes any opened run and
lists its children, not judged. Plane events count when their run is judged
and their tenant the run's; one of another project refuses the input.
Observations count when their correlation is claimed, with such a run id,
tenant and project; a 33rd `--source`, one of another tenant or project, or
of a kind naming no run ([observations](observations.md#the-source-descriptor)), is
refused. Only a tool call is a step. An observation joined to a plane event
by trace and span id is that call. Everything else is counted and left out.

The procedure, descriptors and exports must be regular files only this
account can write: a `CONFIRMED` finding rests on
the export being the plane's.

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
retry, belongs to the step it held. Plane calls order by the plane's times, never by place in
an export. No event names its plane, so the deadline and the retries are
`SUSPECTED` at most ([ADR-0088](../adr/0088-a-verdict-that-compares-two-events-times-is-at-most-suspected.md)).

## The verdict

The weakest of what a finding rests on. Plane events in an unbroken chain can
make it `CONFIRMED`; an observation makes it `SUSPECTED`; a record in doubt,
`INDETERMINATE`, as are a silent source's observations. A request with
conflicting copies, a broken chain or events of two runs leaves all rules
unchecked. An unended request leaves the rules about how a call ends unchecked
unless the request is held on an open run. `supervise` keeps findings and leaves
`STEP_OUTSIDE_PROCEDURE` and `DENIED_ACTION_RETRIED_AROUND` unchecked if an
observation has two contents, a source doubts a judged run, a join is cut short,
a source is sampled, silent, unheard or unread, or a write is unclosed. An
observation log with pruned segments also puts its source in doubt and leaves
both rules unchecked. `supervise` reports the number of pruned segments and
exits `1`. The doubt lasts until a new log starts
([observations](observations.md#the-log)). The step rules rest on something not
seen: `SUSPECTED` at most, `INDETERMINATE` while a `--source` is absent, never
heard or silent, and checked only on a closed run whose exports are whole. Under
`0.2` a finding confirms on its own run's events; one needing another run's is
`SUSPECTED` at most.

## Output and exit status

After the run's line come, under `0.2`, its children mode and a `tree:` line
per run; a line per step, its requests apart from the observations no plane
call joins; per finding, with its run under `0.2` and the references it left
out; per rule; and `not checked: source <path> absent`, `<id> never heard`
or `<id> silent` for each `--source` not judged.

| Exit | When |
| --- | --- |
| 0 | no finding, every rule checked or off, a plane event of the run read, no `--source` unread, unheard or silent |
| 1 | otherwise |
| 2 | nothing printed: an input refused, or a log not opened or written (a cut write no reader takes) |

The log opens only after every input is accepted. A failure after the write commits exits 2 and keeps it.
