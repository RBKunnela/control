---
title: Reaction
summary: The signed route, the stop list and the commands that write them, and how a plane refuses a stopped run's calls and reports its stops.
type: reference
covers: [internal/reaction/**, internal/policystate/route.go, cmd/guardana-control/route.go, cmd/guardana-control/stops.go, cmd/guardana-control/stops_init.go, cmd/guardana-control/stops_list.go, cmd/guardana-control/stops_lift.go, cmd/guardana-control/react.go, cmd/guardana-gateway/reaction.go, cmd/guardana-gateway/health_stops.go, cmd/guardana-gateway/doctor_reaction.go, internal/gateway/pause.go]
---

# Reaction

`guardana-control react` stops the run named in a confirmed `supervise` finding
under an operator-signed route. A plane with that route returns `RUN_STOPPED`
only for its later calls. A route may instead stop the run's agent or principal
([signed reaction](reaction-signed.md#a-stop-of-an-agent-or-a-principal)). It is
`experimental`: [status.md](../status.md) is the inventory,
[ADR-0046](../adr/0046-a-finding-stops-one-run-through-a-signed-route.md) and
[ADR-0047](../adr/0047-a-procedure-states-its-exceptions-resources-and-children.md)
the records, [contracts.md](../contracts.md#the-reaction-route-and-the-stop-list)
the formats and [signed reaction](reaction-signed.md) the signed authority's.
`examples/refund-supervision/` runs it on a live plane.

```
guardana-control route sign --key <file> --out <file> <route.json>
guardana-control policy state init --kind route --route-id <id> <dir>
guardana-control stops init --route <file> --public-key <file> [--carry <dir> --carry-route <file>] <dir>
guardana-control react --findings <dir> --runs <dir> --route <file> --public-key <file> --stops <dir>
guardana-control stops list --route <file> --public-key <file> <dir>
guardana-control stops lift --route <file> --public-key <file> --key <file> (--run <run-id> | --agent <agent-id> | --principal <principal-id>) [--through <line>] <dir>
```

```mermaid
flowchart LR
    accTitle: How a finding stops a run
    accDescr: supervise writes findings; react reads them, the signed route and the runs directory, and appends stop and covered lines to the stop list. The operator appends signed lifts with stops lift. A plane reads the route at start and the list every poll interval, and refuses a stopped run's calls with RUN_STOPPED.
    SV[supervise] -->|findings log| RE[react]
    RO[(signed route)] --> RE
    RU[(runs directory)] -->|read only| RE
    RE -->|stop and covered lines| SL[(stop list)]
    OP[stops lift] -->|signed lift lines| SL
    RO -->|at start| PL[plane]
    SL -->|every poll interval| PL
    PL -->|RUN_STOPPED| AG[the stopped run's calls]
```

Sources: `cmd/guardana-control/react.go`, `cmd/guardana-control/stops.go`, `internal/reaction/stoplist/poller.go`, `internal/gateway/pause.go`.

## The route

The route says which findings may stop a run: its tenant and project, and
rules, each a procedure by id, version and digest, a supervise rule, a scope
and a lifetime, required for an `agent` or `principal` scope. Without one, a
stop ends with its run.
`route sign` signs the route with mode `0644` and swaps only the route it
judged, locking only against its own writers. It accepts only `REPEATED_DENIAL`
at `2` and `STEP_OUTSIDE_PROCEDURE` and `RESOURCE_OUTSIDE_RUN` at `1`
([ADR-0088](../adr/0088-a-verdict-that-compares-two-events-times-is-at-most-suspected.md)).
Every reader of a signed route refuses one naming another, but
`--carry-route` and `stops lift`. The route also names the lift key, whose holder alone can
lift a stop; it need not be on the plane's machine.

For each route id, the floor stores the plane's highest accepted serial and its
digest in a dedicated directory created by `policy state init --kind route`.
At startup the plane requires the floor, rejects lower serials and requires a
matching digest at the floor's serial. It raises the floor after the first
successful list read and before listening. The plane never creates a floor and
reads the route only at start. A stale route can only stop too much. Changing
the route requires a carried list and a restart.

## The stop list

`stops.jsonl` lives in an owner-only directory. A header names the route,
followed by append-only `stop`, `covered` and `lift` lines. Limits are 4 MiB and
20 000 lines. Only `stops` commands and `react` write it, waiting up to ten
seconds for the list's lock and holding it for each line. Planes take no lock.
Writers trim a torn last line before appending and refuse writes past the bound
to preserve unread lines.

`stops init` starts a list in an existing directory holding none. With `--carry`
it copies the old list's unlifted stops, expired or not, and names every other
finding of it as covered, judging the old list by `--carry-route` under the same
route key and holding its lock until the new list is written, so the new list
only adds. Only `--carry-route` may name `REPEATED_DENIAL` `1`, its stops judged
as `2`, or the deadline or a retry rule at `1`, its stops kept only within what
the route grants now, else the carry names the `stops lift` to run first. No
writer appends either. A version `2` finding stops a lifted run again. A list a
plane refuses at one line is carried up to that line, and `stops init` says what
it left out, unless a stop or covered line follows it or the line is dated past
the writer's clock. Point `react` at the new list: no plane reads the old one.
`stops lift` signs a lift for one run, agent or principal through a line. It
defaults to the last complete line, requires the route's lift key and refuses
lifts that end no stop. `stops list` prints the header, each unlifted stop and
whether it is active, the covered lines and lifts counted and the list's use of
its bounds.

## What react writes

`react` verifies the route before reading the findings log and refuses lists
whose headers name another route. It reads each finding's run from the runs
directory without writing there. It holds no key and never lifts. For each
eligible unlisted finding, it writes a `stop` line or, if the run has an active
stop lasting at least as long, a `covered` line:

- the finding's detector is `supervise`; `react` refuses a `detector-findings`
  log outright ([outside detectors](detectors.md));
- the finding is `DETERMINISTIC` and `CONFIRMED`; no setting lets a suspected,
  indeterminate or model's finding stop a run;
- the run, a child included, was opened for the finding's tenant and project
  and is open and unexpired under the lock;
- the finding matches the route's tenant and project, and a rule's procedure
  and rule.

`react` skips listed findings, so a lift holds: what a run did while stopped is
covered, and only an unlisted finding, of any age, stops it again. A stop starts
at `react`'s clock, read under the lock, and expires after the rule's lifetime,
or after 720 hours if the rule names none. A run stop expires no later than the
run's expiry rounded up to the second. `react` prints each line it wrote and one
count line. It exits `1` on any refusal, naming each finding it could not write,
or whenever the log has pruned segments, printing `findings log: <n> segment(s)
pruned, their findings not read`; otherwise `0` when every finding the route
allows is listed. An interrupt or lock timeout ends the pass after its writes.
The operator runs `supervise` and `react` while the run is open.

## What a plane checks

At start, `reaction.route` requires `reaction.public_key`, `reaction.floor_dir`,
`reaction.stops` and `runs.dir`. The route must verify under
`reaction.public_key`, satisfy the floor and name the listener's tenant. The plane refuses another project's route, naming both ids. Route, lift,
policy and freshness keys must differ as points up to sign. The list's first
read must find servable state. Outside `signed`, a plane with a `v1alpha1` route
starts with every call blocked, stop state `unknown` and cause
`another format version`. A `1.0` list under `v1alpha4` refuses the start,
naming `stops init`.

The plane snapshots the list every `reaction.poll_interval`. Reads must preserve
the accepted prefix and header. The state becomes unknown if the list is
missing, a link, owned by another account, group- or world-writable, oversized,
rejected by the judge, shortened or rewritten. Snapshots older than three
intervals leave it unknown.

Each call snapshots stops and pauses before reading its clock, after an external
decision point answers and before each irreversible step. An active stop blocks
calls in its tenant and project if the subject matches. A run stop matches the
open run identified by the call's token. An agent stop matches the configured
agent. A principal stop matches the configured principal or the principal of a
`token_file` token. A stop ends with a valid lift or when a usable call clock at
or above the floor reaches `expires_at`. An untrusted clock keeps it active.
Stops spare tool listings; run stops spare other runs, parents and children
included. Retrying a stopped held request consumes nothing. The hold resumes
when the stop ends. Reading a stop after approval consumption closes the held
trail and spends the approval.

| Code | Number | Verdict | When |
| --- | --- | --- | --- |
| `RUN_STOPPED` | 45 | `DENY` | the call's run has an active stop |
| `AGENT_OR_PRINCIPAL_STOPPED` | 48 | `DENY` | a stop names the call's agent or principal |
| `STOP_STATE_UNAVAILABLE` | 46 | `INDETERMINATE` | every call while the stop state is unknown; enforcement API calls under a principal stop |

Each verdict applies in every mode and effect class before an external decision
point is asked. Cause order is `PAUSED`, `RUN_STOPPED`,
`AGENT_OR_PRINCIPAL_STOPPED`, `EXECUTED_ARGS_MISMATCH`, `LOCKDOWN`,
`PAUSE_STATE_UNAVAILABLE`, `STOP_STATE_UNAVAILABLE`, `EVIDENCE_UNAVAILABLE`,
`ACTION_UNCLASSIFIED`. Decisions identify no stop.

## What reports it

`doctor` reads the route, floor and list as at startup, without locking or
changing the floor. It fails on anything startup refuses. It prints the route
id, serial and digest, the floor, the list id, state and age, the active stop
count and first 64 active stops, which of those name no run in the plane's
project, and each rule whose lifetime ends a stop before its run can end. An
unreadable run record for a listed stop makes the state unknown.
`/healthz` counts the same,
rule lifetimes apart, under `stops`, with the unknown state's cause, the
list's use of its bounds and its reads; an unknown state answers `503`, and a list past nine
tenths of a bound is `degraded`. `/metrics` counts the reads, the failed ones
by cause, and the active stops ([metrics.md](metrics.md)). The plane logs each
stop that becomes active, expires or is lifted, with its finding id.
[failure-modes.md](failure-modes.md) says what an unknown state does.

## Limits

- A call already handed out when the plane reads the stop continues. The stop
  applies on the run's next call, within one poll interval of the write.
- Outside `signed`, any process on the plane's account can add a stop the route
  allows for any opened run of its tenant or block every call with a line the
  route refuses. A lift requires the lift key. A running plane detects list
  shortening. A process can start a new list and restart the plane. Nothing here
  tells this apart from an operator doing the same. Continuity checks
  cover only the lifetime of one plane.
- The checks read mode bits and owners, not a darwin access control list.
- A wall clock that jumps forward ends stops early.
