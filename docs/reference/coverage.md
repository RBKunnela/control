---
title: Coverage
summary: What guardana-control coverage reads, its inventory, the state of declared paths, undeclared egress hosts and executables, the join, and its exit status.
type: reference
covers: [internal/coverage/**, cmd/guardana-control/coverage.go, internal/observelog/readfile.go, internal/observelog/readlog.go, internal/ingest/ingest.go, internal/netname/**]
---

# Coverage

`guardana-control coverage` reports each operator-declared path as enforced
or only decided by a plane, observed by a source, unknown, or not covered.
It reads files, contacts no plane, and no plane reads its output
([ADR-0041](../adr/0041-coverage-per-declared-path.md),
[ADR-0044](../adr/0044-coverage-judges-each-plane-and-joins-only-a-whole-export.md)).
It is `experimental`.

```
guardana-control coverage --inventory <file> [--plane <config> [--evidence <export>]]...
    [--source <descriptor> --log <dir>]...
    [--runs <dir> [--roster <file> --root-key <file> --tenant <t> --project <p>]]
    [--format text|jsonl]
```

## Inputs

| Flag | What it reads |
| --- | --- |
| `--inventory` | the operator's inventory below, once; a file another account or a group can write is refused |
| `--plane` | Reads a plane's configuration without the shell's environment. The current account or root must own the file and directory. Other accounts must have no write access. The directory check allows sticky directories and root-owned directories on read-only mounts. |
| `--source`, `--log` | a source descriptor and its log directory, paired in order. The log is `observations.jsonl` or segments ([observations](observations.md)) |
| `--evidence` | at most one `guardana-gateway trail export` for the preceding `--plane` ([contracts](../contracts.md#the-evidence-export)), refused if group-writable or writable by another account |
| `--runs` | runs directory for counting each run's egress connections ([coverage of runs](coverage-runs.md)) |
| `--format` | `text` (default) or `jsonl`. JSON lines use `coverage-lines/v1alpha1` with the same rows and exit status as text. [coverage lines](incident.md#coverage-lines) |

A source without a descriptor has no path coverage. Coverage refuses egress
or process logs unless the source's descriptor is paired with the same
directory. Missing, renamed or wrong-kind descriptors would leave hosts or
executables unprinted. The operator fixes the pairing. A directory without a
log is never heard. Coverage also refuses unreadable or unparseable inputs,
and a log holding lines of a later `1.x` minor, whose hosts it cannot show.

## The inventory

The inventory requires strict JSON and rejects unknown or repeated members
and empty path lists.

```json
{"schema_version": "0.1", "paths": [
  {"id": "orders.read-file", "kind": "mcp_tool", "upstream": "orders", "tool": "read_file",
   "sources": [{"source_id": "agent-runtime", "name": "read_file", "server_address": "files.example"}]}
]}
```

| Member | Meaning |
| --- | --- |
| `id` | unique, 1 to 64 bytes of `a-z`, `0-9`, `.`, `_`, `-` |
| `kind` | `mcp_tool` with `upstream` and `tool`, one path per pair; `enforce_tool` with `tool`, a tool an enforcement API plane's `tools` table names, one path per tool; `egress` with `host`; `http_api` or `process` with `name` |
| `sources` | each a `source_id` that would see the path, the `name` its observation carries and, optionally, its `server_address`; on an `egress` path, the host its connections name, and no `server_address` |

An egress path's `host` and source names use the importer's host spelling
([egress access log](egress-access-log.md#what-a-line-becomes)). Spelling
refusals give the required form, such as `example.com` for `Example.COM`,
`2001:db8::1` for `2001:0db8::1` or `203.0.113.7` for `::ffff:203.0.113.7`.
Invalid hosts such as `https://x/` or a non-ASCII letter are refused.

Coverage refuses a `process` path unless its `name` is an absolute, clean
path to an executable. Each source must repeat that name and omit
`server_address`.

Observations must come from a source listed for the path and match its
descriptor's tenant and project. An `egress` path matches only connections to
the source's `name`, on any port ([egress access log](egress-access-log.md)).
A `process` path matches only a live `host-process-events` source's process
observation whose executable equals the path's `name`. Other paths match
only tool observations with the source's `name` and, when given,
`server_address`.

## States

Each path gets the first state that holds:

| State | When |
| --- | --- |
| enforced | every plane that counts for the tool holds the path to the effect, is in `ENFORCE`, `APPROVE` or `LOCKDOWN`, and none lets the read fail open |
| decided, not enforced | a plane counts for it in `OBSERVE`, or under `policy.fail_open_read` outside `LOCKDOWN`, where a read runs undecided while the policy is unavailable, or serves the enforcement API, in any mode |
| observed | a source live within its heartbeat holds a matching observation; the weakest trust of the descriptor and the observations is printed, `independent` as `independent (unsigned descriptor)`, and `sampled` when no such source's descriptor says `SAMPLING_COMPLETE`, so a call may have gone unseen |
| unknown | a source the path names is past its heartbeat or was never heard |
| not covered | nothing above |

Enforcement applies only to `mcp_tool`. Decisions apply only to `mcp_tool`
and `enforce_tool`. An `egress` path is at most observed, whatever a plane
lists. Its line ends `no plane decides egress`.
An enforcement API plane (`listener.kind: enforce_api`) counts for each
`enforce_tool` in its `tools` table. It decides in every mode and never
enforces. It passes decisions to a cooperating client that may ignore them,
as the line says
([ADR-0051](../adr/0051-a-tool-outside-mcp-is-admitted-completed-and-aborted-through-an-enforcement-api.md)).
An MCP plane counts for an `mcp_tool` if it lists the tool's upstream.
A configuration override classifies the tool. Without one, calls are
unclassified, blocked in enforcing modes and allowed in `OBSERVE`. A plane in
`SHADOW` or `WARN` refuses to start and counts for nothing. Coverage skips
checking the live definition behind the classification fingerprint. A
source's last heard time is the newest event time an import report for its
descriptor's tenant and project covers, capped at that report's receive
time. A source heard after the command's clock is unknown.

## The join

Coverage checks matching observations on enforced or decided paths against
exports from planes that count. A join requires a whole export with a
proposal whose span id matches the observation or one below it in the same
trace, tenant and project. The proposal must match the tenant and project
and name the MCP call's tool and upstream or the `enforce_tool` call's tool
through the enforcement API. Its mode must be at least as strong as the
path's state. Coverage prints a call around the plane if every such export
could show it and none does. It prints why a join was not checked when:

- the observation has no trace or span id;
- no proposal joins it, and a plane that counts has no export, or its export
  is not whole: cut short, not at its end, with a gap, past pruning,
  or filtered by a cursor or a query;
- no proposal joins it, and it has no event time, or its time is outside the
  span an export's events cover;
- no proposal joins it, but one at or below its span names the same call
  (tenant, project, tool and upstream, of kind tool) in an envelope the
  contract refuses for more than a missing effect class: the plane saw that
  call, and its record cannot be joined;
- more than 65,536 spans are at or below its own in its trace, each counted
  once however many parents it claims, which cuts its walk;
- counting those spans, where spans claim two parents, passes 4,194,304 steps
  for its source, which cuts its walk too;
- the path names no source.

## Output and exit status

Each declared path gets a line with state and evidence, then indented lines
per plane, source and join. Undeclared egress host rows precede undeclared
executable rows, with a line counting omissions after each group. Next come
rows for egress or process sources with import refusals, then non-live egress
or process sources, sources with unclosed writes and sources with pruned logs
marked `not whole`. With a runs directory, run rows follow, then a line
counting omitted runs and a row per egress source. Last is `undeclared paths:
unknown`.

An undeclared egress host appears in a `--source` egress source's connection
records, live or not. No egress path lists it as `host` or as that source's
`name`. Its row lists each such source, the weaker of its descriptor and
connection trust, `sampled` as above, last heard time, connections and up to
16 distinct ports, counting the rest. Ports missing from the log print as
`unknown`. The row ends `no plane decides egress`.

```
undeclared egress registry.example.org: observed by egress-envoy: independent (unsigned descriptor), past its heartbeat: last heard 2026-10-04T10:00:01Z, heartbeat 300 s; 1 connection, port 80; no plane decides egress
```

Rows sort by host bytes. At most 256 print (`MaxUndeclared` in
`internal/coverage/undeclared.go`), with a line counting the rest. An agent can
push a host past the cut by reaching 256 that sort before it. The count gives no
digest. `observe export` lists the hosts still in the log, including any omitted
by the 256-row limit.

A refused egress line leaves its connection's host unknown. Each egress
source with refusals gets a row showing the total and counts by reason from
its reports' `refused` and `refused_by`. It shows up to 16 reasons and counts
the rest.

```
refused egress by egress-envoy: 2 lines refused, so their connections are unknown: destination 1, port 1; no plane decides egress
```

Reports count refusals per import, so a line refused by two imports counts
twice. The row stays until a new log starts.

Each process source with an import refusal gets a row. A process source's
observed executable is undeclared if no `process` path declares it. Coverage
prints up to 256 undeclared executables in byte order and counts the rest.

Every non-live egress or process source gets an unseen row, even if no path
names it. `coverage` exits 1. Paths naming it stay unknown:

```
unseen egress by egress-envoy: past its heartbeat: last heard 2026-10-04T10:00:01Z, heartbeat 300 s; connections since its last import are unseen; no plane decides egress
unseen process by h2: past its heartbeat: last heard 2026-10-05T11:50:00Z, heartbeat 300 s; processes since its last import are unseen
```

The [`TRUST_INDEPENDENT` check](egress-access-log.md#trust) reads mode bits
and owner ids and ignores access control lists.

| Exit | When |
| --- | --- |
| 0 | every declared path is at least observed, and no call around the plane or cut walk was found; a join not checked for another reason, such as no export, is the operator's to close |
| 1 | an `unknown` or `not covered` path, a call around the plane or a cut walk (the agent chooses its spans), an undeclared egress host or executable (printed or cut), an egress or process import refusal, a non-live egress or process source, a source log with an unclosed write or marked `not whole`, egress of unknown run or naming no run, a cut run row, or a failure writing the map |
| 2 | an input was refused; nothing is printed on standard output |
