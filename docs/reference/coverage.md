---
title: Coverage
summary: What guardana-control coverage reads, its inventory, the state of declared paths, undeclared egress hosts and executables, the join, and its exit status.
type: reference
covers: [internal/coverage/**, cmd/guardana-control/coverage.go, internal/observelog/readfile.go, internal/observelog/readlog.go, internal/ingest/ingest.go, internal/netname/**]
---

# Coverage

`guardana-control coverage` says, for each path an operator declares, whether
a plane enforces it, decides it without enforcing it, a source observed it,
nobody can tell, or nothing covers it. It reads files and contacts no plane;
no plane reads what it prints
([ADR-0041](../adr/0041-coverage-per-declared-path.md),
[ADR-0044](../adr/0044-coverage-judges-each-plane-and-joins-only-a-whole-export.md)).
It is `experimental`.

```
guardana-control coverage --inventory <file> [--plane <config> [--evidence <export>]]...
    [--source <descriptor> --log <dir>]...
    [--runs <dir> [--roster <file> --root-key <file> --tenant <t> --project <p>]]
```

## Inputs

| Flag | What it reads |
| --- | --- |
| `--inventory` | the operator's inventory below, once; a file another account or a group can write is refused |
| `--plane` | a plane's configuration, refused unless this account or root owns it and its directory and others cannot write them, a sticky directory or root's on a read-only mount excepted; read without this shell's environment |
| `--source`, `--log` | a source descriptor and its log directory, paired in order. The log is `observations.jsonl` or segments ([observations](observations.md)) |
| `--evidence` | at most one `guardana-gateway trail export` for the preceding `--plane` ([contracts](../contracts.md#the-evidence-export)), refused if group-writable or writable by another account |
| `--runs` | runs directory for counting each run's egress connections ([coverage of runs](coverage-runs.md)) |

An absent descriptor gives its source's paths no coverage. Coverage refuses
a log holding an egress or process source's records unless that source's
descriptor is given with the same directory. Missing, renamed or wrong-kind
descriptors would leave hosts or executables unprinted. The operator fixes
the pairing. A directory without a log is never heard. Other unreadable or
unparseable inputs are refused.

## The inventory

A strict JSON document: an unknown member, a repeated member or an empty list
of paths is refused.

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
([egress access log](egress-access-log.md#what-a-line-becomes)). Other
spellings are refused with the spelling to write, such as `example.com` for
`Example.COM`, `2001:db8::1` for `2001:0db8::1` or `203.0.113.7` for
`::ffff:203.0.113.7`. Invalid hosts such as `https://x/` or a non-ASCII
letter are refused.

Coverage refuses a `process` path unless its `name` is an absolute, clean
path to an executable. Each source must repeat that name and omit
`server_address`.

Observations must come from a source listed for the path, in its descriptor's
tenant and project. An `egress` path matches only a connection to the
source's `name`, on any port ([egress access log](egress-access-log.md)).
Only a process observation from a live `host-process-events` source can
observe a `process` path, and its executable must equal the path's `name`.
Other paths match only tool observations with the source's `name` and,
when given, `server_address`.

## States

Each path gets the first state that holds:

| State | When |
| --- | --- |
| enforced | every plane that counts for the tool holds the path to the effect, is in `ENFORCE`, `APPROVE` or `LOCKDOWN`, and none lets the read fail open |
| decided, not enforced | a plane counts for it in `OBSERVE`, or under `policy.fail_open_read` outside `LOCKDOWN`, where a read runs undecided while the policy is unavailable, or serves the enforcement API, in any mode |
| observed | a source live within its heartbeat holds a matching observation; the weakest trust of the descriptor and the observations is printed, `independent` as `independent (unsigned descriptor)`, and `sampled` when no such source's descriptor says `SAMPLING_COMPLETE`, so a call may have gone unseen |
| unknown | a source the path names is past its heartbeat or was never heard |
| not covered | nothing above |

Only an `mcp_tool` can be enforced, and only it and an `enforce_tool` decided.
No plane decides egress: an `egress` path is at most observed, whatever a
plane lists, and its line ends `no plane decides egress`.
A plane serving the enforcement API (`listener.kind: enforce_api`) counts for
an `enforce_tool` its `tools` table names, and decides it in every mode it
runs in, never enforces it: it hands the decision to a cooperating client,
which may ignore it, and the line says so
([ADR-0051](../adr/0051-a-tool-outside-mcp-is-admitted-completed-and-aborted-through-an-enforcement-api.md)).
An MCP plane counts for an `mcp_tool` when it lists the tool's upstream: with an override that classifies the tool, or
without one, when a call to it is unclassified, blocked in a mode that
enforces and let run in `OBSERVE`. A plane in `SHADOW` or `WARN` refuses to
start and counts for nothing. A classification is the configuration's
override; the live definition behind its fingerprint is not checked. A
source is last heard at the newest event time an import report of its
descriptor's tenant and project covers, never later than that report's
receive time; one heard after the command's clock is unknown.

## The join

Beside an enforced or decided path, each matching observation is checked
against the exports of the planes that count for it. It is joined when a
whole export holds, for it or an observation below it in the same trace,
tenant and project, the span id of an MCP tool call's proposal for that tool on that upstream, or for an
`enforce_tool` of that tool through the enforcement API, in the same tenant
and project, recorded in a mode
at least as strong as the path's state. A call every such plane's export could
have shown and none does is printed as a call around the plane. The check is
printed as not checked, and why, when:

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
per plane, source and join. Rows follow for undeclared egress hosts,
undeclared executables, sources with refused lines, non-live egress sources,
logs with unclosed writes, then pruned logs marked `not whole`. Last is
`undeclared paths: unknown`.

An undeclared egress host appears in a `--source` egress source's connection
records, live or not. No egress path lists it as `host` or as that source's
`name`. Its row names each such source with the weaker of its descriptor's
and connections' trust, `sampled` as above, when last heard, its connections
and up to 16 distinct ports, with a count of the rest. A port absent from
the log prints as `unknown`. The row ends `no plane decides egress`.

```
undeclared egress registry.example.org: observed by egress-envoy: independent (unsigned descriptor), past its heartbeat: last heard 2026-10-04T10:00:01Z, heartbeat 300 s; 1 connection, port 80; no plane decides egress
```

Rows sort by host bytes. At most 256 print (`MaxUndeclared` in
`internal/coverage/undeclared.go`), with a line counting the rest. An agent
can push a host past the cut by reaching 256 that sort before it. The count
gives no digest. The log holds every host and `observe export` lists them.

A refused egress line leaves its connection's host unknown. Each egress
source with a refusal in its reports gets a row with the total and counts
by reason, from `refused` and `refused_by`. At most 16 reasons print, with
a count of the rest.

```
refused egress by egress-envoy: 2 lines refused, so their connections are unknown: destination 1, port 1; no plane decides egress
```

Each report counts its import's refusals. A line refused by two imports counts
twice. The row stays until a new log starts.

Each process source with an import refusal gets a row. An executable a
process source saw is undeclared if no `process` path declares it. Coverage
prints up to 256 undeclared executables in byte order, with a count of the rest.

An egress or process source not live gets an unseen row, named by a path or
not, and `coverage` exits 1; a path naming it stays unknown:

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
