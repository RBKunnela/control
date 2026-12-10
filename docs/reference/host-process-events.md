---
title: Host process events
summary: The descriptor of a host process log, how its lines map to process observations, what is never read, each refusal, and the trust it claims.
type: reference
covers: [internal/ingest/proclog/**, internal/observe/process.go, internal/observe/kinds.go, internal/ingest/ingest.go, internal/coverage/undeclared_process.go]
---

# Host process events

A `host-process-events` source is a JSON Lines log of processes started on the
agent's host. Each line `observe import` accepts becomes one process
observation. The kind is `experimental`. [status.md](../status.md) is the
inventory and
[ADR-0095](../adr/0095-process-events-from-the-agents-host-are-a-second-independent-sensor.md)
the record.

## The descriptor

A descriptor of this kind is schema `0.3` and carries the members every kind
shares ([observations](observations.md#the-source-descriptor)) and one of its
own, `host_process_events`. It may not carry `convention`, `otlp_version`,
`select`, `run_attribute` or `egress_access_log`.

```json
{"schema_version": "0.3", "source_id": "host-processes", "kind": "host-process-events",
 "trust": "TRUST_INDEPENDENT", "sampling": "SAMPLING_COMPLETE", "heartbeat_seconds": 300,
 "tenant_id": "tenant-a", "project_id": "project-a",
 "host_process_events": {"format": "json-lines",
   "fields": {"time": "time", "time_format": "TIME_FORMAT_RFC3339",
              "pid": "pid", "ppid": "ppid", "executable": "exe", "user": "user"}}}
```

| Member | Required | Value |
| --- | --- | --- |
| `format` | yes | `json-lines`, the one format |
| `fields` | yes | the mapping of a line's members |
| `fields.time` | yes | the member that holds the event time |
| `fields.time_format` | yes | `TIME_FORMAT_RFC3339` (`1`), `TIME_FORMAT_UNIX_SECONDS` (`2`) or `TIME_FORMAT_UNIX_MILLISECONDS` (`3`) |
| `fields.executable` | yes | the member that holds the executable's absolute path |
| `fields.pid`, `fields.ppid`, `fields.user` | no | the members that hold the process id, parent process id and user |

A mapped name is a top-level member of the line. Names are distinct and at
most 128 bytes (`MaxMemberNameBytes` in `internal/ingest/proclog/descriptor.go`).
Each name must pass `observe.CopyableText`. An empty optional name maps
nothing.

## What a line becomes

| Observation field | From the line |
| --- | --- |
| `subject` | kind `SUBJECT_KIND_PROCESS`, name the executable path as written |
| `event_time` | the instant read from the mapped time, kept even when it is after the receive time |
| `received_time` | the import's clock |
| `process.pid`, `process.ppid` | an unsigned 32-bit process id and parent process id, each 0 when unset or dropped |
| `process.user` | a string `observe.CopyableText` accepts, up to 64 bytes, without `=` or runes that print blank, or a plain-digit JSON number up to `4294967295`, kept as those digits. Log reads and writes use `observe.ValidUser` to reject lines with other `user` values. |
| `stage` | `STAGE_INDIRECT` |
| `correlation` | basis `BASIS_NONE`, with no trace, span or run |
| `observation_id` | the id of the process's content, as described below |

A process id takes a JSON number or a decimal string of digits. An RFC 3339
time takes a string with a zone, read by `time.RFC3339Nano`. Unix times take
a JSON number or a decimal string without a sign or exponent. Unix seconds
take at most nine fractional digits and Unix milliseconds take none.

An executable is a JSON string naming an absolute, clean path of at most
4096 bytes (`MaxExecutableBytes` in `internal/observe/process.go`).
`ValidExecutable` refuses the root, empty elements, `.` and `..`, and
elements starting with a mark (`Mn`, `Mc`, `Me`). An element may hold white
space inside it, but no other rune that prints blank anywhere.
`observe.PrintsBlank` covers whitespace, `U+115F`, `U+1160`, `U+3164`,
`U+FFA0`, `U+2800`, `U+303F`, `U+16FE4`, `U+1D159`, and default-ignorable
code points including `U+034F` and variation selectors. Interior spaces
(`/Applications/Some App.app/Contents/MacOS/Some App`) and a trailing
`U+0301` are kept.

The executable and user must use runes accepted by `printable`. It refuses
control and format characters, private-use characters, line and paragraph
separators, noncharacters and `U+FFFD`. `observe.CopyableText` also refuses
text made only of whitespace and text over 256 bytes (`observe.MaxTextBytes`).

## What is never read

The importer checks the whole line for valid UTF-8 and JSON. It decodes only the
values the operator's mapping names and skips all other values, including
unmapped arguments, environment and working directory. If a command line is
mapped to the executable field and passes path validation, the subject name
includes the arguments. The importer cannot tell it is a command line. If a
command line mapped to `user` contains whitespace or `=`, the importer drops the
`user` value and keeps the line if it is otherwise valid.

## Refusals and drops

A refused line becomes no observation. It is counted in `refused`, and under
its reason in the report's `refused_by`. `observe import` prints `lines_read`,
`observed`, `written`, `duplicate`, `conflict`, `refused` and `strings_dropped`.
Any refusal or conflict makes it exit 1.

| `refused_by` key | The line |
| --- | --- |
| `line_too_long` | is over 64 KiB, excluding its newline (`MaxLineBytes` in `internal/ingest/proclog/lines.go`). The next line is read whole |
| `not_an_object` | contains invalid UTF-8, invalid JSON or a JSON value other than an object |
| `duplicate_member` | names a top-level member twice, mapped or unmapped, however the name is escaped |
| `time` | has no time, a time its format cannot read, or one outside the range a record can carry |
| `executable` | has no executable, an executable of another JSON type, or a string `ValidExecutable` refuses |

A malformed optional value is dropped and counted once, and the line is
kept. An optional value that is absent, `null`, `""` or `"-"` is left empty
and adds nothing to the count.

| Count | The value |
| --- | --- |
| `strings_dropped` | a set `pid` or `ppid` that cannot be read as an unsigned decimal integer from 0 to 4294967295 |
| `strings_dropped` | a set `user` of another JSON type, or not of the shape `process.user` takes above |

Only newline-terminated lines count toward `lines_read` and `input_bytes`.
`observe import` reads the regular input file whole, up to 256 MiB
(`maxInputBytes`), before mapping its lines.

## Identity and the log

An observation's id is `obs-` and the first 32 lowercase hex digits of a
SHA-256 digest. The hash takes `observation-id:process:1`, then the tenant,
project and source ids, the event time's seconds and nanoseconds, the
process id, parent process id, executable and user, in that order. Each
input is prefixed by its byte length in eight big-endian bytes. Numbers
are written in decimal (`ProcessID` in `internal/observe/process.go`).

Re-importing the same process content keeps its id. The log counts it as a
duplicate if its trust is unchanged and as a conflict if its trust changed.
Importing a file again refuses its bad lines again and writes another report
counting them. Every record this kind writes is schema `0.4` and names the
kind in `source.kind`. A log holds one kind per source. `observe import`
refuses a write that changes the kind for a source, tenant and project the
log already holds. [Observations](observations.md) describes the log.

## Trust

An unsigned descriptor may declare `TRUST_INDEPENDENT`. The operator vouches
that the agent can write neither the log nor the descriptor. With
`TRUST_INDEPENDENT`, `observe import` starts at `/`. It follows symbolic links
to directories and checks every directory it reaches. Group- or other-writable
directories must be sticky. In a group- or other-writable directory, root, the
directory's owner or the importing account must own each path entry. The
importer refuses an input file in that directory if it has more than one hard
link. The importer cannot identify the agent's account, so outside those
directories an input the agent's account owns can pass. It refuses symbolic
links at input names and rejects trailing separators and final `.` or `..`
elements before opening anything. Checks use mode bits and owner ids and ignore
access control lists. Group- or other-writable descriptors fail under any trust.
`coverage` prints the trust as `independent (unsigned descriptor)`.

## Coverage

A `process` path is observed when a live `host-process-events` source named
by the path holds its own `SUBJECT_KIND_PROCESS` observation whose subject
name equals the path's `name` byte for byte. The inventory refuses a path
`name` that fails `ValidExecutable`. Each source's `name` must equal the
path's `name`. The inventory refuses `server_address` on any of the path's
sources.

`coverage` prints a `refused process by` row for each process source whose
own reports count refused lines, live or not. It prints the rows in the
order the sources were given. Each row gives the total and the counts by
reason, with `no reason given` for refusals without one. It prints up to 16
reasons (`maxReasonsPrinted`) in byte order and counts the rest. A refused
row makes `coverage` exit 1.

An `undeclared process` row names an executable that a given process source
observed and that no `process` path declares. Sources that are no longer
live count too. `coverage` sorts executables by bytes and the sources within
each row by source id. It prints the first 256 executables (`MaxUndeclared`)
and counts the rest on one line as `undeclared process: N more executables not printed`.
An undeclared executable makes `coverage` exit 1 even when its row is cut.

`coverage` refuses a log if no descriptor given with that log matches a
process record's kind, source, tenant and project. For a
`host-process-events` source never heard, past its heartbeat or heard after
now, `coverage` prints an `unseen process by` row and exits 1 even if no path
names it. [Coverage](coverage.md) describes the map.
