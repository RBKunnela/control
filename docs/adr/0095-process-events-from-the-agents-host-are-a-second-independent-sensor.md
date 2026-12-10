# ADR-0095: Process events from the agent's host are a second independent sensor

Status: accepted
Date: 2026-12-03

Corrected: To roll back a process import, restore the observation log copied
before the upgrade. That log holds every source in its project. The
breaking-change check ignores `observe/v1alpha1`. The importer keeps a valid
`user` as written and drops any other `user` value while keeping the line.
`supervise` refuses process sources, so no finding rests on one in this
release. `coverage` refuses an inventory whose `process` name is not an
absolute, clean path. A valid path reads `not covered` until a process source
observes it. A native audit or eBPF format would tie the importer to one
program's output. The status page lists host process events as `experimental`.

## Context

Observations come from two kinds. `otel-genai-traces` comes from the
agent's own runtime. `egress-access-log` comes from a proxy's log
(ADR-0069) and is the first kind that may declare `TRUST_INDEPENDENT`.
The status page lists host process events as planned.

ADR-0069 said a second importer would need only a row in the kinds
table in `internal/observe`. It also needs changes to the descriptor
version check, which names only egress, and the record codec, which
checks each subject kind.

The inventory already declares `process` paths by `name`. Coverage
matches every non-egress path against tool subjects. A traced tool with
the same name therefore counts as observing a process path.

## Decision

1. **Kind `host-process-events`.** The importer reads JSON lines. The
   descriptor maps time, process id, parent process id, executable and
   user to top-level log members. The importer keeps the user as the log
   wrote it. Time and executable are required. The importer reads only
   mapped members.
2. **Content.** The importer reads only the members the operator maps. It
   skips arguments, environment and working directory left outside the
   mapping. A command line can carry a secret (invariant 9). A command line
   with whitespace fails the account check when mapped to `user`. A command
   line mapped as the executable becomes the subject name, arguments
   included. The importer cannot tell it is a command line. The operator
   must map a member that holds only the executable.
3. **Versions.** A descriptor is `0.3` exactly when it carries the process
   mapping. A record is `0.4` exactly when it carries a process or is an
   import report naming kind `host-process-events`. Readers accept every
   earlier version unchanged.
4. **Subject kind `SUBJECT_KIND_PROCESS = 5`.** The executable is the
   subject name and must be an absolute, clean path. The importer refuses
   a line with an invalid executable path and counts it under its reason.
5. **Identity.** The id is `obs-` followed by 32 hex digits of a SHA-256
   hash in the domain `observation-id:process:1`. The hash covers tenant,
   project, source, event time, process id, parent process id, executable
   and user. A re-import yields the same ids.
6. **Trust.** As with egress, an unsigned descriptor may declare
   `TRUST_INDEPENDENT`. The operator declares that the agent can write neither
   the log nor the descriptor. Under this trust, `observe import` walks from
   `/`, following symbolic links and checking every directory it reaches.
   After a symbolic link, `..` names the resolved target's parent, as in
   the kernel. Group- or other-writable directories must be sticky. Each
   path entry there must belong to root, the directory's owner or the
   importing account. An input file there with a second name is refused,
   since another account could hard-link a file it does not own at the
   input name. The importer refuses symbolic links at input names, trailing
   separators and final `.` or `..` elements. Checks use mode bits and owner
   ids and ignore access control lists. Group- or other-writable descriptors
   fail under any trust. Until descriptors are signed (planned), a finding
   that relies on this trust is at most `suspected`.
7. **Runs.** A process names no run in this release. `supervise` refuses
   both process sources and run-less egress sources.
8. **Coverage.** A `process` path is observed when a live source it names
   holds a process event whose executable matches the path's `name`.
   The inventory requires an absolute, clean path as the process `name`.
   It rejects `server_address` on any source named by a process path.
   Tool subjects no longer count for a process path.

## Security / compatibility impact

The wire changes add an enum value, a process message and a descriptor
member to `observe/v1alpha1`. `buf breaking` stays clean.

Release 0.20 refuses a `0.4` record as damaged and a `0.3` descriptor
as an unknown version. To roll back after a process import, remove that
source's log first. The upgrade guide documents this step.

After the upgrade, a process path previously covered by a tool with
the same name reads not covered until a process source observes it.
The changelog records this correction.

## Alternatives considered

- A tool's native format, such as an audit log or an eBPF tool's JSON,
  would put a vendor's format in the core (invariant 7). A converter
  to the JSON-lines mapping lives outside the core.
- OpenTelemetry logs with `process.*` attributes would tie the host
  sensor to the agent's own telemetry pipeline. The host sensor is meant
  to be independent of that pipeline.

## Consequences

This amends ADR-0069's consequence about a row of the table. A new kind
also adds its versions, subject kind, id domain and coverage match.

Operators use a mapping to feed the importer from their host's audit or
process tooling. The reference page includes an example mapping.

## Validation

Test each mapping member and each refusal. Check that content members
are absent and ids stay stable across a re-import. Test that a writable
input is refused under independent trust. Check version gates in both
directions and the inventory's refusals. Verify that process subjects
count for process paths and tool subjects do not. Fuzz the importer.
