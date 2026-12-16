---
title: Privacy
summary: What the plane records about a call, where each record goes and who can read it, how long it stays, and that nothing goes to the project.
type: explanation
covers: [internal/evidence/**, adapters/mcp/translate.go, adapters/mcp/answer.go, adapters/mcp/trace.go, internal/adapterkit/envelope.go, adapters/mcp/adapter.go, internal/gateway/authorize.go, internal/gateway/flow.go, internal/spool/**, adapters/otel/**, internal/trailfile/**, internal/metrics/**, internal/approvals/**, internal/holdjournal/**, internal/pause/**, internal/console/**, adapters/authzen/mapping.go, cmd/guardana-gateway/**, internal/observelog/**, internal/findinglog/**, internal/notify/**, internal/reaction/**]
---

# Privacy

The plane records what a call was about, not what it said. A tool call's
arguments and its result are recorded as hashes; the one piece of argument
text that can enter a record is a resource id the operator told the plane to
read out of them. The enforcement API records `side_effect_confirmation`
verbatim even with content capture off. Use this field for an opaque receipt
reference of at most 1024 bytes. A resource read's URI and a prompt's name
are kept as sent. Nothing turns content capture on in this build, and hidden
model reasoning is never stored
([ADR-0004](../adr/0004-evidence-and-privacy-defaults.md), invariant 9).
What the plane defends against is on the [threat model](threat-model.md)
page.

## What an evidence event holds

Every call the plane can name leaves a trail of events
([evidence](evidence-and-the-spool.md)), with three exceptions: a read the
operator lets run unrecorded when the spool cannot take its events
(`evidence.on_unwritable: allow_reads`), a call refused because its
request id already has an open trail, and a call blocked because the sink
refused its first event. The MCP adapter and the pipeline fill them as below
(`adapters/mcp/translate.go`, `adapters/mcp/answer.go`,
`internal/evidence/event.go`).

Every event carries `event_id`, `kind`, `request_id`, `project_id`,
`tenant_id`, `occurred_at`, `schema_version`, the plane's `enforcement_mode`,
`prev_event_id` and, where the call belongs to a run, `run_id`, an id the
plane mints or, under `runs.dir`, the id of the run the operator opened.
`execution_id` is on the events of a call handed to execution.
The plane fills `prev_event_digest` with the SHA-256 of the previous line in
the chain, excluding the newline. Each `ACTION_PROPOSED` starts a chain with
an empty link. Only events a signed checkpoint seals are tamper-evident,
within the limits of [ADR-0096](
../adr/0096-the-trail-is-hash-linked-and-sealed-by-signed-checkpoints.md).

`ACTION_PROPOSED` carries the envelope:

| Field | What this plane puts there |
| --- | --- |
| `request_id`, `occurred_at`, `project_id`, `tenant_id`, `environment` | an id the plane mints, the clock, and the configuration |
| `principal` | `id`, `type` and `tenant_id` from `listener.principal`, the plane's `tenant_id` when it names none; under `token_file`, the `id` the call's bearer token names and authentication strength `bearer`, never the token |
| `agent` | `id`, `framework` and `version` from `listener.agent` |
| `action` | `kind` (`tool`, `resource` or `prompt`), `name` (the tool's name, the resource's URI or the prompt's name), `protocol` `mcp`, the effect class, and `provider`, the upstream's name |
| `resource` | the override's `type`, and `id`: the string or number at the override's `resource_from` pointer into the arguments, none for another value, the URI of a `resources/read`, or the name of a `prompts/get`; the upstream's `tenant_id` and `environment`. An action name or resource id refused as over-long is recorded as `overlong:sha256:` and the hex SHA-256 of what was sent, and a called tool name, prompt name or resource URI that quotes a credential the plane holds, cannot be scanned or starts with `withheld:sha256:` is recorded as that prefix and the hex SHA-256 of it, in the action name and, for a read, the resource id; the upstream receives it as called |
| `destination` | the override's trust zone, when it names one |
| `arguments` | `canonical_hash` only: a SHA-256 of the canonical arguments |
| `trace_id`, `span_id` | the trace id and the parent id of a version `00` `traceparent` in the request's `_meta`, the client's claim; empty without one |
| `context.tags` | `mcp.client=` with the name and version the client reported, `mcp.protocol_version=`, and the plane's flow tags: whether the run took in untrusted content, and the highest sensitivity it read, or `flow.v1.state=uncomputed` when the plane kept no run state for the call |

Left empty by this plane: `principal.authn_strength`
and `attributes`, `agent.instance_id` and `model_ref`, `delegation`,
`resource.labels`, `destination.host`, `data`, `arguments.redacted_preview`,
`schema_ref` and `redaction_profile`, and every other `context` field.

`POLICY_DECIDED` and `ACTION_BLOCKED` carry a decision: the verdict, the
reason codes, the ids of the rules that matched, the obligations as the
policy wrote them, the action digest, the bundle digest, timings, and, when a
decision point was asked, its identifier. On a block of the enforcement
point's own, `ACTION_BLOCKED` carries that point's decision instead: the same
digests, and no rule ids, obligations or identifier.

`APPROVAL_REQUESTED`, `APPROVAL_DECIDED` and `APPROVAL_EXPIRED` carry the
approval: its ids, the action digest, the bundle digest, its state and times,
and on an answer the `approver_id` and the optional `--reason` exactly as the
approver typed them.

`ACTION_STARTED` carries no payload. `ACTION_COMPLETED` and `ACTION_FAILED`
carry the result: its status, when it started and ended, the protocol's own
status (`ok`, `isError`, `input_required` for an upstream that asked for input, `timeout`, `error`, `unhashable` for a result that
cannot be encoded, whose status is then `UNKNOWN`, or a JSON-RPC error code,
each after `withheld:` when the answer quoted a credential the plane sends and
the agent was given a fixed answer instead), a
SHA-256 of the result's JSON encoding when there was one, and the digest of
the bytes that were sent. Neither an error message from the upstream nor any
part of the result is kept (`resultOf` in `adapters/mcp/answer.go`). An
`ACTION_FAILED` for a call that was never sent carries the status `BLOCKED`
and the code that stopped it, and no digest of sent bytes.

This plane writes no `POLICY_RELOADED` and no `FINDING_RAISED`.

A hash is not anonymity. Arguments or a result with few possible values, such as a month or a yes,
can be recovered by hashing each guess and comparing.

## Capture and reasoning

ADR-0004 lets an operator opt in to capturing content. This build has no
setting for it: the MCP adapter builds the arguments message with the hash
alone, the authorized envelope clears any preview
(`internal/gateway/authorize.go`), and the plane clears both previews and
their profiles from every event it hands the sink, whatever an adapter set
(`uncapture` in `internal/gateway/trails.go`). Capture is off, and nothing turns it on.
The collector that `collect` runs returns 400 for a log record with an
argument preview, a result preview or a redaction profile. Clearing those
fields would change the bytes the link covers. The refusal quotes no content
(`captured` in `adapters/otel/receive.go`).

Hidden model reasoning is never stored at any setting. MCP does not carry it
to the plane, no field of the contract holds it, and no adapter reads it.

## Where records go, and who can read them

| Where | What | Who can read it |
| --- | --- | --- |
| the plane's memory | a held request, its envelope and its decision; without `runs.dir`, the run state of each principal | the plane's process: a held request until its hold ends, a run's state until the plane stops |
| the runs directory, `runs.dir` | each run's record, its project, tenant, principal, agent, lifetime and the SHA-256 of its token's secret, and each root run's flow state | the operator's account, in a directory only it may write, until the operator removes them; under `approvals.authority: signed`, `records/` is the operators', each record also naming its signer's key id and the `records/` path, and `state/` the plane's |
| the spool, `evidence.dir` | every event, one framed JSON line each, until a collector accepts it or it is moved to `quarantine.log` | the plane's account: new files are `0600`; the directory must be the plane's account's and writable by no one else, and an existing segment or `quarantine.log` is refused when another account owns it or a group or others may write it |
| the collector at `export.endpoint` | every event, as the body of one OTLP log record, with its ids, kind and mode as attributes | whoever runs that collector and wherever it sends them; `https`, or a unix socket whose peer is `export.collector_uid`; never plaintext |
| the trail segments `collect` writes | every event the collector accepted, at least once | the account that ran `collect`: the directory is `0700` and each file `0600`; a directory the group or others may reach, a file they may write, or either of another account is refused |
| the new directory `guardana-gateway log backup <dir> <dest>` or `log restore <src> <dir>` writes | a full copy of trail events, observation records or findings, kept until an operator removes it ([back up and restore a log](../guides/back-up-and-restore-a-log.md)) | the account that ran it: directory `0700`, files `0600` |
| the approvals directory | per held call, the approval record and a projection: principal, agent, tool, upstream, resource type and id, effect class, rule ids, times | the plane's account: records are `0600`, and the directory is refused when another account owns it or others may write it; under `approvals.authority: signed` the plane writes them `0640` for an operators' group |
| the inbox, `approvals.inbox_dir` | per signed answer, the tenant, project, request and approval ids, both digests, the decision, its time, the optional reason and the signer's key id | the operators' group the directory admits; each answer is `0644` |
| the approvals page and `approvals list` | the projection, and the approval's state, ids, digests, expiry and approver; no arguments, no preview, no trail | the page: whoever holds its session, on `127.0.0.1` ([reference/console](../reference/console.md)); `approvals list`: any account that can read the approvals directory |
| the hold journal, `approvals.hold_journal_dir` | per hold, the trail's ids, the binding, the approval and its expiry; no envelope and no decision | the plane's account: entries are `0600` |
| the ledger, `ledger/` in the hold journal's directory | per spent or settled approval, the binding, the request and approval ids, the approver id the plane recorded and when | the plane's account: marks are `0600` |
| the floor directory, `policy.state_dir` | per bundle id, the serial, digest and `issuedAt` of the newest freshness statement taken, and the reason and prior value of the last reset | the plane's account: the directory is owner-only and its files `0600` |
| the other floor directories, `trust.floor_dir`, `pause.floor_dir`, `reaction.floor_dir` and `reaction.stops_floor_dir` | the serial and digest of the newest roster, signed pause file, route and stop list header taken, with the tenant and project for the pause file and the stop list, and the length and digest of the stop list part accepted | the plane's account, as `policy.state_dir` |
| the trust roster, `trust.roster` | per operator key, its subject, public key and grants | any account the file's modes let read it |
| the pause file | each entry's scope and its optional reason; a signed one also the tenant, project, its path, serial and signer's key id | the plane's account, and any account the file's and directory's modes let read it; under `approvals.authority: signed` the operator's account, never the plane's |
| the stop list, `reaction.stops` | per stop the tenant, project, run id, finding id, procedure, rule, times, scope and subject, a run, agent or principal id; per covered finding its id, tenant, project, run, scope and subject; per lift the scope, subject, a line number and its signature | the plane's account, and any account the file's and directory's modes let read it: a new list is `0600`, or `0640` under `approvals.authority: signed`, and the list is refused when another account owns it or its directory, or a group or others may write either; under `signed` it is refused when the plane's own account owns either, and its header and lifts also name the signing operator's key id, the project and the stop list's path |
| the decision point at `pdp.identifier` | the principal, the action, the resource with its id, the destination, the data labels and the ids; never the arguments, their hash or a digest | whoever runs it, and a proxy configured for it ([ADR-0017](../adr/0017-an-external-decision-point-can-veto.md)) |
| `/metrics` and `/healthz` | counts and states; `/healthz` also the mode, the bundle's id, version, digest and serial, its confirmation and expiry times, the id of every pause entry with the share of calls it covers, the ids of those that match no listed tool, and a signed pause's serial and floor; with a route, also the route's id, serial and digest, its floor's serial and digest, the stop list's `list_id`, state, age and stop list header's serial, and how many stops are active, how many match no call of the plane (a run the runs directory does not hold for the plane's project, or an agent, principal or tenant other than the listener's) and how many have a run whose record cannot be read, as counts, never ids; `health.socket` adds, under `approvals.authority: signed`, the plane's `plane_id`, and the subject and key id that signed the pause and, for each active stop up to 64, its entry id, scope, subject (a run, agent or principal id), run id, finding id, rule id and expiry, and the entry ids of those that match no call or whose run's record cannot be read (`unheld_entries`, `unread_entries`), and under `approvals.authority: signed` the subject and key id of the operators who signed the stop list's header and the route. No metric label carries an identifier, a digest or free text; `pipeline_blocks_total` is labelled with a reason code ([reference/metrics](../reference/metrics.md)) | anyone who reaches `health.address`, which takes no credential; `health.socket`, the plane's account and `health.socket_uid` |
| the observation log, `observe import --log` | per observation, its source and trust, times, the tool name and server address it names, and its correlation ids. Per connection from a proxy's log, the host, port, method, status, byte counts and the caller as logged. The caller may be an address or user name. Never a prompt, an output, reasoning, or a member of the proxy's line the descriptor does not map, such as a path, query, header or body | the operator's account, with an owner-only directory and `0600` files |
| the findings log, `supervise --findings` | per finding, the tenant, project, procedure, rule, verdict and the ids of the events and observations it cites | the operator's account, with an owner-only directory and `0600` files |
| notify's state, `notify --state` | The state stores the delivered keys, held calls' included, and the digest of the segmented log's `log_id` or the single file's first line. For a log of segments, `notify` records the number of the last sealed segment it read through in `log-read-through` only after a run with no errors or failed deliveries. `notify` refuses state from another log, so a new log needs a new, empty `--state` directory and `notify --init`. | the operator's account, with an owner-only directory and `0600` files |
| the program `notify` runs | each alert finding's record, one JSON line on standard input, or with `--format notice` a `notifier/v1alpha1` notice; with `--held`, a notice per held call (tenant, project, approval id, action digest, tool name, principal, expiry); never arguments, prompts or tool content | that program, and wherever it sends it |
| the webhook `notify --webhook` posts to | the same notices, with the `--auth-file` value and an `--hmac-file` signature | whoever runs the receiver and anyone it forwards to |
| the plane's log, on stderr | messages with ids such as `request_id`, `execution_id` and an upstream's name, and error text, never an upstream's or a collector's URL past its scheme and host, an upstream's error message, which is logged by its code, nor a transport error's text, which is logged by its type; header values are never printed | wherever the operator sends stderr |

The upstream server receives the authorized arguments, as it would without
the plane. A plane in `OBSERVE` sends the proposed ones.

## How long records stay

| Record | Removed when | What the operator does |
| --- | --- | --- |
| a spool segment | every record in it is accepted by the collector or moved to `quarantine.log` | nothing; `evidence.max_bytes` bounds what waits |
| `quarantine.log` in the spool | when an operator drains it; the plane never removes it, and its bytes count against the budget until then | stop the plane, then `guardana-gateway spool drain <dir> <out>`, which writes every record to a new file before it empties the quarantine |
| the trail segments | when an operator runs `prune` on sealed segments; at `--max-bytes` the collector takes nothing more and the plane blocks material calls | stop `collect`, then `guardana-gateway prune --through <n> <dir>`, which keeps each segment's tombstone: its lines, bytes and the digests of its first and last line |
| an approval record and its projection | once its approval has expired, whether it was consumed or not, by a sweep at a plane's start and every quarter of `approvals.ttl` while it runs, and when the plane settles a hold it lost | nothing; a sweep that fails is logged and counted under `approvals.sweep` in `/healthz`, and a directory left to grow refuses holds at `approvals.max_records` |
| a ledger mark | once it is older than `approvals.ttl`, by the same sweeps | nothing; the ledger refuses a mark past `approvals.max_records` |
| a run record and its root's state | when an operator prunes a tree whose every run expired | `guardana-control runs prune --expired-before <time> --archive <dir> <runs-dir>`, which copies the tree into a new archive first |
| a hold journal entry | when its trail can take nothing more | nothing |
| a pause entry | when an operator removes it; the file keeps no history | nothing |
| a stop list's line | never: lines are appended, and a lift ends a stop without removing it; a list is refused past 4 MiB or 20 000 lines | start a new list with `stops init --carry`, which keeps every unlifted stop, and restart the plane |
| the collector's copy, the log | as the operator's systems keep them | the operator's retention |
| the observation log and the findings log | when an operator prunes sealed segments, writing tombstones first. Every reader then says segments were pruned: `coverage` and `supervise` call the source's log not whole, and `react` and `notify` exit `1` for findings they did not read | run `guardana-gateway prune --through <n> <dir>` with no writer (`collect`, `observe import` or `supervise`) holding the log, or move the directory aside, with no writer running, to start a new log |
| notify's state | never | delete it; `notify --init` on a new state delivers every alert again |
| a `dev` state directory | never: it is left behind when `dev` stops | delete it |

No command finds or deletes the records about one person. A plane without an
authenticator records one configured principal for every call; under
`token_file` each call records the principal its token names. A person's
identity enters a record through what the operator configured, what
an approver or an operator typed, or what a call names: a resource id, a URI,
a tool or prompt name, the client's reported name.

## Nothing goes to the project

The binaries connect only to addresses the operator configures: the upstreams,
the collector, the decision point and its proxy, and, for `scenario run`, the
plane it tests. No address of the project or its authors is built into them,
and they send no usage data, crash report or update check.
