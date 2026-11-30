---
title: Runs
summary: The runs directory, what runs open, close, list and prune print and refuse, and what a plane with runs.dir does with a token.
type: reference
covers: [cmd/guardana-control/runs.go, cmd/guardana-control/runs_signed.go, cmd/guardana-control/runs_read.go, internal/runs/**, cmd/guardana-gateway/runs.go, cmd/guardana-gateway/doctor_runs.go, adapters/mcp/runs.go]
---

# Runs

A run is one agent task with its own flow state. Without `runs.dir` a plane
keeps one run per principal and agent in memory, up to `flow.max_runs`
(ADR-0021). With `runs.dir`, each call needs a run the operator opened there,
and flow state is kept on disk
([ADR-0034](../adr/0034-a-run-the-operator-opens-has-an-identity-of-its-own.md)).
It is `experimental`; [status.md](../status.md) is the inventory, and
[contracts.md](../contracts.md#the-runs-directory) gives the file formats.

## The directory

The directory must be the operator's and writable by nobody else: one another
user owns, a group- or world-writable one, one holding a link or a file that is
not the directory's, and one changed since it was opened are refused. A link
to it is followed; what it names is judged. `runs open` makes an empty
directory a runs directory; `runs close`, `runs list` and a plane refuse one.
A record, state or lock file another user owns or a group or the world
may write is refused when read; tokens naming it resolve as unreadable.
A temporary file left by a crash while making the directory is ignored.
Outside `signed`, write access to it is the authority to open and close runs: keep
the directory beside the approvals directory and back it up with it.

A plane reads records by id and writes only a root run's state under the
root's lock file. Several planes may share a directory because they never
lock it. The `guardana-gateway` binary holds no code that writes
a record.

## runs open

```
guardana-control runs open --project orders --tenant acme --principal-type service --principal agent-runner --agent orders-assistant --ttl 8h <dir>
```

Every flag but `--parent` is required. `--project` must be the plane's
`project_id`, and `--tenant`, `--principal-type`, `--principal` and `--agent`
what its listener resolves: `listener.principal.tenant_id` or `tenant_id`,
`listener.principal.type`, `listener.principal.id`, or the `token_file` bearer
token's, and `listener.agent.id`. A token of another identity is refused, so two
projects' planes sharing a directory and an identity never
serve each other's runs. `--ttl` is a duration from `1m` to `720h`.

`--parent <run id>` opens a run under an open run of that project and
tenant. They share the parent's root and flow state, because data moves between
them in ways the plane does not see. A child ends no later than its parent:
a `--ttl` past the parent's `expires_at` exits 1 naming both times. Closing a parent closes none of its
children; under `signed`, see below.

It prints four lines:

```
run_id: run-1fc2d3dc0e76763df08dbc2eb4cc6bdb
root: run-1fc2d3dc0e76763df08dbc2eb4cc6bdb
expires_at: 2026-10-01T20:20:27.423572Z
token: run-1fc2d3dc0e76763df08dbc2eb4cc6bdb.<the secret, 43 characters>
```

The token is the run id, a dot and a secret. The directory keeps only the
secret's SHA-256, so this is the token's one copy; a lost token leaves a run
to close and another to open.

## runs close and runs list

`runs close <dir> <run-id>` prints `closed <run-id>`. Closed runs, unknown runs and malformed ids each exit 1. A closed run's token is refused at the
next request or message, and a call that passed the listener before the close
still runs. A plane with a route also stops an open run without closing it:
a stop from a confirmed finding refuses the run's later calls `RUN_STOPPED`
until it expires or is lifted ([reaction.md](reaction.md)).

`runs list <dir>` prints one run a line: its id, `open`, `closed` or `expired`
by this machine's clock, then `root`, `project_id`, `tenant_id`, `principal_type`,
`principal_id`, `agent_id`, `opened_at` and `expires_at`, each followed by its
value. It prints no token and no hash. Past 1000 runs it stops, says so on
stderr and exits 1.

`runs prune --expired-before <time> --archive <dir> <runs-dir>` removes the
trees whose every run expired before the RFC 3339 time, which may not be in
the future, and prints `pruned <root>` for each. An archive path that is the
runs directory or under it, through any link or mount, or whose place cannot
be judged, is refused, and nothing is created or removed. It first creates
the archive, a new owner-only directory, and syncs it before any tree is
removed; for an unsigned runs directory the archive holds each tree's records
and state, and for a signed one a `records/` directory alone, with the marker
and the records, which `runs list` reads and no plane opens. A tree whose
root is live is left alone, whatever its children. One whose root expired
is kept, named on stderr, and the command exits 1 when a run under it expires
later, a plane holds its state lock, or a file of it cannot be read; a record
that does not decode refuses the whole prune.

No command repeats a token, or a value given as a run id that is not one.

## A signed runs directory

Under `approvals.authority: signed` the directory holds `records/`, owned by
the operators' account, mode `0750`, its records `0640`, and `state/`, owned
by the plane's account, mode `0700`, and nothing else
([ADR-0076](../adr/0076-a-signed-plane-takes-a-run-only-from-an-operators-signature.md)).
`runs open` with `--key <operator key> --roster <roster>
--root-key <root public key>` makes an empty directory one, giving
`state/` to the account that ran it: `chown` it to the plane's account, and
put that account in `records/`'s group. `records/` and its records take a
setgid runs directory's group if the account running `runs open` is in it,
or `runs open` refuses. A plane refuses an unsigned directory and a
`records/` or record its own account owns, and will not start when that
account may write `records/` or a directory on its path.

Each record is a `3.0` envelope an operator granted `operate` signed for the
run's tenant and project and for one `records/` path
([contracts.md](../contracts.md#the-runs-directory)); planes using one path
on two hosts must differ in tenant or project, or a copy between them
counts. With the three flags (`runs close` adds the plane's `--tenant` and
`--project`), `runs open` and `runs close` check the parent and the record a
close replaces as a plane would, refuse one that fails, and say on standard
error what they signed. Without `--key` both refuse the directory, naming
the flags. `runs list` reads it as any directory; `runs prune` removes
records only. `supervise` and `react` take a record only as a plane would,
given its `--roster`, `--root-key`, `--tenant` and `--project`.

A record that is unsigned, signed for another directory, of another tenant
or project, or by a key the roster does not grant `operate` refuses its calls
as `unreadable`. When the plane takes a closed record, at a call or start,
it writes the close into `state/`, and the open record put back is refused
as `closed`. So is a child it never admitted
(`state/<id>.seen`) once an ancestor's close is carried
([ADR-0079](../adr/0079-a-signed-plane-admits-a-child-only-if-it-saw-it-before-its-parents-close.md)).
Starts refuse over 65,536 records until `runs prune` archives enough. `/healthz` counts under
`runs.signed` the records judged, each refusal cause, the closes carried and
`carry_failed`, held per plane; `doctor` counts records by state and signer.

## What a plane does with a token

| Listener | Where the token comes from | A token that does not resolve |
| --- | --- | --- |
| `stateless_http`, `stateful_http` | the `Run-Token` header of every request, on every method | `401` with `WWW-Authenticate: Run-Token` and one body whatever the cause, before the protocol library reads the request; the origin check and an authenticator answer first |
| `stdio` | `run --run-token-file <file>`, read once at start; the file must be this user's and readable by nobody else | refuses the start |

Every message is judged again, so a run closed or expired while a session or a
process serves it is refused with the JSON-RPC error `-31102`, and nothing is
admitted. `_meta`, any other header and the envelope's `context.run_id` never
select a run. Refusals are counted by cause, `missing`, `malformed`,
`unknown`, `identity`, `closed`, `expired` and `unreadable`, in
[metrics.md](metrics.md) and under `runs` on `/healthz`.

A call reads its root's state once and is decided under it; what its result
brings in is written to the root before `ACTION_STARTED`. A state the plane
cannot read or write, or whose lock another holder keeps too long, blocks the
call in every mode, `OBSERVE` included, with `EVIDENCE_UNAVAILABLE` unless a decision already blocked it. A held call resumes only from the run it was held
under. `ACTION_PROPOSED` names the root in the tag `flow.v1.root=`.

A stateful HTTP session is bound to its principal and agent, not to a run:
each call in it is judged under the token it presents, but a token of another
run of the same principal and agent can read the session's stream or end it by
its id.

`dev` and `scenario run` serve local runs only; `dev` refuses `runs.dir`.

## Runs an earlier release opened

A record from before `project_id` is of `schema_version` `1.0` and names no
project. It is never read as any project's run: its token is refused as
`unreadable`, a stdio plane refuses to start on it, `runs list` refuses its
directory, and `runs close`, `runs open --parent` and `react` refuse that
run.

`runs list` and `supervise` under a procedure that reads children refuse any
directory with a `1.0` record. Reopen every run with `runs open --project` in
a new, empty directory and point `runs.dir` there. Remove the old directory
once no plane names it.

A reopened run starts with clean flow state; what an agent took in under
the old run goes unmarked. End each agent's task and start a new one under
the new run, never handing an agent a new token mid-task.
