---
title: Approvals and the held request
summary: What the enforcement point holds when a call needs an approval, what a retry must equal to resume it, and the ways a hold ends.
type: explanation
covers: [internal/gateway/approve.go, internal/gateway/resume.go, internal/gateway/approvals.go, internal/gateway/ledger.go, internal/gateway/reconcile.go, internal/gateway/trails.go, internal/core/approval/**, internal/approvals/**, internal/holdjournal/**]
---

# Approvals and the held request

A call that needs an approval is answered at once with a pending state, and
what the enforcement point holds is not the connection but the request: its
envelope, its decision, the approval it minted and where its trail stands. A
retry that is the same request again resumes it; the approval is consumed
once, binds to one action digest under one bundle, and expires
([ADR-0013](../adr/0013-mcp-interception-approvals-and-modes.md),
[ADR-0011](../adr/0011-contract-corrections-before-publication.md)).

[ADR-0016](../adr/0016-approval-providers-and-the-lost-hold.md) says what
becomes of a hold the plane loses, and
[ADR-0073](../adr/0073-an-approval-counts-only-as-the-plane-judges-it.md)
which answer counts.

## One held request, end to end

```mermaid
sequenceDiagram
    accTitle: One held request, end to end
    accDescr: The call is held and the agent told it is pending; an approver answers in the store; the agent's identical retry is decided again, the answer is checked and spent once in the plane's ledger, and only the authorized bytes reach the upstream.
    participant Agent
    participant Point as Enforcement point
    participant Store as Approval store
    participant Ledger as Plane's ledger
    participant Approver
    participant Upstream
    Agent->>Point: the call
    Note over Point: REQUIRE_APPROVAL, or an allowed material call under APPROVE
    Point->>Point: ACTION_PROPOSED, POLICY_DECIDED, APPROVAL_REQUESTED on the trail
    Point->>Store: Hold(the request, under its binding)
    Point-->>Agent: pending, with approval_id, action_digest, expires_at and retry_after
    Approver->>Store: Answer(approval_id, APPROVED, approver_id)
    Agent->>Point: the same call again
    Note over Point: decided again, matched to the hold on binding, labels, context and decision
    Point->>Store: Find(binding)
    Store-->>Point: the answer, a claim
    Note over Point: checked field by field against the enforcement point's own record
    Point->>Ledger: Spend(binding, request_id, approval_id), once
    Point->>Point: APPROVAL_DECIDED, ACTION_STARTED on the held trail
    Point->>Upstream: exactly the authorized bytes
    Upstream-->>Point: the result
    Point->>Point: ACTION_COMPLETED
    Point-->>Agent: the result
```

Sources: `internal/gateway/approve.go`, `internal/gateway/resume.go`,
`internal/gateway/approvals.go`.

The approver's step happens in another process. `approvals.authority`, with
no default, names where answers come from: `directory`, a directory the
approval commands write and the plane checks field by field
([reference/cli](../reference/cli.md),
[reference/configuration](../reference/configuration.md)); `signed`; or
`memory`, which nothing outside the process answers, so `APPROVE` refuses it. What the agent is told on the wire
is on [the MCP gateway](mcp-gateway.md) page.

## Who may approve

**Under `directory`, write access to the approvals directory is the approval
authority.**
`approver_id` on an answer is an unauthenticated claim, worth what the
directory's permissions are worth, and nothing in the plane treats it as an
identity. The directory is refused at open when another account owns it or a
group or the world may write it, and each record is written `0600`.

**Under `signed`, only a roster operator granted the call's project
approves**, by a signed `approval-answer/v1alpha1` in `approvals.inbox_dir`
that names the hold member for member, signed by `approvals approve --key`; a
claim for a signed hold is refused, and the console answers none. Any valid
rejection wins over files the plane could not judge; without one, such a file
leaves the call `INDETERMINATE`. The plane reads and prunes only an inbox its
own account owns: under the sticky bit the owner may remove any answer, a
rejection among them
([ADR-0073](../adr/0073-an-approval-counts-only-as-the-plane-judges-it.md)).

A writer of that directory chooses nothing else. A record carries no trail,
position, envelope, decision or spent mark, so a forged record cannot graft
events onto a trail or spend an approval. Beside each record sits a projection for a person to read, which the
plane never reads back as truth.

## A hold the plane loses

A hold does not survive a restart, and the window between a request and an
answer is as long as a person takes, so a plane that dies holding a call
is an ordinary event. The plane therefore keeps its own
journal of its own holds, in its own directory, under its own lock, written by
no other process: `approvals.hold_journal_dir`. It is as trusted as the
evidence — whoever can write it can already write the
evidence.

An entry is recorded after `APPROVAL_REQUESTED` is appended and before the
agent is told pending, and every append that moves that trail further is
preceded by a flip out of `held`. So an entry that reads `held` proves the
trail stands at its request for approval and can still be closed. At its
next start the plane reads the journal and closes each of those trails:

| What the store says about the record | On the trail | Then |
| --- | --- | --- |
| an approver approved it, and it passes the same field checks a live resume makes | `APPROVAL_DECIDED` with the answer, then `ACTION_BLOCKED` with `DENY` and `APPROVAL_NOT_RESUMED` | settled not resumed in the ledger, record forgotten |
| an approver rejected it | `APPROVAL_DECIDED` with the answer, then `ACTION_BLOCKED` with `DENY` and `APPROVAL_REJECTED` | the same |
| nobody answered, the record's expiry has passed, the store marks the record expired, or there is no record and the approval the plane minted has expired | `APPROVAL_EXPIRED`, then `ACTION_BLOCKED` with `DENY` and `APPROVAL_EXPIRED` | the same |
| the store cannot be read, has no record before that expiry, or answers with a record the checks refuse, an approval with no approver, or a state no answer has | `APPROVAL_EXPIRED` with the plane's own approval, then `ACTION_BLOCKED` with `INDETERMINATE` and `APPROVAL_STATE_UNKNOWN` | the same |

The call is never run: it was answered pending long ago, and running the
effect now serves nobody. The closing events carry the restarted plane's mode
and state that the call was not run, not that this plane enforced anything.
An approver whose answer arrives after a restart answers again, and the close
says why.

Three things that pass are reported rather than guessed at, and each is
counted on `/healthz`:

| What a pass met | What it does | Where it shows |
| --- | --- | --- |
| an entry left `resuming` or `closing` by a plane that stopped mid-close | nothing: what landed on that trail is not something this plane can say | `holds_unmeasured`, and `doctor` names it |
| an entry that will not decode | nothing, and the pass is not complete | `holds_unmeasured`, `reconcile_incomplete` |
| more journal entries than `approvals.reconcile_max` | the pass stops and reports itself unmeasured rather than done | `reconcile_incomplete` |

A plane that cannot write a held trail's closing record before
hand-out, or move a journal entry that may stand out of `held`, leaves that
trail open, reserves its request id until restart so no other call writes under
it, and counts it in `held_trails_left_open`; after hand-out it counts
`sink_failures_after_effect`. The next start reports its entry, if any.

**A plane under `memory` keeps no hold journal and does not close a hold it
loses.** The other two authorities require `approvals.hold_journal_dir`, and
`doctor` and `/healthz` both say it out loud.

## What is held, and by whom

| Kept by | What | Used for |
| --- | --- | --- |
| the pipeline, in memory | the held request: its identifiers, the approval it minted, the envelope, the decision `POLICY_DECIDED` recorded, the binding, where the trail stands, the expiry | what a retry is compared with, and what resumes; every answer is checked against it field by field |
| the approval store | the file store: one record per held request, under its binding, holding the approval, request id, authority, tenant and project, never an envelope, a decision or a trail; the memory store: the whole hold, in the plane's memory | which holds are kept; outside `signed`, the answer |
| the ledger, beside the journal | a mark per approval spent or given up | spending once |
| the hold journal, outside `memory` | one entry per hold: the trail's identifiers and position, the binding, the approval and the expiry | closing a hold this plane lost to a restart |
| the agent | `approval_id`, `action_digest`, `expires_at`, `retry_after` | retrying the same call after `retry_after` |

The store answers which of its records are still there and whether one was
approved; it never defines what was held. A record the pipeline does not hold
resumes nothing.

## The binding

| Value | Computed as | Covers |
| --- | --- | --- |
| action digest | `canon.DigestV1` of the authorized envelope with the authorized arguments | project, tenant and environment; principal, agent, delegation, action, resource and destination; the authorized arguments. Not `schema_version`, the identifiers and timestamps, the data labels, the run context, or the `arguments` message itself, its `canonical_hash`, `redacted_preview`, `schema_ref` and `redaction_profile`, which the authorized bytes stand in for |
| binding | `canon.ApprovalBinding` of the action digest and the bundle digest | one action under one policy bundle: an approval is never replayed against changed parameters or a bundle the approver did not see |

`approval.Bind` refuses what `canon.DigestV1` refuses and a bundle digest that
is not `sha256:` and 64 lowercase hex digits, and hands out neither value on a
refusal, so a caller can never store an approval against a digest beside a
refused bundle.

## What a retry must equal

The digest leaves out the identifiers and timestamps, which differ between
attempts, and the arguments' hash and preview, since it covers the arguments
themselves. The pipeline neither requires those to change nor compares them.
What it compares:

| Compared | With | If it differs |
| --- | --- | --- |
| the binding | the hold's: same action digest, same bundle digest | a new request, held anew with a new approval |
| the data labels and the run context without the plane's flow tags | the held envelope's, the two fields the digest leaves out that an approval was given under | a new request, held anew |
| the fresh decision | the held one, in verdict, action digest, rule ids and obligations, because the trail has room for one `POLICY_DECIDED` | held anew as a request of its own; a delegation that expired or a bundle that went stale in between is a block the kernel makes before any of this |
| the approval the store answers | the enforcement point's record: same `approval_id` and `request_id`, state `APPROVED` with an `approver_id`, not multi-use, expiry no later than the enforcement point minted and after now | see the checks below |

Two requests that differ only in the labels or the context share a binding,
so the store holds every request under a binding and the pipeline picks the
one the retry equals, oldest first.

## The states of a held request

```mermaid
stateDiagram-v2
    accTitle: The states of a held request
    accDescr: A held request runs once when an approved retry consumes its approval, or ends expired, rejected, refused or lost, and every path ends with its trail closed but a lost hold's, which the next start closes only from a journal entry it can read and close.
    [*] --> held: APPROVAL_REQUESTED written, the hold kept and stored
    held --> held: a retry before an answer is told the same approval_id again
    held --> running: an approved retry consumes the approval once, APPROVAL_DECIDED then ACTION_STARTED
    held --> expired: expires_at passed before a retry resumed it
    held --> rejected: a retry finds the approver said no
    held --> refused: the store would not keep the hold, or MaxHeld holds stand
    held --> lost: the plane stopped while the request was held
    running --> closed: ACTION_COMPLETED or ACTION_FAILED
    lost --> closed: the next start reads its journal entry and writes the closing events
    lost --> [*]: no journal, or an entry the start cannot read or close, leaves the trail open
    expired --> closed: APPROVAL_EXPIRED, then ACTION_BLOCKED with APPROVAL_EXPIRED
    rejected --> closed: APPROVAL_DECIDED, then ACTION_BLOCKED with APPROVAL_REJECTED
    refused --> closed: APPROVAL_EXPIRED, then ACTION_BLOCKED with EVIDENCE_UNAVAILABLE
    closed --> [*]
```

Sources: `internal/gateway/approve.go`, `internal/gateway/resume.go`,
`internal/gateway/trails.go`, `internal/gateway/approvals.go`,
`internal/gateway/reconcile.go`.

| How the hold ends | On the held trail | The call that arrives gets |
| --- | --- | --- |
| an approved retry | `APPROVAL_DECIDED`, `ACTION_STARTED`, then the closing event; the approval is spent before the event is written, so two retries cannot both write it | the upstream's result, sent with exactly the authorized bytes |
| an approved retry whose approval expires before the call is handed out | `APPROVAL_DECIDED`, then `ACTION_BLOCKED` with `DENY`, `APPROVAL_EXPIRED`, or `ACTION_STARTED` and `ACTION_FAILED` naming it when the expiry passed during that append; the approval stays spent | `DENY`, `APPROVAL_EXPIRED`, and nothing is sent |
| an approved retry whose bundle went stale, or was replaced, before the call is handed out | before the consume, this call's own trail: `ACTION_PROPOSED`, `POLICY_DECIDED`, `ACTION_BLOCKED`, nothing spent and the hold kept; after it, `APPROVAL_DECIDED` then `ACTION_BLOCKED`, or `ACTION_STARTED` and `ACTION_FAILED`, and the approval stays spent | `INDETERMINATE`, `POLICY_STALE`, and nothing is sent; a retry under a newer bundle is held anew |
| the next identical call after the held one ran | its own trail: `ACTION_PROPOSED`, `POLICY_DECIDED`, `ACTION_BLOCKED` | `DENY`, `APPROVAL_ALREADY_USED`: the approval was spent, which does not by itself say the earlier call ran ([reference/reason-codes](../reference/reason-codes.md)); once the spent approval has expired, the same call is held anew |
| it expired before a retry resumed it, answered or not | `APPROVAL_EXPIRED`, `ACTION_BLOCKED` with `DENY`, `APPROVAL_EXPIRED`; written by the next call that opens a trail, at most `maxSweep` holds per call, before the request id is freed | a retry after the expiry is a new request with a new hold |
| a retry finds the approver rejected it | `APPROVAL_DECIDED` with the answer, `ACTION_BLOCKED` with `DENY`, `APPROVAL_REJECTED`; a rejection that fails a check below is recorded as the enforcement point's own approval, `APPROVAL_EXPIRED`; a rejection nobody retries after is closed at the expiry like an unanswered hold | that block |
| the agent gave up on its retry before the approval was consumed or the call handed out | this call's own trail: `ACTION_PROPOSED`, `POLICY_DECIDED`, `ACTION_BLOCKED` with `INDETERMINATE`, `EVIDENCE_UNAVAILABLE`; nothing is spent and the hold stands; after the consume, the execution is aborted unsent and the approval is spent | nothing: the agent is gone |
| the store would not keep the hold, or `MaxHeld` holds stand | `APPROVAL_EXPIRED`, `ACTION_BLOCKED` with `INDETERMINATE`, `EVIDENCE_UNAVAILABLE`: the window it opened is closed first, since nothing else may follow a request for approval | that block |
| the hold was dropped or resumed before the flip to running, or the store or the ledger cannot answer | this call's own trail: `ACTION_PROPOSED`, `POLICY_DECIDED`, `ACTION_BLOCKED` with `INDETERMINATE`, `EVIDENCE_UNAVAILABLE` | that block |
| the trail cannot be written | nothing more: the block is not recorded either | `INDETERMINATE`, `EVIDENCE_UNAVAILABLE` |
| the plane stopped while the request was held | at its next start: `APPROVAL_DECIDED` with the answer and `ACTION_BLOCKED` with `APPROVAL_NOT_RESUMED` or `APPROVAL_REJECTED`, or `APPROVAL_EXPIRED` and `ACTION_BLOCKED` with `APPROVAL_EXPIRED` or `APPROVAL_STATE_UNKNOWN`; nothing at all under `memory` | nothing: that connection was answered pending long ago, and a later identical call is held anew or, if the plane had spent the approval, refused `APPROVAL_ALREADY_USED` until it expires |

A consumed approval stays consumed when the upstream call then fails, because
the effect may have happened; that failure is a new request.

## What is checked before the held request runs

The enforcement point never trusts the store's answer: it judges only its
minted approval by approval and request id, and records `reason` and
`approver_id` as given. Each refused close first gives up the approval in the
ledger; a spend landing first answers `DENY`, `APPROVAL_ALREADY_USED` on the
retry's own trail and closes nothing. A closing retry losing its take is held
anew.

| The answer | What happens |
| --- | --- |
| pending, approved without `approver_id`, counted multi-use, or decided never, at no valid time, before `requested_at` or in the future | the hold waits; the retry is told the same `approval_id` |
| missing or filed under another request | held anew |
| two records of the minted approval, unnamed state, a store or ledger that cannot answer, or a ledger refusing the give-up mark | this call's trail blocks `INDETERMINATE`, `EVIDENCE_UNAVAILABLE`; the hold stands; at expiry the sweep closes it `APPROVAL_EXPIRED` |
| expired or without a valid expiry, of a readable major | the held trail closes `DENY`, `APPROVAL_EXPIRED` |
| approved, rejected or expired of another major, or with another `requested_at`, refused `approver_id` or later expiry | the held trail closes with the plane's own approval, expired, `INDETERMINATE`, `EVIDENCE_UNAVAILABLE` |
| another action or bundle digest | the same close with `DENY`, `APPROVAL_DIGEST_MISMATCH` or `APPROVAL_BUNDLE_MISMATCH` |
| rejected, passing checks | `APPROVAL_DECIDED`, then `DENY`, `APPROVAL_REJECTED` |
| approved, passing checks | spent in the ledger, then `APPROVAL_DECIDED` and `ACTION_STARTED` once running; an earlier spend answers `APPROVAL_ALREADY_USED`; an earlier give-up holds the retry anew under a new approval; a spender losing its take to the sweep blocks `INDETERMINATE`, `EVIDENCE_UNAVAILABLE` on its own trail |

**Expiry is judged up to four times.** The store's answer is checked before
spending; expiry is checked again by clock with the pause state just before
writing `ACTION_STARTED`, once an opened run's state is raised, and right
after. A journal or sink slow enough to let the approval expire in between
blocks before `ACTION_STARTED` with `DENY`, `APPROVAL_EXPIRED`; after it,
execution aborts with `ACTION_FAILED` naming `APPROVAL_EXPIRED`. The approval
stays spent. A pause read at the first clock check takes precedence as the
plane's own cause. The adapter's time after hand-out is not covered
([ADR-0027](../adr/0027-expiry-at-hand-out-and-an-unreadable-lost-hold.md)).
The bundle is checked before spending and at the three clock checks; a stale
or replaced bundle spends nothing
([ADR-0055](../adr/0055-a-call-is-handed-out-only-while-its-policy-stands.md)).

## An approval is spent once

The plane marks spends and give-ups in `ledger/` inside
`approvals.hold_journal_dir`. Refused closes and swept expiries mark the
approval `not resumed`. One compare-and-swap lets either the spend or give-up
land. No approvals directory file says an approval was spent. A lost ledger
only turns `APPROVAL_ALREADY_USED` into a new hold.

## Bounds

| Setting | Bounds | Past it |
| --- | --- | --- |
| `approvals.ttl` | time to answer and consume, added to the hold's clock reading for `expires_at` | expired |
| `approvals.retry_after` | agent retry wait, rounded up to whole seconds over MCP | retry before an answer is told to retry again |
| `approvals.max_held` | unclosed holds, an unswept expired hold among them | hold refused with `EVIDENCE_UNAVAILABLE` |
| `approvals.max_held_per_run` | unexpired holds per opened run, 16 by default, read only with `runs.dir`, below `approvals.max_held` | hold refused with `EVIDENCE_UNAVAILABLE` |
| `approvals.max_open` | unclosed executions handed out | fresh and resumed calls block `EVIDENCE_UNAVAILABLE` |
| `maxSweep` | expired holds one call closes on its way in; the sweep gives each approval up first and closes spent holds `DENY`, `APPROVAL_NOT_RESUMED` | the rest wait for the next call |
| `approvals.max_records` | directory records and journal entries; needs room for a mark per hold ending within one approval lifetime, beside spends | a hold is refused, and a listing says it is incomplete. Spends block `INDETERMINATE`, refused closes wait for expiry, sweeps close without marks. |
| `approvals.max_record_bytes` | one record or journal entry body | refused in either direction |
| `approvals.reconcile_max` | journal entries read per start | the pass stops and reports itself unmeasured |

Each bound must be positive for the plane to start.

## Why

- An approval binds to one exact canonical action digest under one bundle
  and expires; it never covers a similar action, a retried one that differs,
  or a later one (invariant 6, ADR-0005, ADR-0011).
- The connection is never held: every client times out, and a timed-out call
  becomes a retry the approver never sees. The request is held instead, and a
  retry resumes it (ADR-0013).
- A retry resumes only under the decision the trail recorded, because a
  trail has room for one `POLICY_DECIDED`; a retry decided otherwise is a
  request of its own (ADR-0013, ADR-0014).
- The approval satisfies the kernel's `REQUIRE_APPROVAL` or the `APPROVE`
  mode's hold on an allowed call, and nothing else: never a `DENY` and never
  an `INDETERMINATE` (ADR-0013, invariant 4).
- The enforcement point owns the hold, which does not survive restart: a
  store record resumes nothing. A record marked spent in the ledger blocks the
  next call of that action under that bundle. One marked given up on refusal or
  expiry holds the next identical call anew uncounted; another proves nothing,
  so that call is held anew and counted. The block is by binding and not by
  request: a record the plane does not hold carries no envelope, so a call
  differing only in data labels or run context cannot be told from the identical
  one and blocks with it (ADR-0013, ADR-0016).
- On a plane with `runs.dir`, a hold belongs to the run it was held under: a
  retry from another run of the same principal and agent is held anew. The
  binding names no run, so once the approval is spent the same action from
  any run is blocked as already used (ADR-0034).
- A lost hold is closed and never resumed: rehydrating it would need the
  envelope's labels and run context on disk (ADR-0016).
- The spend is one compare-and-swap in the plane's ledger, and every field an
  approval is honoured on is checked, so a lying store cannot run a call the
  enforcement point did not hold (ADR-0013, ADR-0066).

## Where the code lives

`internal/gateway/approve.go` holds a call that awaits an approval and
refuses what it cannot hold, and `internal/gateway/resume.go` resumes it and
checks what the store answers;
`internal/gateway/trails.go`
keeps the enforcement point's record of a hold, flips it to running and
closes the expired ones; `internal/gateway/approvals.go` is the store
interface and the in-memory store, `internal/gateway/ledger.go` the ledger's,
`internal/gateway/reconcile.go` closes the holds a restart lost,
`internal/approvals/` is the directory of records and `internal/holdjournal/`
the plane's journal and ledger; `internal/core/approval/`
computes the binding and decides when an approval may be spent. The pending
state an agent is told is `gateway.Pending` in `internal/gateway/pipeline.go`;
its MCP shape is in `adapters/mcp/answer.go`.
