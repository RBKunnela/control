---
title: Failure modes
summary: What a plane does when its collector, spool, decision point, upstream, pause file, stop list, freshness statement or clock fails, or it is killed holding calls.
type: reference
covers: [cmd/guardana-gateway/serve.go, cmd/guardana-gateway/serve_listen.go, cmd/guardana-gateway/adapter.go, cmd/guardana-gateway/chaos_*_test.go, adapters/mcp/middleware.go, adapters/mcp/answer.go, adapters/authzen/**, adapters/otel/**, internal/spool/**, internal/pause/**, internal/gateway/close.go, internal/gateway/decisionpoint.go, internal/gateway/lapse.go, internal/gateway/resume.go, internal/core/clock.go, internal/core/clock_test.go, internal/gateway/e2e/**, internal/gateway/reconcile.go, internal/policy/policy.go, internal/policywatch/**, internal/policystate/**, internal/reaction/stoplist/**, cmd/guardana-gateway/reaction.go]
---

# Failure modes

Rows give call outcomes, reason codes, agent responses, automatic recovery
and the tests that reproduce failures. Sections describe the trail.
The `chaos_` tests in `cmd/guardana-gateway/` run the built binary in
`ENFORCE` against real listener, file and child process failures. Nothing
here is a security boundary ([status](../status.md)).

| Failure | The call | Reason code | The agent gets | Recovers by itself | Test |
| --- | --- | --- | --- | --- | --- |
| Collector gone, then back | runs | none | the upstream's answer | yes | `TestACollectorThatIsGoneBlocksNoCallAndGetsEveryRecordBack` |
| Spool full | blocked before its effect | `EVIDENCE_UNAVAILABLE` | a tool result with `isError: true` and the code | yes, once draining frees room; quarantined records count until `spool drain` empties it with the plane stopped | `TestAFullSpoolBlocksCallsUntilTheCollectorDrainsIt` |
| Decision point silent | blocked | `PDP_TIMEOUT` | `isError` and the code | yes, each call asks again | `TestAnAskPastTheConfiguredTimeoutIsATimeout`, `TestEveryEffectClassUnderEveryAnswer` |
| Decision point wrong or gone | blocked | `PDP_ANSWER_REFUSED`, `PDP_UNAVAILABLE` | `isError` and the code | yes, each call asks again | `TestAWrongOrAbsentDecisionPointBlocksOnARunningPlane` |
| `stdio` upstream dies mid-call | sent once, never retried | none | a JSON-RPC error | no: restart the plane | `TestAStdioUpstreamThatDiesMidCallIsNeverASuccess` |
| HTTP upstream drops the connection mid-call | sent once, never retried | none | a JSON-RPC error | yes, the next call is sent | `TestAnHTTPUpstreamThatDropsTheCallIsNeverASuccess` |
| Pause file unreadable | blocked | `PAUSE_STATE_UNAVAILABLE` | `isError` and the code | yes, at the first read of a whole file | `TestAPauseFileSpoiledWhileThePlaneRunsBlocksEveryCall` |
| Stop list unknown | blocked | `STOP_STATE_UNAVAILABLE` | `isError` and the code | yes, at a whole read extending the accepted list; shrunk or rewritten, no | `TestAnUnknownStopStateBlocksEveryCall`, `TestHealthAnswersTheStopStateAnd503WhenTheListIsRewritten` |
| No freshness statement current | blocked outside `OBSERVE`, a read too unless `policy.fail_open_read` opened it outside `LOCKDOWN` | `POLICY_STALE` | `isError` and the code | yes, at the first poll taking a statement bound to the bundle | `TestAnUnconfirmedPlaneBlocksMaterialCalls`, `TestARenewalConfirmsAgain` |
| Bundle file torn, unsigned, older or another id's | runs on the last good bundle until its statement expires, then blocked | none, then `POLICY_STALE` | the upstream's answer, then `isError` and the code | yes, once the file holds the served bundle or a newer one with its statement | `TestEveryRefusedReplacementMovesNothing` |
| Clock outside 1970 to 9999, or behind the verified time | blocked outside `OBSERVE`, a read too, whatever `policy.fail_open_read` says; in `OBSERVE` under an opened run | `POLICY_STALE`; in `OBSERVE`, `EVIDENCE_UNAVAILABLE` | `isError` and the code | yes, once the clock passes the verified time and, after a step back, a newer statement arrives, or a restart follows `policy state reset`; outside 1970 to 9999, no | `TestAClockOutsideTheUsableRangeIsACauseInTheRequest`, `TestAClockBehindAVerifiedTimeIsACauseInTheRequest`, `TestAClockBehindTheFloorStopsAnUnconfirmedSnapshotsRead`, `TestARunUnderObserveBehindTheVerifiedTimeStartsNothing` |
| Floor directory or file missing or unreadable at start | none: the plane does not start | none | no listener | no: restore it, or make it again with `policy state init` or `reset` | `TestAStartWithNoFloorIsRefused`, `TestAStartIsRefusedForWhatItCannotRead` |
| Checkpoint signing or export fails (key, trust, floor, log or collector) | runs | none | the upstream's answer | yes, once the cause clears. The operator makes a missing floor. After a prune-mark refusal, `state restore` or a new `plane_id` | `TestWhatCannotBeReadLeavesThePlaneServingWithTheIntegrityUnknown` |
| Plane killed with calls held | never runs | `APPROVAL_NOT_RESUMED`, `APPROVAL_REJECTED`, `APPROVAL_EXPIRED` or `APPROVAL_STATE_UNKNOWN` on the closing record | `APPROVAL_PENDING`, before the kill | at the next start, with a hold journal | `TestAnApproverOutsideThePlaneAnswersAndALostHoldIsClosed`, `TestTheLostHoldCodesTellTheFourAnswersApart` |

`APPROVAL_NOT_RESUMED`, `APPROVAL_REJECTED` and `APPROVAL_EXPIRED` are
`DENY`; every other code in the table, `APPROVAL_STATE_UNKNOWN` included, is
`INDETERMINATE` ([reason codes](reason-codes.md)). A blocked `tools/call` is
a tool result with `isError: true`; a blocked `resources/read` or
`prompts/get`, whose results cannot say `isError`, is a JSON-RPC error with
the adapter's code.

## Collector gone, then back

The exporter retries with backoff growing to `export.max_backoff`. Records
stay in the spool (`/healthz`: `spool.unacknowledged`). The backlog blocks
calls only when the spool fills. When the collector answers again, accepted
records arrive at least once. The collector identifies copies by `event_id`.
Three consecutive refusals with `400`, `413` or `422` send a record to
`quarantine.log`.

## Spool full

A record that would push disk bytes plus reservations past
`evidence.max_bytes` blocks the call before it runs, including reads unless
`evidence.on_unwritable` is `allow_reads`. The block goes unrecorded because
its record failed. A running call's closing record uses its `ACTION_STARTED`
reservation. Bytes beyond it get the same check as any record
(`TestAClosingRecordWritesOnAFullSpool`).

## Decision point silent, wrong or gone

The plane asks only if the answer would change the decision. A failure
blocks only calls under a veto rule, whose trail ends at `ACTION_BLOCKED`
with the code. Exceeding `pdp.timeout` gives `PDP_TIMEOUT`. An answer other
than plain allow or deny (such as two `decision` members or a string for a
boolean) gives `PDP_ANSWER_REFUSED`. No listener, a `500` or exceeding
`pdp.max_in_flight` gives `PDP_UNAVAILABLE`. A well-formed `false` gives
`PDP_DENY`. A forged `true` is read as allow
([threat model](../concepts/threat-model.md)).

## An upstream that dies mid-call

The agent gets a JSON-RPC error, never a result; the call is not resent, and
its trail ends `ACTION_FAILED` with an `UNKNOWN` result and
`tool_protocol_status: error`, never `ACTION_COMPLETED`.

- A `stdio` upstream that exits during a call is not
  started again: every later call to it ends that way until
the plane restarts. Other upstreams run.
- An HTTP upstream that closes the connection after reading the call leaves that call's outcome unknown; the next
  call to it is sent and answered.

An upstream that answers nothing within `upstream.call_timeout` is closed
with a `TIMEOUT` result (`TestUpstreamTimeoutIsRecordedAsOne`). A `stdio`
upstream that stops reading its input can hold a call's write, and a call
queued behind it, past that bound; each closes `TIMEOUT` or unknown, never
as not sent.

## Pause file unreadable

At start, a pause file that is missing, garbled, too large, a link, a
directory, writable by the group or others, or under `signed` not a
permitted operator's, below the floor or the plane's own, refuses the start,
naming `pause.file` and the cause (`TestAStartIsRefusedOnEveryUnknownCause`).
While the plane runs, a read meeting one blocks every call until a read
finds a whole file, as does one older than three intervals. `/healthz` answers `503`
with `pause.state: unknown` and the cause
(`TestHealthAnswers503OnEveryUnknownState`), and the trail of each call ends
`ACTION_BLOCKED` with the code.

## Stop list unknown

At start, a stop list the plane cannot serve refuses the start, naming
`reaction.stops` and the cause
(`TestAStopListThatCannotBeServedRefusesTheStart`). While the plane runs, a
read every `reaction.poll_interval` that is not whole, or does not extend the
bytes accepted before, blocks every call until one does. `/healthz` answers
`503` with `stops.state: unknown` and one cause, which `/metrics` counts:
`missing`, `unreadable`, `a link`, `writable by others`, `owned by another
account`, `never read`, `too large`, `malformed`, `another route`, `header
changed`, `shrunk`, `rewritten`, `a stop the route does not permit`, `a line
dated ahead`, `a lift that does not verify`, `clock unusable`, `stale`,
`read ahead`; under `signed` also `another format version`, `a header that
does not verify`, `another plane's`, `operator ports unavailable`, `owned by
the plane's account`, `below its floor`, `forked at its floor`, `a broken
chain` or `floor unusable`. Each call's trail ends
`ACTION_BLOCKED` with the code. A shrunk or rewritten list stays unknown
until `stops init --carry` copies its unlifted stops to a new list and the
plane restarts ([reaction.md](reaction.md)).

## A policy that is not confirmed

Every poll rereads the bundle and the statement, and logs and counts a
refusal by cause in
`guardana_control_policy_refresh_refused_total`: `bundle_unreadable`,
`bundle_invalid`, `bundle_id`, `bundle_budget`, `rollback`, `serial_reused`,
`statement_missing`, `statement_unreadable`, `statement_invalid`,
`statement_unbound`, `statement_future`, `statement_expired`, `below_floor`,
`clock_behind_floor`, `clock_back`, `withdrawn`, `floor` or `unknown`. A
floor restored below the confirmed statement counts under `floor`. The
bundle in use keeps its confirmation, but a refused bundle file stops
renewals, since each poll pairs statement and file, so the plane turns stale
when the last budget ends. Then each `POLICY_DECIDED` carries
`policy_freshness` `STALE` and, unless its input was refused, `POLICY_STALE`;
`/healthz` answers `"status":"degraded"`.

## A clock that cannot be read as now

The kernel judges no expiry and no bundle's age by a reading before 1970,
after 9999-12-31, or behind the
[verified time](../concepts/glossary.md). It decides
`INDETERMINATE` with `POLICY_STALE` alone, and `policy.fail_open_read` opens
no read: a wrong clock is no missing policy. A hop's unsigned `issued_at`
is not compared.

Outside 1970 to 9999 the kernel's decision has no `decided_at`, though the
plane's records carry the reading. The spool refuses a record dated before
year 1 or after 9999, which blocks the call with `EVIDENCE_UNAVAILABLE`
unless `evidence.on_unwritable: allow_reads` lets a read go on unrecorded.

Before handing out an approved or run-bound call, a reading outside 1970
to 9999, or behind one the call took before, the verified time or the
approval's `requested_at`, blocks it as lapsed: `APPROVAL_EXPIRED` or `EVIDENCE_UNAVAILABLE`.

## Plane killed with calls held

A held call's trail stands at `APPROVAL_REQUESTED` while no plane runs, and
an approver can still answer its record. With `approvals.hold_journal_dir`,
the next `run` closes it: the answer, then `ACTION_BLOCKED` with
`APPROVAL_NOT_RESUMED` for an approval, `APPROVAL_REJECTED` for a rejection,
or `APPROVAL_EXPIRED` when nobody answered or the approval expired. A store
that cannot be read, a record lost before its approval expired, and one that
fails its checks (no approver, a state no answer has) give `INDETERMINATE`
`APPROVAL_STATE_UNKNOWN`. So does a crash between journalling a hold and filing its record, followed by a
restart before the expiry, since a record never filed looks like one
deleted. The call never runs; `run` prints `lost holds:` with the count.
What the bounded reconciliation cannot settle stays open: a journal it cannot
read, or one past its bound, sets
`guardana_control_pipeline_reconcile_incomplete` to 1, and each entry it
cannot settle counts in `guardana_control_pipeline_holds_unmeasured_total`.
Without a hold journal the trail is never closed, as `/healthz` says under
`approvals.limits`.
