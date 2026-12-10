---
title: Failure modes
summary: What a plane does when its collector, spool, decision point, upstream, pause file, stop list, freshness statement or clock fails, or it is killed holding calls.
type: reference
covers: [cmd/guardana-gateway/serve.go, cmd/guardana-gateway/serve_listen.go, cmd/guardana-gateway/adapter.go, cmd/guardana-gateway/chaos_*_test.go, adapters/mcp/middleware.go, adapters/mcp/answer.go, adapters/authzen/**, adapters/otel/**, internal/spool/**, internal/pause/**, internal/gateway/close.go, internal/gateway/decisionpoint.go, internal/gateway/lapse.go, internal/gateway/resume.go, internal/core/clock.go, internal/core/clock_test.go, internal/gateway/e2e/**, internal/gateway/reconcile.go, internal/policy/policy.go, internal/policywatch/**, internal/policystate/**, internal/reaction/stoplist/**, cmd/guardana-gateway/reaction.go]
---

# Failure modes

Rows list call outcomes, reason codes, agent responses, automatic recovery
and tests that reproduce failures. Sections describe the trail.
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
`DENY`. All other table codes, including `APPROVAL_STATE_UNKNOWN`, are
`INDETERMINATE` ([reason codes](reason-codes.md)). Blocked `tools/call`
returns a tool result with `isError: true`. Since `resources/read` and
`prompts/get` results lack `isError`, blocked calls return a JSON-RPC error
with the adapter's code.

## Collector gone, then back

The exporter retries with backoff up to `export.max_backoff`. Records stay in
the spool (`/healthz`: `spool.unacknowledged`). The backlog blocks calls only
when the spool fills. Once the collector responds again, accepted records
arrive at least once. The collector identifies copies by `event_id`.
Three consecutive refusals with `400`, `413` or `422` send a record to
`quarantine.log`.

## Spool full

The spool counts disk and reserved bytes toward `evidence.max_bytes`. If the
next record would exceed the limit, the plane blocks the call before it runs
and cannot write the block's record. Reads can run if `evidence.on_unwritable`
is `allow_reads`. A running call's closing record uses its `ACTION_STARTED`
reservation. Excess bytes get the same check as any record
(`TestAClosingRecordWritesOnAFullSpool`).

## Decision point silent, wrong or gone

The plane asks only if the answer would change the decision. A decision point
failure blocks only calls under a veto rule. Their trails end with
`ACTION_BLOCKED` and the reason code. Exceeding `pdp.timeout` gives
`PDP_TIMEOUT`. Answers outside plain allow or deny (such as two `decision`
members or a string for a boolean) give `PDP_ANSWER_REFUSED`. The plane returns
`PDP_UNAVAILABLE` if no process is listening, the decision point returns `500`
or the plane has reached `pdp.max_in_flight`. A well-formed `false` gives
`PDP_DENY`. A forged `true` is read as allow ([threat
model](../concepts/threat-model.md)).

## An upstream that dies mid-call

The agent gets only a JSON-RPC error. The call is sent once. Its trail ends
with `ACTION_FAILED`, an `UNKNOWN` result and `tool_protocol_status: error`.
It never reaches `ACTION_COMPLETED`.

- A `stdio` upstream that exits mid-call stays down until the plane restarts.
  Later calls to it fail the same way until then. Other upstreams run.
- If an HTTP upstream closes the connection after reading a call, that call's
  outcome stays unknown. The next call to it is sent and answered.

An upstream silent for `upstream.call_timeout` is closed with a `TIMEOUT`
result (`TestUpstreamTimeoutIsRecordedAsOne`). A `stdio` upstream that stops
reading can stall a call's write and a call queued behind it past that limit.
Both close as `TIMEOUT` or unknown, never as unsent.

## Pause file unreadable

Startup fails if the pause file is missing, garbled, oversized, a link, a
directory, or writable by the group or others. Under `signed`, files from
unpermitted operators, below the floor or belonging to the plane also fail.
The plane reports `pause.file` and the cause
(`TestAStartIsRefusedOnEveryUnknownCause`). These conditions or a read older
than three intervals block every call until the running plane reads a whole
file. `/healthz` returns `503` with `pause.state: unknown` and the cause
(`TestHealthAnswers503OnEveryUnknownState`). Each call's trail ends with
`ACTION_BLOCKED` and the code.

## Stop list unknown

If the plane cannot serve the stop list, startup fails with `reaction.stops`
and the cause (`TestAStopListThatCannotBeServedRefusesTheStart`). The running
plane reads every `reaction.poll_interval`. A failed or partial read, or one
that fails to extend the accepted bytes, blocks all calls until a whole read
extends them. `/healthz` answers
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

Each poll rereads the bundle and statement, logging and counting refusals
by cause in
`guardana_control_policy_refresh_refused_total`: `bundle_unreadable`,
`bundle_invalid`, `bundle_id`, `bundle_budget`, `rollback`, `serial_reused`,
`statement_missing`, `statement_unreadable`, `statement_invalid`,
`statement_unbound`, `statement_future`, `statement_expired`, `below_floor`,
`clock_behind_floor`, `clock_back`, `withdrawn`, `floor` or `unknown`. A
floor restored below the confirmed statement counts under `floor`. Each poll
pairs the statement with the bundle file. A refused file stops renewals. The
active bundle stays confirmed until the last budget ends and the plane turns
stale. Each `POLICY_DECIDED` then carries `policy_freshness` `STALE` plus
`POLICY_STALE` if its input was accepted. `/healthz` returns
`"status":"degraded"`.

## A clock that cannot be read as now

The kernel judges no expiry and no bundle's age by a reading before 1970, after
9999-12-31, or behind the [verified time](../concepts/glossary.md). It returns
`INDETERMINATE` with `POLICY_STALE` alone. It treats clock errors separately
from missing policy and blocks reads even with `policy.fail_open_read`. It
ignores a hop's unsigned `issued_at` in comparisons.

Outside 1970 to 9999, the kernel omits `decided_at`, but plane records carry
the reading. The spool refuses records dated before year 1 or after 9999 and
blocks calls with `EVIDENCE_UNAVAILABLE`. With
`evidence.on_unwritable: allow_reads`, reads can run unrecorded.

Before handing out an approved or run-bound call, a reading outside 1970
to 9999, or behind one the call took before, the verified time or the
approval's `requested_at`, blocks it as lapsed: `APPROVAL_EXPIRED` or `EVIDENCE_UNAVAILABLE`.

## Plane killed with calls held

While the plane is down, a held call's trail stays at `APPROVAL_REQUESTED`.
An approver can still answer its record. With `approvals.hold_journal_dir`,
the next `run` records the answer, then closes the trail with `ACTION_BLOCKED`
and `APPROVAL_NOT_RESUMED` for approval, `APPROVAL_REJECTED` for rejection
or `APPROVAL_EXPIRED` for no answer or expired approval. An unreadable store,
a record lost before approval expiry or a record that fails validation (missing
approver or invalid answer state) gives `INDETERMINATE` and
`APPROVAL_STATE_UNKNOWN`. So does restarting before expiry after a crash
between journalling the hold and filing its record, since unfiled and deleted
records look alike. The call never runs. `run` prints `lost holds:` with the
count. Entries that reconciliation cannot settle stay open and count in
`guardana_control_pipeline_holds_unmeasured_total`. An unreadable journal or
one beyond the reconciliation limit sets
`guardana_control_pipeline_reconcile_incomplete` to 1.
Without a hold journal the trail is never closed, as `/healthz` says under
`approvals.limits`.
