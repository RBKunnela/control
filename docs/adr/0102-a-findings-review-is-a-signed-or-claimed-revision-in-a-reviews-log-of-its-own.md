# ADR-0102: A finding's review is a signed or claimed revision in a reviews log of its own

Status: accepted
Date: 2026-12-10

## Context

An operator needs to record the review state of a finding or group and read its
history. Detectors write findings, and `react` reads them. A review changes no
verdict and grants nothing.

## Decision

1. Keep reviews in a segment log of kind `reviews` per tenant and project. Give
   the log a random id. Count revisions per target within the log, starting at
   `1`. Each later revision must use the preceding one as its base. The first
   review binds the log to claims or to one signing roster. Refuse mixed
   authority and reviews for another tenant or project.
2. Write a canonical `finding-review/v1alpha1` body with the target, verdicts
   seen, state, author, revision and time. A closed review needs a disposition.
   A group id stays the same as membership changes. A review covers only the
   members it records.
3. For a signed review, bind the body to the log id, roster id and signer's
   stated roster serial. After revision `1`, include the line digest of the
   preceding revision of the same target. Bind group members by a digest of the
   members as written. Require an operator's key and a grant for the `review`
   act at level `operate` for the tenant and project. Hold the log from reading
   the base through append. `findings review` raises the authority floor. Label
   `--author` an unauthenticated claim.
4. Have `findings history` report changes to verdicts and group membership. With
   a roster, it verifies the signature and judges the grant under the supplied
   roster. Refuse a signed line whose stated serial is later than that roster's
   serial. Re-read the floor on every refresh and never raise it. Refuse a floor
   with no serial with exit `2` and no history printed.

## Security / compatibility impact

`findings review`, `findings history` and `incident export` read the reviews
log. Reaction, approvals, operators, gateway, pause and the plane do not depend
on it.

Backup and restore keep the log id. Keep one copy. Both copies can take the same
next revision for a target, and a signed review over the same base can verify in
either. A signed review after revision `1` binds to the preceding revision of
the same target. The unsigned manifest cannot establish which revision was
latest. Truncation or restoration of an older copy can remove later revisions
without detection.

A `0.21` build has no review or history command. Its prune command can prune a
reviews log, which `0.22` then refuses as `ErrPruned`.

## Alternatives considered

- Put review state in the findings log. Rejected because detectors write that
  log and `react` reads it.
- Use one global review log. Rejected to preserve tenant and project isolation.
- Use the CLI's configured principal as the reviewer identity outside a signed
  layout. Rejected as proof of identity because the CLI labels the author an
  unauthenticated claim.

## Consequences

The `0.22` prune command refuses reviews logs. A log stops taking reviews when
another append would exceed its size bound. Recovery from a pruned log requires
a new log with revisions starting at `1`. A revision number identifies a review
only with its log id.

History can display a signed review without a roster and marks it `signed, not
verified now`. A roster supplied for verification must be usable now. The grant
check applies under the supplied roster, and the pass line reports the signer's
stated serial and the serial used for the current judgment.

## Validation

`cmd/guardana-control/review_reach_test.go` checks package dependencies and
follows uses of declarations from command files that must not reach reviews. It
does not follow calls through interfaces or function values.
`internal/reviewlog/deps_test.go` checks the log's dependencies, and
`cmd/guardana-gateway/supervise_reach_test.go` checks the plane's dependencies.

`cmd/guardana-control/findings_history_floor_test.go` and
`cmd/guardana-control/findings_history_purity_test.go` check the floor and
history's read-only behavior.
`cmd/guardana-gateway/logcopy_reviews_unix_test.go` checks prune refusal and
that a restored log takes the next revision.
