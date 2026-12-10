# ADR-0093: One segment bound per kind

Status: accepted
Date: 2026-12-03

Amends
[ADR-0091](0091-the-record-log-port-moves-to-its-consumers-with-a-read-interface.md)
on how many segments a log's manifest can name.

Corrected: `guardana-gateway trail segments` prints `most=10000`. The test
that lowers the segment bound to three checks that readers and writers refuse
a manifest naming four segments. A port caller can open the log only with a
segment bound of `0` or `10000`.

## Context

ADR-0091 puts the bounds in the port's configuration, including the number
of segments a manifest can name. The `segments` kind took any bound from 1
to 10,000. Its writer kept that bound. A restore applied the 10,000-segment
limit when sealing the live segment. Every reader accepted a manifest naming
up to 10,000 segments. A log written under a lower bound restored to more
segments than its writer allowed. No caller sets a lower bound.

## Decision

- Each kind has one segment bound. For `segments` it is 10,000.
- `Bounds.MaxSegments` must be zero or the kind's bound. Any other value
  causes the writer or reader to fail to open with `ErrConfig`. The error
  names the kind's bound.
- The field stays in `recordlog.Bounds`. A log always reports its kind's
  bound there, so `guardana-gateway log` prints `most=10000`.
- In `internal/segmentlog`, the writer and restore use the same bound when
  sealing a segment. The manifest reader uses that bound too. Tests lower
  it only within the package to reach it with a few segment files.

## Security / compatibility impact

The manifest format stays the same. A port caller that sets any other bound
cannot open the log. No caller in this repository sets a lower bound.
A log written under a lower bound opens and restores with a limit of 10,000.

## Alternatives considered

- Record the writer's bound in the manifest. This changes the format for a
  bound no caller sets.
- Add `restore --max-segments`. No caller needs the option.
- Remove the field from `recordlog.Bounds`. This changes the port for every
  consumer and the `most=` line for no gain.

## Consequences

A writer and a restore of the same log stop at the same number of segments.
A second kind sets its own bound and reports it the same way. A lower bound
for one log would need a new record.

## Validation

Writers and readers reject bounds of 1, 100 or 9,999 with `ErrConfig`. With
zero or 10,000, they open and report 10,000. With the package bound set to
three, the writer cannot seal the live segment when the log already has
three sealed segments and live lines. Restoring that log or its backup
fails because the log is full. Readers and writers reject manifests
naming four segments.
