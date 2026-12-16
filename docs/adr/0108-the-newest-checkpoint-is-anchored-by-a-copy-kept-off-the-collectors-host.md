# ADR-0108: The newest checkpoint is anchored by a copy kept off the collector's host

Status: accepted
Date: 2026-12-14

Amends [ADR-0096](0096-the-trail-is-hash-linked-and-sealed-by-signed-checkpoints.md)
where its claim excludes removal of the newest checkpoints in the absence
of an outside anchor. Closes B29 and applies ADR-0105.

## Context

The plane hash-links its evidence lines and signs checkpoints with its own
key. The Go `trail verify` command and the Python verifier check evidence
exports against those checkpoints. If someone removes the newest checkpoints
together with the events after them, the remaining export can still verify
against the checkpoints it contains. In the absence of an outside anchor,
the verifier has no record of which checkpoint was newest.

`guardana-gateway collect` already receives checkpoints over the export
channel, through a Unix socket or TLS. It keeps them in a checkpoint log
beside the trail. When the collector runs on a second host, it stores a copy
of the newest checkpoints it has received. `trail checkpoints <dir>` exports
any such log.

B29 requires an anchor outside the plane's host and verification that can
be run from any language. The verifier must detect removal of the newest
checkpoints with the events after them and detect an older checkpoint
presented as the newest. B29 requires an adversarial case for each and asks
that the claim page state the anchor's coverage and limits. On 2026-12-12
the maintainer chose the collector on a second host as the anchor.

## Decision

1. **Write an anchor.** `guardana-gateway trail anchor --plane id=key...
   <checkpoint log dir>` writes an anchor in the
   `guardana.control.checkpoint-anchor` format, version `1.0`, `experimental`
   under ADR-0105. For each named plane, the anchor records the plane ID,
   tenant, project, the highest sequence at which an envelope verifies under
   that plane's key, every verifying envelope at that sequence, and the log's
   prune mark. Envelopes that do not verify are skipped and counted; a named
   plane with none that verifies writes no anchor. Two or more envelopes at
   that sequence constitute a fork. An anchor holds at most 64 planes and 16
   envelopes per plane, and a reader refuses a file over 4 MiB. Take the
   anchor on the collector's host from its checkpoint log and copy it
   somewhere the plane's and the collector's operators cannot rewrite.

2. **Check the anchor.** `trail verify --anchor FILE` and the Python
   verifier's `--anchor` check each anchored envelope's signature against
   the pinned key for its plane. A missing pinned key or an invalid
   signature is an input error. In either case, the verifier exits 2.
   After checking the signatures, the verifier reports a result per plane.

   - `matched` means the export contains the anchored checkpoint and its
     evidence chain reaches that checkpoint.
   - `contradicted` means the export's checkpoints end below the anchored
     sequence, the export holds a different payload at that sequence, or
     the anchor holds a fork.
   - `not_checkable` means the anchored sequence is at or below a pruned
     head, the export holds no checkpoint for the plane, or a pinned plane
     is absent from the anchor. A pruned head rests on an unsigned prune
     mark.

   Every plane must be `matched` for verification with an anchor to exit 0.
   A `contradicted` or `not_checkable` result makes the verifier exit 1.
   When the export no longer holds checkpoints the anchor's log held below
   the anchored sequence, the verifier names them as pruned or removed
   without changing the verdict. Without an anchor the summary says
   `anchor: none`.

3. **Move the checkpoint payload to v1.** Move the checkpoint payload's
   proto package from `guardana.control.evidence.v1alpha1` to
   `guardana.control.evidence.v1`. The payload type and every signed byte
   stay the same, so old checkpoints still verify. The checkpoint export
   stays at `0.1`. The export and the anchor stay `experimental` until their
   read and refusal fixtures exist and the promotion checklist of ADR-0104
   holds for `trail-checkpoints`.

4. **State the claim.** An anchor taken before a change and kept off the
   collector's host vouches for the anchored checkpoint, for every
   checkpoint between it and the export's newest, and for the events they
   seal: removing or rolling them back reads `contradicted`. Below the
   anchored sequence the unsigned prune markers decide, exactly as without an
   anchor. A head those markers declare pruned is not covered at either
   sequence. The anchor cannot show the removal of checkpoints after the
   anchored sequence together with the events after them. An attacker who
   controls the plane's host and signing key can sign false checkpoints. An
   anchor made from those checkpoints preserves the attacker's version of the
   trail.

   Anyone who can rewrite the collector's log can take a new anchor after
   the rewrite. That anchor cannot establish what the log held before the
   rewrite. The anchor carries no time of its own.

## Security / compatibility impact

The decision path stays unchanged. The anchor grants no permissions. The
verifier checks signatures and compares only signed payloads. Creating a
second payload at the same sequence requires the plane key. If the collector
kept a fork at the anchored sequence, the verifier reports it and leaves it
unresolved.

Version `0.22` reads `0.23` checkpoint exports unchanged and has no
`--anchor` option.

## Alternatives considered

- Use a public transparency log. It adds an outside dependency and requires
  network access during verification.
- Have the collector sign the anchor. This needs a new key and a roster role.
  Forging an anchored checkpoint already requires the plane key. The remaining
  question is where the copy is kept.
- Bump the checkpoint export to `1.0`. The version bump would leave the export
  shape unchanged and cause older verifiers to refuse newer exports.

## Consequences

Operators who want this coverage run `trail anchor` on the collector's host
on a schedule and keep the copies elsewhere, following the guide. A plane
without a collector on another host has no outside anchor. The status page
says the claim still excludes removal of the newest checkpoints in that
case.

## Validation

Both verifiers run the shared cases in `testdata/trail-verify/`.

- Remove the newest checkpoints and their events, or present an older
  checkpoint as the newest. Each case is `contradicted`.
- Supply a fork or a different payload at the anchored sequence. Each case
  is `contradicted`.
- Put the anchor below a pruned head or omit a pinned plane from the anchor.
  Each case is `not_checkable`.
- Supply an anchored plane without a pinned key, tamper with an anchored
  envelope, state a tenant or plane the signed payload does not name, or
  spell an ID in invalid UTF-8. Each is an input error and the verifier
  exits 2.
- Remove checkpoints below the anchored sequence under an unsigned prune
  mark. The verdict stays `matched` and the verifier names the range.
- `trail anchor` given a log that holds an envelope signed by another key at
  a higher sequence anchors the verified newest.
- Supply a matching anchor and check for exit 0.

A checkpoint signed under `evidence.v1alpha1` still verifies under
`evidence.v1`. A fuzz target exercises the anchor reader.
