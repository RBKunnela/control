# ADR-0096: The trail is hash-linked and sealed by signed checkpoints

Status: accepted
Date: 2026-12-03

Corrected: Within this record's claim, a verifier detects the deletion of a sealed
request that neither the export query nor pruning explains. Such a deletion
exits `0` as `filtered` or `pruned`. `pruned_before` is unsigned. Operators
enable checkpoints by making the floor with `policy state init --kind
checkpoint`, setting `plane_id`, `evidence.checkpoint_key` and
`evidence.checkpoint_floor_dir`, and running a collector of this release. For
a plane and sequence the collector already holds, a differing checkpoint
envelope, a different key id included, makes it write the new line beside the
first and warn.
`prev_event_digest` is empty at chain start or contains `sha256:` followed by
64 lowercase hex digits. The Python verifier agrees with the Go verifier on
every shared case and checks only part of the event schema.

Amended by [ADR-0108](0108-the-newest-checkpoint-is-anchored-by-a-copy-kept-off-the-collectors-host.md):
an anchor kept off the collector's host shows the removal of checkpoints up to
the anchored sequence; the checkpoint payload moves to `guardana.control.evidence.v1`.

## Context

ADR-0004 planned a hash chain and signed checkpoints and forbade calling the
trail tamper-evident until both exist. The status page says the trail is not
tamper-evident. `prev_event_id` (field 30) orders a request's events and shows
gaps. It cannot show that a record changed. ADR-0011 declared
`prev_event_digest` (field 31). It is empty and no reader uses it, so filling
it breaks no 1.0 reader. ADR-0066 named a checkpoint key role and put
checkpoint signing off the decision path.

The plane encodes each event as an evidence line. Today the spool, the
OpenTelemetry exporter and the collector's trail writer each encode the
decoded event again. Only the final export copies the stored bytes. A
reader can therefore see different bytes from those the plane wrote. The
JSON encoder does not guarantee stable output across versions.

## Decision

1. **The link.** `prev_event_digest` is `sha256:` followed by 64 lower-case
   hex digits. It holds the SHA-256 digest of the previous event's evidence
   line for the same tenant, project and request. The digest covers the line
   exactly as the plane encoded it, excluding the newline. A chain starts at
   an `ACTION_PROPOSED` with an empty link. Each later event in the chain
   links to the previous line. If the plane admits the same request id after
   its trail closes, the new `ACTION_PROPOSED` starts a new chain with an
   empty link. A later algorithm gets a new prefix. The meaning of `sha256:`
   stays fixed.
   An id opens at the first trail event. On a successful close, it stays
   open until the closing record is on the trail. Calls that never held
   release ids when the append returns, even if refused. Unclosed held
   trails reserve ids until the plane stops, including after failed
   startup closes. A trail removes only a hold journal entry it filed.

2. **Lines travel as bytes.** The spool hands the stored line to the
   exporter, which sends it as the log record's body. The collector decodes
   the line only to check it and stores the bytes it received. The export
   copies those bytes. A hop refuses a line it cannot keep byte for byte.
   The collector that `collect` runs returns 400 for records with argument
   or result previews or redaction profiles. It also refuses JSON `null`,
   lines with a carriage return or a raw rune the encoder escapes, and
   lines whose bytes differ from the plane's encoding of the decoded event.
   Refusals quote no content. The golden lines in
   `testdata/evidence/lines.jsonl` pin that spelling. Changing that spelling
   requires updating this record.

3. **Across a restart.** The plane's saved position for a held request
   carries the last line's digest beside its event id. The hold journal's
   format version rises to `1.1`. After a restart, the plane uses that
   digest to link the resumed request's next event. A `1.0` entry from an
   earlier release holds no digest. The first event after the plane
   resumes that request has an empty link, as do its earlier events.

4. **Checkpoints.** The plane signs a chain of checkpoints off the decision
   path. Each checkpoint records the plane's `plane_id`, tenant and project,
   its sequence, the previous checkpoint's digest and the time. Sequence
   numbers start at 1. The first checkpoint has an empty previous digest.
   `plane_id` is required when checkpoints are on. Each chain with an event
   since the previous checkpoint gets one seal. The seal records the request
   id, the digest of the chain's `ACTION_PROPOSED` line, the event count so
   far and the last line's digest. A checkpoint holds at most 255 seals. A
   plane with more chains to seal issues several checkpoints in a row.
   `prev_checkpoint_digest` is the digest of the previous checkpoint's
   payload. The payload type is `application/vnd.agent-checkpoint+json`. A
   checkpoint is due at a clean stop. During operation, it is due when an
   event has been written and the interval has elapsed (60 seconds by
   default). Each checkpoint is signed with Ed25519 over DSSE.

5. **The key.** `evidence.checkpoint_key` names an Ed25519 private key file.
   It holds one line with the 32-byte seed in standard padded base64, 44
   characters with an optional final newline. The seed must re-encode to the
   same line. The plane applies the same checks as for its other key files.
   It checks owner, mode and size, requires a regular file with one name and
   refuses an access control list. `internal/checkpointkey` reads the seed
   with `encoding/base64` and `ed25519.NewKeyFromSeed` only. The seed reader
   refuses a PEM key from `policy keygen`, and the policy key reader refuses
   a seed line. The check on the gateway's built binary requires
   `checkpointkey.ParseSeed` and refuses `policykey.ParsePrivate` and the
   standard library's private-key parsers.

   The operator runs `guardana-control policy keygen --checkpoint --out <dir>`
   to write `checkpoint.key` (mode 0600) and `checkpoint.pub`. The command
   refuses an existing path and prints the key id. `trail verify --plane`
   reads the public key line. The public key reaches verifiers out of band.
   The operator runs `guardana-control policy state init --kind checkpoint
   --plane-id <id> --tenant <id> --project <id> <dir>` to make the floor.

   At start and before every checkpoint, including at a clean stop, the plane
   checks `policy.key_id`, `policy.freshness_key_id`, the pinned keys, the
   trust root and the roster. It refuses a match for the checkpoint key id or
   the id of its negated twin, the other key encoding the same seed can sign
   for. A match at start prevents startup. After startup, a match or an
   unavailable roster stops signing, leaves the seals pending and reports
   integrity unknown with cause `key_trust_failed`. The plane signs the held
   seals once the check passes. `guardana-gateway doctor` checks the trust
   root as `run` does. A match in the trust root fails doctor's `checkpoints`
   check. The roster's `checkpoint` role (ADR-0066) is left for later.

6. **The carrier.** Checkpoints travel to the collector over the export
   channel as a separate record type. Delivery is at least once. The exporter
   writes its position to a complete `checkpoints.cursor.tmp` file in the
   spool directory, then renames it to `checkpoints.cursor`. It refuses a
   cursor file with more than one name.

   The collector keeps checkpoints in a separate log beside the trail. It
   accepts a resend without writing it again if the decoded payload type,
   payload, key id and signature match. It keeps the first line byte for byte
   and counts the resend in a `checkpoint_duplicates=N` log line. If the
   payload or signature differs for a plane and sequence it already holds,
   it keeps the new line and warns with `checkpoint_forks=N`. `trail verify`
   reports the fork. The duplicate and fork counts restart at zero when the
   collector restarts.

   Before pruning, `guardana-gateway prune` records the highest sequence it
   will remove for each plane in `side.json` beside the checkpoint log's
   `segments.json`. The collector accepts a resend at or below that mark
   that the log no longer holds without writing it, including a fork of a
   pruned sequence. It warns with `checkpoint_pruned_resends=N`. `log backup` and `log
   restore` copy a checkpoint log's `side.json`. A plane's own checkpoint
   log refuses to write its own sequences at or below the prune mark, and
   the plane reports `append_failed`.

   The checkpoint export uses `guardana.control.checkpoint-export` `0.1`.
   The header's `after` records the position set by `--after` and defaults to
   0. The export ends with
   `{"type":"trailer","end_reached":<bool>,"next":<uint>}`. A reader refuses
   an export without its trailer or with anything after it. Both verifiers
   require `after` to be 0 and `end_reached` to be true. They exit 2 on an
   input error. `trail checkpoints` exits 1 when more follow. Paging lets an
   operator read a large log. A log with more than 100000 checkpoints cannot
   be verified whole. See [trail verification](../spec/trail-verification.md).

   A 0.20 collector refuses checkpoint records. After three refusals, the
   plane quarantines the checkpoint and reports integrity unknown with
   `collector_refused` until a later checkpoint is accepted. Consecutive
   checkpoint log read failures, network failures, timeouts or 5xx responses
   set `export_stalled`. The cause clears on the next accepted send or when
   nothing is left to send.

   The clean stop's checkpoint stays in the plane's log. It reaches the
   collector before exit if the send finishes in time. Otherwise the exporter
   retries it at the next start. If the plane never starts again,
   `trail checkpoints` can export it from the plane's log.

7. **A floor.** The plane keeps the last sequence and checkpoint digest as
   a raise-only floor with its recovery state. The operator makes the floor
   with `policy state init --kind checkpoint`, which applies the
   configuration's `plane_id` rule. The plane never makes its own floor.
   A restore never lowers the floor. A plane that cannot read its floor signs
   nothing and reports integrity unknown. While the signer is unavailable,
   the plane serves calls and reports integrity unknown (ADR-0066).

8. **The verifier.** `guardana-gateway trail verify` is in the plane's binary
   beside `trail export`. The approver's `guardana-control` binary links no
   evidence code. The verifier reads ordered, chained evidence exports, one
   checkpoint export, a pinned key per expected plane (`--plane id=file`), and
   the tenant and project. A tenant or project filter omitting the verified
   scope is an input error.

   It checks every seal by walking links. A chain starts at `ACTION_PROPOSED`,
   and a request can have several chains. Two lines linking to one line form a
   fork. A fork or an empty link after a filled one is `altered`. Pruning
   requires the unsigned evidence `pruned_before`. The first line placed after
   a pruned prefix must be in the first source segment. Seals with lower
   counts must precede their plane's first accepted checkpoint covering a
   present line. Each plane sealing the last missing event must have sealed it
   by then. For wholly absent chains, every seal must be earlier and no
   request line orphaned.

   Verdict precedence is `altered`, `truncated` (missing events the query or
   pruning cannot explain), `unsealed` (events no checkpoint seals),
   `filtered`, `pruned`, `verified`.

   Plane faults are `no_checkpoint`, `replay`, `fork`, `out_of_order`,
   `no_start`, `gap` and `prev_mismatch`. Envelope faults are `malformed`,
   `unexpected_plane`, `bad_signature` and `other_scope`.

   Exit 0 requires `verified`, `pruned` or `filtered` for every request and no
   chain fault. Exit 1 means `altered`, `truncated` or a fault. Exit 3 means
   only `unsealed` remains. Exit 2 means input error. See [trail
   verification](../spec/trail-verification.md).

9. **A second verifier.** A Python verifier under `clients/python` is
   written from the specification on the docs page and checks the same
   cases. Both verifiers agree on a shared set of adversarial exports.

10. **The claim.** The docs page says anyone with the public key can detect
    alteration, deletion or reordering of an event sealed by a checkpoint.
    The claim excludes events the plane never wrote or wrote falsely and
    events after the newest checkpoint. With no outside anchor, it also
    excludes removal of the newest checkpoints together with the events
    after them. It excludes tampering by anyone who controls the plane host
    and its key. The status page and ADR-0004 now state this claim.

## Security / compatibility impact

Field 31 keeps its wire number and type. Its comment changes from
"planned, empty" to the link rule above. 1.0 readers decode it as before.
`buf breaking` stays clean. The evidence schema and the trail export format
keep their versions. The checkpoint export and hold journal have their own
format versions.

The plane still honors the setting to disable content capture. It encodes
lines after redaction, so the digest covers only what is stored.

The checkpoint key lives on the plane host. The docs page says anyone who
compromises that host can sign false checkpoints.

Nothing on the decision path waits for a checkpoint.

## Alternatives considered

- A canonical form over event fields, recomputed at each hop. Every verifier
  would have to reproduce protobuf JSON encoding for timestamps, 64-bit
  integers, bytes and structs.
- One chain over the plane's whole log. A filtered or pruned export could
  not be verified.
- A Merkle tree log with inclusion and consistency proofs. It needs more
  format and code than the claim requires. Checkpoints can grow into it later.

## Consequences

Exports are verifiable per request, and deletion of a request inside a sealed
window is detectable. Operators enable this coverage by configuring
`plane_id` and a checkpoint key and running a collector of this release.

Rolling back the collector stops checkpoints. The older collector refuses
them and the plane quarantines them. Rolling back the plane stops links. A
0.20 plane refuses `1.1` hold journal entries. A request held in one of
those entries across a rollback stays at `APPROVAL_REQUESTED`. The lost-hold
close leaves it open, and the request never runs. Before rolling back, close
every held request or let it expire.

## Validation

- Check byte identity from the plane's encoding through the spool, exporter
  and collector to the export file.
- Check an event altered with its link recomputed, a deleted request, a
  truncated trail and two swapped events.
- Check a missing middle checkpoint, a replayed old checkpoint, a checkpoint
  signed with another key and a checkpoint from an unexpected plane.
- Both verifiers must give the expected verdict for each adversarial export.
