---
title: Trail verification
summary: The checkpoint, its envelope, export and anchor, and how `guardana-gateway trail verify` judges evidence exports against signed checkpoints.
type: spec
covers: [api/proto/guardana/control/evidence/v1/**, api/gen/go/guardana/control/evidence/v1/**, internal/evidence/checkpoint/**, internal/checkpointfile/**, internal/checkpointlog/newest.go, cmd/guardana-gateway/trail_verify.go, cmd/guardana-gateway/trail_anchor.go, testdata/trail-verify/**, clients/python/src/guardana_control/trail/**]
stability: alpha
---

# Trail verification

This page specifies checkpoint formats and how
`guardana-gateway trail verify` checks chained evidence exports against a
checkpoint export and the expected planes' public keys
([ADR-0096](
../adr/0096-the-trail-is-hash-linked-and-sealed-by-signed-checkpoints.md)).
A plane key holder can sign anything, both `pruned_before` markers and
the evidence query are unsigned, and events after the newest checkpoint
are unsealed. The plane signs checkpoints when configured. Without an
anchor, the verifiers cannot detect removal of the newest checkpoints
together with the events after them. An anchor copied off the collector
host before a change vouches for the anchored checkpoint and for every
checkpoint between it and the export's newest, and for the events they
seal: removing or rolling them back reads `contradicted`. Below the
anchored sequence the unsigned prune markers decide, exactly as without an
anchor. A head those markers declare pruned is not covered at either
sequence: an anchored sequence inside it reads `not_checkable`, and the
checkpoints below the anchored one read as pruned. When the export no
longer holds checkpoints the anchor's log held below the anchored
sequence, the verifiers name them, pruned or removed, without changing a
verdict. The anchor cannot show the removal of checkpoints after the
anchored sequence together with the events after them, and it shows
nothing against whoever holds the plane host and its key: checkpoints
signed after a compromise anchor the fake.

## The checkpoint message

`Checkpoint` and `Seal` are proto3 messages in
`guardana.control.evidence.v1`, under the v1 promise: the `buf`
breaking-change check compares the package. The payload type, not the
package name, names a checkpoint in its signed bytes, so a checkpoint
signed under the earlier package name `v1alpha1` verifies unchanged.

| `Checkpoint` member | Number | Type | JSON name |
| --- | --- | --- | --- |
| `plane_id` | 1 | `string` | `planeId` |
| `tenant_id` | 2 | `string` | `tenantId` |
| `project_id` | 3 | `string` | `projectId` |
| `sequence` | 4 | `uint64` | `sequence` |
| `prev_checkpoint_digest` | 5 | `string` | `prevCheckpointDigest` |
| `issued_at` | 6 | `google.protobuf.Timestamp` | `issuedAt` |
| `seals` | 7 | repeated `Seal` | `seals` |

| `Seal` member | Number | Type | JSON name |
| --- | --- | --- | --- |
| `request_id` | 1 | `string` | `requestId` |
| `chain_start_digest` | 2 | `string` | `chainStartDigest` |
| `event_count` | 3 | `uint64` | `eventCount` |
| `last_line_digest` | 4 | `string` | `lastLineDigest` |

A seal covers one chain, a run of a request from its `ACTION_PROPOSED`.
`chain_start_digest` is the digest of that line. `event_count` counts
events from that line, including the `ACTION_PROPOSED`.
`last_line_digest` is the digest at position `event_count`.

A digest is `sha256:` followed by 64 lower-case hex digits of SHA-256
over the exact bytes. An evidence line's digest excludes its line end.
A link is a digest in that spelling or the empty string.
`Digest(payload)` hashes the payload bytes. The next checkpoint's
`prev_checkpoint_digest` names that digest.

### Identifiers and checkpoint rules

An identifier is non-empty, valid UTF-8 of at most 1024 bytes. It has no
white space at either end. It excludes C0 controls below U+0020, DEL,
`Cc`, `Cf`, `Zl` and `Zp` runes, `Zs` runes other than U+0020,
default-ignorable code points and variation selectors.

- `plane_id`, `tenant_id`, `project_id` and each `request_id` must be
  identifiers.
- `issued_at` is required. Its seconds must fall within `0001-01-01`
  through `9999-12-31`. Its nanoseconds must be in `0` through
  `999999999`.
- Sequence 0 is refused. Sequence 1 requires an empty previous digest.
  A higher sequence requires a non-empty previous digest in link
  spelling.
- A checkpoint holds at most 255 seals. Each chain start and last line
  digest must be a non-empty link. Each `event_count` must be at least
  1. At count 1 the two digests must match.
- Seals must increase strictly by `request_id`, then
  `chain_start_digest`, using bytewise string comparison. A repeated
  pair is refused. A checkpoint holds at most one seal per chain.

### Canonical encoding

The checkpoint writer checks the rules above before encoding the message.

1. Refuse a nil message or one carrying unknown fields.
2. Marshal with `protojson.Marshal`. Write members in field-number
   order using the JSON names in the tables.
3. Remove insignificant white space with `json.Compact`.
4. Apply `escapeLine`. Escape DEL, U+0080 through U+009F, U+2028,
   U+2029 and every Unicode `Bidi_Control` rune as `\uXXXX` with
   lower-case hex.
5. Write no line end.

The encoder omits members at their proto3 defaults. `prevCheckpointDigest` is
absent at sequence 1. `seals` is absent when empty. The underlying encoder would
emit `{}` for an empty `Checkpoint`. The writer rejects that message before
encoding. `uint64` values are decimal JSON strings, as in `"sequence":"2"` and
`"eventCount":"18446744073709551615"`.

`issuedAt` is RFC 3339 in UTC with `Z`. The fraction uses the shortest of
0, 3, 6 or 9 digits that preserves its value. Examples include
`2026-12-01T10:00:00Z`, `2026-12-01T10:00:00.500Z`,
`2026-12-01T10:00:00.123456Z` and `2026-12-01T10:00:00.000000001Z`.

The protobuf JSON encoder escapes `"` and `\` in strings. It escapes
controls below U+0020, for example U+0001 as `\u0001`. It leaves `/`,
`<`, `>`, `&` and letters such as `é` as raw UTF-8. The identifier rule
excludes controls and every rune that step 4 escapes. Valid checkpoint
strings need only `\"` and `\\` and never exercise the encoder's
spellings for `\b`, `\f`, `\n`, `\r` or `\t`. Evidence lines use the
same message encoding.

The writer checks `MaxPayloadBytes` after encoding. Every checkpoint
that passes validation fits. The maximum is `6372 + 2285 × 255`,
or 589,047 bytes.

The reader checks `MaxPayloadBytes` before decoding. It accepts an
otherwise valid payload padded with JSON white space to exactly the
bound. It refuses any JSON `null` anywhere, including
`"prevCheckpointDigest":null`. It refuses unknown members, repeated
members even under both their proto and JSON names, invalid UTF-8 and
anything else the protobuf JSON decoder refuses. It also refuses
checkpoints that fail the rules above.

The reader accepts proto field names such as `tenant_id`, JSON numbers
for `uint64`, any member order and JSON white space. Signatures verify
the original payload bytes.

## The signed envelope

The DSSE payload type is `application/vnd.agent-checkpoint+json`.
The pre-authentication encoding (PAE) concatenates these bytes. Both
lengths are ASCII decimal byte counts.

```text
"DSSEv1 " + len(type) + " " + type + " " + len(body) + " " + body
DSSEv1 37 application/vnd.agent-checkpoint+json <len> <payload>
```

The signature is Ed25519 over the PAE. Verification refuses an empty or
unknown key id, a public key whose length differs from 32 bytes, a
small-order public key or a signature that fails verification.

`keyid` is `ed25519-` followed by lower-case hex of the first eight
bytes of SHA-256 over the 32-byte public key. It is 24 characters.

A public key file holds one line of standard padded base64 for the
32-byte key. It has 44 base64 characters and an optional final `\n`.
The base64 must re-encode to itself. The file is at most 1 KiB.

The writer joins the two fragments below without adding bytes. It uses
standard padded base64, applies no HTML escaping and writes no line end.
The result is at most `MaxLineBytes`. Signing returns the envelope line
and `Digest(payload)`.

```text
{"payloadType":"<type>","payload":"<base64>",
"signatures":[{"keyid":"<id>","sig":"<base64>"}]}
```

The reader enforces the same line bound. The top-level object must have
exactly `payloadType`, `payload` and `signatures`, each once. It refuses
null members and trailing content. `signatures` must be a list of
exactly one object with exactly `keyid` and `sig`. `keyid` must be
non-empty and at most 256 bytes. `payload` and `sig` must be strict
standard padded base64 and re-encode to themselves. Member order is free.

## The checkpoint export

The format is `guardana.control.checkpoint-export`. The writer uses
version `"0.1"`. The reader accepts versions of major `0`. A version is
`MAJOR.MINOR`. The minor is plain decimal with at most nine digits and
no leading zero on a multi-digit value.

The first line is the header. Join the two fragments below without
adding bytes, then add `\n`. `log` is an informational string of at most
4096 bytes. `pruned_before` is an unsigned integer in plain decimal. A
value above 0 says checkpoints before the first exported one are gone.
`after` is a required unsigned integer in plain decimal. The export
starts after that checkpoint position, counting pruned checkpoints. The
writer uses 0 by default.

```text
{"type":"header","format":"guardana.control.checkpoint-export",
"version":"0.1","log":"<string>","pruned_before":<uint>,"after":<uint>}
```

Each checkpoint line wraps the envelope verbatim and ends with `\n`.

```text
{"type":"checkpoint","envelope":<envelope>}
```

The last line is the trailer and ends with `\n`. `end_reached` is true
when no checkpoint followed in the log at the time of writing. `next`
is the position the next export starts after.

```text
{"type":"trailer","end_reached":<bool>,"next":<uint>}
```

The reader refuses a line over `MaxExportLineBytes`, a last line without
`\n`, a missing header or a first record of another type. A header must
have exactly the six members shown, with no null member. The reader
refuses another format, a version outside `0.<decimal>`, a `log` over
4096 bytes or a `pruned_before` or `after` outside plain decimal.

Each checkpoint record must have exactly `type` and `envelope`, with
type `checkpoint`. After the header, the reader accepts only checkpoint
records and the trailer. It also refuses an envelope that fails envelope
parsing or a checkpoint beyond the reader's limit. The export reader
leaves checkpoint order and payload checks to the verifier.

The reader refuses an export without a trailer or with any record after
the trailer, including a second trailer. The trailer must have exactly
the three members shown, with no null member. `end_reached` must be a
JSON boolean and `next` must be an unsigned integer in plain decimal.

## The checkpoint anchor

```text
guardana-gateway trail anchor --plane <id>=<public-key-file>... <dir>
```

`trail anchor` writes the anchor of the checkpoint log beside the spool or
the trail in `<dir>`: a plane's `evidence.dir` or a collector's directory,
the same layout `trail checkpoints` reads. Taken on the collector's host
and kept where whoever can write the collector's host cannot, it lets a
later verification show that the anchored checkpoint and those after it
are still there. It grants nothing.

`--plane` is spelled as `trail verify` takes it, given 1 to
`MaxAnchorPlanes` times. The anchor holds exactly the planes named. For
each, it anchors the highest sequence at which at least one envelope
verifies under that plane's key and names that plane, and it keeps every
envelope at that sequence that does, so a fork stays a fork. An envelope
that does not verify is skipped, and the skips are counted on stderr by
plane. Envelopes of planes no `--plane` names are ignored and counted on
stderr. The log's tenant and project are those of the envelopes kept.

The format is `guardana.control.checkpoint-anchor`, version `"1.0"`. The
command writes one JSON object and `\n`, joining the fragments below
without adding bytes.

```text
{"format":"guardana.control.checkpoint-anchor","version":"1.0",
"planes":[<plane>,...]}
```

Each plane is one object, and the planes are in strictly ascending
bytewise order of `plane_id`. For each plane named, `sequence` is
the sequence anchored and `envelopes` is every envelope at it that
verifies, verbatim in the order the log took them. One
envelope sent twice in two spellings is written once. More than one
envelope is a fork. `pruned_through` is the plane's mark in `side.json`,
the highest sequence a prune removed, and is present only when the mark
is. `plane_id`, `tenant_id` and `project_id` are the plane's checkpoints'
own. `sequence` and `pruned_through` are plain decimal.

```text
{"plane_id":"<id>","tenant_id":"<id>","project_id":"<id>",
"sequence":<uint>,"envelopes":[<envelope>,...][,"pruned_through":<uint>]}
```

The command reads no clock. It exits 0 once the anchor is written. It
exits 2, writing nothing to stdout and a line why to stderr, after the
counts, when it takes a flag other than `--plane`, no `--plane` or other
than one directory, when a `--plane` is refused as `trail verify` refuses
it, when the log cannot be read whole, when a plane named has no envelope
its key verifies, or when the anchor would be past a bound. A log cannot be
read whole when a line is not a checkpoint envelope, when the envelopes
kept name more than one tenant or project, or when its prune record cannot
be read.

The reader refuses a document over `MaxAnchorBytes`. The object must have
exactly `format`, `version` and `planes`, each once, none null, and
nothing but white space after it. It refuses another format. It refuses a
version that is not `MAJOR.MINOR` in plain decimal, another major, naming
the version and the major, and a minor of major 1 other than 0, naming
the version. `planes` must be a list of 1 to `MaxAnchorPlanes` planes. A
plane must have exactly the members shown, `pruned_through` optional,
each once and none null. The ids must be identifiers, spelled with no
byte that is not UTF-8 and no escape of a lone surrogate, `sequence` a count
from 1, `pruned_through` a count below `sequence`, and `envelopes` a list of 1 to
`MaxAnchorEnvelopes` envelopes the envelope reader accepts. Members may
come in any order, with JSON white space. The reader checks no signature
and reads no payload.

## The evidence export

The verifier reads `guardana.control.evidence-export` of major `1`.
Each record is one JSON object. A member can occur only once. The
reader refuses null members and trailing content. A nested `null` can
pass where the member's own rules allow it.

The header comes first and the trailer comes last. The reader refuses a
second header or any record after the trailer. It refuses an export
without a trailer as cut short.

- The header requires `type`, `format`, `version`, `file` and `query`.
  It allows `source` and `pruned_before`. `source` must be a non-empty
  string when present. `pruned_before` is required from minor 1 and
  reads as 0 when absent at minor 0.
- The `query` requires `limit`. It allows `after`, `max_bytes`,
  `request`, `run`, `tenant`, `project` and `kind`. `limit` and
  `max_bytes` are plain decimal. `after` must be non-empty when present.
  Each filter is a list of strings. A `null` element reads as the empty
  string, so `["a",null]` reads as `["a",""]`. A member whose whole value
  is `null` is refused.
- An event record has exactly `type`, `offset`, `cursor` and `event`.
  `offset` is plain decimal and `cursor` is non-empty. The reader keeps
  the exact bytes of `event`. The exporter writes the evidence line
  verbatim. The line's digest covers those bytes.
- A gap record requires `type`, `offset` and `reason`. It allows
  `cursor`. The reason is `malformed`, `too_long`, `unsupported_version`,
  `conflicting_event_id`, `carriage_return` or `partial_tail`. `cursor`
  can be any non-null JSON value.
- A duplicate record has exactly `type`, `offset`, `event_id` and
  `first_offset`. `offset` and `first_offset` are plain decimal.
  `event_id` can be any non-null JSON value.
- The trailer requires `type`, `end_reached`, `tail_bytes`,
  `writer_held`, `counts`, `scanned_bytes` and `dedup_scope`. It allows
  `next_cursor`, which must be non-empty when present. `end_reached`
  and `writer_held` are booleans. `counts` holds exactly `event`, `gap`
  and `duplicate`, each equal to the number of records of that type
  read. `dedup_scope` is ignored. It can be any non-null JSON value,
  including one with a nested `null`.

The reader accepts a record of exactly `MaxEvidenceLineBytes` before
its line end and refuses one byte more. It accepts up to `limit`
events and refuses the next one.

Each `event` goes through `evidence.ParseLine`. It refuses a line over
`MaxLineBytes`, a CR or LF inside it, any raw rune the encoder escapes
in step 4, a JSON `null` or anything `DecodeJSONL` in
`internal/evidence/jsonl.go` refuses. It accepts non-canonical spellings.

## The command

```text
guardana-gateway trail verify --export <file>... --checkpoints <file> \
  --plane <id>=<public-key-file>... [--anchor <file>] --tenant <id> \
  --project <id>
```

Repeat `--export` in chain order. Give `--checkpoints` exactly once.
Give `--anchor` at most once.
Repeat `--plane` with one key per expected plane. An assignment without
`=`, an empty id or file, a repeated plane or a refused public key file
is an input error. `--tenant` and `--project` are shared with
`trail export`. Give each exactly once with a non-empty value.

`verify` refuses `--after`, `--limit`, `--max-bytes`, `--request`, `--run`
and `--kind`. `export` refuses `--export`, `--checkpoints`, `--plane` and
`--anchor`.
Plain `trail` refuses every flag. `verify` takes no positional arguments.
On a usage error it exits 2, writes nothing to stdout and prints one
line to stderr.

```text
guardana-gateway: trail verify: <message>
```

Each input file must be regular and fit both the per-file bound and the
remaining total file allowance. More planes or exports than the limits
allow cause `ErrBound` and exit 2 before any file is read. Event records
count across all evidence exports. Envelopes count against the
checkpoint limit. The verifier input carries the same default limits.
The verifier accepts only a whole checkpoint export (`after` is 0 and
`end_reached` is true) and otherwise exits 2 without a report, naming
the failed condition. Logs above the 100000-checkpoint export bound
cannot be verified whole and can be read in pages with
`guardana-gateway trail checkpoints`, which exits 1 when more
checkpoints follow.

The checkpoint export's `pruned_before` sets `HeadPruned` when above 0.
The verifier honours it only when the first evidence export's
`pruned_before` is also above 0.

The anchor file counts against the per-file bound, capped at
`MaxAnchorBytes`, and against the remaining total.

### Output

The command prints one line per request, sorted by id. It quotes each
request id as Go's `strconv.QuoteToASCII` does.

```text
request "<id>" <verdict> sealed=<n> tail=<m>
```

It then prints one line per chain fault in the order of algorithm step 5.

```text
chain <plane> <fault>[ checkpoint=<index>][ sequence=<from>-<to>]
```

`<plane>` is the quoted id or `-` when no plane could be read.
`checkpoint=` appears for a positive index, counted from 1.
`sequence=` appears when `<from>` is positive.

It then prints one line per expected plane, sorted by id. `lowest` and
`newest` are the lowest and highest accepted sequences, or 0 when none
was accepted. `issued_at` appears when `newest` is positive and gives
that checkpoint's time in `RFC3339Nano` UTC. Join the following
fragments with one space. Brackets mark the optional field.

```text
plane "<id>" checkpoints=<n> lowest=<l> newest=<s>
[issued_at=<RFC3339Nano UTC>] faults=<f>
```

With `--anchor`, it then prints one line per expected plane, sorted by
id: the anchor's verdict on it, the anchored sequence and the number of
anchored envelopes, both 0 when the anchor holds nothing of the plane.

```text
anchor "<id>" <matched|contradicted|not_checkable> sequence=<a> envelopes=<e>
```

It then prints one line per expected plane whose gone range from step 16
is not empty, sorted by id. The checkpoints it names were pruned or
removed; the anchor cannot tell which, and the line changes no verdict and
no exit status.

```text
anchor_gone "<id>" sequence=<from>-<to> pruned_or_removed
```

The summary is one line. Join these fragments with one space.

```text
summary: <N> requests: verified=… altered=… truncated=…
unsealed=… pruned=… filtered=…; <F> chain faults;
<E> events, <G> gaps, <D> duplicates
```

`<E>` counts every event record read, including exact repeats. Append the
first suffix for each plane with zero faults and the second for each
plane with faults, in plane order.

```text
; plane "<id>" verified checkpoints <l> through <s>
; plane "<id>" not verified
```

Last, append the first suffix with `--anchor`, counting the anchor lines
by verdict, and the second without it.

```text
; anchor: matched=<m> contradicted=<c> not_checkable=<n>
; anchor: none
```

| Status | When |
| --- | --- |
| `2` | A usage or input error. |
| `1` | A chain fault, no plane in the report or a stdout write error. |
| `1` | An anchor was given and its verdict on any plane is not `matched`. |
| `1` | Otherwise, any request is `altered`, `truncated` or `unknown`. |
| `3` | Otherwise, any request is `unsealed`. |
| `0` | Otherwise, all requests are `verified`, `pruned` or `filtered`. |

## Verification algorithm

1. **Check the input.** Default `Limits` field by field to the totals
   below. The tenant and project must be identifiers. Refuse no planes
   or too many planes, a plane id that fails the identifier rule, an
   empty key id, a key whose length differs from 32 bytes or too many
   checkpoints.

2. **Check export chaining.** Refuse no exports or too many exports,
   a non-empty `after` on the first export or a false `end_reached`
   on the last. For each later export, refuse a previous export that
   reached the end or has no `next_cursor`, or an `after` different
   from that cursor. Refuse filters that differ between exports.
   Refuse a tenant or project filter that omits the verified tenant
   or project and name the filter. These refusals are `ErrInput` or
   `ErrBound` and exit 2 with no report.

3. **Read the lines.** Parse every event with `ParseLine`. Refuse an
   empty event id or request id, another tenant or project, or an event
   the query's filters leave out. Compare the kind filter with the
   event's `EVENT_KIND_*` enum name. Count every event before skipping
   a line whose digest was already read. Enforce the event and request
   limits. A line is in the first segment if every export through its
   own has the same `source` as export 1. The query is partial if it
   has a run filter or a kind filter that omits a kind other than
   `EVENT_KIND_UNSPECIFIED`. A kind filter naming every kind is no
   filter.

4. **Check each envelope.** The first failed check gives the envelope
   its one fault.

   | Check | Fault |
   | --- | --- |
   | The payload type matches the checkpoint payload type. | `malformed` |
   | The payload decodes under the checkpoint rules. | `malformed` |
   | The plane is expected. | `unexpected_plane` |
   | The signature verifies under that plane's key alone. | `bad_signature` |
   | The tenant and project match the verified scope. | `other_scope` |

   Count only accepted checkpoints. Count their seals against the
   seals limit.

5. **Report chain faults.** Report the envelope faults first, in
   envelope order. `malformed` names no plane (`-`). Each other
   envelope fault names the plane in the unverified payload. Then,
   for each expected plane in id order, check its accepted checkpoints
   in export order. If none was accepted, report `no_checkpoint` alone
   for that plane's chain. Otherwise report these faults in order.

   - Order faults in export order. `replay` is the same payload digest
     again at a sequence. `fork` is another payload at a sequence
     already seen. `out_of_order` is a sequence below the highest seen
     so far.
   - `no_start` for sequences 1 through `lowest - 1` when the lowest
     sequence is above 1. Suppress this fault only when the checkpoint
     export and the first evidence export both have `pruned_before`
     above 0.
   - Each `gap` with `sequence=<from>-<to>`, in ascending order.
   - Each `prev_mismatch` in export order. For sequence `s > 1` with
     `s-1` present, report it when none of the payload digests at
     `s-1` matches `prev_checkpoint_digest`. An absent `s-1` gives
     a gap.

   A plane's `faults` counts every fault naming that plane, including
   `bad_signature` and `other_scope` from an unverified payload.
   `malformed` counts to no plane. `unexpected_plane` counts to no
   expected plane. Report each plane's `lowest`, `newest` and
   `issued_at` as specified above.

6. **Judge requests in two passes.** Take the union of request ids
   from present lines and accepted seals. Enforce the requests limit
   and sort by id. In the first pass, run the line checks and the
   seal walks in steps 7 through 10. Group each request's seals by
   `chain_start_digest`.

   Find `c_min` for each plane across all walks. It is the lowest
   accepted checkpoint sequence on that plane holding a seal whose
   `event_count` is at least the lowest position a walk placed in
   that chain. Such a seal covers a present line. A back walk places
   a present last line at its count. A forward walk from a present
   start places that line at 1. A plane with no such seal has no
   `c_min`.

   In the second pass, classify missing events in step 11 and give
   each request its verdict in step 12.

7. **Check the lines.** Mark the request `altered` in these cases.

   - Two different lines carry the same event id.
   - Two present lines of the request link to the same line, whether
     that line is present or absent. This is a fork.
   - A line names a present predecessor by `prev_event_id` and has a
     non-empty link different from that predecessor's digest.
   - A line names a present predecessor by `prev_event_id` and has
     an empty link while that predecessor has a non-empty link.
   - A line links to a present line of another request.

   An empty link after an empty link named by id passes the line
   check. The line counts toward `tail` if no seal covers it. A back
   walk that reaches it away from position 1 or a forward walk that
   tries to pass it finds alteration. A line with a non-empty link
   to an absent line is a head. Step 11 classifies heads.

8. **Choose each seal walk.** Visit chains in bytewise chain-start
   order. Within a chain, visit seals by descending `event_count`,
   breaking ties by ascending bytewise `last_line_digest`. A chain is
   wholly absent when its start and all its seals' last lines are
   absent. Leave it for step 11. For any other chain, use the first
   applicable rule.

   - If the count is already placed, it must hold the line the seal
     names. A different line is `altered`.
   - If the last line is present, walk back.
   - If the chain start is absent, hold the count for step 11.
   - If the forward walk has run, a count past where it stopped is
     missing.
   - Otherwise walk forward.

9. **Walk back from the sealed line at its count.** Each step places
   the line at its position and marks it covered. A position already
   placed ends the walk. A different line there is `altered`. A line
   of another request or more steps than the request has lines is
   `altered`.

   An empty link must be at position 1 on an `ACTION_PROPOSED` whose
   digest equals the seal's chain start. Any other empty link is
   `altered`. A non-empty link at position 1 is `altered`. A link to an
   absent line ends the walk and makes the current line a head.

10. **Walk forward from the chain start.** Run this walk at most once
    per chain. The start must be an `ACTION_PROPOSED` of this request
    with an empty link. Place and cover each line. Reaching the count
    with the sealed last line absent is `altered` because another line
    stands there.

    Follow exactly one child by link. Two or more children are
    `altered`. No child while a present line names the current event by
    `prev_event_id` is also `altered`. With no child and no such line,
    the remainder is missing. The walks are linear in the chain. Back
    walks stop at a placed position and the forward walk runs once.

11. **Classify what is missing.** Apply these rules per chain.

    - A present start means the chain has no missing prefix. Any head
      in it is missing under the last rule below.
    - With the start absent and lines placed, let `L` be the lowest
      position placed in link order, regardless of file order. The
      missing prefix is positions 1 through `L-1`. A held count above
      `L` is missing, as is a head placed above `L`. The prefix is
      `pruned` only when all of the following hold. Otherwise it is
      missing.

      - Export 1's `pruned_before` is above 0.
      - The line at `L` is in the first segment.
      - Every seal of this chain counting fewer than `L` events is in
        a checkpoint with sequence below its plane's `c_min`. That
        plane must have a `c_min`.
      - On every plane sealing position `L-1`, its lowest checkpoint
        doing so is at or below that plane's `c_min`. A checkpoint above
        `c_min` that first seals `L-1` dates the missing events after a
        present line.

    - A wholly absent chain is `pruned` only when export 1's
      `pruned_before` is above 0, every seal of the chain is in a
      checkpoint below its plane's `c_min`, and no present line of
      the request is orphaned. Every present line must lead back by
      links through present lines of this request to a present
      `ACTION_PROPOSED` with an empty link. Otherwise the chain is
      missing.
    - A head other than the line at `L` of a chain with an absent start
      is missing. It follows a gap in its chain or no seal places it.

12. **Give the verdict.** `sealed` counts lines covered by the walks.
    `tail` is the number of present lines minus `sealed`. The query
    explains missing events if a request filter omits the request or
    the query is partial. Use the first verdict that applies.

    | Verdict | Condition |
    | --- | --- |
    | `altered` | A line check or walk found alteration. |
    | `truncated` | The query leaves any missing event unexplained. |
    | `unsealed` | `tail` is above 0. |
    | `filtered` | The request has missing or pruned events, and the query is partial or its request filter omits this request. |
    | `pruned` | Anything is pruned. |
    | `verified` | None of the preceding conditions holds. |

    The zero verdict is `unknown` and exits 1.

13. **Apply the same rules to a request named only by a seal.** With
    no present lines, its chains are wholly absent. Step 11 classifies
    them.

14. **Check the anchor.** Before step 2, refuse as input an anchor that
    names a plane no `--plane` key is given for, names a plane twice or
    with no envelope, or holds an envelope whose payload type is not the
    checkpoint payload type, whose payload the checkpoint rules refuse,
    or whose signature the plane's pinned key alone does not verify.
    Refuse a signed payload whose plane, tenant, project or sequence
    differs from what the anchor states for the plane, one of another
    tenant or project than the verified one, and one payload given twice
    in a plane. The anchor's own members never stand in for a signed
    payload.

15. **Judge each expected plane against the anchor.** Take the plane's
    accepted checkpoints from step 4 and the anchored payloads at
    sequence `a`. Use the first verdict that applies.

    | Verdict | Condition |
    | --- | --- |
    | `not_checkable` | The anchor holds nothing of the plane. |
    | `contradicted` | The anchor holds more than one envelope: a fork. |
    | `not_checkable` | The export holds no accepted checkpoint of the plane. |
    | `not_checkable` | Both prune markers say the head was pruned (as for `no_start`) and `a` is below the plane's lowest accepted sequence. |
    | `contradicted` | No accepted checkpoint's payload is byte for byte the anchored payload. This covers an export ending below `a`, a gap at `a` and another payload at `a`. |
    | `contradicted` | The chain does not reach it. Start from the digests of every accepted checkpoint at the plane's newest sequence. For each sequence from the newest down to `a + 1`, take the previous digests of the checkpoints at that sequence whose digest is in the set. An empty set ends the walk unreached. The chain reaches the anchored checkpoint when the set left at `a` holds the anchored payload's digest. |
    | `matched` | None of the preceding conditions holds. |

16. **Name the checkpoints the anchor saw that are gone.** For an
    expected plane the anchor holds and the export holds accepted
    checkpoints of, let `t` be the anchor's `pruned_through` for the
    plane, unsigned, `a` the anchored sequence and `l` the lowest
    accepted sequence. When the anchor has no `pruned_through`, the range
    starts at 1; otherwise it starts at `t + 1`, and an anchor whose `t`
    is at or above `a` was refused when it was read. The range ends at the smaller of `l - 1` and `a`
    and is empty when it would end before it starts. A range that is not
    empty names checkpoints the anchor's log held that the export no
    longer holds. Whatever its range, the verdict of step 15 stands.

## Bounds

| Bound | Value |
| --- | --- |
| `MaxLineBytes` | 3 × `contract.MaxEnvelopeBytes` = 786,432 bytes |
| `MaxPayloadBytes` | 589,485 bytes |
| `MaxSealsPerCheckpoint` | 255 |
| `MaxKeyIDBytes` | 256 bytes |
| Identifier | 1024 bytes |
| `MaxExportLineBytes`, `MaxEvidenceLineBytes` | `MaxLineBytes` + 4096 |
| `MaxLogBytes` | 4096 bytes |
| `MaxAnchorBytes` | 4 MiB |
| `MaxAnchorPlanes` | 64, as `Planes` |
| `MaxAnchorEnvelopes` | 16 per plane |
| Version minor | 9 decimal digits |
| Exports | 10,000 |
| Events | 1,000,000 |
| Requests | 100,000 |
| Checkpoints | 100,000 |
| Seals | 1,000,000 |
| Planes | 64 |
| CLI input file | 256 MiB per file, 1 GiB across all files |
| Public key file | 1 KiB |

`MaxPayloadBytes` is `(MaxLineBytes − envelopeOverhead) / 4 × 3` with
integer division. `envelopeOverhead` is the length of the envelope
member skeleton plus the length of the payload type, 256 for the key id
and 88 for the signature. The worst-case payload is `6372 + 2285 × N`
bytes for `N` seals, at least one, and 6362 with none. At 255 it fits.
At 256 it exceeds the payload bound.

A checkpoint export line of exactly `MaxExportLineBytes` fits. A `log`
of 4096 bytes and a key id of 256 bytes fit. The readers refuse one more
byte in each case.

Exceeding a total gives `ErrBound` and exits 2. Tests check bounds at
their value and one past it. They check the worst-case seal payload at
255 and 256. No valid checkpoint reaches the writer's payload bound.
The totals are tested with small limits. Planes, checkpoints and exports
are also tested at their default constants. For events, requests and
seals, the default-limits test pins the constants.

## A second verifier

The Python client's `guardana_control.trail` in `clients/python/` is a
second verifier written from this specification.

```text
python -m guardana_control.trail verify --export <file>... \
  --checkpoints <file> --plane <id>=<public-key-file>... \
  [--anchor <file>] --tenant <id> --project <id>
```

It shares the report format and exit statuses (`0`, `1`, `3`, `2`) with
`guardana-gateway trail verify`. It uses the standard library alone.
Ed25519 verification follows RFC 8032 section 5.1.7 and the Go
verifier's acceptance rules. Tests use the RFC 8032 vectors.

Both verifiers print the same bytes and exit the same way on every case
in `testdata/trail-verify/`. `make check-python` runs them on both
pinned CPython versions.

The Python verifier checks event line bytes, identifiers, links and
seals. It checks only part of the event schema. It accepts event lines
with unknown members that the Go verifier rejects with exit status
`2`. The two handle invalid UTF-8 outside event lines differently.
Each uses its runtime's Unicode tables. The wording on standard error
differs.

## Details a second implementation needs

- For `unexpected_plane`, `bad_signature`, `other_scope`, `replay`,
  `fork`, `out_of_order` and `prev_mismatch`, `sequence=` reports
  the checkpoint's sequence as both endpoints. `malformed` omits it.
- An evidence export's last line must end with `\n`. EOF before the
  trailer means the export was cut short.
- A plain decimal count has no sign, leading zero or exponent. It
  reads back as the same digits.
- The evidence export header's `file` must be a string.
- The trailer's `tail_bytes` and `scanned_bytes` are plain decimal
  counts. `writer_held` is a boolean.
- A line bound excludes the line's `\n`. The reader checks the event
  limit before parsing a record.
- Besides controls and runes the encoder escapes, identifiers exclude
  `Other_Default_Ignorable_Code_Point` and `Variation_Selector`, and
  `White_Space` at either end.
- Verification refuses small-order public keys in any encoding. The Go
  verifier reduces non-canonical encodings modulo `p` before matching
  seven encodings. Rejecting keys when `[8]A` equals the identity
  gives the same result.
- A public key file's base64 line is exactly 44 bytes before an optional
  `\n`. The reader follows symbolic links to the file.
- Flags follow Go's `flag` package. `--plane` splits at the first `=`.
  If several flags are wrong for the subcommand, the error names the
  first in lexical order.
- A `uint64` member accepts any integral JSON number, bare or in a
  string, including `1.0`, `1e0` and `10e-1`. An enum accepts integral
  numbers in `int32` range. A timestamp offset accepts hours `00`
  through `24` and minutes `00` through `60`.
- The envelope's `keyid` is at most 256 bytes. The checkpoint export
  header's `log` is at most 4096 bytes. Both bounds count UTF-8 bytes
  after Go's `encoding/json` decodes the string. Each lone surrogate
  escape such as `\ud800` and each invalid UTF-8 byte becomes U+FFFD,
  three bytes in UTF-8. A key id of 85 `\ud800` escapes fits at 255
  bytes. With 86 escapes it is 258 bytes and the reader refuses the
  export.

## Known limits

- The anchor holds only plane-signed envelopes and says nothing of when it
  was taken. Whoever can write the collector's host can remove checkpoints
  and take a new anchor there, so only an anchor copied elsewhere before
  the change shows it. Removal after the anchored sequence, and anything
  signed with the plane's key, including a fork signed after a compromise,
  is outside what it shows.
- The anchor vouches for the anchored checkpoint and what lies between it
  and the export's newest. Below the anchored sequence the unsigned prune
  markers decide, as without an anchor. A head those markers declare
  pruned is not covered at either sequence: an anchored sequence inside it
  reads `not_checkable`. A legitimate prune past the anchored sequence
  reads `not_checkable` too; the remedy is a new anchor taken on the
  collector's host, never on the plane's. `anchor_gone` names only the
  checkpoints step 16 gives: past the anchor's unsigned `pruned_through`
  and below the export's lowest checkpoint of the plane. It says nothing
  of a plane the export holds no checkpoint of, leaves a gap above the
  lowest to the chain check, and cannot tell a prune from a removal. An
  anchor whose `pruned_through` is not below its sequence is refused.
- `trail anchor` refuses a log whose verifying envelopes at one plane's
  anchored sequence are more than `MaxAnchorEnvelopes`, or a plane named
  that has no verifying envelope. It also refuses a log whose envelopes
  kept at once while it reads pass `MaxAnchorBytes`, lines of a sequence a
  later one supersedes included. Envelopes that do not verify are not
  kept, so they cannot raise the anchored sequence or fill its bound.

- Both `pruned_before` markers are unsigned. With the evidence export's
  marker set, deleting a request's head lines from the first segment
  can read `pruned`. This occurs when the deleted events were sealed
  only below `c_min`, or only at `c_min` together with a later present
  event of the chain. `deletion-disguised` exits 0. The checkpoint
  export's `after`, trailer and `end_reached` are also unsigned and
  say only whether the operator's export is whole.
- Events before the export's first line can read `pruned` whether they
  were pruned or deleted. This holds when they share a checkpoint
  interval with a later present event of the same chain and were
  sealed only together with it.
- Deleting every line sealed below a checkpoint `k` and setting
  `pruned_before` raises `c_min` past `k`. Requests sealed only below
  that checkpoint read `pruned`.
- When both exports mark their heads as pruned, removing the oldest
  checkpoints with the events they alone sealed reads as pruning.
  `checkpoints-head-pruned` shows this case. The checkpoint export's
  marker alone cannot suppress `no_start`.
  `checkpoints-head-pruned-alone` and `head-hidden` exit 1 with
  `no_start`.
- The query is unsigned. A run or partial kind filter, or a request
  filter that omits the request, can make missing events read
  `filtered`. A tenant or project filter that omits the verified
  scope is refused. A kind filter naming every kind is no filter.
- A real prune can read `truncated`. This occurs for a wholly absent
  chain beside an orphan line of the same request, a head no seal
  places, or a chain sealed only on a plane with no `c_min`.
