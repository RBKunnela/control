---
title: Finding reviews
summary: How an operator records the review state of a finding or a group of findings, signed or as a claim, and reads its history.
type: reference
covers: [internal/reviewlog/**, cmd/guardana-control/findings_review.go, cmd/guardana-control/findings_review_sign.go, cmd/guardana-control/findings_history.go, internal/trust/file.go, cmd/guardana-gateway/segments.go, cmd/guardana-gateway/logcopy.go]
---

# Finding reviews

## What a review records

A review records the review state of a finding or group and the verdicts seen
when the review was written. It changes no finding verdict and grants nothing.
Reaction, approvals, stops and the plane do not read reviews.

## The reviews log

A reviews log is a segment log with manifest kind `reviews`. It holds reviews
for one tenant and project. Its id starts with `log-` followed by 32 random hex
digits.

Each target has its own revision sequence within the log. Revision `1` starts
the sequence. Each later revision uses the preceding revision as its base. The
log returns `reviewlog: the target is past the revision the review was written
over` for a stale base, `reviewlog: the log does not hold the revision the
review was written over` for a base it does not hold and `reviewlog: a review of
another tenant or project than the log` for a review of another tenant or
project.

The first review binds the log to claims or to one signing roster. A signed log
refuses a claim or a review signed under another roster with `reviewlog: the log
holds reviews signed under a roster, and a review written to it is signed under
the same roster`. A claim log refuses a signed review with `reviewlog: the log
holds claimed reviews, and a signed review starts a log of its own`. Reading a
log that mixes claims and signed reviews fails with `reviewlog: the log is
damaged`.

`findings review`, `findings history` and `incident export` read the log.
`guardana-gateway log backup` and `guardana-gateway log restore` copy it with
its id and revisions. The restored log takes a target's next revision over the
latest one it holds for that target. Keep only one copy. If you write the next
review of the same target to both copies, both take the same revision number. A
signed review over the same base line can verify in either copy.

## The review record

The body is canonical JSON of kind `finding-review/v1alpha1`. It requires
`kind`, `tenant_id`, `project_id`, `target`, `state`, `author`, `revision` and
`reviewed_at`. It may also carry `disposition`, `note`, `alg` and `keyId`.
Revisions run from `1` to `9007199254740991` (2^53 - 1). The `reviewed_at` field
records whole seconds.

The states are `open`, `in_review` and `closed`. A `closed` review requires one
of `confirmed_issue`, `false_positive` or `accepted_risk` as its disposition.
Only a closed review can have a disposition.

A finding target holds `finding_id` and `verdict`. A group target holds
`group_id`, `by`, `key`, `members` and `members_digest`. Each member holds a
finding id and verdict. The accepted verdicts are `FINDING_VERDICT_CONFIRMED`,
`FINDING_VERDICT_SUSPECTED` and `FINDING_VERDICT_INDETERMINATE`.

Each log line wraps the body in `{"authority":{...},"review":<body>}`. A claim
has authority `{"kind":"claim"}` and its body may carry neither `alg` nor
`keyId`. Roster authority carries `kind`, `issuer`, `subject`, `key_id`,
`roster_serial`, `roster_digest` and `signature`. The signature is at most 128
bytes before base64 encoding. The `sha256:` line digest uses the domain
`finding-review-line:1` and the line without its newline.

## Groups

| `by` | Key parts |
| --- | --- |
| `procedure` | Procedure id and version |
| `rule` | Detector, rule id and version |
| `detector` | Detector |
| `run` | Run |
| `resource` | Detector and anchor fields |

A finding without a detector counts as `supervise`. A finding missing a part of
the chosen key is counted and left out of the groups. Grouping across projects
fails with `review: a finding of another tenant or project than the grouping's`.

The group id starts with `grp-` followed by 32 hex digits from SHA-256 over a
domain, `by`, tenant, project and the key parts. It stays the same as membership
changes. `members_digest` is SHA-256 over the sorted, deduplicated finding ids.
A group review covers only the members it records. Later members need their own
review or a later group revision that includes them.

## `findings review`

```text
guardana-control findings review --reviews <dir> --findings <dir>
    [--findings <dir>] --finding <id> [--group-by <key>] --state <state>
    [--disposition <d>] [--note <text>] --base <n>
    (--author <name> | --key <file> --roster <file> --root-key <file> --roster-floor <dir>)
```

The findings logs must hold one project and contain the finding named by
`--finding`. For a group review, pass a member's id to `--finding` and select
the group key with `--group-by`. The command takes each verdict from the
finding's last record and refuses groups over 256 members before signing.

Use `--base 0` for a first review and the target's current revision for a later
one. The largest base is `9007199254740990`. Only `--note` sets the note.

On success the command prints `review of <target>: revision N written to <dir>`,
then the state and author. It also prints the verdict seen or the count and
digest of the members bound. It labels `--author` an unauthenticated claim. For
a signed author, it reports authentication at write time with the issuer,
serial, review act and key.

The command exits `0` when it writes a review, `1` on refusal or failure, and
`2` on a usage error. A refusal writes no review. If writing the output or
closing the log fails after the review was written, the command reports that it
was written.

## Signing a review

The signed statement adds `log_id`, `roster_id` and `roster_serial` to the body.
After revision `1` it also carries `base_digest`, the line digest of the
target's preceding revision. For a group it replaces `members` with
`members_seen_digest`, a SHA-256 digest of the members as written. The DSSE
payload type is `application/vnd.agent-finding-review.v1alpha1+json`.

The signing key must be an operator's key in the roster. After signing, the
roster port authenticates the signature and checks that the grant permits the
`review` act at level `operate` for the tenant and project. The permission's
issuer, serial and digest must match the roster read at the start. The command
raises the authority floor through the port.

The command holds the log from reading the log id and base through append. At a
new path it draws the id before signing, so a refused signature leaves no log
there. It refuses the write if another writer creates the log in the meantime.

## `findings history`

```text
guardana-control findings history --reviews <dir> --findings <dir>
    [--findings <dir>] [--roster <file> --root-key <file> --roster-floor <dir>]
```

History prints the log id, tenant, project, review count and any unread tail
bytes. It marks the latest revision of each target and shows the state, author,
time and any note. It reports changes to verdicts or group membership and says
when a finding is absent from the supplied findings logs.

Without a roster, it prints signed lines as `signed, not verified now`.
Verification takes all three of `--roster`, `--root-key` and `--roster-floor`.
The roster must be usable now. History re-reads the floor on every refresh and
never raises it. A missing floor, a floor with no serial, a floor for another
id, a roster below the floor or a fork at the floor's serial causes exit `2`
with no history printed.

For each signed line, history checks the issuer and rejects a line claiming a
later serial than the given roster. At equal serials it checks the roster
digest. It rebuilds the statement, verifies the signature, checks the subject's
key and judges the grant under the given roster. A pass reads `authenticated
now: ... signed saying serial N, judged now under serial M`. Serial `N` is the
signer's stated serial. A failed check reads `not authenticated: <why>`.

History exits `0` when every review is judged, including when signed lines are
displayed without a roster. It exits `1` if a target is missing from the
findings logs, its verdict is no longer recorded, its group is no longer formed,
or a signature or grant check fails. If the floor rises during the run, history
prints the following lines with failed checks and exits `1`. It exits `2` if the
logs, roster or floor are refused at the start or if nothing is printed.

## Limits

Ids are at most 128 bytes. Groups hold at most 256 members. Notes are at most
512 bytes of valid UTF-8 on one line without control characters. A review line
is at most 256 KiB. The default segment and log bounds are 8 MiB and 1 GiB. An
append that would exceed the log bound fails with `recordlog: the log is at its
byte bound; an operator prunes sealed segments`.

`guardana-gateway prune` refuses reviews logs. Opening or reading a log whose
manifest names pruned segments or dropped tombstones fails with `reviewlog:
segments of the log were pruned, and a review's revision needs every review
before it`. A reviews log pruned by an older release cannot be read again.
Recovery requires a new log with revisions starting at `1`, so a revision
identifies a review only together with its log id.

Truncation or restoration of an older copy can remove later revisions without
detection. A signed review after revision `1` binds to the preceding revision of
the same target. The unsigned manifest cannot establish which revision was
latest. A `0.21` build has no review or history command. There is no TypeScript
reader for reviews.
