---
title: Incident packages
summary: How incident export packages one finding, group or run with each input stated complete, gapped or missing, and how presets and coverage lines feed it.
type: reference
covers: [internal/incident/**, cmd/guardana-control/incident.go, cmd/guardana-control/incident_inputs.go, internal/coverage/jsonlines.go, internal/coverage/jsonlines_read.go, testdata/ports/incident/**, cmd/guardana-control/coverage.go, internal/reaction/stoplist/read.go]
---

# Incident packages

## `incident export`

```text
guardana-control incident export --tenant <id> --project <id>
    (--finding <id> | --group <id> | --run <id>) [--findings <dir>]
    [--reviews <dir>] [--evidence <file>] [--coverage <file>]
    [--stops <dir>] [--preset <file>]
```

Supply a tenant, a project and exactly one scope. Give `--findings` at most four
times. Repeating `--reviews`, `--evidence`, `--coverage`, `--stops` or
`--preset` is a usage error.

The command writes JSON lines to stdout and one `package digest sha256:...` line
to stderr. The digest identifies the package bytes and is no tamper evidence.
The command inspects supplied records. It reconstructs, decides and grants
nothing.

Exit `0` means the command wrote a package with every input's state recorded.
Exit `1` means an input, the scope or a bound caused a refusal. Exit `2` means a
usage error. A refusal writes no package.

## The scope

A finding must appear in the findings logs. A group must match an id formed
under one of the five [group keys](reviews.md#groups). A run includes findings
that name it in the finding itself, as the supervised run or in a cited event. A
run with no findings is allowed.

Events in scope include cited events, events of a cited request, the raising of
a scoped finding, events of the run and the project's `POLICY_RELOADED` events.
Reviews in scope include those of a scoped finding, the scope's group or any
group that holds a scoped finding.

A record from another tenant or project causes `incident: an input holds a
record of another tenant or project`. Trail events naming neither tenant nor
project are outside every scope. Coverage lines carry neither id, so the
exporter cannot check them against the incident's tenant or project.

## Inputs and their states

An input is `missing` if it is omitted or its supplied path does not exist. A
failed log read causes the export to fail, even if the reader returned some
records. An input read with reported gaps is `gapped` and lists the gaps. A
supplied input read without gaps is `complete`.

| Input | How its state is set |
| --- | --- |
| `findings-N` | Each `--findings` log has an id in order (`findings-1`, `findings-2`, and so on). Its `input` value is `findings` for a findings log or `detector_findings` for a detector-findings log. Gapped by pruned segments or an unread tail. |
| `reviews` | Gapped by an unread tail. A pruned reviews log causes refusal. |
| `trail` (`--evidence`) | Gapped when the evidence export is incomplete. |
| `coverage` | Complete when valid coverage lines are supplied. |
| `stops` | The command reads the stop list in the plane's stops directory named by `--stops`. Gapped by unreadable lines, an unread tail, an empty list or a list that no header opens. The command reads stops without judging them against a route. |
| `checkpoints` | Always missing from this command. The reader for checkpoint envelopes is part of the plane. |

`reaction_attempts` is always missing. A failed or unknown reaction is never
stored, and the stored lines are stops and lifts. `notification_delivery` is
always missing because delivery to the recipient is unrecorded.

## What is never in a package

The export copies fields from an allowlist. It omits finding recommendations,
framework mappings, free evidence references and resource anchors. It omits
proposal envelopes and any arguments they carry, as well as review signatures.
It includes only coverage rows marked as gaps.

## The package format

The kind is `incident-package/v1alpha1`. Records appear in this order: `header`,
`input`, `group`, `finding`, `review`, `event`, `coverage_gap`, `stop`,
`covered`, `lift`, `checkpoint`, `requirement` and `trailer`. The trailer counts
the records. Within each type the records follow input order. The writer reads
no clock, and the same inputs produce the same bytes and digest.

A review record carries `type`, `from`, `target`, `state`, `disposition`,
`revision`, `reviewed_at`, `author`, `authority`, `roster`, `note`, `log_id` and
`line_digest`. The target gives the finding id and verdict or the group id,
`by`, members and `members_digest`. The roster fields give the issuer, subject,
key id, serial and digest as written. The export verifies neither the review
signature nor the grant.

The reader returns `incident: a package of a kind or version this build does not
read` for another kind or version and `incident: not an incident package this
build reads` for other refusals. It refuses member names containing any
character other than a lower-case letter, a digit or an underscore, unknown or
duplicate members, out-of-order records, wrong trailer counts, inputs without
the fields their state requires and records from unnamed or missing inputs. The
reader also refuses a line that is not valid UTF-8, escapes an unpaired
surrogate such as `\ud800` or writes an unsigned integer member with a minus
sign, such as `-0`. It requires `reaction_attempts` and `notification_delivery`
to be stated missing. It accepts a `checkpoints` input stated complete. Each
checkpoint record must be stated `not verified`.

## Presets

A preset of kind `incident-preset/v1alpha1` has exactly `kind`, `preset_id` and
`requirements`. Each requirement has exactly `requirement_id`, `title` and
`records`. A preset lists the record kinds to collect for each requirement. A
requirement record gives the scope, the records found, `inputs_missing` and
`inputs_gapped`. It gives no verdict.

The record kinds are `finding`, `group`, `review`, `proposal`, `decision`,
`approval`, `result`, `finding_event`, `policy`, `other_event`, `coverage_gap`,
`stop`, `covered`, `lift`, `checkpoint`, `reaction_attempt` and
`notification_delivery`.

A preset has 1 to 64 requirements and at most 16 kinds per requirement. Ids are
1 to 64 bytes of lowercase ASCII letters, digits, `.`, `_` and `-`. Titles are
at most 200 printable bytes on one line.

The reader returns `incident: the preset is refused` for another kind, invalid
ids or titles, duplicate requirement ids, unknown members such as `verdict`,
`pass` or `score`, unknown or repeated record kinds and counts outside the
bounds. The reader applies the same rules as for package lines: member names may
contain only lower-case letters, digits and underscores, the input must be valid
UTF-8 and unpaired surrogate escapes are refused. A missing or refused preset
file makes the export exit `1`. The `example-incident-review` preset names every
record kind. [Example preset](../../testdata/incident/example-preset.json)

## Coverage lines

`coverage --format text` is the default. `coverage --format jsonl` writes one
`coverage-lines/v1alpha1` line per text row, in the same order, followed by a
summary with `rows`, `gaps` and `exit_status`. The kind appears on every line. A
`path` line holds its planes, sources and joins together. Every row that makes
the exit status `1` is marked `gap`.

The row types are `path`, `undeclared_egress`, `undeclared_egress_cut`,
`undeclared_process`, `undeclared_process_cut`, `refused`, `unseen`, `unclosed`,
`not_whole`, `run_egress`, `run_egress_cut`, `egress_join` and
`undeclared_paths`.

Both formats exit `0` when covered, `1` for gaps and `2` on refusal. An unknown
format is a usage error and exits `2`. The reader checks the summary against the
counts and returns `coverage: map lines of a kind or version this build does not
read` for another kind or version.

## Limits

A package is at most 10,000 lines and 16 MiB. Every line counts. Exceeding
either bound causes `incident: the package would pass its bound` before the
writer returns any bytes. Coverage input is at most 64 MiB and a preset is at
most 64 KiB.

This release's CLI reads no checkpoint envelopes. A `0.21` build has neither
`incident export` nor `coverage --format`. The TypeScript client reads packages
in `clients/typescript/src/incident.ts` and has no reader for coverage lines.

## The conformance suite

The suite holds 49 cases across fourteen rules for reading a package. It has Go
and TypeScript runners. `scripts/process-ports.txt` lists the port under
`incident-package/v1alpha1` as published. [Incident port
cases](../../testdata/ports/incident/README.md)
