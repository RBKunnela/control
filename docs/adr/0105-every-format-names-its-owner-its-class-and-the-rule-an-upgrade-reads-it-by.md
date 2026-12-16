# ADR-0105: Every format names its owner, its class and the rule an upgrade reads it by

Status: accepted
Date: 2026-12-12

This record builds on the wire contracts in
[ADR-0002](0002-wire-contracts-and-versioning.md) and the promotion checklist
of
[ADR-0104](0104-a-component-is-promoted-by-a-checklist-whose-evidence-the-gate-resolves.md).
[ADR-0008](0008-branching-and-release-policy.md) makes no compatibility
promise between minors in the 0.x series. This record closes the rule half of
B31; later records apply it to the observation, finding and enforcement
contracts and to the checkpoint anchor.

## Context

[versions.md](../reference/versions.md) lists about 50 formats. It records the
version this tree writes, the versions it reads and each format's stability.
Only the frozen v1 wire contract is `stable`. Some formats use a number such
as `1.1` or `0.5`. Others use a `kind` such as `trust-roster/v1alpha1`. The
gateway configuration file, `policy test` cases, signed envelopes, key files
and spool frames carry no version.

Invariant 3 requires a reader to refuse an unsupported major visibly. Readers
already refuse unknown members. B31 asks for a compatibility and migration
rule for every format, with fixtures that show a successful upgrade read and
refusal of an unsupported major. ADR-0104 makes a component's promotion depend
on the formats it owns.

Observation and finding records currently use "the latest minor whose members
it carries". An older reader that encounters a newer minor treats the log as
damaged. That fits the 0.x compatibility policy. In a stable major, an older
reader of the same major must skip a line from a newer minor and report the
gap.

## Decision

1. Give each format exactly one owner, the component whose code defines it.
   Add an Owner column to [versions.md](../reference/versions.md) and identify
   each owner by its [status id](../status.md). Give every unversioned format
   its own row, enter `unversioned` in the version columns and cite the code
   that reads or writes it.

2. Assign each format one of three classes.

   - **Numbered** (`major.minor`). Within a major, a record or file carries
     the lowest minor that defines all its members. A new minor adds only
     optional members and states what each member's absence means. A reader
     refuses a single document carrying members of a newer minor and names the
     version or member in the error. In a log or export, the reader counts a
     line from a newer minor as an unsupported version, reports the gap and
     continues. It reserves damage reports for damaged data. It refuses any
     other major with an error naming the version.
   - **Kind-named** (`name/vN` or `name/vNalphaM`). A kind fixes its members
     and their meaning. A change gets a new kind, read alongside the old one.
     When a kind is retired, the reader refuses it with an error naming the
     command that carries it forward. For example, `stops init --carry`
     carries `reaction-route/v1alpha2` forward.
   - **Unversioned**. A key keeps its meaning for the life of the major. The
     reader refuses unknown keys. It refuses a removed key with an error
     naming its replacement.

3. Set each format's stability to `stable` or `experimental`.

   - A `stable` format follows its class rule and states how older readers
     handle newer data. Each change ships with a command that carries the old
     form forward or with readers that accept both forms for at least one
     minor release.
   - An `experimental` format may change in any release. Each change gets a
     changelog line and an upgrade guide entry. Readers still refuse forms
     outside the ones they list.
   - A format nothing in the tree reads (one it only writes) has no fixtures,
     so it is never `stable`. Every other format keeps an upgrade-read fixture
     per version its reader still reads and a fixture its reader must refuse:
     unsupported major, retired kind or, for an unversioned format, unknown
     key. A refusal fixture is an upgrade-read fixture with only that version,
     kind or key changed, so nothing else can be refused. Fixtures run in Go
     and each other language whose client reads the format. A `stable`
     format never goes without them. An `experimental` format may do so only
     under a reason the harness names and ties to its current Read cell, so
     changing its version fails until fixtures exist.

4. Promote a component under ADR-0104 only when every format it owns is
   `stable`. If it reads an `experimental` format owned by another component,
   list that format among its limits while it remains `experimental`.

5. Freeze the meaning of `agent-policy/v1alpha1` under the kind-named rule.
   ADR-0066 already names the language in `apiVersion`. Keep that name because
   it is part of each document's canonical JSON. Renaming it would change
   every bundle digest and every approval binding. Pin the matcher's outcome
   for each rule across the starter packs and `policy test` cases in golden
   fixtures. The outcomes are match, no match and unknown. A successor
   language gets a new `apiVersion`, read alongside this one.

6. For each release, list every format whose written version changes in the
   upgrade guide. Say whether the previous release refuses the new form,
   reports it as a gap or treats it as damage. State whether rollback is
   possible after the first write.

## Security / compatibility impact

This record preserves existing wire fields, digests and decisions. Readers
continue to refuse unknown members and other majors. That preserves the
meaning under which data carrying authority was written.

A `stable` declaration is a promise for every later release of that major.
Make the declaration per format in [versions.md](../reference/versions.md).

## Alternatives considered

- Apply one rule to every format. Kind-named and unversioned formats have no
  minor to increment.
- Treat a newer minor as damage in stable formats. Older readers of the same
  major would stop on ordinary new records, making each minor a compatibility
  break.
- Rename `agent-policy/v1alpha1` to `v1`. The rename would change every bundle
  digest and approval binding while preserving the language's meaning.

## Consequences

The versions reference gains an Owner column and rows for unversioned formats.
Each later format change states the rule for its class. Fixtures for every
format live under `testdata` and run in the gate.

Some formats owned by components already labelled `implemented` become
`stable` in this release. A format whose owner cannot make that promise puts
the owner's label in question under ADR-0104.

## Validation

The versions test in `internal/docscheck` requires one pinned status id in
each Owner cell, an owner labelled `implemented` for each `stable` row, one row per format and a cited reader or writer in each
unversioned row. For each check, a test page with a deliberate violation must
fail validation.

The harness runs each format's upgrade-read and refusal fixtures through its
reader. The refusal fixtures cover unsupported majors and retired kinds where
applicable. The same fixtures run in TypeScript and Python where those clients
read the format.

The matcher goldens fail if any covered rule, or the verdict a document's
rules combine to, changes outcome under `agent-policy/v1alpha1`.
