# ADR-0033: A demo archive a release user runs without Go

Status: accepted
Date: 2026-09-30

Builds on [ADR-0008](0008-branching-and-release-policy.md),
[ADR-0017](0017-an-external-decision-point-can-veto.md),
[ADR-0022](0022-scenarios-are-data.md) and
[ADR-0023](0023-a-local-page-answers-through-the-directory.md).

## Context

The demo needed a checkout and Go: its victim servers were built from
`examples/`, its configuration named them by a path inside the repository, and
no release carried either. Its decision point, a victim serving on the fixed
port `127.0.0.1:18213`, made two demos on one machine collide and made the
demo's tests fail under a second test run. `dev` builds only where process
groups exist, and on any other system nothing said so before it misbehaved.

## Decision

- **A demo archive beside the product's.** Each release adds
  `guardana-control-demo_<version>_<os>_<arch>.tar.gz` for every platform the
  product archive has. It is wrapped in one directory, holds the gateway,
  `guardana-control` and the victim servers under `bin/`, and the demo's
  configuration, policy, scenarios, `call.sh` (mode `0755`) and README at their
  repository paths, so the tutorial's commands are the same in a checkout and
  in the archive. The product archive keeps its layout and never carries the
  victim, which is deliberately vulnerable. The image does not carry the demo:
  it would need the approver's binary in the plane's image.
- **A decision point that never answers, bound by dev.** `dev
  --decision-point=silent` binds one more loopback listener, as it binds its
  others, and never accepts on it. The plane's question waits there until
  `pdp.timeout`, so a rule reading `external` is undetermined with
  `PDP_TIMEOUT`; no code in dev can answer, so none can lift a veto. With the
  flag dev owns every `pdp.` key; without it the demo file's own decision
  point on the loopback stands, as before. No port is fixed anywhere in the
  demo.
- **The archive is checked, not its configuration.**
  `scripts/check-demo-archive.sh` extracts this machine's demo archive from
  goreleaser's `dist/`, requires `dist/` to be built from the checkout's
  `HEAD` and the archive's gateway to report the version `dist/` names, every
  non-Go file of the demo the repository holds to be there and equal, and
  `call.sh` to be executable, and runs every scenario from it with no Go on
  `PATH`, each reporting its own passed line. `release.yml` runs it after the build
  and before anything is attested or published, and `make check-demo-archive`
  runs it after `make release-snapshot`. The 0.20 amendment below also runs
  a configuration check on every pull request.
- **An unsupported platform is refused first.** `dev` refuses a system without
  process groups before it reads anything, naming it; a test pins the list to
  the build constraint that gives `dev` its process groups. Archives exist for
  Linux and macOS.

Amended in 0.20: `make check-demo-files` reads `.goreleaser.yaml` without
building, in `make quality` on every pull request. The demo archive left
out a demo file in 0.19.0 and the release was lost; the archive check
runs only on a built snapshot, so no pull request ran it. The new check
reads the `files:` of the archive with `id: demo` in a narrow subset of
YAML and refuses any shape it does not read, naming the line. It does
not replace the archive check and does not copy goreleaser's rules: it
refuses what it cannot read instead of guessing. The archive check stays
the proof that the published archive holds the files and runs. A plain
value or list item starting with `:` or `,` passes the check while
goreleaser's YAML reader refuses the file, so goreleaser fails before it
builds anything; that fails loudly, never publishes a short archive.

## Security / compatibility impact

The product archive's contents do not change; its binaries are built under
`bin/` and the directory is stripped. A release gains four archives and their
bills of materials; `checksums.txt` names them, so the existing attestation
and verification cover them, and the release's archive count goes from four
to eight. The victim binary is signed and attested as a demo asset. The silent
listener takes connections into its backlog and reads nothing, so another
account can fill the backlog and no more. The binaries are not notarized for
macOS: a browser download is quarantined and refused, which the tutorial
says.

## Alternatives considered

- **The victim in the product archive.** Every user of the product would
  download, verify and unpack a deliberately vulnerable server, and a `bin/`
  and an `examples/` would land wherever the archive is opened.
- **A decision point in dev that publishes its metadata and holds every
  question.** A decision point embedded in the plane's binary, with held
  requests nobody bounds.
- **A port bound, released and handed to the victim.** Another process could
  take it in between, and would then be asked.
- **A Go test reading `.goreleaser.yaml`.** No parser for it exists here, and
  a copy of goreleaser's rules can agree with itself while the archive
  differs.

## Consequences

The tutorial starts from a download; a checkout is the alternative. Two demos
run side by side. The archive check still runs only on a built archive, and
every pull request now runs the configuration check.

## Validation

- `scripts/check-demo-archive.sh` over a snapshot: every demo file present,
  `call.sh` `0755`, all seven scenarios passed with no Go on `PATH`; over a
  copy with a scenario removed or `call.sh` at `0644`, it fails.
- A unit test dials the silent listener and reads nothing before a deadline;
  the demo's `fail-closed` scenario decides its export with `PDP_TIMEOUT`.
- Dev's tests keep a file-set loopback decision point working without the
  flag, and refuse a file-set `pdp.` key with it.
- The platform test compares `dev`'s list with the build constraint for every
  system `go tool dist list` names.
