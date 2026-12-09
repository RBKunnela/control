# ADR-0098: A TypeScript client checks the digest and the enforcement API with no dependency

Status: proposed
Date: 2026-12-08

Amends
[ADR-0053](0053-a-python-client-of-the-enforcement-api-in-this-repository.md)
on where a second client goes and what gates it.

## Context

An approval binds to one exact digest, so every implementation must compute
the same digest from the same action. A second implementation in another
language, held to the same vectors, catches a vector that only one
implementation's reading satisfies. The backlog asked for that second
implementation; this record delivers it.

## Decision

- Put the client in `clients/typescript/`, outside the Go module and beside
  `clients/python/`. Its `package.json` holds only `{"private": true, "type":
  "module"}`: no dependency, no lockfile, no build step and no compiler. It is
  used from the repository and not published to npm in this release.
- Run on Node.js 24.19.0, pinned in `scripts/tool-versions.env` with the
  `linux-x64` archive's SHA-256; CI downloads it by version and digest. Node
  24 strips TypeScript types itself (`process.features.typescript` reads
  `"strip"`), and syntax that cannot be stripped, such as `enum`, fails to
  load. Tests run with `node --test`.
- In `src/digest.ts`, implement `digest_v1` (the canonical action digest), the
  arguments hash and the approval binding, with a strict JSON parser,
  canonical JSON, protojson reading for the v1 envelope and Unicode 17.0.0
  simple case folding carried as a table. Refuse member names that fold
  together, as in Go.
- In `src/client.ts`, implement an enforcement API client over the plane's
  Unix socket with the Python client's rules: one call admits a tool call,
  runs the tool only with the authorized bytes when the answer is `EXECUTE`,
  and closes with one `complete` or one `abort`. Refuse a malformed answer and
  send nothing more.
- Run `make check-typescript` inside `make quality` (which CI runs on every
  pull request) and in the release's cold gate.

## Security / compatibility impact

The client cooperates rather than enforces, as the Python client does, because
the agent's own process runs it. Nothing in it is in the plane's request path.
No secret or run token is printed.

The known differences from Go are refusals, not different digests: it refuses
an enum or int64 written as `1.0` or `1e3`, an int64 written as a quoted
exponent, and timestamp offsets `+24:00` and `+23:60`, which Go's protojson
reads.

A run token must be visible ASCII; a timeout must be from `1` to `2147483647`
milliseconds.

## Alternatives considered

- A package with npm dependencies and a lockfile: rejected to avoid a supply
  chain to audit for a check.
- The TypeScript compiler as a build step: rejected to avoid a dependency and
  a second artefact to keep in step.
- Publishing to npm now: needs a name, a release path and provenance first;
  left for later.

## Consequences

A second implementation is now checked against the shared
vectors. Developer machines need the pinned `node` first on `PATH` for `make
quality` and the release's cold gate; `make bootstrap` checks it and never
installs it. Release archives still omit Node.js. There is no framework SDK
and no npm package, and the client does not verify evidence trails (the Python
client does).

## Validation

- `make check-typescript` runs 342 tests: every golden, number literal and
  refusal vector in `testdata/digest/`, every client case and answer vector in
  `testdata/enforce/`, and a test pinning the fold table to the same SHA-256
  as the Go fold test.
- The runner fails on any fixture no test ran, on a skipped test, or on an
  index that disagrees with its directory. The check refuses another `node`
  version, a dependency, an import from outside the project or from
  `node_modules`, a file the tests write into the tree, and syntax that cannot
  be stripped.
- `make check-typescript-probe` plants each of those failure conditions across
  21 cases and requires `make check-typescript` to fail on each.
