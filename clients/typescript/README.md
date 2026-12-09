# TypeScript client

Use `clients/typescript/` from a repository checkout with Node.js 24.19.0; it
is not on npm. Node 24 loads the TypeScript sources directly by stripping
types, with no dependencies, lockfile, compiler or build step. Syntax that
cannot be stripped, such as `enum`, fails to load.

- `src/digest.ts` computes `digest_v1` (the canonical action digest), the
  arguments hash and the approval binding. Unlike Go's protojson, it refuses
  an enum or int64 written as `1.0` or `1e3`, an int64 as a quoted exponent,
  and timestamp offsets `+24:00` and `+23:60`. These are the known
  differences, and none gives a different digest.
- `src/client.ts` calls the enforcement API over the plane's Unix socket with
  the Python client's rules: one call admits a tool call, runs the tool only
  with the authorized bytes on `EXECUTE`, and closes with one `complete` or
  one `abort`. A malformed answer is refused and nothing more is sent. A run
  token must be visible ASCII; a timeout must be from `1` to `2147483647`
  milliseconds.

The client cooperates rather than enforces, as the Python client does, because
the agent's own process runs it. It prints no secret or run token. It does not
verify evidence trails; the Python client does.

## Check the client

Put the pinned `node` first on `PATH` (`make bootstrap` checks it and never
installs it) and run from the repository root:

```sh
make check-typescript
make check-typescript-probe
```

`make check-typescript` runs 342 tests with `node --test`: every golden,
number literal and refusal vector in `testdata/digest/`, every client case and
answer vector in `testdata/enforce/`, and the Unicode 17.0.0 fold-table
SHA-256 pin shared with Go. It also fails on unrun fixtures, skipped tests,
directory/index mismatches, another `node` version, dependencies, external or
`node_modules` imports, files written into the tree, or unstrippable syntax.
`make check-typescript-probe` plants each of those 21 cases and requires the
check to fail on each.
