# TypeScript client

Use `clients/typescript/` from a repository checkout with Node.js 24.19.0; it
is not on npm. Node loads the TypeScript sources directly by stripping types,
with no dependencies or build step, and syntax that cannot be stripped fails
to load.

- `src/digest.ts` computes `digest_v1`, the arguments hash, and the approval
  binding, and refuses a few spellings Go accepts; none of them gives a
  different digest
  ([ADR-0098](../../docs/adr/0098-a-typescript-client-checks-the-digest-and-the-enforcement-api-with-no-dependency.md)
  lists them).
- `src/client.ts` calls the enforcement API over the plane's Unix socket with
  the Python client's rules.
- `src/notice.ts` reads `notifier/v1alpha1` lines; a refusal names the member,
  and an unknown kind or source is refused, never read as a finding.
- `src/webhook.ts` checks one signed post without keeping state: a 300-second
  window and a `v1=` HMAC-SHA256 compared in constant time. The receiver drops
  a repeat by its notice id.
- `src/sensor.ts` reads a source descriptor, derives the observation id the
  importer requires and builds one `observation-records` line from an ended
  span, refusing a line the importer would refuse under its reason names.

The client cooperates rather than enforces, because the agent's own process
runs it. It prints no secret or run token. It leaves evidence trail
verification to the Python client.

## Check the client

Put Node.js 24.19.0 first on `PATH`; `make bootstrap` checks it and never
installs it. Run both commands from the repository root.

```sh
make check-typescript
make check-typescript-probe
```

`make check-typescript` runs 466 tests covering digest and enforcement
vectors, every notifier and sensor suite case, and the Unicode pins. It fails
on unrun cases, skipped tests, directory/index mismatches, the wrong Node
version, dependencies, external or `node_modules` imports, writes into the
tree, or unstrippable syntax.

`make check-typescript-probe` plants 23 cases and requires the check to fail
on each.
