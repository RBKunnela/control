# TypeScript client

Use `clients/typescript/` from a repository checkout with Node.js 24.19.0; it
is not on npm. Node loads the TypeScript sources directly by stripping types,
with no dependencies or build step, and syntax that cannot be stripped fails
to load.

- `src/digest.ts` computes `digest_v1`, the arguments hash and approval
  binding. It rejects some spellings Go accepts, none changing the digest
  ([ADR-0098](../../docs/adr/0098-a-typescript-client-checks-the-digest-and-the-enforcement-api-with-no-dependency.md)
  lists them).
- `src/client.ts` calls the plane's enforcement API via its Unix socket
  using Python client rules.
- `src/notice.ts` reads `notifier/v1alpha1` lines. Refusals name the member.
  An unknown kind or source is refused, never read.
- `src/webhook.ts` checks one signed post statelessly with a 300-second
  window and constant-time `v1=` HMAC-SHA256 comparison. The receiver drops
  repeats by notice id.
- `src/sensor.ts` reads a source descriptor, derives the required observation
  id and builds one `observation-records` line from an ended span, applying
  importer refusal rules and names.
- `src/detector.ts` and `src/dsse.ts` build `detector-batch/v1alpha1` DSSE
  envelopes signed over the PAE for authority-signed descriptors, without
  signing or verifying descriptors. Batch refusals use importer names.
- `src/stoproute.ts`, `src/stopsign.ts`, `src/stopline.ts`, `src/stoplist.ts`
  and `src/stopdocs.ts` judge `4.0` stop lists against `reaction-route/v1alpha4`
  and `3.0` against operator-signed `reaction-route/v1alpha3` routes, via an
  operators voucher, with lifts and both floors.
- `src/incident.ts` reads `incident-package/v1alpha1` packages and states each
  input.

The client cooperates rather than enforces, because the agent's own process
runs it. It prints no secret or run token. It leaves evidence trail
verification to the Python client.

## Check the client

Put Node.js 24.19.0 first on `PATH`. `make bootstrap` checks it without
installing. Run both commands from the repository root.

```sh
make check-typescript
make check-typescript-probe
```

`make check-typescript` runs digest and enforcement vectors, all sensor,
notifier, detector, reaction and incident suite cases, and Unicode pins.
Unrun cases, skipped tests, directory/index mismatches, wrong Node version,
dependencies, external or `node_modules` imports, tree writes and
unstrippable syntax fail the check.

`make check-typescript-probe` plants 23 cases, each requiring check failure.
