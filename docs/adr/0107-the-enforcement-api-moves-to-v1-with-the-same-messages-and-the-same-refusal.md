# ADR-0107: The enforcement API moves to v1 with the same messages and the same refusal

Status: accepted
Date: 2026-12-14

Amends the decision in
[ADR-0051](0051-a-tool-outside-mcp-is-admitted-completed-and-aborted-through-an-enforcement-api.md)
to serve one unstable contract. Applies
[ADR-0105](0105-every-format-names-its-owner-its-class-and-the-rule-an-upgrade-reads-it-by.md).

## Context

ADR-0051 put `admit`, `complete` and `abort` in the unstable protobuf
package `guardana.control.enforce.v1alpha1`, under `/enforce/v1alpha1/`. The
receiver serves HTTP/1.1 with protobuf JSON over a Unix socket. `buf
breaking` skips the unstable package. The answer vectors and client cases in
`testdata/enforce/` check the Go reference client, the TypeScript client
from ADR-0098 and the Python client on PyPI against the same contract.

ADR-0104 requires a stable enforcement API before promotion of the
`enforce-client` component. The receiver already refuses any unserved path
with an error body carrying `ERROR_CODE_UNSUPPORTED_VERSION`. Each client
decodes that body strictly and raises a refusal before running the tool.

## Decision

1. Move the messages to `guardana.control.enforce.v1` and remove the
   `v1alpha1` package. Keep the message names, field names, field numbers,
   field types, enum names and enum values. Serve `/enforce/v1/admit`,
   `/enforce/v1/complete` and `/enforce/v1/abort`, matching each path
   exactly: a request target in another form, with a query, or with any
   other spelling of the path is refused. From v1 onward, `buf breaking`
   compares the v1 package.
2. Keep the `Error` fields `code` (1), `message` (2) and `ending` (3), along
   with every enum name and number. A `0.23` plane refuses a request to a
   `v1alpha1` path with that error body, carrying
   `ERROR_CODE_UNSUPPORTED_VERSION` and naming the `/enforce/v1/` path
   family. A `v1alpha1` client reads the reply as a refusal and never runs
   the tool, preserving invariant 3. Unsupported versions fail loudly and
   closed.
3. A v1 client calling a `0.22` plane receives that plane's refusal of an
   unknown path. The client fails closed and reports that the plane is
   older; `guardana-control hook` denies the call and says so.
4. Each plane serves one version of the contract.

## Security / compatibility impact

ADR-0051 still governs the three operations, the Unix socket and its mode,
the run token, strict JSON decoding, bounds and the three outcomes. Exact
path matching rules out prefix routing.

The API remains cooperative. The client applies the plane's decision, and
the coverage map reports `decided, not enforced`.

Upgrade the plane and every client together. A version mismatch in either
direction refuses every call: the tool never runs, and a `0.22` hook denies
each call it is asked about.

## Alternatives considered

- Serve `v1alpha1` and v1 side by side for one release. This leaves two
  contracts to test and secure for that release, with no stronger guarantee.
- Keep the `v1alpha1` name and declare the contract stable in this ADR. The
  alpha name would mislead users about the stability of the contract.

## Consequences

The Python client's next release and the TypeScript client move to v1. The
upgrade guide tells users to upgrade the plane and clients together.

Later changes follow ADR-0105. A minor version can add optional members.
Changes that require a new major version come with a migration.

## Validation

- Check that each of the three `v1alpha1` paths returns an error body with
  `ERROR_CODE_UNSUPPORTED_VERSION` that names the `/enforce/v1/` path
  family. Check that paths which only share a prefix with a served path are
  refused.
- In the Go, TypeScript and Python client tests, use a frozen copy of the
  `v1alpha1` error schema to decode the `0.23` reply and check that each
  client raises a refusal.
- Run each v1 client against a receiver that refuses requests under
  `/enforce/v1/` and check that the client fails closed.
- Plant a field renumbering in the v1 package and check that the `buf
  breaking` probe fails.
