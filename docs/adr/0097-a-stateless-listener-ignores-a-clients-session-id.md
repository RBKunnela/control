# ADR-0097: A stateless listener ignores a client's session id

Status: accepted
Date: 2026-12-08

Amends [ADR-0021](0021-a-run-carries-what-it-took-in.md)
on one exit criterion of its validation.

## Context

From 1.9.0, the library's stateless Streamable HTTP server always ignores
session ids and answers `DELETE` with `405`. The debug setting that let it
honour a client's session id is gone. No option restores that behaviour.
ADR-0021's validation case, "a client's own session header under the
library's debug setting", is no longer reachable.

## Decision

- Move the gateway to `github.com/modelcontextprotocol/go-sdk` v1.9.1.
- Replace that clause of ADR-0021's validation. The rest of ADR-0021 stands.

## Security / compatibility impact

The adapter reads no session id on a stateless listener. Two clients
that each send an id of their own choosing share one run. Neither id
reaches the trail.

## Alternatives considered

- Stay on 1.8.0. This keeps the exit criterion runnable but forgoes the
  1.9 fixes for frame and line caps, OAuth checks and multiple round trips.
- Add a test-only hook that feeds a client-chosen id to the plane. This
  adds a code path for a case the product cannot reach.

## Consequences

- With protocol version `2025-11-25`, the stdio listener refuses requests
  sent before `initialize`, except `ping`. It returns JSON-RPC code
  `-32600` for those refusals. It used code `0`.
  `TestStdioRefusesACallBeforeInitialize` pins the new code.
- `result_hash` covers the decoded upstream result after the library
  re-encodes it, so the same upstream answer can hash differently than
  under 0.21. For example, a zero `priority` in annotations and an
  explicit `"structuredContent":null` are kept (1.8.0 dropped both), a
  number such as `1e2` in structured content keeps its spelling (1.8.0
  wrote `100`), and an empty text resource is written with `"text":""`.
  `digest_v1`, the arguments hash and the approval binding are unchanged.
- Errors of the adapter's own without a JSON-RPC code, such as when the
  gateway is draining or not yet started, now reach the agent as `-32603`
  instead of `0`.
- Version 1.9.1 has two paths that could send an admitted call twice.
  If the upstream returns only a request state, the library's automatic
  retry stays off; the call is sent once and ends `input_required` with
  the gateway's `-32603` text. If the upstream answers `tools/call` with
  `-32020` (header mismatch), the library would list the upstream's tools
  again and resend the call. The gateway hides that code from the library,
  so the call is sent once, recorded as a failure with `jsonrpc:-32020`,
  and returned to the agent with the upstream's code and message. A guard
  on each admitted call refuses a second `tools/call`, `resources/read` or
  `prompts/get` before any byte leaves. Non-idempotent effects are never
  repeated.
- The library's response cache never serves an admitted read or a
  forwarded list: the library gets a copy with `ttlMs` set to `0`, so
  every admitted `resources/read` and every `resources/list`,
  `resources/templates/list` and `prompts/list` an agent sends reaches the
  upstream, and the plane records the upstream's own answer. The agent's
  copy of an admitted read keeps the upstream's `ttlMs` but always carries
  `cacheScope` `private`, as the plane's own lists do, so a cache on the agent's side that honours
  the scope does not serve it to another principal.
- A `POST` to an HTTP upstream has a body that Go's transport cannot
  rewind, so the transport never resends it after an HTTP/2 refused stream
  or `GOAWAY`, or after a reused keep-alive connection fails before the
  request is written. Such a failure reaches the plane as an upstream
  error instead of a second send, trading availability for invariant 11.

## Validation

`TestAClientsSessionHeaderSplitsNoRun` in `internal/gateway/e2e` still
checks that the clients share one run and neither id reaches the trail.
It also checks that the stateless listener returns no `Mcp-Session-Id`
to either client. It passes on 1.9.1. A listener that echoes the header
fails the test. If a later version honours the header again, the test
fails. Restore the honoured-header case before adopting that version.
