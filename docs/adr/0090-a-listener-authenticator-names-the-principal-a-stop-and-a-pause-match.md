# ADR-0090: A listener authenticator names the principal a stop and a pause match

Status: accepted
Date: 2026-11-27

Amends [ADR-0083](0083-a-finding-may-stop-an-agent-or-a-principal.md),
which matches an agent or principal stop against the identity the
listener's configuration names. Builds on
[ADR-0066](0066-each-decision-about-authority-is-a-port.md) and
[ADR-0089](0089-outside-signed-every-receiver-holds-its-input-to-the-planes-one-tenant-and-project.md).

## Context

A plane names one principal in its configuration (`listener.principal.id`).
Every call on an MCP listener is that principal's, so a principal stop or a
principal pause stops the whole plane, and two users of one plane cannot be
told apart.

The MCP adapter can take a bearer token through a listener authenticator
and read the user id from it, but no configuration wires one.

An enforcement API request (`AdmitRequest`) names no principal. The enforce
adapter stamps the configured principal on every call's envelope. The API
authenticates no caller. ADR-0083 matches a stop against the configured identity
without consulting the envelope or a run record. The go-sdk bearer-token check
refuses a token with no expiry unless told otherwise.

## Decision

- `listener.authenticator.kind` is `none` (the default) or `token_file`.
  With `none`, stdio and MCP HTTP use the configured principal. `token_file`
  requires `listener.authenticator.token_file`. The key is refused with any
  other kind. The kind is refused on stdio, on the enforcement API, and under
  `approvals.authority: signed`: the token file is the plane's account's, and
  under `signed` nothing the plane's account can change decides which
  principal an operator's stop or pause matches.
- The first line of the token file names the format `listener-tokens/v1alpha1`.
  Each later line is
  `<principal_id> sha256:<64 lowercase hex digits> <expiry as YYYY-MM-DDTHH:MM:SSZ>`.
  The file has at most 1024 lines and is at most 256 KiB. A principal ID is
  at most 256 bytes and follows the contract's identifier rule. At load, the
  plane refuses duplicate digests, lines naming `listener.principal.id`, and
  lines holding the SHA-256 of the empty token. A principal may have several
  lines for token rotation. The plane requires a regular file that its
  account owns, with no group or other access, and refuses links. It reads
  the file once at start. A token expires at the time on its line. Removing
  the line and restarting the plane revokes the token. The principal type
  stays the configured one. A stop matches by principal ID alone, as
  ADR-0083 says.
- With `token_file`, the MCP HTTP listener requires exactly one
  `Authorization` header of the form `Bearer <token>`. The token's SHA-256
  must match the digest on an unexpired line in the file. The listener
  answers `401` with `WWW-Authenticate: Bearer` when a request fails the
  check. It answers `503` when it cannot judge the request. Both responses
  precede any upstream call. The plane compares every line's digest without
  exiting early. The `Authorization` header, `Cookie`, and the run token
  reach no upstream.
- The authenticator is a port with three named states, unavailable (the zero
  value), refused and authenticated, declared in a package that imports no SDK;
  the gateway binary adapts it to the SDK's bearer check. `doctor` and
  `/healthz` print its kind, how many principals it names and how many requests
  it refused.
- The principal source is `configured` on stdio and on MCP HTTP under
  `none`, `authenticated` on MCP HTTP under `token_file`, and `none` on
  the enforcement API. The plane builder refuses the zero value. The
  enforce adapter declares that it names no caller. The core requires
  `none` for an adapter that makes this declaration and refuses `none`
  for other adapters. Only the MCP listener can mark a call
  `authenticated`.
- With `token_file`, each call takes its principal ID from the token's
  line and its principal type and tenant from the configuration. A
  principal stop or pause matches the authenticated principal. A run
  resolves for that principal and the agent. A stop or pause naming
  `listener.principal.id` matches no call, prevents startup, and causes
  `doctor` to fail. If a pause naming that ID is written while the plane
  runs, it pauses no calls. `/healthz` reports its coverage as `none`
  with the reason. An entry for a principal with an unexpired token
  line covers `some` calls. Enforcement API calls have no principal
  for stops and pauses. An active principal stop in the plane's tenant
  makes the stop state unknown for every call. The plane blocks each
  call as `INDETERMINATE` with `STOP_STATE_UNAVAILABLE`. A pause naming
  any principal pauses every enforcement API call. On stdio and on MCP
  HTTP under `none`, stops and pauses match the configured principal.
- Outside `signed`, the agent and principal scopes come from the
  `reaction-route/v1alpha4` route of
  [ADR-0089](0089-outside-signed-every-receiver-holds-its-input-to-the-planes-one-tenant-and-project.md);
  `stops lift --agent` and `--principal` lift them under that route's lift key.

## Security / compatibility impact

An MCP or stdio plane under `none` keeps its existing behavior. On an
enforcement API plane, an active principal stop in the plane's tenant now blocks
every call as `INDETERMINATE` with `STOP_STATE_UNAVAILABLE`. A stop of the
configured principal previously gave `DENY` with `AGENT_OR_PRINCIPAL_STOPPED`. A
stop of another principal previously let calls run. A pause of another principal
now pauses every call, where it previously paused none.

A token is a bearer secret. Its holder acts as the principal named on its line
until the line expires or the plane restarts with the line removed. The file
stores token digests and omits the tokens themselves. The plane refuses a file
another account could read or change. With `token_file`, the listener refuses a
request without a token before it reaches any upstream. The listener has no TLS
setting. A token sent over plain HTTP beyond loopback can be read in transit.

A principal id is compared as bytes, as the identifier rule leaves it: a token
line naming the configured principal in other bytes, such as another case or
Unicode form, is not refused, and a stop or pause matches only the bytes it
names. No wire contract under `api/proto` changes, and no reason code is added.

## Alternatives considered

- Matching the envelope principal on the enforcement API would match the
  configured principal for every caller. The enforce adapter stamps that
  principal on every call's envelope.
- OAuth or OIDC token introspection: a network dependency in the request path
  and a library to audit; a later kind of the same port can add it.
- A principal type per token line: nothing downstream reads it, and ADR-0083
  matches by id.
- No expiry on a line: the SDK's strict default refuses it, and a token
  without an end cannot be bounded.

## Consequences

With `token_file`, a stop or pause can target one of two users with different
principals on the same plane. A token can be rotated by adding a replacement
line and restarting the plane. The enforcement API authenticates no caller.

For each principal stop or pause, `doctor` and `/healthz` report `all` on the
enforcement API, `all` or `none` on stdio and MCP HTTP under `none` depending on
whether the entry names the configured principal, and `some` (stop held) or
`none` with the reason (stop unheld) under `token_file` depending on whether the
principal has an unexpired token line. The `listener` member of `/healthz`
reports the principal source as `configured`, `authenticated`, or `none`.

## Validation

The loader refuses files with group read access and refuses links. It also
refuses lines without an expiry, duplicate digests, lines naming
`listener.principal.id`, and lines holding the empty token's digest. Requests
with no token, a wrong token, an expired token, or two `Authorization` headers
receive `401` and reach no upstream.

A principal stop of one authenticated user leaves another's calls running. A
stop or pause naming the configured principal prevents a `token_file` plane from
starting. A pause naming a principal absent from the token file is reported as
covering `none`.

An enforcement API call through the real enforce adapter is `INDETERMINATE` with
`STOP_STATE_UNAVAILABLE` under an active stop of another principal in the
plane's tenant. The control uses the same adapter with no stop. A pause naming
any principal pauses every enforcement API call. A zero principal source
prevents the pipeline from being built. `scripts/ports.txt` lists the port.
