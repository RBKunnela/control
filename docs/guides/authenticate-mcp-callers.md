---
title: Authenticate the callers of an MCP listener
summary: Give each caller of an MCP HTTP listener its own bearer token, so a principal stop or pause names one caller instead of the whole plane.
type: how-to
covers: [internal/listenerauth/**, cmd/guardana-gateway/listenerauth.go]
---

# Authenticate the callers of an MCP listener

## When to use this

Without an authenticator, every call on the plane has the principal named by
`listener.principal.id`. The plane cannot tell two callers apart. A stop or
pause for that principal stops the whole plane.

With `listener.authenticator.kind: token_file`, each request carries a bearer
token. The call uses the principal that the token file names for that token.

The listener authenticator is `experimental`
([listener-authenticator](../status.md#listener-authenticator)), and
[ADR-0090](../adr/0090-a-listener-authenticator-names-the-principal-a-stop-and-a-pause-match.md)
is the record. Nothing here is a security boundary yet.

## Prerequisites

Set up a plane as shown in [run the gateway](run-the-gateway.md). You need an
MCP HTTP listener with `listener.kind` set to `stateless_http` or
`stateful_http`.

The `stdio` listener and the enforcement API (`enforce_api`) authenticate no
callers and refuse `token_file`. The plane also refuses `token_file` under
`approvals.authority: signed`.

## Steps

### 1. Make a token for each caller

Use a random string with no spaces or tabs. For example, run `openssl rand -hex
32`. Keep each token where only its caller can read it.

### 2. Write the token file

The first line must be exactly `listener-tokens/v1alpha1`. Each later line has
the form `<principal id> sha256:<digest> <expiry>`, with one space between
fields. End the file with a newline.

Store the SHA-256 digest of the token's bytes in lowercase hex. Use `printf %s
"$TOKEN" | shasum -a 256` on macOS or `printf %s "$TOKEN" | sha256sum` on Linux.
Keep the token itself out of the file.

Write the expiry in UTC as `YYYY-MM-DDTHH:MM:SSZ`. The listener accepts a token
only before the expiry on its line.

```text
listener-tokens/v1alpha1
alice sha256:<64 lowercase hex digits> 2027-01-31T00:00:00Z
bob sha256:<64 lowercase hex digits> 2027-01-31T00:00:00Z
```

The plane's account must own the file, a regular file and not a link, with no
group or other access: run `chmod 600 listener-tokens` as that account.

The plane refuses to start if the file has a malformed line, has no token lines,
or names `listener.principal.id` on a token line. It also refuses a file with
more than 1024 lines or 256 KiB, or with a repeated digest. For a repeated
digest, the error gives both line numbers and omits the digest. A principal may
have several lines.

### 3. Lift stops and remove pauses for the configured principal

Before switching, lift any active principal stop and remove any principal pause
for `listener.principal.id`. These entries would match no authenticated calls.
The plane refuses to start while any such entry exists.

```sh
guardana-control stops lift --route <file> --public-key <file> --key <file> --principal <id> <dir>
guardana-control pause remove <pause file> <entry id>
```

### 4. Configure the listener

In the plane's configuration, add this under `listener:`:

```yaml
  authenticator:
    kind: token_file
    token_file: listener-tokens
```

The path resolves relative to the configuration file's directory.
`listener.principal.type` and the tenant still apply to every call. No
authenticated call uses the principal named by `listener.principal.id`.

### 5. Check the configuration and restart

Run `guardana-gateway doctor --config gateway.yaml`, then restart
`guardana-gateway run`. The plane reads the token file once at startup. For the
two-caller example, `doctor` prints:

```text
ok      listener.authenticator token_file <absolute-path>/listener-tokens names 2 principal(s), read at start only; a principal stop and pause match the principal a call's token names
```

If the token file is invalid, `doctor` marks the `listener.authenticator` check
as failed. An active principal stop for `listener.principal.id` fails the
`reaction` check. A principal pause for that ID fails the `pause` check. Each
failed line ends with `run refuses to start on it`.

### 6. Configure each client

Give each client its token. The client sends `Authorization: Bearer <token>` on
every request.

Under `runs.dir`, open each run for its caller. For example, use `runs open ...
--principal alice ...`. A run opened for `listener.principal.id` serves no
authenticated call.

## Verify

The listener returns `401` for a missing, wrong, or expired token. It also
returns `401` for a different authorization scheme or two `Authorization`
headers. Each `401` includes `WWW-Authenticate: Bearer` and is sent before the
request reaches any upstream. `503` means the listener could not judge the
request.

This command prints `401`:

```sh
curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:8080/mcp
```

For the two-caller example, `/healthz` gains this member:

```text
"listener":{"authenticator":"token_file","principals":2,"refused":<n>,"principal_source":"authenticated"}
```

`refused` counts `401` responses since startup. `/healthz` shows no token or
digest.

A principal stop or pause for `alice` blocks calls from `alice` and leaves calls
from `bob` running. `/healthz` reports that pause as covering `some` calls. If
no unexpired token line names the paused principal, `/healthz` reports `none`
and gives the reason. It also reports `none` with a reason for a pause written
for `listener.principal.id` while the plane is running. `doctor` says what each
principal stop matches.

## Rotate or revoke a token

To rotate a token, add a second line for the same principal with the new token's
digest. Restart the plane, then hand out the new token. Remove the old line and
restart again. Both tokens work between the two restarts while their lines
remain unexpired.

To revoke a token, remove its line and restart the plane, or let the token
expire. A token is a bearer secret. Whoever holds it acts as its principal until
its line expires or you remove the line and restart the plane.

## Roll back

Remove `authenticator` from `listener` in the configuration and restart the
plane. Every call then carries `listener.principal.id` again.

The plane starts with token-file principal stops or pauses in place, matching
no call. Without an authenticator, a principal stop or pause matches every call
when it names `listener.principal.id`, otherwise none. Lift or remove them as
in step 3 (`stops lift` with `--principal`, `pause remove`), and stop or pause
`listener.principal.id` to reach the plane's calls.

The token file is unread; keep or delete it like any credential.

## What this does not cover

- The listener has no TLS setting. For connections beyond the host's loopback
  interface, put a TLS terminator in front of the listener. Otherwise, someone
  can read the token in transit.
- The plane checks the token file's owner and mode bits only: not the directory
  that holds it, and no access control list.
- A policy rule keyed on the principal ID does not follow the authenticated
  principal. A rule for `listener.principal.id` matches no authenticated call.
  The plane does not report this mismatch.
- `token_file` is the only authenticator kind. It uses a static file that the
  plane reads only at startup.
