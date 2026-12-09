# ADR-0101: A held call is announced by a notice and a signed webhook

Status: proposed
Date: 2026-12-09

## Context

`notify` hands a program the finding record line of each `alert`; ADR-0045
fixed that standard input format. Nothing told anyone a call was held except
`approvals list` and the console. [docs/status.md](../status.md) listed signed
webhook callbacks as `planned`.

Under the `directory` authority, whoever can write the approvals directory
approves a call.

## Decision

Notices are opt-in with `--format notice`; `--format record` keeps the finding
record line as the default. Each source has its own delivery key:
`finding_id`, `:` and `verdict` for `finding`, and `approval_id` followed by
`:held` for `held`. `notice_id` is `ntc-` followed by the first 32 lowercase
hex digits of SHA-256 over `notice-id:1`, `tenant_id`, `project_id`, `source`
and the delivery key, each preceded by its byte length as eight big-endian
bytes. Delivery is at least once; a receiver drops any `notice_id` it has
seen.

`--webhook <url>` posts each notice line and its newline instead of running a
program. The URL must use `https`, or `http` only to a loopback address.
`notify` resolves the name itself and judges the address as it is dialled;
over `http`, every resolved address must be loopback. Each post uses a fresh
connection, uses no proxy from the environment and does not follow redirects.
The sender reads at most 4 KiB of the response body and never acts on it. Only
a `2xx` status delivers. `notify` retries after 500 ms on a `5xx` status or an
error with no response, including a timeout, up to 3 attempts per notice in
one run. With at-least-once delivery, a receiver that accepted a request but
replied too late can receive it again. A `4xx` status or a certificate
verification failure is final for that run. `--timeout` bounds each attempt,
so one notice can take three timeouts and two pauses.

`--auth-file <file>` sends the file's content as `Authorization`. `--hmac-file
<file>` signs each post under a secret of at least 32 bytes:
`X-Notice-Timestamp` is the sender's clock in decimal seconds, and
`X-Notice-Signature` is `v1=` followed by the lowercase hex HMAC-SHA256 of
`v1.`, the timestamp, `.` and the body. A receiver requires a timestamp within
300 seconds of its clock either way and a matching signature, refusing in the
order timestamp, window, signature. Both files must be regular files owned by
the running account, unreachable by the group and others, and at most 4 KiB;
one trailing line ending is stripped, the two flags may not name the same
file, and no error quotes the URL, the `Authorization` value or a secret.

`--held <dir>` requires `--format notice` or `--webhook`. It refuses an
account that could write the approvals directory or a record in it (by mode
bits or `access(2)`), root (even when root is the only account) and set-id
processes, so the account that announces is not the account that approves.

`notify` checks whether a plane holds the directory when the listing is read,
when held calls start and before each send; while no plane holds it, no held
notice is sent and the run exits `1` on every run with one line naming the
directory. Each hold is judged again right before send: answered and expired
holds get no notice, and records gone since listing count as gone. The view's
`tool_name` and `principal` are labelled as not bound to `action_digest`.

## Security / compatibility impact

Ignoring environment proxies prevents sending a credential to an
environment-configured proxy. Judging loopback on the dialled address guards
against DNS rebinding over `http`. Redirects are not followed, response bodies
are never acted on and retries are bounded.

A notice gives the receiver no authority to approve or deny a call. A
capability such as `CAP_DAC_OVERRIDE` or an ACL that `access(2)` does not
apply can grant a write the `--held` check does not see. The record line
default and the state of an existing `notify` setup are unchanged.

## Alternatives considered

- Have the plane post held calls itself: rejected because it puts an outbound
  network sender and a credential in the plane.
- Let the approving account run the notifier: rejected because the announcing
  process would hold approval authority.
- Share one delivery key across both sources: rejected because a finding id
  and an approval id could collide.

## Consequences

A hold answered between the re-read and the post, or expiring during webhook
retries, is still announced; receivers have `expires_at`. Under the `signed`
authority, an answer waiting in the plane's inbox leaves the record pending,
so such a call may still be announced while the plane runs.

A stopped plane makes `notify --held` exit `1` on every run. Root-only
containers cannot use `--held`. A second consumer of the suite (a TypeScript
receiver) is what lets the port be published.

## Validation

The Go runner `internal/notify/conformance_test.go` runs
`testdata/ports/notifier/cases.json`. Tests cover each webhook rule, the
`--held` refusal under two accounts in CI, the re-judge before send and the
stopped plane.
