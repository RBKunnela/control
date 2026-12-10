---
title: Notices and webhooks
summary: How guardana-control notify formats notices for findings and held calls and posts them to a webhook.
type: reference
covers: [internal/notify/**, cmd/guardana-control/notify.go, testdata/ports/notifier/**]
---

# Notices and webhooks

## The notice

A notice is one JSON object on one line, with no white space outside strings,
no member twice and every value a string. Members appear in a fixed order for
each source.

A finding notice has `kind`, `notice_id`, `source` (`finding`), `tenant_id`,
`project_id`, `finding_id`, `verdict`, `rule_id`, `rule_version`, `run_id`,
`procedure_id` and `procedure_version`.

A held notice has `kind`, `notice_id`, `source` (`held`), `tenant_id`,
`project_id`, `approval_id`, `action_digest`, `tool_name`, `principal` and
`expires_at`.

`kind` is `notifier/v1alpha1`. A notice carries no arguments and no prompt or
tool content.

Every value follows the contract's identifier rule at Unicode 17.0.0: 1 to
1024 bytes of UTF-8, no control or format character, no line or paragraph
separator, no space other than `U+0020`, no default-ignorable code point and
no white space at either end. In the line, only a quote and a backslash are
escaped. A finding or hold whose value breaks the rule fails on every run and
names the member; it is never skipped silently.

A finding's delivery key is its `finding_id`, `:` and its `verdict`. A held
call's delivery key is its `approval_id` followed by `:held`. `notice_id` is
`ntc-` followed by the first 32 lowercase hex digits of SHA-256 over
`notice-id:1`, `tenant_id`, `project_id`, `source` and the delivery key, each
preceded by its byte length as eight big-endian bytes.

## Delivery to a program

`notify --format notice` hands the program one `notifier/v1alpha1` notice per
line instead of the finding record line. The default, `--format record`, keeps
the finding record line. See [cli.md](cli.md#guardana-control) and
[findings.md](findings.md#notify).

## The webhook

`--webhook <url>` posts each notice instead of running a program. The post
body is the notice line and its newline. The URL must use `https`, or `http`
only to a loopback address. `notify` resolves the name itself and judges the
address as it is dialled. Over `http`, every address the name resolves to must
be loopback.

Each post uses a fresh connection, uses no proxy from the environment and does
not follow redirects. The sender reads at most 4 KiB of the response body and
never acts on it. Only a `2xx` status delivers. `notify` retries after 500 ms
on a `5xx` status or an error with no response, including a timeout, up to 3
attempts per notice in one run. With at-least-once delivery, a receiver that
accepted a request but replied too late can receive it again. A `4xx` status
or a certificate verification failure is final for that run. `--timeout`
bounds each attempt, so one notice can take three timeouts and two pauses.

`--auth-file <file>` sends the file's content as the `Authorization` header.
`--hmac-file <file>` signs each post under the file's secret (at least 32
bytes): `X-Notice-Timestamp` is the sender's clock in decimal seconds, and
`X-Notice-Signature` is `v1=` followed by the lowercase hex HMAC-SHA256 of
`v1.`, the timestamp, `.` and the body.

Both files must be regular files owned by the account running `notify`,
unreachable by the group and others, and at most 4 KiB. One trailing line
ending is stripped. The two flags may not name the same file. No error message
quotes the URL, the `Authorization` value or a secret.

## Held calls

`--held <dir>` also announces calls held in the approvals directory as held
notices. It requires `--format notice` or `--webhook`. Startup is refused when
the account could write the directory or a record in it (by mode bits or
`access(2)`), when it runs as root, or when it runs as a set-id process. A
capability such as `CAP_DAC_OVERRIDE` or an ACL that `access(2)` does not
apply can grant a write this check does not see.

Each hold is judged again right before its notice: an answered or expired hold
gets no notice, and a record gone since the listing counts as gone. `notify`
checks whether a plane holds the directory when the listing is read, when held
calls start and before each send. When no plane holds the directory, `notify`
sends no held notices and exits `1` on every run. Failed delivery also exits
`1`. The line naming the directory and saying no plane holds it identifies a
stopped plane.

A held notice takes `tool_name` and `principal` from the hold's view, which is
not bound to `action_digest`. The notice gives the receiver no authority:
nothing in it approves or denies the call. See
[ADR-0101](../adr/0101-a-held-call-is-announced-by-a-notice-and-a-signed-webhook.md).

## What a receiver checks

A receiver accepts a signed post whose timestamp is within 300 seconds of its
clock either way and whose signature matches the one it computes. It refuses
in the order timestamp, window, signature. Delivery is at least once: a
receiver drops any `notice_id` it has seen.

The [testdata/ports/notifier](../../testdata/ports/notifier/README.md) suite
holds 55 cases in `testdata/ports/notifier/cases.json`: notice lines a reader
accepts or refuses (with the member it names), delivery keys and notice ids,
and signed posts with the receiver's verdict. `go test ./internal/notify/`
runs the suite in Go and `make check-typescript` runs it in TypeScript, so
`scripts/process-ports.txt` lists the notifier port as published.

## Limits

A hold answered between the re-read and the post, or expiring during a
webhook's retries, is still announced; receivers have `expires_at`.

Under the `signed` authority, an answer waiting in the plane's inbox leaves
the record pending, so the call may still be announced while the plane runs.

A held notice still goes out if the plane stops between the last probe and the
post. Each probe briefly takes the directory lock, with at most two more
probes than held calls per run, so a plane that tries to start while a probe
holds the lock fails with a lock error and can be started again.
