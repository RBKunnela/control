---
title: Run the gateway
summary: Set up a plane's policy files, start the MCP gateway in OBSERVE, keep its policy confirmed, read its health, classify the tools it sees, and move it to ENFORCE.
type: how-to
covers: [cmd/guardana-gateway/**, adapters/mcp/**, internal/gateway/**, internal/spool/**, adapters/otel/**, internal/policywatch/**]
---

# Run the gateway

## When to use this

You have an agent that speaks the Model Context Protocol (MCP) to servers,
and you want every call decided from policy, enforced before the
server sees it, and recorded. Start in `OBSERVE`, which records every call and
blocks only for the plane's own causes, and move to `ENFORCE` once the tools
are classified.

The gateway is `experimental`; [status.md](../status.md) says what runs today.
Nothing here is a security boundary yet.

## Prerequisites

- `guardana-gateway` from a release archive, or built: `go build ./cmd/guardana-gateway`.
- `guardana-control` where the policy is signed and on the plane's host, and a
  policy document ([write-and-test-a-policy.md](write-and-test-a-policy.md)).
- An OpenTelemetry collector taking OTLP/HTTP JSON logs on a unix socket or
  over `https`. Undrained evidence fills the spool and blocks material calls.
- To hold calls for a person: two directories the gateway does not create,
  for the approval records and the hold journal, neither the spool's nor
  inside the other.

## Steps

### 1. Make the policy's files

Where the keys live, never the plane's host, make two key pairs, sign the
document, and vouch that the bundle is current:

```
guardana-control policy keygen --out keys          # the bundle key
guardana-control policy keygen --out freshness     # the freshness key, never the bundle's
guardana-control policy sign --key keys/signing.key --out orders.bundle policy.json
guardana-control policy state init --kind signer --bundle-id orders-policy signer-floors
guardana-control policy renew --key freshness/signing.key --bundle orders.bundle \
    --bundle-public-key keys/signing.pub --floor signer-floors --out orders.statement
```

Copy `orders.bundle` and `orders.statement` beside the plane's
configuration. As the plane's user, create the spool and floor directories
there. The floor keeps the highest serial the plane accepted:

```
mkdir -m 700 spool
guardana-control policy state init --kind plane --bundle-id orders-policy floors
```

`--bundle-id` is the document's `id`. Keep `floors` on a disk that outlives
the plane. A new floor accepts any older bundle.

### 2. Write a configuration

Path keys resolve relative to their directory. Upstream `args` pass as
written. Each key has a `GUARDANA_CONTROL_` environment variable that
overrides the file. The plane rejects unknown keys.
[configuration.md](../reference/configuration.md) lists every key and variable. The plane
refuses the file if it, or a directory or link above it, belongs to an
account but its own or root, or another account may write it, save a sticky
directory or root's on a read-only mount.

```yaml
mode: OBSERVE
project_id: orders
tenant_id: acme
environment: dev

listener:
  kind: stateless_http          # 2026-07-28; stateful_http serves 2025-11-25
  address: 127.0.0.1:8080
  principal:
    id: agent-runner            # who the calls are made by; see the note below
  agent:
    id: orders-assistant

policy:
  bundle_id: orders-policy      # the plane serves this bundle and no other
  bundle_file: orders.bundle
  key_id: ed25519-<16 hex digits>   # the two lines keygen printed for keys
  public_key: <44 characters of base64>
  statement_file: orders.statement
  state_dir: floors
  freshness_key_id: ed25519-<16 hex digits>   # the two lines keygen printed for freshness
  freshness_public_key: <44 characters of base64>
  poll_interval: 30s            # how often both files are read again

approvals:
  authority: memory             # no default

evidence:
  dir: spool

export:
  endpoint: unix:///run/collector/logs.sock
  collector_uid: 1001           # the collector's account

upstreams:
  - name: orders
    endpoint: http://127.0.0.1:9000/mcp   # a redirect it answers is not followed; the call fails
  # A server the plane starts gets PATH, HOME, LANG, LC_ALL, TMPDIR and USER
  # of the plane's environment and the variables its env list names, nothing
  # else; a name under GUARDANA_CONTROL_ is refused.
  # - name: files
  #   command: /usr/local/bin/files-mcp
  #   env:
  #     - FILES_ROOT
```

By default, the listener treats every request as coming from the principal
configured here. With [token-file authentication](authenticate-mcp-callers.md),
it uses the authenticated caller's principal. See [status](../status.md).

A statement confirms its bundle from its `issuedAt` for the smaller of
`policy.max_stale` and the document's `maxStaleSeconds`. Without one, only
the floor's own bundle, or any while the floor has no serial, starts, with every
call `POLICY_STALE`: outside `OBSERVE` a material call is blocked, and a read
runs only under `policy.fail_open_read`. Rerun `renew` and copy the statement
more often than that budget less twice the poll interval.

### 3. Check the configuration before serving

```
guardana-gateway doctor --config gateway.yaml
```

`doctor` prints every key and its source, except credentials, then one line
per check through the first it cannot make. The `policy` line
fails for a statement missing, expired, dated ahead or naming another bundle,
or a bundle below its floor, which it never raises; like `run`'s first
line, it names `policy.fail_open_read`. It prints unclassified tools and
their fingerprints for step 5. `doctor` writes nothing; access(2)
misses MAC path rules, FUSE without `default_permissions`, full disks and
setuid.

### 4. Run in OBSERVE

```
guardana-gateway run --config gateway.yaml
```

Point the agent at `http://127.0.0.1:8080`, not the server. In `OBSERVE`
calls run as proposed, showing which tools exist.

### 5. Classify the tools

Outside `OBSERVE`, calls to tools the manifest leaves unclassified are
blocked with `ACTION_UNCLASSIFIED`. For each tool the agent needs, use its
fingerprint from `doctor` to add an override:

```yaml
overrides:
  - upstream: orders
    tool: read_order
    fingerprint: <the fingerprint doctor printed>
    effect: READ                # READ, WRITE, DELETE, EXECUTE, COMMUNICATE, TRANSACT, IDENTITY_OR_ACCESS, CONFIGURE, SPAWN_OR_DELEGATE
    resource_type: order
    resource_from: /id          # where in the arguments the resource id sits
```

The fingerprint covers the whole definition: a tool whose description or
schema changes is unclassified again until reviewed.

### 6. Read the health

```
curl -s http://127.0.0.1:8081/healthz | jq     # schema 3: counts, no run or stop ids
curl -s --unix-socket /run/guardana/health.sock http://plane/healthz | jq   # with health.socket: the runs and stops too, to this account alone
```

The health response shows the policy's expiry and poll counts. It reports
`policy.freshness` as `confirmed`, `unconfirmed` or `expired`. Policy freshness
of `unconfirmed` or `expired`, a stop list near its bound, or unknown checkpoint
integrity yields `"status":"degraded"` (`200`) ([sign a plane's
trail](sign-a-planes-trail.md#what-the-health-causes-mean)). A halt or unknown
pause or stop state yields `503`. Pause or `LOCKDOWN` alone yields `200`.

### 7. Move to ENFORCE

Run `doctor` again with `GUARDANA_CONTROL_MODE=ENFORCE` to check the
overrides. Outside `OBSERVE`, unclassified tools fail the check. Then change
the mode and restart.

| Mode | What the plane does with the kernel's decision |
| --- | --- |
| `OBSERVE` | Records; executes every translated call one upstream lists, unclassified included, unless one of the plane's own causes blocks it ([enforcement modes](../concepts/enforcement-modes.md)); applies no obligation |
| `APPROVE` | Enforces, and holds an allowed material call for an approval. It needs `approvals.authority` `directory` or `signed` |
| `ENFORCE` | Enforces the decision: blocks a `DENY` and an `INDETERMINATE` save a fail-open read, applies the obligations, holds what needs an approval |
| `LOCKDOWN` | Blocks every material call whatever the policy said, recording a decision; enforces a read with fail-open reads off |
| `SHADOW`, `WARN` | Refused at start: declared in the contract, not built |

### 8. Let a person answer a held call

```yaml
approvals:
  authority: directory
  dir: /var/lib/guardana/approvals
  hold_journal_dir: /var/lib/guardana/holds
```

With `directory`, anyone who can write to `approvals.dir` can approve by claim
([reference/cli.md](../reference/cli.md)). A lost hold never runs; the next
start closes its trail
([concepts/approvals-and-the-held-call.md](../concepts/approvals-and-the-held-call.md)).
To name each approver by a key instead:
[set up signed operators](set-up-signed-operators.md).

### 9. Set the evidence rules on purpose

| Key | What it costs |
| --- | --- |
| `evidence.max_bytes` | The bytes the spool may hold, its quarantine and the room kept for closing records included. Reached, a material call is blocked before its effect, and an oversized closing record fails after it |
| `evidence.fsync: interval` | A power loss costs the records since the last sync, every `evidence.fsync_interval`, a duration such as `5s` |
| `evidence.on_unwritable: allow_reads` | A read whose trail the spool will not take runs unrecorded and counted, unless it retries a held call. A material call never does |
| `policy.fail_open_read: true` | A read undecided only because the policy is unavailable runs if the rules would allow it and, at hand-out, its bundle is still installed and the clock trusted. Off by default, and forced off under `LOCKDOWN` |

### 10. Pause a tool

Before setting `pause.file` and restarting, as the plane's user:

```
mkdir -m 700 /srv/pause
guardana-control pause init --tenant acme --project orders /srv/pause/pause.json
guardana-control pause add --action tool --provider orders --name refund /srv/pause/pause.json
```

```yaml
pause:
  file: /srv/pause/pause.json
```

`refund` is blocked with `PAUSED` until `pause remove`
([more](../concepts/enforcement-modes.md#pausing-calls)). Under `signed`:
[set up signed operators](set-up-signed-operators.md#5-pause-a-tool), and from
0.17 [upgrade it](upgrade-a-plane-from-0-17.md).

## Verify

- `doctor` prints `ok policy` and `ok upstreams ... 0 unclassified` in your
  run mode.
- The agent receives a denied call's tool result with `isError: true` and
  `reason_codes`. The upstream never sees the call.
- `/healthz` reports `"freshness":"confirmed"`, `"halted": false` and a spool
  depth that falls as the collector acknowledges records.

## When the plane halts

`"halted": true` and `503` mean the plane takes no material call. The `halt`
object says which rule stopped it:

- `executed_args_mismatch` means unauthorized bytes were sent. The halt lasts
  until restart. Before restarting, read the trail's `ACTION_FAILED` record
  for the digest of the bytes sent.
- `evidence_unwritable` means a closing record could not be written. A
  successful append clears the halt. Free spool space or let the collector
  drain it, and watch the depth. Both flags are set independently and can
  read `true` together. `pipeline.sink_failures_after_effect` counts these
  failures.

## Roll back

To change policy, sign it with a higher `serial`, renew its statement, and
copy the statement before the bundle. The plane installs the bundle when a
poll finds both and refuses to start on a lower serial.

Set `mode: OBSERVE` and restart. The policy blocks nothing and recording
continues. A pause, mismatch halt or unwritable evidence can still block
calls. To stop enforcement, point the agent back at the server and stop the
gateway. The spool keeps its records. On the next run, the exporter drains
it from the collector's last acknowledgement.
