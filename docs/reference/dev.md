---
title: Dev mode
summary: What guardana-gateway dev lays out, refuses, prints and stops, and how --scenario runs each scenario on a plane of its own.
type: reference
covers: [cmd/guardana-gateway/dev*.go, cmd/guardana-gateway/stop.go, internal/loopback/**]
---

# Dev mode

`guardana-gateway dev` starts one plane on your machine from a demo's
configuration and policy document, with the approvals page beside it, and
stops all of it when you interrupt it. It is `experimental`, and it is for
trying the plane out, not for serving anyone
([ADR-0023](../adr/0023-a-local-page-answers-through-the-directory.md)).

```
guardana-gateway dev --config <file> --policy <file> [--decision-point=silent] [--state <dir>] [--scenario <file>]...
```

It runs on Linux and macOS, and refuses first on a system without process
groups. It needs `guardana-control` of the same version in the same directory
as itself, as the demo archive and `go install ./cmd/...` put them; it never
looks one up on the search path. It builds the plane the way `run` does: no key and no branch
exists for dev alone.

## What it refuses

Before it creates or binds anything, dev refuses, with status 1:

- any `GUARDANA_CONTROL_*` variable in its environment, named without its
  value: dev reads none of them, and refuses one left set so that nobody
  believes it applies;
- a `--state` that exists;
- a policy document it cannot read or sign;
- a configuration that sets `listener.address`, `health.address`,
  `policy.bundle_file`, `policy.key_id`, `policy.public_key`,
  `policy.statement_file`, `policy.state_dir`, `policy.freshness_key_id`,
  `policy.freshness_public_key`, `plane_id`, `pause.file`, `pause.floor_dir`,
  `evidence.dir`, `export.endpoint`, `export.collector_uid`,
  `export.headers.Authorization`, or `export.authorization_file`. `dev` sets
  `plane_id` to `dev` and serves only local runs. It also refuses configurations
  that set any `approvals`, `trust`, `operators`, or `runs` key. With
  `--decision-point=silent`, it also refuses configurations that set any `pdp`
  key.
- a `stdio` listener, and any address that is not an IP literal on the
  loopback, a host name included: its own listeners, every
  `upstreams[].endpoint`, and `pdp.identifier`, `pdp.evaluation_endpoint`
  and `pdp.proxy`;
- a `health.socket`: dev answers its health on the loopback address it
  binds, and on no socket outside its state directory;
- a `guardana-control` beside it that is missing or of another version;
- a system temporary directory under which its collector's socket path would
  pass 103 bytes, naming `TMPDIR`.

Dev's own values reach the loader the way environment variables do, over
the file, and nothing else parses the file. A key the file sets to the value
it has anyway may not be seen, and dev's own value applies.

## What it lays out

`--state`, or a new directory under the system's temporary directory, mode
`0700`, holding everything the plane writes: `approvals/`, `holds/` and
`spool/`, `trail/`, the segments a collector inside dev appends to, bound to
the demo's tenant and project and to a credential drawn for this plane and
held in memory only,
`policy.bundle`, `policy.statement`, the bundle's freshness statement,
`floors/`, the plane's floor directory, made by `guardana-control policy
state init --kind plane`, `pause/pause.json`, which `guardana-control pause
init --key` signs with the dev operator's key, `pausefloor/`, the pause
floor, made by `guardana-control pause floor init`, `settings.txt`, every scalar key the plane resolved, and what the
`signed` approval authority a dev plane runs under reads: `inbox/`;
`operator/`, a key pair made by `guardana-control policy keygen`; and
`trust/`, a roster `dev` naming that key as operator `dev-operator` for the
demo's tenant and project, `root.pub`, the public half of a trust root made
in dev's memory and cleared once it signed, and `floors/`, made by
`guardana-control operators floor init`. The operator's key is in the state
directory, so the plane's own account can approve and pause: a dev plane
separates no duties, its start skips the placement checks `run` makes under
`signed`, taking only the trust and the pause file dev laid out and the
plane id `dev`, and it reads
a pause file its own account owns. The directory is left behind when dev
stops.

The bundle is signed under an Ed25519 key made in dev's memory for that one
bundle. The key is never written, and dev clears its own copy once the
bundle is signed; copies the standard library makes while signing are not
cleared. A second key, the freshness key, is made apart from it, held in
memory for the session and never written. Dev writes the first statement
before the plane starts and a new one every third of the budget, the smaller
of the document's `maxStaleSeconds` and `policy.max_stale`, or every budget
less twice `policy.poll_interval` when that is sooner; a poll interval of half
the budget or more is refused. Each replaces the last by a swap, which a file
system without one refuses. The plane pins
both public halves, and reads the bundle and the statement again every
`policy.poll_interval`, which the configuration sets.

Dev binds its collector to a unix socket in a new directory of its own under
the system's temporary directory, removed when dev stops, and the plane sends
there only to a peer of dev's own account. It binds `127.0.0.1` at ports the
system picks for the agents and the health answers, and hands the bound
sockets to the plane, so no port is chosen and then taken by someone else. With
`--decision-point=silent` it binds one more and never accepts on it: the
plane's `pdp.identifier` names it, a question waits there unanswered until
`pdp.timeout`, and a rule reading `external` is undetermined with
`PDP_TIMEOUT`. Nothing in dev can answer a question, so nothing there can
lift a veto. The flag needs a policy with a `DENY` rule that reads `external`,
since a decision point no rule asks is refused. Without the flag, the
configuration's own decision point, on the loopback, stands. The agents' and the health
listeners take no credential, as `run`'s do: any account on the machine, and
any tool behind the plane, can call tools as the listener's principal.

A demo's `upstreams[].command` runs as you. Run only demos you trust.

## What it prints

One `name: value` line each, on stdout: `mcp`, the address an agent calls;
`healthz` and `metrics`; `page`, the line `guardana-control console` printed
([console.md](console.md)); the state directory and every path above but
`pausefloor/`, `operator/` and `trust/`, the floor directory as `state_dir`; `mode`, `bundle`, `digest`, `key_id` and `key`;
`freshness_key_id` and `freshness_key`; `renewal`, how often the statement
is renewed; `inbox`, `operator_key` and `operator`; and the commands that
read the trail, list the approvals, sign an approval, pause every call and
run a scenario. The page's token reaches nothing but that one
line: no argument, variable, file or log of dev's.

A renewal changes no digest, so a scenario that runs past the budget keeps
its verdicts. A renewal that fails is said on stderr; once the budget runs
out every decision that passes the input checks carries `POLICY_STALE`, and
`/healthz` answers `"status":"degraded"`.

The plane's own log, and the page's, go to stderr.

## How it stops

An interrupt, or any part stopping on its own, stops every part in order:
the plane's admissions and listeners, then every call admitted before the
stop, its agent connected or not, each up to
`upstream.call_timeout` (plus `pdp.timeout` with a decision point) and ten
seconds to append its closing record, then up to five seconds for the exporter to ship what
the spool holds, then the collector, then the page, whose input dev closes.
Dev then prints `unshipped:`, the bytes the collector never acknowledged,
which the trail may lack; it never says the trail is complete. It exits 0
after an interrupt and 1 when a part stopped on its own, the page included,
whatever the page's status, or did not stop cleanly: a call cut at the stop,
a closing record lost before or after the plane closed, or a part that did
not close. Killed outright, dev leaves the page to stop
within two seconds, when its input ends.

## Scenarios

With `--scenario`, once per file, dev reads every file first and then runs
each on a plane of its own: a new state directory (a numbered one under
`--state` when given), a new plane, no page, stopped once the scenario ends.
Each line is the runner's ([scenario-format.md](scenario-format.md)), after
one line naming the scenario's state directory. It exits 1 when any
scenario differed, else 2 when any could not run, its plane stopped on its own
or did not stop cleanly, or standard output did not take the report whole,
else 0.
