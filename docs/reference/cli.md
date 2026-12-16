---
title: Command line
summary: The two binaries, what each prints as its help, and the exit statuses they share.
type: reference
covers: [cmd/guardana-control/**, cmd/guardana-gateway/**, internal/policykey/**, internal/pause/**, internal/trailfile/**, internal/recordlog/**, internal/segmentlog/**]
---

# Command line

Build both binaries from the repository root with `go build ./cmd/<name>`.
[status.md](../status.md) describes each. Each marker's test diffs its fenced
block against the binary's exact help.

| Exit status | Means |
| --- | --- |
| 0 | The command did what it was asked. |
| 1 | A case or a check failed, or input refused by a command 2 does not name: stderr says why, one line each; `policy test`, `procedure test`, a scenario, `coverage` and `supervise` print what failed. So do an export with a gap and a failed `notify` delivery. |
| 2 | A usage error (stderr shows the help or names the flag or argument), a scenario that could not run, an export refused or cut short, an incomplete `observe import`, or a refused `coverage`, `supervise`, `notify`, `procedure` or `policy compare` input. |
| 3 | `trail verify`: some events unsealed, nothing failed. |

Without arguments either binary prints its version and one status line on
stdout and exits 0.

Before reading flags, every command of either binary refuses an argument
holding a PEM marker, the unbroken start of a key file's body line, a line
break or another control character: such an argument is key text where a path
belongs, or would break the reporting line. Spaced or partial body line starts
pass. A refusal exits 2 with one line, omitting the argument. Key text from a
setting, file, environment or request prints as `[key text withheld]`, keeping
the rest, logs included. Messages with control characters, line or paragraph
separators, format characters or invalid UTF-8 print as quoted Go strings.

## guardana-control

`policy lint`, `test`, `explain` ([policy-explain.md](policy-explain.md)) and `compare`
([policy-compare.md](policy-compare.md)) read documents without a plane, and
`policy keygen` and `policy sign` make the key and the signed bundle a plane
loads: [guides/write-and-test-a-policy.md](../guides/write-and-test-a-policy.md)
is their page. The `approvals` commands read and answer an approvals
directory's records.

`policy renew` verifies the bundle against its public key, raises a signer's
floor, then writes the statement it signs with the freshness key. `policy
state init` and `reset` make and lower floors
([ADR-0038](../adr/0038-a-signed-freshness-statement-and-a-serial-floor.md));
a reset reaches a running plane's clock check only when it restarts.
`state backup|restore`: [the guide](../guides/back-up-and-restore-a-plane.md).

`policy keygen` creates a `0700` directory at `--out` and refuses existing
paths. It writes the private key to `signing.key` as one PKCS#8 PEM block
(mode `0600`) and the public key to `signing.pub` as one standard base64 line
with a newline, accepted as-is by `policy.public_key`. It prints two lines,
`key_id: <id>` and `public_key: <line>`, the gateway's `policy` members. The
id is `ed25519-` plus the first 16 hex digits of SHA-256 over the public key's
32 bytes. Operators cannot choose it.

`policy sign` prints one `name: value` line each for `bundle_id`, `version`,
`serial`, `digest`, `key_id` and `out`, and writes the bundle mode `0644`,
replacing an earlier bundle at `--out`. It writes nothing when it refuses: a
document that does not parse, refused before the key is opened; a key file
another account owns, one on which the group or others have any permission,
one that is not a regular file, and one that is not exactly one unencrypted
Ed25519 key in PKCS#8, with an OpenSSH, encrypted, EC, RSA or public key each
named; an `--out` that is the key or the document by any spelling or link, or
exists and is not a policy bundle; and a bundle the loader would refuse.
`--out` is cleaned as text first, so `a/link/../x` names `a/x`
whatever `a/link` points at. `sign`, `renew` and `operators roster sign`
replace only the `--out` they judged, by a swap, refusing an existing one on
file systems without it; a failed sync after it is reported, the file
perhaps in place. The file's lock holds off this program's writers, not
others; a reader holding one delays the write up to ten seconds, then
nothing is written.

The key reaches the command only as a path, and no refusal quotes it. Both
refuse on a platform without permission bits
([ADR-0018](../adr/0018-keys-and-bundles-on-disk.md)).

Flags come first. `--key` signs from the plane's hold record (operators'
group, `0750` directory, `0640` files), files
`<approval id>.<key id>-<decision>.answer` (`0644`) without overwriting, and
warns under the plane's account. Signed holds refuse `--approver-id`.
`approve` refuses on pre-request clocks. If taken, it refuses ("is this account's
own, filed earlier") only for an owned answer envelope, one signature this key
verifies, body naming this key, decision, held call, exact inbox listing, and,
for approvals, dates between request and command clock. Otherwise it files
under the next free label (`-2` through `-16`), reporting both names and owner
UID on stderr, path on stdout, exit 0. With 16 taken it refuses, naming the
first and owner.

`approvals list` reads the plane's directory from a signed operator's
account without writing. For each record it prints the state, both digests
and the projection's readable fields from hold time, which the digest does not
bind; the listing says so. An incomplete listing exits 1 and names what it
could not read.

Writing a claim exits 0 whether or not a plane runs; the record waits for
the next plane. Where no plane holds the directory, both commands say so on
stderr: no held call waits for the answer, since a hold does not outlive its
plane, and a plane with a hold journal records it on that call's trail as too
late.

Both commands write nothing and refuse absent, already answered or expired
approval ids and approver ids or reasons over their bounds. One line per
refusal says what to do.

The `pause` commands write and read `pause.file`
([ADR-0019](../adr/0019-an-operator-can-pause-calls.md)).
`pause init --tenant <t> --project <p>` creates their version `5` file pausing
nothing, or rewrites a `1` or `2` file in place, entries kept; any other file is
refused, naming why. `pause add` takes one
[scope](../concepts/enforcement-modes.md#pausing-calls): `--global`,
`--provider <p>`, `--action <k>` (`tool`, `prompt` or `resource`) with
`--provider <p>` and a tool's `--name <n>`, `--run <id>`, `--agent <id>` or
`--principal <id>`. `<f>` is relative to the working directory. It prints only
the id it drew, for `pause remove <file> <id>`; removing the last entry leaves a
file pausing nothing, as a missing file blocks every call. `pause list` first
names an unsigned file's tenant and project (only a plane of that tenant and
project outside `signed` reads it), then each entry with its reason, or
`no entries`.

Outside `signed`, write access to the pause file is the authority to pause
and to lift: any process of the plane's user can empty the file, so run the
commands as that user. They refuse, writing nothing, a file or directory the group or
others may write or another account owns, a link, a file the plane would
refuse to read, a second scope or none, a name, a reason or a scope the file
cannot hold, and a 65th entry, each on one line that does not repeat the
value. A writer waits up to ten seconds for any lock, then writes nothing;
a running plane takes none. A pause blocks every call not yet handed out
when the plane reads it, within one `pause.poll_interval`; it cancels
nothing already running.

Signed pause files, `--key`, `pause sign` and `pause floor init`:
[pausing calls](../concepts/enforcement-modes.md#pausing-calls).

`runs` opens, closes, lists and prunes [runs in `runs.dir`](runs.md);
[`runs check-token`](../guides/watch-an-egress-proxy.md) checks a proxy's credentials.

The `observe` commands import spans or access logs into an observation log
and export it: [observations.md](observations.md). `coverage`
is [coverage.md](coverage.md), `supervise`, `notify` and `findings export`
[supervision.md](supervision.md), `--view` [run-view.md](run-view.md), `procedure`
[guides/test-a-procedure.md](../guides/test-a-procedure.md), `route`, `stops`
and `react` [reaction.md](reaction.md), and `hook`, exiting with its
profile's statuses, [extending/runtime-profiles.md](../extending/runtime-profiles.md).

`console` answers approvals and, outside `signed`, writes pauses:
[console.md](console.md).

<!-- generated: go test ./cmd/guardana-control -run TestCLIPage -->
```
usage:
  guardana-control policy lint <file>
  guardana-control policy test <dir>
  guardana-control policy explain <case>
  guardana-control policy compare --current <document> --candidate <document> [--cases <dir>]
      [--evidence <export>] [--labels <file>] --report <file>
  guardana-control policy keygen [--checkpoint] --out <dir>
  guardana-control policy sign --key <file> --out <file> <document>
  guardana-control policy renew --key --bundle --bundle-public-key --floor --out
  guardana-control policy state init --kind plane|signer|route|checkpoint|detector
      (--bundle-id <id> | --route-id <id> | --plane-id <id> --tenant <id> --project <id>
      | --detector-id <id> --tenant <id> --project <id>) <dir>
  guardana-control policy state reset --kind plane|signer|detector --reason <text>
      (--bundle-id <id> (--empty | --serial <n> --digest <d> --issued-at <t>)
      | --detector-id <id> --tenant <id> --project <id>
        (--empty | --serial <n> --digest <d> --sequence <n>)) <dir>
  guardana-control state backup <config> <dir>
  guardana-control state restore <config> <dir>
  guardana-control approvals list <dir>
  guardana-control approvals approve (--key <file> --inbox <dir> | --approver-id <id>)
      [--reason <text>] <dir> <approval-id>
  guardana-control approvals reject (--key <file> --inbox <dir> | --approver-id <id>)
      [--reason <text>] <dir> <approval-id>
  guardana-control pause init --tenant <t> --project <p> [--key <k> --plane-id <id>
      [--serial <n>]] <file>
  guardana-control pause add (--global | --provider <p> [--action <k> [--name <n>]]
      | --run <id> | --agent <id> | --principal <id>) [--reason <r>]
      [--key <k> --roster <f> --root-key <f>] <f>
  guardana-control pause remove [--key <k> --roster <f> --root-key <f>] <file> <id>
  guardana-control pause sign --key <k> --roster <f> --root-key <f> --plane-id <id> <file>
  guardana-control pause list <file>
  guardana-control pause floor init --tenant <t> --project <p> <dir>
  guardana-control runs open --project --tenant --principal-type --principal --agent
      --ttl [--parent] [--key --roster --root-key] <dir>
  guardana-control runs close [--key --roster --root-key --tenant --project] <dir> <run-id>
  guardana-control runs list <dir>
  guardana-control runs prune --expired-before <time> --archive <dir> <dir>
  guardana-control runs check-token --dir <runs> --tenant <t> --project <p>
      [--roster <file> --root-key <file> --roster-id <id> --floor-dir <dir>]
  guardana-control observe import --source <file> --log <dir> <file>
  guardana-control observe export [--after] [--limit] [--max-bytes] <log>
  guardana-control coverage --inventory <file> [--plane <config> [--evidence <export>]]...
      [--source <descriptor> --log <dir>]...
      [--runs <dir> [--roster <file> --root-key <file> --tenant <t> --project <p>]]
      [--format text|jsonl]
  guardana-control procedure lint <file>
  guardana-control procedure test <cases>
  guardana-control supervise --procedure <file> --runs <dir> --run <run-id> --findings <dir>
      [--evidence <export>]... [--source <descriptor> --log <dir>]...
      [--view <file> [--view-all]]
      [--roster <file> --root-key <file> --tenant <t> --project <p>]
  guardana-control notify --findings <dir> --state <dir> [--init] [--timeout <duration>]
      [--format record|notice] [--held <dir>]
      ([--env <name>]... -- <program> [<arg>]... |
       --webhook <url> [--auth-file <file>] [--hmac-file <file>])
  guardana-control findings export --findings <dir> [--after <cursor>] [--limit <n>]
      [--max-bytes <n>]
  guardana-control findings import --batch <file> --descriptor <file> --findings <dir> --state <dir>
      (--public-key <f> | --roster <f> --root-key <f> --roster-floor <dir>)
  guardana-control findings review --reviews <dir> --findings <dir> --finding <id>
      [--group-by <key>] --state <state> [--disposition <d>] [--note <text>] --base <n>
      (--author <name> | --key <f> --roster <f> --root-key <f> --roster-floor <dir>)
  guardana-control findings history --reviews <dir> --findings <dir>
      [--roster <f> --root-key <f> --roster-floor <dir>]
  guardana-control incident export --tenant <t> --project <p>
      (--finding <id> | --group <id> | --run <id>) [--findings <dir>]...
      [--reviews <dir>] [--evidence <export>] [--coverage <lines>]
      [--stops <dir>] [--preset <file>]
  guardana-control detector sign --key <file> --out <file> [--roster <f> --root-key <f>]
      <descriptor.json>
  guardana-control route sign --key <file> --out <file> <route.json>
  guardana-control operators roster sign --key <file> --out <file>
      [--valid-for <duration>] <roster.json>
  guardana-control operators floor init --roster-id <id> <dir>
  guardana-control stops init --route <f> (--public-key <f> | --roster <f> --root-key <f> --key <k>
      [--serial <n>]) [--carry <dir> --carry-route <file> [--stops-floor <dir>]] <dir>
  guardana-control stops lift --route <f> (--public-key <f> | --roster <f> --root-key <f>) --key <k>
      (--run <run-id> | --agent <agent-id> | --principal <principal-id>)
      [--through <line>] <dir>
  guardana-control stops list --route <f> (--public-key <f> | --roster <f> --root-key <f>) <dir>
  guardana-control stops floor init --tenant <t> --project <p> <dir>
  guardana-control react --findings <dir> --runs <dir> --route <file>
      (--public-key <f> | --roster <f> --root-key <f> --approvals <dir>) --stops <dir>
      [--tenant <t> --project <p>]
  guardana-control hook (--profile <id> | --profile-file <file>) --socket <path>
      --state-dir <dir>
  guardana-control console --approvals <dir> [--pause <f>] [--approver-id <id>] [--inbox <dir>]
      [--until-stdin-closes]

Under approvals.authority: signed a plane takes only an answer an operator signs with
--key into its inbox, and refuses every claim. Under directory:
Write access to the approvals directory is the approval authority:
--approver-id is a claim recorded as given, never an identity.
An id that could read as authn:, mixes scripts or holds a hidden or restyled character is refused.
Write access to the pause file is the authority to pause a call and to lift a pause;
under approvals.authority signed, only a pause file signed with an operator's --key counts.
pause sign signs a signed file's entries again for --plane-id at the next serial, a version 3
file's included; run again, it signs them again one serial higher. A version 3 file names no
plane, so it is signed for --plane-id whichever plane it came from: sign only this plane's file.
Write access to the runs directory is the authority to open and to close a run;
under approvals.authority signed, only a record an operator signed with --key counts.
A token acts as its run until it expires or is closed, and runs open prints it once.
Write access to a floor directory is the authority to lower its floors;
policy state reset is the one way that records why.
Only the lift key lifts a stop while a plane runs; write access to the stops directory
adds any stop the route allows and, across a restart, can start a new list with none;
under approvals.authority signed, an admin signs the route and an operator each header and lift.
The trust root names every operator key until its roster expires, and each signing
needs a higher serial; write access to its floor directory lowers the floor.
```
<!-- /generated -->

## guardana-gateway

`run` serves one plane from a configuration file; `doctor` checks that file
without serving. Both require `--config`.
[guides/run-the-gateway.md](../guides/run-the-gateway.md) is their page and
[configuration.md](configuration.md) lists every key. File and directory keys
refuse key text, naming the key, never the value. On interrupt or `SIGTERM`,
`run` admits no new call, giving admitted calls `upstream.call_timeout`
plus ten seconds and any `pdp.timeout`. An `enforce_api` plane waits ten
seconds and abandons open executions. Either exits 1 when it cut a call, lost
a closing record or could not close the spool; `doctor` exits 1 if its plane
does not close or stdout refuses its report.

`collect`, `trail`, `prune`
([guides/watch-a-plane-without-a-collector.md](../guides/watch-a-plane-without-a-collector.md))
and `log` read no configuration. `collect` appends plane exports, previews
cleared, to segments bound to one tenant and project. It answers 401 without
its credential, 400 to another project's event and 503 past `--max-bytes`,
pruning nothing. A directory with foreign entries is refused, gaining a lock
file, losing temporary files. `trail` prints one line per request, exiting 1
on failed or unreadable chains, no trail, partial last lines unheld by
`collect`, or past 100,000 lines. `trail export` of a directory exports one
segment and, as `trail`, refuses a file inside it and expired cursors.
`prune` removes sealed segments, tombstones first, while no writer holds them.
`log backup` and `log restore` copy any kind of stopped log into a new
directory and back:
[guides/back-up-and-restore-a-log.md](../guides/back-up-and-restore-a-log.md).
`spool drain`:
[evidence-and-the-spool.md](../concepts/evidence-and-the-spool.md).

`scenario run` holds a running plane to scenario files
([scenario-format.md](scenario-format.md)); it exits 1 when one differed, and
2, a failure too, when one could not run.

`dev`: [dev.md](dev.md).

<!-- generated: go test ./cmd/guardana-gateway -run TestCLIPage -->
```
usage: guardana-gateway [run --config <file> [--run-token-file <file>] | doctor --config <file> | collect --listen unix:///<path> --dir <dir> --tenant <id> --project <id> --credential-file <file> [--segment-bytes <n>] [--max-bytes <n>] | trail {[segments] [export [--after <cursor>] [--limit <n>] [--max-bytes <n>] [--request <id>]... [--run <id>]... [--tenant <id>]... [--project <id>]... [--kind <kind>]...] <file or dir>|verify --export <file>... --checkpoints <file> --plane <id>=<public-key-file>... [--anchor <file>] --tenant <id> --project <id>|checkpoints [--after <cursor>] [--limit <n>] <dir>|anchor --plane <id>=<public-key-file>... <dir>} | prune --through <segment> <dir> | log {backup <dir> <dest>|restore <src> <dir>} | spool drain <dir> <out> | scenario run --config <file> --trail <file> [--control <file>] [--timeout <d>] <path>... | dev --config <file> --policy <file> [--decision-point=silent] [--state <dir>] [--scenario <file>]... | attempts run --manifest <file> --report <file> [--state <dir>]]

run
  -config string
    	the configuration file to read
  -run-token-file string
    	a stdio plane with runs.dir: the file holding the token of the one run it serves

doctor
  -config string
    	the configuration file to read

collect
  -credential-file string
    	the file holding the credential every request carries as Authorization: Bearer <credential>; mode 0600 or narrower, of this account
  -dir string
    	the directory of trail segments to append what arrives to, created when absent
  -listen string
    	unix:///<path>, the path escaped as in a URL, a socket created there that a plane reaches with export.collector_uid set to this account
  -max-bytes int
    	the bytes the segments not pruned may hold; past them every request is answered 503 until an operator prunes, and nothing is pruned automatically (default 1073741824)
  -project string
    	the project the trail is bound to; an event of another is refused
  -segment-bytes int
    	the bytes a segment holds before it is sealed (default 67108864)
  -tenant string
    	the tenant the trail is bound to; an event of another is refused

trail
  -after cursor
    	trail export: start after the line this cursor, from an earlier export, names. trail checkpoints: start after this many checkpoints, pruned ones counted
  -anchor file
    	trail verify: a checkpoint anchor file from trail anchor, kept off the collector's host; at most once
  -checkpoints file
    	trail verify: the checkpoint export file; given once
  -export file
    	trail verify: an evidence export file; repeated in chain order, the first from the start
  -kind kind
    	trail export: write the events of this kind, as the contract spells it; repeatable
  -limit int
    	trail export: the most records to write, every type counted; at most 100000. trail checkpoints: the most checkpoints to write, 100000 when not given and at most that (default 1000)
  -max-bytes int
    	trail export: the most bytes of whole lines to read; 0 is no bound
  -plane id=file
    	trail verify: an expected plane and the public key file its checkpoints verify under, as id=file; repeatable. trail anchor: a plane to anchor and the key its envelopes must verify under, the same way
  -project id
    	trail export: write the events of this project id; repeatable. trail verify: the one project the trail is of
  -request id
    	trail export: write the events of this request id; repeatable
  -run id
    	trail export: write the events of this run id; repeatable
  -tenant id
    	trail export: write the events of this tenant id; repeatable. trail verify: the one tenant the trail is of

prune
  -through segment
    	prune every sealed segment up to and including this segment number

log

spool

scenario
  -config string
    	the plane's configuration, which names its listener, its /healthz, its approvals directory and its pause file
  -control string
    	the guardana-control that answers approvals and pauses; by default the one beside this binary
  -timeout duration
    	the bound on each wait: the spool's drain, a pause read, a run of guardana-control, and a call past the upstream's own timeout (default 10s)
  -trail string
    	the trail file, or directory of trail segments, the plane's collector writes

dev
  -config string
    	the demo's configuration, without the keys dev sets
  -decision-point silent
    	silent makes the plane's decision point a loopback port dev binds and never answers, so every question times out; dev then owns every pdp key
  -policy string
    	the policy document dev signs in memory
  -scenario file
    	a scenario file to run on a plane of its own; repeatable
  -state string
    	a new directory for the plane's state; by default a temporary one

attempts
  -manifest string
    	the attempt manifest to run, attempt-manifest/v1alpha1
  -report string
    	the report to write, attempt-report/v1alpha1; a file that exists is refused
  -state string
    	a new directory for every run's state and journals; by default a temporary one
```
<!-- /generated -->
