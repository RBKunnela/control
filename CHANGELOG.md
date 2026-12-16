# Changelog

Notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[semantic versioning](https://semver.org/spec/v2.0.0.html).

The `0.x` series carries no compatibility promise between minor versions; see
[ADR-0008](docs/adr/0008-branching-and-release-policy.md). Each release is built,
signed and attested from its tag; [RELEASING.md](RELEASING.md) shows how to
verify one.

## [Unreleased]

## [0.23.0] - 2026-12-17

Upgrade the plane and every enforcement client together. Upgrade the plane
before sensors and detectors that write `1.0` records. See [upgrade a plane
from 0.22](docs/guides/upgrade-a-plane-from-0-22.md).

0.23 defines `stable`. Components are promoted to `implemented` only by a
checklist whose evidence the gate resolves (ADR-0104). Each format names its
owner, class and the rule upgrades read it by (ADR-0105). Fixtures in
`testdata/formats/` are read and refused by each format's own reader in Go and
the TypeScript and Python clients. The policy document, freshness statement,
signed envelope, private key file, public key line and policy test case are
now `stable`. Observation, finding and enforcement contracts move to `v1` and
stay `experimental`. `guardana-gateway trail anchor` writes an anchor of the
newest checkpoint to keep off the collector's host, and
`trail verify --anchor` checks an export against it (`experimental`).

### Added

- `testdata/formats/` holds fixtures for formats in
  `docs/reference/versions.md`: a file the real reader must read per version
  or kind still read, and files it must refuse (unsupported major, retired or
  unknown kind, unknown key). `internal/formatcompat` runs them through each
  reader and fails when a row has no fixtures, a version none, or a refusal
  fails for a reason other than the one it plants: a refusal fixture is a read
  fixture with only that version, kind or key changed, and its refusal names
  it, carries an error its reader keeps for that refusal, or is listed as one
  whose reader names nothing. The TypeScript and Python clients run the
  fixtures of formats they read by the same rule. A read fixture must hold a
  record and name each version or kind its file name gives, and an import
  fixture must import with no refused line. Each numbered format has an
  unsupported-major fixture: the procedure, procedure test cases, coverage
  inventory, segment manifest and OpenTelemetry GenAI spans rows gain one.
  Golden outcomes in `testdata/policy/goldens/` pin matcher decisions and
  verdicts for every starter-pack rule and `policy test` case under
  `agent-policy/v1alpha1`. The policy document, freshness statement, signed
  envelope, private key file, public key line and policy test case are now
  `stable`.
- Each `implemented` row in `docs/status.md` carries a `Promotion checklist:`
  block naming evidence for adversarial, bounds, fail-closed, formats, docs,
  qualification and limits. An `internal/docscheck` test resolves named tests,
  requiring top-level tests under cited paths, in packages `go test ./...`
  runs, built on Linux and macOS, and not expected skips. It refuses an `n/a`
  that proves nothing and requires every row-owned format to be named and
  `stable`. `scripts/test-report.go -evidence docs/status.md` fails `make
  test` when a named test skips, fails, is absent or passes only as a subtest.
  ADR-0104 records the rule.

- `guardana-gateway trail anchor --plane id=key... <checkpoint log dir>`
  prints a `guardana.control.checkpoint-anchor` `1.0` document
  (`experimental`): for each named plane, the highest sequence at which its
  key verifies an envelope, every envelope that verifies there, and the log's
  prune mark. Envelopes that do not verify are skipped and counted on standard
  error; a named plane with none exits 2 and prints nothing. `trail verify
  --anchor FILE` and the Python verifier's `--anchor` judge each plane
  `matched`, `contradicted` or `not_checkable` by one rule of the trail
  verification spec; only `matched` on every plane exits 0. Take the anchor on
  the collector's host and keep it off both hosts. It vouches for the anchored
  checkpoint and every checkpoint and event from it through the export's
  newest; below it, the unsigned prune markers decide as without an anchor
  (ADR-0108). Closes B29.

### Changed

- `docs/reference/versions.md` adds an `Owner` column naming the status
  component whose code defines each format. An `internal/docscheck` test
  enforces each format's pinned owner. Separate `unversioned` rows name reader
  or writer functions for gateway configuration, `policy test` cases, private
  and public key files, the checkpoint key, the evidence spool, and four
  signed-envelope codecs (shared, pause, run record, checkpoint). `notify`
  state markers carry version `1`. The policy bundle file is the v1
  `PolicyBundle` wire message. The page drops "What 0.22 changed", covered in
  the 0.21 upgrade guide and this changelog.
- `ROADMAP.md` and `docs/backlog.md` record that until 1.0 scope is frozen to
  the release bar, promotions under ADR-0104 and the first integration set.
  B16, B25, B37, B39, B41, B42, B44 and B45 move to the backlog's new "After
  1.0" section. The status legend and `RELEASING.md` name the checklist.

- `docs/reference/versions.md` gains a row for the listener token file
  (`listener-tokens/v1alpha1`), which the page did not list.
  `internal/formatcompat` reads and refuses the file's fixtures. The token
  file's version constant is renamed `FileVersion` so the page's test finds
  it.
- **Breaking:** Observation and finding records move to the proto packages
  `guardana.control.observe.v1` and `guardana.control.finding.v1`, with the
  same field numbers; the `v1alpha1` packages are gone. Writers set
  `schema_version` to `1.0`. Readers still accept observations `0.1` to `0.5`
  and findings `0.1` to `0.4`, and refuse other majors. A line of a later
  `1.x` minor is never read as `1.0` and never reported as damage: both
  exports count it as an `unsupported_version` gap, `supervise` puts its
  source's runs in doubt, and `observe import`, `coverage`, the findings
  readers and the log writers refuse the log, naming the version. A damaged
  line is never taken for a later minor, and a log writer never cuts a
  complete line of a version it does not read from the log's tail. In `observe
  export`, a line with no version or an unknown `0.x` minor is now a
  `malformed` gap, not `unsupported_version`. Content digests leave out
  `schema_version`, so a `1.0` copy of a 0.22 record is a duplicate, not a
  conflict. The TypeScript sensor and detector builders write `1.0`, and both
  port suites add `1.0` cases beside the older ones. 0.22 refuses a `1.0`
  sensor line or detector batch, and refuses a log holding a `1.0` line as
  damaged (its `observe export` counts the line as a gap): upgrade the plane
  before sensors and detectors. After the first `1.0` write, rolling back
  needs the pre-upgrade backup or a new log (ADR-0106).
- **Breaking:** The enforcement API moves from
  `guardana.control.enforce.v1alpha1` to `guardana.control.enforce.v1` with
  the same messages, field numbers and enum values. The receiver serves `POST
  /enforce/v1/admit`, `/enforce/v1/complete` and `/enforce/v1/abort`, matched
  exactly. Other paths, including `/enforce/v1alpha1/`, and request targets
  with a query or in absolute form get `404` and
  `ERROR_CODE_UNSUPPORTED_VERSION`. Calls between 0.22 clients and 0.23
  planes, or 0.23 clients and 0.22 planes, are refused. The tool never runs.
  The Go, TypeScript and Python clients and `guardana-control hook` say the
  plane serves another version. Upgrade the plane and every client together.
  `buf breaking` now compares the package (ADR-0107).
- **Breaking:** The checkpoint payload moves from proto package
  `guardana.control.evidence.v1alpha1` to `guardana.control.evidence.v1`. The
  Go package `api/gen/go/guardana/control/evidence/v1alpha1` is gone. The
  payload type and every signed byte stay the same, so checkpoints signed by
  0.22 still verify and 0.22 reads a 0.23 checkpoint export. Only code that
  imports the generated Go package changes (ADR-0108).

### Fixed

- The nightly report job's condition now starts with `always()` and counts
  `cancelled` jobs, such as after a timeout. The old `!cancelled()` condition
  kept the job from starting then. Still, the condition reads the combined
  race matrix result. That result did not show a macOS leg that got no runner
  and ended `cancelled`. Such nights still go unreported. A test in
  `internal/docscheck` verifies that the condition starts with `always()`.
- The Go (`internal/enforceclient`), Python and TypeScript enforcement
  clients now treat an `EXECUTE` answer with no decision as malformed and run
  nothing, as they do for an `EXECUTE` with no handle. ADR-0051 requires the
  decision on `EXECUTE`. The shared answer vectors gain this case, and every
  client now refuses a `null` decision.
- The TypeScript client reads a decision `schema_version` whose minor has
  leading zeros even when that minor exceeds ten digits, such as
  `1.0000000000001`, as the Go and Python clients do.
- `make security` scans the repository with osv-scanner and refuses a
  lockfile the scanner reads as holding no package. A zero-package line now
  fails the check even when extracting that file's name fails, and
  `scripts/scan-repo-files-probe.sh` plants a failing extraction.
- `make docs-check` now also runs the CLI page tests for both commands
  (`TestCLIPage`), so a stale `docs/reference/cli.md` fails it. Before, only
  `make quality` ran them.

## [0.22.0] - 2026-12-11

Upgrade every `guardana-gateway` and `guardana-control` binary together. Stop
every writer and back up each findings and observation log with the 0.21
binary. 0.22 `supervise` appends `0.4` finding records to the existing log.
0.21 `supervise`, `findings export`, `notify` and `react` refuse that log as
damaged. Rollback requires the pre-upgrade findings backup or a new log.
`findings export` writes `0.3` with an `import_report` line type. Consumers
pinned to `0.2` must change. The gateway uses go-sdk `v1.9.1`. On protocol
versions before `2026-07-28`, requests before `initialize` except `ping`
return JSON-RPC `-32600` on any transport. Adapter errors without a code reach
agents as `-32603`. 0.21 refuses observation logs holding `0.5` records from
an `observation-records` source. Never run 0.21 `prune` on a reviews log.
0.22 refuses to prune it. See [upgrade a plane from
0.21](docs/guides/upgrade-a-plane-from-0-21.md).

An authority-signed descriptor admits an outside detector. `findings import`
verifies its signed batches and writes accepted findings to a
`detector-findings` log. The detector floor refuses an older descriptor and a replayed batch.
`notify --held` announces a held call with a `notifier/v1alpha1` notice.
`--webhook` posts it signed with `--hmac-file`. The notice grants no approval.
`findings review` writes signed or claimed reviews to a separate reviews log,
and `findings history` reads them. Reviews change no verdict, lift no stop
and grant no approval. `incident export` writes a bounded, metadata-only
package and marks each input `complete`, `gapped` or `missing`.
`coverage --format jsonl` writes `coverage-lines/v1alpha1`. The experimental
`observation-records` source imports records in the log's own form. The
TypeScript client in `clients/typescript` runs on Node.js 24.19.0
without dependencies. All five process ports (sensor, detector, notifier,
reaction and incident) are published with suites run in Go and TypeScript.

### Added

- A TypeScript client in `clients/typescript/` implements `digest_v1`, the
  arguments hash, the approval binding and the enforcement API over the
  plane's Unix socket, on Node.js 24.19.0 with no dependency or build step;
  it is used from the repository. `make check-typescript`, in `make quality`,
  runs the client's tests over the shared digest and enforcement vectors and
  the port suites it reads. See
  [ADR-0098](docs/adr/0098-a-typescript-client-checks-the-digest-and-the-enforcement-api-with-no-dependency.md).
- The TypeScript client reads `notifier/v1alpha1` notices, checks signed webhook
  posts, builds `observation-records` lines from ended spans, builds signed
  `detector-batch/v1alpha1` DSSE envelopes for authority-signed descriptors,
  judges stop lists against routes and reads `incident-package/v1alpha1`
  packages.
- The `observation-records` source kind (`experimental`) imports JSON lines an
  outside sensor writes in the log's own form. Its records use observation
  schema `0.5`, and a 0.21 build refuses any observation log that holds one. The
  sensor suite and `scripts/process-ports.txt` come with a gate that checks
  suites and runners against the tree and publishes a port only with runners in
  two languages. See [observation
  records](docs/reference/observation-records.md).
- `notify --format notice` sends `notifier/v1alpha1` notices, and `--webhook`
  posts them (signed when `--hmac-file` is set) over `https` or loopback
  `http` with no proxy and no redirects. `--held` announces held calls and
  refuses an account that can approve. `testdata/ports/notifier/cases.json`
  holds the notifier conformance suite. See
  [docs/reference/notices.md](docs/reference/notices.md) and
  [ADR-0101](docs/adr/0101-a-held-call-is-announced-by-a-notice-and-a-signed-webhook.md).

- `findings import` verifies an authority-signed
  `detector-descriptor/v1alpha1` and a detector-signed
  `detector-batch/v1alpha1` DSSE batch, checks each finding's source cap and
  derived id, appends accepted findings and an import report to a
  `detector-findings` log, and raises the detector floor.
- `detector sign` signs an outside detector's descriptor with the route key,
  or on `approvals.authority: signed` with a roster operator whose grant
  covers the scope, refusing descriptors whose `expires_at` is not after now
  or whose `not_before` is not before `expires_at`.
- The detector floor (`policy state init --kind detector` and `policy state
  reset --kind detector`) keeps the highest descriptor serial and digest and
  the last accepted batch sequence for one detector, tenant and project,
  holding a write lock from read to raise.

- The reaction port (the route, lifts and the stop list it writes) has 195
  conformance cases in `testdata/ports/reaction/`, with a negative control per
  rule. `internal/reaction/conformance_test.go` runs them in Go, judging signed
  cases through the roster's own voucher, and
  `clients/typescript/test/reaction.test.ts` runs them in TypeScript.
  `scripts/process-ports.txt` lists the port as published
  ([ADR-0099](docs/adr/0099-process-ports-are-programs-held-to-published-suites.md)).

- `findings review` and `findings history` write and read signed or claimed
  review revisions for findings and groups in a reviews log per tenant and
  project
  ([ADR-0102](docs/adr/0102-a-findings-review-is-a-signed-or-claimed-revision-in-a-reviews-log-of-its-own.md)).
- `incident export` writes a bounded, metadata-only package of one finding,
  group or run. It marks each input `complete`, `gapped` or `missing` and can
  map preset requirements to records
  ([ADR-0103](docs/adr/0103-an-incident-package-states-what-it-holds-and-what-it-does-not.md)).
- `coverage --format jsonl` writes `coverage-lines/v1alpha1` lines with the
  same rows and exit status as text.

### Changed

- All five process ports are published with runners in Go and TypeScript. Both
  runners check the whole notifier suite. Go alone checks the sensor suite's
  importer side, and TypeScript checks its sensor side. The port gate checks
  that each TypeScript runner's suite is among the tests the TypeScript run
  requires
  ([ADR-0099](docs/adr/0099-process-ports-are-programs-held-to-published-suites.md)).
- The MCP gateway updates `github.com/modelcontextprotocol/go-sdk` from `v1.8.0`
  to `v1.9.1`. Before protocol `2026-07-28` (e.g. `2025-11-25`), requests before
  `initialize` except `ping` return JSON-RPC `-32600` on any transport. Adapter
  errors without a code reach agents as `-32603`. Both previously used `0`. On
  protocol `2026-07-28`, every result carries `resultType`, including the
  gateway's blocked, pending and stopped answers, which now end
  `"isError":true,"resultType":"complete"`. Result hashes cover library-encoded
  answers and can differ from 0.21: for example, zero `priority` and explicit
  `"structuredContent":null` are kept, `1e2` is kept as written, and empty text
  resources write `"text":""`. Action digests, the arguments hash and the
  approval binding are unchanged. A request state alone ends `input_required`
  after one send, and an upstream `-32020` is no longer followed by a second
  send of the call. An admitted `resources/read` always reaches the upstream
  instead of a cached answer and reaches the agent with `cacheScope` `private`.
  The HTTP transport never resends an upstream `POST`. See
  [ADR-0097](docs/adr/0097-a-stateless-listener-ignores-a-clients-session-id.md).
- `supervise` writes version `0.4` finding records with `detector` and
  `anchor`, appended to an existing log. A `0.21` build refuses a log holding
  a `0.4` record; rolling back needs the pre-upgrade backup of the log or a
  new log.
- `findings export` reads either the findings log or a `detector-findings` log
  and writes export version `0.3`, which adds an `import_report` line type. A
  consumer pinned to `0.2` must change.

### Fixed

- Clarified the `guardana-gateway doctor` and `run` refusal when `plane_id` is
  set outside the `signed` authority and `evidence.checkpoint_key` is missing.
  The message names both readers of `plane_id` (the signed authority and
  checkpoint signing under any authority) so operators know to remove
  `plane_id` when rolling back checkpoint signing.

### Security

- Built with Go 1.27.5, which fixes GO-2026-7052 in `net/http/internal/http2`
  (excessive CPU when forwarding many trailers), GO-2026-7051 in `net/http`
  (excessive CPU in IDNA processing), GO-2026-7049 in `net/http` (an HTTPS
  proxy's HTTP/2 connection pooled under the target's authority), and
  GO-2026-7038 in `encoding/json` (excessive memory from unused JSON errors
  while decoding). `govulncheck` found all four reachable under Go 1.27.4.

## [0.21.0] - 2026-12-06

Upgrade every binary together, starting with the collector. A 0.20 collector
refuses checkpoint records. If a request ID still has an open trail, the plane
refuses the call before writing and returns `INDETERMINATE` and
`INVALID_FIELD_VALUE`. The collector returns `400` for evidence records
carrying previews, redaction profiles, or bytes other than the plane's
encoding. The plane clears previews before writing evidence. Under
`TRUST_INDEPENDENT`, `observe import` walks egress and process input paths
from `/`. Directories writable by the group or others must be sticky, with
entries owned by root, the directory owner, or the importing account. `observe
import` refuses input files with a second name. `coverage` refuses a `process`
path unless its `name` is an absolute, clean executable path. Its sources must
repeat that path and leave `server_address` unset. `supervise` reads run trees
of at most 190 runs. Before rolling back, close every held request or let it
expire. 0.20 refuses hold journal `1.1`. 0.20 readers refuse observation logs
with process records and findings logs with egress reports. See [upgrade a
plane from 0.20](docs/guides/upgrade-a-plane-from-0-20.md).

Each evidence line links to the previous one with `prev_event_digest`. With a
checkpoint key and floor, the plane signs checkpoints over its trail. `trail
verify` and a Python verifier check exports against those checkpoints. The
guarantee covers only events a checkpoint seals and excludes tampering by
whoever controls the plane host and its key. See [sign a plane's
trail](docs/guides/sign-a-planes-trail.md). As a sensor independent of the
agent, `observe import` reads process starts from the agent's host. When an
egress proxy authenticates callers with `runs check-token`, `supervise` lists
a run's connections and `coverage --runs` counts them per run.
`export.authorization_file` reads the collector credential from a judged file.
The hook profile, qualified on two runtime releases, was not requalified.

### Added

- `Event.prev_event_digest` (field 31) holds the SHA-256 of the previous
  evidence line's exact bytes in the chain, excluding the newline. A filled
  link is `sha256:` followed by 64 lower-case hex digits. Each
  `ACTION_PROPOSED` starts a chain with an empty link, even when a request id
  is reused after its trail closes. `prev_event_id` keeps its meaning. The
  exporter sends the spooled line as the log record's body. The collector
  stores those bytes. Trail export copies them. If the plane cannot seal an
  event, it takes the refused append path and halts material calls.
  `Pipeline.SealFailures`, `Pipeline.SealFailuresAfterEffect` and
  `Pipeline.SealFailuresAbandoned` count total, after-effect and abandoned
  seal failures, respectively. The corresponding metrics are
  `guardana_control_pipeline_seal_failures_total`,
  `guardana_control_pipeline_seal_failures_after_effect_total` and
  `guardana_control_pipeline_seal_failures_abandoned_total`. The health keys
  are `seal_failures`, `seal_failures_after_effect` and
  `seal_failures_abandoned`. Sink failure counts exclude seal failures.
  Closing records lost to seal failures after the effect or to the spool
  count as lost closings for `run`'s exit status. ([ADR-0096](
  docs/adr/0096-the-trail-is-hash-linked-and-sealed-by-signed-checkpoints.md))
- `observe import` reads a log of processes started on the agent's host. A
  `host-process-events` source maps top-level members of each JSON line to
  time, process id, parent process id, executable and user. Time and
  executable are required. `time_format` accepts RFC 3339, Unix seconds or
  Unix milliseconds. Each accepted line becomes one process observation.
  Import reads only the mapped members, so it copies arguments, environment
  and working directory only if the mapping names them. Each line must be
  at most 64 KiB and parse as a JSON object with unique member names. It
  must include a readable time and an absolute, clean executable path of at
  most 4096 bytes. The import report counts refused lines by reason in
  `refused_by`. Import drops malformed process ids, parent process ids and
  users and counts them in `strings_dropped`. A source may declare
  `TRUST_INDEPENDENT` on an unsigned descriptor. With that trust setting,
  `observe import` refuses input writable by the group or others. Such a
  source names no run, and its refused lines cast doubt on no run. The
  importer keeps `user` as copyable text up to 64 bytes without `=` or
  blank runes, or as the digits of a plain-digit JSON number up to
  `4294967295`. It counts dropped values in `strings_dropped` and keeps the
  line. Log reads and writes reject lines with invalid `user`. Executable
  path elements cannot start with a mark, and may hold white space only
  inside an element and no other blank rune. Blank runes include `U+303F`,
  `U+16FE4` and `U+1D159`
  ([host process events](docs/reference/host-process-events.md),
  [ADR-0095](docs/adr/0095-process-events-from-the-agents-host-are-a-second-independent-sensor.md)).
- Source descriptor schema `0.3` carries the process mapping. Descriptors
  `0.1` and `0.2` read as before. Observation record schema `0.4` carries a
  process observation or an import report of this kind. Version 0.20
  rejects logs containing a `0.4` line as damaged and `0.3` descriptors as
  unknown versions
  ([ADR-0095](docs/adr/0095-process-events-from-the-agents-host-are-a-second-independent-sensor.md)).
- `coverage` counts a `process` path as observed when a live
  `host-process-events` source named by the path holds a process
  observation of its executable. Each process source whose import refused
  a line gets its own row, as does each executable a process source saw
  that no `process` path declares. `coverage` prints up to 256 of those
  executables in byte order and reports how many it omitted. Either kind
  of row makes `coverage` exit with status 1. `coverage` also prints an
  `unseen process by` row and exits 1 for a process source never heard, past
  its heartbeat or heard in the future, even when no path names it
  ([ADR-0095](docs/adr/0095-process-events-from-the-agents-host-are-a-second-independent-sensor.md)).
- `guardana-control runs check-token` is a Squid basic authentication helper
  over a runs directory. It answers `OK` for an open, unexpired run matching
  the tenant, project and secret, and `ERR` for a refused token or a malformed
  or overlong line. It answers `BH` when it cannot judge because it cannot
  read the runs directory, a record, the roster or the floor, or because its
  account cannot write a directory the plane writes. For a signed directory,
  pass `--roster`, `--root-key`, `--roster-id` and `--floor-dir`. The helper
  answers `BH` if the roster id differs from `--roster-id`, the floor is
  unreadable or lacks a matching serial and digest for that id, or the serial
  is below the highest the helper process has taken. It writes nothing and prints no secret. Run
  it as the plane's account through a one-command wrapper; the
  [egress proxy guide](docs/guides/watch-an-egress-proxy.md) shows Squid's
  configuration.
- `export.authorization_file` (`GUARDANA_CONTROL_EXPORT_AUTHORIZATION_FILE`)
  names a file holding the value of the `Authorization` header the plane sends
  its collector, which `run` and `doctor` read at start. The file must be
  regular, not a symbolic link, with one name, owned by root or the plane's
  account, with no group or others permission bit and no access control list,
  and hold one printable ASCII line that is not blank (at most 8 KiB; one
  trailing newline is taken off). `run` and `doctor` refuse a path starting
  with an authentication scheme such as `Bearer `, and the key beside an
  `Authorization` header from `export.headers` or its variable; `dev` refuses
  the key. It works under every `approvals.authority`. A signed plane, whose
  configuration is root's file of mode `0644` and whose environment sets no
  key, should move its credential here from `export.headers` and make a new
  one. `doctor` warns when the file is unset and the header is absent or holds
  only spaces, with the same verdict and exit status. At start, `run` warns on
  standard error of each `export.headers` key set by a configuration file its
  group or others may read, even when the environment sets it again, naming
  the key, the file and its mode. No refusal or warning holds the value.

- The `guardana.control.evidence.v1alpha1` checkpoint message, outside the v1
  promise, its signed envelope and checkpoint export `0.1`.
  `guardana-gateway trail verify` reads chained evidence exports, a whole
  checkpoint export, each expected plane's public key, and the tenant and
  project. It reports `altered`, `truncated`, `unsealed`, `filtered`, `pruned`
  or `verified` per request and lists chain faults. It exits 0 with
  `verified`, `pruned` or `filtered` verdicts and no chain fault, 1 on
  `altered`, `truncated`, a chain fault or an output error, 3 when only
  `unsealed` remains, and 2 on a usage or input error. Adversarial fixtures are
  in `testdata/trail-verify/`. See [trail
  verification](docs/spec/trail-verification.md) and [ADR-0096](
  docs/adr/0096-the-trail-is-hash-linked-and-sealed-by-signed-checkpoints.md).

- `supervise` reads up to four `egress-access-log` sources declaring
  `CALLER_BASIS_AUTHENTICATED` and `TRUST_INDEPENDENT` and mapping a status.
  Refused input exits `2` without printing. It joins by caller, tenant,
  project, status and the run's window, skipping `407` and other runs with
  readable records. Each admitted source gets an `egress` entry in input order,
  even with zero counts. It gives exact counts of attributed connections, those
  outside the window, those of unknown run and those naming no run. It lists up
  to six attributed connections with host and port, ordered by event time then
  observation id. Unknown or unnamed connections put the run in doubt. An
  unknown window puts every egress source in doubt. Output shows counts and
  connections, with pruning counts in source id order. With only counted
  connections, it writes to the findings log under the record's project and
  exits `1`. [Supervision](docs/reference/supervision.md#egress-connections),
  [ADR-0094](docs/adr/0094-an-egress-connection-names-its-run-through-the-proxys-authentication.md).
- `coverage --runs <dir>` counts egress connections per run and source.
  For a signed runs directory, give `--roster`, `--root-key`, `--tenant` and
  `--project`. Like `supervise`, it joins `egress-access-log` sources that
  declare `CALLER_BASIS_AUTHENTICATED` and `TRUST_INDEPENDENT` and map a
  status. Each run row counts attributed connections, those outside the
  window and those of unknown run for one joined source. At most 256 run
  rows print, followed by a count of any rows cut. Each joined source then
  gets a row counting unattributed connections and those naming no run.
  Each other egress source gets a reason. Coverage exits 1 on a connection
  of unknown run, one naming no run, or a cut run row. Without `--runs`,
  coverage prints and exits as before. See
  [coverage of runs](docs/reference/coverage-runs.md) and
  [ADR-0094](docs/adr/0094-an-egress-connection-names-its-run-through-the-proxys-authentication.md).
- A second trail verifier, `guardana_control.trail` in `clients/python/`. Run
  `python -m guardana_control.trail verify --export <file>... --checkpoints <file> --plane <id>=<public-key-file>... --tenant <id> --project <id>`.
  It uses the standard library alone. Its output and exit statuses match
  `guardana-gateway trail verify` on every shared case. It checks only part
  of the event schema and accepts unknown event members that the Go verifier
  rejects. See [trail verification](docs/spec/trail-verification.md).
- The plane signs checkpoints when `evidence.checkpoint_key`, `plane_id` and
  `evidence.checkpoint_floor_dir` are set. Signing runs off the decision path
  after an event is written and `evidence.checkpoint_interval` has elapsed,
  and at a clean stop. The interval defaults to `1m` and ranges from `1s`
  to `1h`. A checkpoint covers up to 255 seals. The plane appends it durably
  to its `checkpoints` log under the evidence directory, then raises its
  floor. If the log already holds a different checkpoint for that sequence,
  the plane refuses the append and reports `append_failed`. After a restart
  the plane resumes from the highest sequence the log holds. The health
  member `checkpoints` reports `off`, `known` or `unknown`, with causes
  `key_unreadable`, `key_trust_failed`, `floor_unreadable`, `sign_failed`,
  `append_failed`, `collector_refused` and `export_stalled`. The plane keeps
  serving calls with status `degraded` while integrity is unknown.
  `guardana_control_checkpoint_signing` reads 1 when the plane has read the
  key and floor, the trust check passes and no integrity cause is set.
  `guardana_control_checkpoint_integrity_unknown` reads 0 while integrity is
  known and 1 for each active `cause` while it is unknown. See
  [Sign a plane's trail](docs/guides/sign-a-planes-trail.md) and [ADR-0096](
  docs/adr/0096-the-trail-is-hash-linked-and-sealed-by-signed-checkpoints.md).
- `guardana-control policy keygen --checkpoint --out <dir>` writes
  `checkpoint.key` (mode 0600) for `evidence.checkpoint_key` and
  `checkpoint.pub` for `trail verify --plane`. It refuses an existing path
  and prints the key id. `guardana-control policy state init --kind checkpoint
  --plane-id <id> --tenant <id> --project <id> <dir>` makes the floor. It
  refuses a plane id the configuration's `plane_id` rule refuses. The plane
  never makes its own floor.
- The exporter sends checkpoints at least once as a separate record type.
  It writes its position to a complete `checkpoints.cursor.tmp` file in the
  spool directory, then renames it to `checkpoints.cursor`. It refuses a
  cursor file with more than one name. After three refusals it quarantines a
  checkpoint and reports `collector_refused` until a later checkpoint is
  accepted. Consecutive checkpoint log read failures, network failures,
  timeouts or 5xx responses set `export_stalled`. The cause clears on the
  next accepted send or when nothing is left to send. A 0.20 collector
  refuses checkpoint records. A clean stop keeps its checkpoint in the
  plane's log. The checkpoint reaches the collector before exit if its send
  finishes in time. Otherwise the exporter retries it at the next start.

  The collector keeps checkpoint bytes in a separate log beside the trail.
  A resend with the same decoded payload type, payload, key id and signature
  is accepted without another write. The collector keeps the first line
  byte for byte and logs `checkpoint_duplicates=N`. It keeps a fork when the
  payload or signature differs for a plane and sequence it already holds and
  warns with `checkpoint_forks=N`. Both counts restart at zero when the
  collector restarts. Before pruning, `guardana-gateway prune` records the
  highest sequence it will remove per plane in `side.json` beside
  `segments.json`. The collector accepts resends at or below that mark that
  the log no longer holds, including forks, without writing them and warns
with `checkpoint_pruned_resends=N`. `log backup` and `log restore` copy a
  checkpoint log's `side.json`. A plane's own checkpoint log refuses to write
  its own sequences at or below the prune mark, and the plane reports
  `append_failed`.

  `guardana-gateway trail checkpoints [--after <n>] [--limit <n>] <dir>`
  writes checkpoint export `0.1` from either log. If the plane never starts
  again, `trail checkpoints` can export the final checkpoint from the plane's
  own log. The export header records `after` (0 by default), and the trailer
  records `end_reached` and `next`. Readers refuse a missing trailer or data
  after it. `trail checkpoints` exits 1 when more follow. `trail verify` and
  the Python verifier exit 2 unless `after` is 0 and `end_reached` is true.
  Logs with more than 100000 checkpoints cannot be verified whole.
- Anyone with the plane's public key can detect alteration, deletion or
  reordering of an event a signed checkpoint seals, within a claim that
  excludes events the plane never wrote or wrote falsely, events after the
  newest checkpoint (`unsealed`), tampering by whoever controls the plane
  host and its key, and, in the absence of an outside anchor, removal of the
  newest checkpoints together with the events after them.

### Changed

- The plane refuses calls under open request ids immediately, before
  writing, with `INDETERMINATE` and reason `INVALID_FIELD_VALUE`. Ids stay
  open from first event to closing record. Chains under one id never
  interleave. Calls that never held always release ids when the closing
  append returns. Unclosed held trails reserve ids until the plane stops,
  keep entries for the next start to report, and count in
  `held_trails_left_open`. Refused closing records also count as sink failures.
- The collector returns 400 for log records with argument or result previews
  or redaction profiles. It used to clear those fields. Clearing would change
  the bytes the link covers. It also refuses JSON `null`, lines with a
  carriage return or a raw rune the encoder escapes, and lines whose bytes
  differ from the plane's encoding of the decoded event.
  `testdata/evidence/lines.jsonl` pins that spelling. Refusals quote no
  content. The plane retries the record, then quarantines and counts it. The
  next event links to the missing line. ([ADR-0096](docs/adr/0096-the-trail-is-hash-linked-and-sealed-by-signed-checkpoints.md))
- Hold journal `1.1` stores the last line's digest beside its event id. After
  a restart, the next event links to that line. A `1.0` entry holds no digest.
  The first event after resumption has an empty link, as do that request's
  earlier events. On rollback to 0.20, the plane refuses `1.1` entries. Their
  requests stay at `APPROVAL_REQUESTED`. The lost-hold close leaves them open,
  and they never run. Before rolling back, close every held request or let it
  expire. ([ADR-0096](docs/adr/0096-the-trail-is-hash-linked-and-sealed-by-signed-checkpoints.md))
- Under `TRUST_INDEPENDENT`, `observe import` now walks egress and process
  input paths from `/`, following symbolic links and checking each directory.
  Group- or other-writable directories like a group-writable `/var/log` must
  be sticky. Standard error names the resolved directory and mode on failure.
  Each entry there must belong to root, the directory's owner or the importing
  account. Ownership refusals name both owner ids. An input file there with a
  second name is refused. The sticky bit stops another account replacing a
  name, not creating it first. Mode-bit and owner-id checks ignore access
  control lists. The importer refuses symbolic links at input names and
  rejects trailing separators and final `.` or `..` elements before opening
  anything
  ([ADR-0095](docs/adr/0095-process-events-from-the-agents-host-are-a-second-independent-sensor.md)).
- `coverage` requires a `process` path's `name` to be an absolute, clean
  path of an executable. Each of its sources must name that executable and
  omit `server_address`. `coverage` refuses inventories that fail these
  checks. Tool observations no longer count toward `process` path coverage.
  `coverage` refuses a log containing a process source's records unless
  that source's descriptor is supplied with the log
  ([ADR-0095](docs/adr/0095-process-events-from-the-agents-host-are-a-second-independent-sensor.md)).

- A `SuperviseReport` carrying `egress` is schema `0.3`. The findings log
  refuses invalid source ids, hosts or ports, excess entries or connections,
  missing required members, duplicates, misordered connections and list lengths
  other than the lesser of `attributed` and six. The `0.20` readers (`react`,
  `notify`, `findings export`) refuse logs carrying `0.3` as damaged. A shared
  doubt line names the least id and counts the others. A folded pruning line
  gives a count only for one source.

### Fixed

- `policy renew` runs sharing `--out` under different signer floor directories
  check `--out` again after a refused write for as long as the file there
  changes between checks. Before, a run gave up after three checks, and putting
  the old file back after a refused write could use them up with no newer
  statement there. A second refusal of an unchanged file ends the run with that
  refusal. When the ten-second wait for the signer floor directory runs out,
  the run exits 1, saying it wrote nothing at `--out` and raised the signer
  floor to its statement, and naming its last refusal. It keeps a newer
  statement and replaces an older one.

- Under `inherit`, a tree of 400 runs with every source in doubt could exceed
  the findings log's 64 KiB line bound, so the log refused the write. The limit
  is now 190 runs. The test fills every doubt line and count to its maximum.
  The report is 56480 bytes at 190 runs, within 7/8 of the line bound. At 200
  runs the largest report exceeds 7/8.

### Security

- `guardana-gateway` no longer passes environment variables whose names start
  with `GUARDANA_CONTROL_`, in any letter case, to the `guardana-control`
  binary `scenario` runs or the approval page `dev` serves. Before, `scenario`
  passed its whole environment, including
  `GUARDANA_CONTROL_EXPORT_HEADERS_AUTHORIZATION` when it was set. An MCP
  server the plane starts over stdio already received only the environment its
  configuration gives it.

## [0.20.0] - 2026-12-03

Observation and findings logs are now segmented. Use new per-project
directories for `observe import --log` and `supervise --findings`. Each must
be absent (created as `0700`) or empty `0700` owned by the running account.
The parent must be owned by the running account or root and be sticky if
writable by the group or others. Finish exporting `observations.jsonl` and
`findings.jsonl` first; both are still read and exported, never written.
Exports are `0.2` with `pruned_before`. Bind `notify` state to the findings
log using a new state directory and one `notify --init`. Leave
`listener.principal.tenant_id` unset or equal to `tenant_id`. A mismatch
blocks startup (`doctor` fails `configuration`). With `directory` or `memory`,
answers must name the hold's tenant, project and authority `directory`.
Stopping the plane ends every 0.19 hold. Agents must issue those calls again.
On an enforcement API listener (`listener.kind: enforce_api`), calls carry no
principal. There, an active principal stop for the plane's tenant blocks every
call (`STOP_STATE_UNAVAILABLE`) and any principal pause applies to every call.
Outside `approvals.authority: signed`, startup with `pause.file` set requires
a version `5` file naming the plane's tenant and project and fails on versions
`1` and `2`. Rewrite `1` or `2` in place with `pause init --tenant --project`.
Write routes as `reaction-route/v1alpha4` and sign them with `route sign`. A
`v1alpha1` route allows startup but blocks every call. Use `stops init` for a
fresh `4.0` stop list, leaving `1.0` behind. Rerun `react` on findings and
lift previously lifted stops before startup. Under
`approvals.authority: signed`, the plane keeps its pause file, route and stop
list formats. See
[upgrade a plane from 0.19](docs/guides/upgrade-a-plane-from-0-19.md).

New: Experimental `guardana-gateway log backup` and `log restore` copy a
stopped trail, observation log or findings log to a new directory and check
the copy
([ADR-0092](docs/adr/0092-the-observation-and-finding-logs-are-segment-logs-of-one-project.md)).
Outside `signed`, experimental `token_file` authenticates MCP HTTP bearer
tokens. Listeners use that principal for runs, principal stops and pauses
([ADR-0090](docs/adr/0090-a-listener-authenticator-names-the-principal-a-stop-and-a-pause-match.md)).
Confirmed `REPEATED_DENIAL` findings (version `2`) can now stop a run's agent
or principal outside `signed` too. `collect` runs write-time file checks on
resent records' earlier copies. The MCP client check's example server takes
fixed `glob`, `cross-spawn` and `minimatch` versions. Nothing shipped uses
them. The hook profile, qualified on two runtime releases, was not
requalified.

### Security

- `collect` checks for an earlier copy of a resent record through the open
  directory, applying the same file type, owner and mode checks as on write.
  A segment file writable by another account fails the log on such a resend.
  `collect` refuses that record and every later append until it opens the
  log again.
- The filesystem server the guide's MCP client check installs takes `glob`
  14.0.6, which fixes GHSA-qxr8-q827-836c; `cross-spawn` 7.1.2, which fixes
  GHSA-ghv9-86vm-4v8m; and `minimatch` 11.0.8, which fixes
  GHSA-cf2h-pxjq-68xw and GHSA-c859-jr93-m5j4. The example's existing
  `overrides` entry raises `glob` from 14.0.2 and `minimatch` from 11.0.1:
  the server, at the version its fingerprints were taken from, asks for
  older majors of both. `cross-spawn` moves in the lockfile alone, within
  the range the server's MCP SDK already asks for.
  `@isaacs/nonrecursive-glob-match` moves in the lockfile from 1.0.3 to
  1.1.0, the version `minimatch` 11.0.8 asks for. The server's search and
  tree tools ran with the new versions and answered as before. Nothing this
  project ships uses any of these packages.

### Changed

- **Breaking:** `observe import --log <dir>` creates and appends to a log of
  segments with `segments.json` (`guardana.control.segments` `0.2`, with
  `log_id` followed by the required `kind` set to `observations`), `live.jsonl`,
  sealed `segment-NNNNNNNN.jsonl` and `segments.lock`. Observation log writers
  and readers refuse findings logs (exit `2`). Import creates a missing
  directory with mode `0700`. It refuses a parent directory if the group or
  others can write to it and it lacks the sticky bit, or if its owner is
  neither the current account nor `root` (exit `2`). It seals a segment past
  64 MiB and refuses appends past 1 GiB of unpruned segments without pruning.
  The log is bound to the descriptor's tenant and project. Import refuses
  a tenant or project mismatch (exit `2`) and names the descriptor's tenant
  and project. `guardana-gateway prune --through <n> <dir>` prunes as for a
  trail and refuses while an import holds the log. Reimport writes observations
  again if their segments were pruned. Import refuses a directory holding
  `observations.jsonl` (exit `2`), leaves it untouched and prints
  `give --log a new directory, which the import makes a log of segments`.
  Per project, give `--log` an empty `0700` directory the running account owns
  (made if absent); any reachable by group or others is refused (exit `2`).
  `coverage`, `supervise` and `observe export` still read the old file. If
  observation segments were pruned,
  `coverage` reads what remains, prints
  `log of <source id> not whole: <n> segment(s) of it were pruned, so what it
  holds is not the source's whole log`, and exits `1`. `supervise` holds the
  source in doubt, names the count, skips the two rules that rest on it and
  exits `1`. This continues until a new log starts. Move the directory aside
  with no import running to start a new log. If the source's descriptor was
  removed, `coverage` refuses its pruned log (exit `2`). `coverage`, `supervise`,
  `react`, `notify` and `findings export` treat a directory that holds
  `live.jsonl` or a `segment-*.jsonl` file without `segments.json` as damage
  (exit `2`).
  `observe export <log>` reads a directory one segment per export or the
  single file. Both use `guardana.control.observation-export` `0.2` with header
  `pruned_before`. Update readers for `0.2` and `pruned_before`. Export stops
  before writing a record whose tenant or project differs from the log's and
  exits `2` without a trailer. Cursors from pruned segments are refused as
  expired and those from another log as from another file (exit `2`). Restart
  without `--after` on cursor expiry. Every reader treats a directory as damaged
  and exits `2` if `observations.jsonl` or `findings.jsonl` sits beside
  `live.jsonl` or a `segment-*.jsonl` that no `segments.json` names. Every
  writer and reader of an observation, findings or trail log names a log
  directory by one absolute path: the path given, made absolute against the
  working directory as the shell names it (`PWD`, which keeps a link's name
  after `cd`), and cleaned as text. So `b/link/../log` names `b/log` whatever
  `b/link` points to, as does `../log` after `cd b/link`; a link before the
  path's last element is followed as usual. `observe import` and `supervise`
  write there, and `coverage`, `supervise`, `react`, `notify`, both exports,
  `guardana-gateway trail`, `trail export`, `trail segments` and `prune` read
  there. An empty path is refused. An abandoned partial line is a gap (exit
  `1`), and a directory holding both forms is damage (exit `2`). The header's
  `file` of all three exports names the segment's file, or `findings.jsonl`, in
  that absolute directory, a relative path included, with no link resolved.
  `observe export <file>` exits `2` without writing when the file's directory,
  as written or as resolved, holds a manifest, naming the log's directory to
  export instead, or holds segments no
  manifest names or both forms (damage), or when the path no longer names the
  file it opened; a file alone in its directory is exported, also through a
  link. `observe export <dir>` exits `2` for a directory holding only
  `observations.jsonl`, naming the file to export by its path, and for one
  holding neither form. For either kind of log,
  `guardana-gateway trail <dir>` reports that the log holds another kind of
  record and exits `1`, `guardana-gateway trail export <dir>` reports the same
  error and exits `2` without writing export output, and `guardana-gateway trail
  segments` and `guardana-gateway prune` still accept the log. `0.19` reads
  neither segmented logs nor `0.2` manifests.
- **Breaking:** `supervise --findings <dir>` writes a log of segments with the
  same segment and size limits as the observation log. It creates a missing
  directory with mode `0700`. The log uses `segments.json`
  (`guardana.control.segments` `0.2`, with `log_id` followed by the required
  `kind` set to `findings`) and names sealed segments `segment-NNNNNNNN.jsonl`.
  Findings log writers and readers refuse observation logs (exit `2`).
  `supervise` refuses a parent directory if the group or others can write to
  it and it lacks the sticky bit, or if its owner is neither the current
  account nor `root` (exit `2`). Writes past 1 GiB of unpruned segments append
  nothing (exit `2`). The log is bound to the run's tenant and project.
  `supervise` refuses a tenant or project mismatch (exit `2`) with
  `give each project a findings log of its own`. It leaves `findings.jsonl`
  untouched and refuses its directory (exit `2`) with
  `give --findings a new directory, which supervise makes a log of segments`.
  `react`, `notify` and `findings export` still read it.
  `guardana-gateway prune --through <n> <dir>` prunes unless `supervise`
  holds the log. Reruns write rediscovered findings from pruned segments as new.
  If any segments were pruned, `react` prints
  `findings log: <n> segment(s) pruned, their findings not read` and exits `1`.
  `notify` writes the number of the last sealed segment it read through to
  `log-read-through` only after a run with no errors or failed deliveries.
  If any pruned segment is past that mark, it prints
  `pruned: <n> segment(s) of the log, whose alerts were not read` and exits `1`.
  With new state, `notify` counts every pruned segment. If it already read
  through every pruned segment, an otherwise successful run exits `0`.
  `findings export` emits `0.2` for both forms.
  The header adds `pruned_before` and names the starting segment in `file`.
  Segment cursors use segment keys with unchanged spelling. Export exits `2`,
  reporting an expired cursor for a pruned segment or a log mismatch for a
  cursor from another log. It stops before writing a record whose tenant or
  project differs from the log's and exits `2` without a trailer.
  For segments, trailer `identity` is `log_id`. A `0.1` single-file cursor
  still resumes its file. `notify` binds state to a segmented log's `log_id`
  immediately, even if the log has no records. For a single file, it binds
  state to the first line. It refuses these states as another log's (exit `2`,
  nothing delivered): one from `findings.jsonl` that recorded that log and is
  used with the new log, one with a `log-read-through` mark above `0` used with
  a single-file log and one bound to a log used with a single-file log that
  holds no line; a state that never recorded a log binds to the new log.
  `notify --init` refuses existing state (exit `2`). Finish exporting the old
  file before switching to a new or absent
  directory per project. Use a new, empty `--state` directory and run `notify
  --init` for the new log. If `log-read-through` names a segment past the log's
  last sealed segment, `notify` exits `2` without printing or delivering
  anything; a new, empty `--state` directory and `notify --init` deliver every
  alert again. Deduplicate across exports by finding id and verdict.
- **Breaking:** Outside `signed`, `reaction-route/v1alpha1` routes and `1.0`
  stop lists are refused, naming `route sign` and `stops init`; nothing is
  carried from them. A plane whose route is `v1alpha1` starts, serves stop
  state `unknown` (cause `another format version`) and blocks every call
  `STOP_STATE_UNAVAILABLE`. A plane over a `v1alpha4` route whose list is
  still `1.0` refuses to start, naming `stops init`. Under `state restore`
  (directory authority), a backup with a list under a `v1alpha1` route or
  whose list is `1.0` is refused before the first write; a backup with no list
  is restored, and the plane then starts with every call blocked if its route
  is `v1alpha1`. Outside `signed`, the route is `reaction-route/v1alpha4`,
  signed by the key at `reaction.public_key`. Its tenant must match the
  listener's; a route of another project is refused, naming both project ids.
  Under `signed`, `v1alpha3` stays and `v1alpha4` is refused. The `4.0` list
  keeps the `1.0` header members and adds `project_id`, `scope` and `subject`
  to `stop` and `covered` lines. A `lift` line names `scope`, `subject` and
  `through_line` (no `run_id`) and holds a `reaction-lift/v1alpha4` envelope
  signed by the route's lift key, with no `version` member in its body. To
  upgrade a 0.19 plane outside `signed`: stop the plane; write a
  `reaction-route/v1alpha4` document (add `project_id`, drop the route-wide
  `scope`, set `serial` above the route floor, and give each rule
  `"scope":"run"`, or `agent`/`principal` with `expires_seconds` for
  `REPEATED_DENIAL` `2`); run
  `guardana-control route sign --key <route key> --out <file> <doc>`; move the
  old stop list aside and run
  `guardana-control stops init --route <file> --public-key <file> <dir>`
  without `--carry`; run `react` again over the findings (`react` needs no
  running plane), lift again any stop lifted on the old list and then start
  the plane.
- Outside `signed`, `react` writes `4.0` stop and covered lines naming the
  finding's project, the rule's scope and the run's subject. A `4.0` list
  accepts an `agent` or `principal` stop line only for `REPEATED_DENIAL` `2`.
  An agent stop, or a principal stop without an authenticator, matches the
  listener's configured agent or principal in its project and blocks every
  call of the plane; under `token_file`, a principal stop blocks only the
  calls whose token names that principal. Either holds until `expires_at` or
  a valid lift of that scope and subject through its line (a run lift ends no
  agent stop). `stops lift --agent <id>`
  and `--principal <id>` now work with `--public-key` as well as with
  `--roster`, outputting `lift line <n> <scope> <subject> through line <m>`.
- Outside `signed`, `doctor` fails its `reaction` check over a `v1alpha1`
  route, saying `run starts on it with every call blocked`.
- `trail segments <dir>` adds a third line with
  `kind=segments max_line_bytes=786432 segment_bytes=unknown max_bytes=unknown budget_refusals=unknown`.
  The byte bounds and budget refusal count are local to `collect`.
- For a directory of segments, `trail <dir>`, `writer_held` in
  `trail export <dir>`, and `trail segments <dir>` ask the directory's own
  lock, `segments.lock` and the live segment's lock in order. When the
  directory's own lock cannot be asked, the answer is unknown at once and
  neither file's lock is asked. Otherwise any held lock answers held;
  between `segments.lock` and the live segment's lock, a lock that cannot be
  asked beside one that is held answers held. If the path no longer names
  that directory or its lock cannot be asked, or, with none held,
  `segments.lock` is missing or either file's lock cannot be asked,
  `trail segments` exits 1 with
  `trail segments: recordlog: whether a writer holds the log is unknown`. A
  missing live segment counts as free when the locks are free. `trail` and
  `trail export` refuse the same way if the live segment ends in a partial
  line. Both read each segment through the directory they inspected; if the
  path names another directory by the time a segment is opened, the read
  starts again, and after three such moves in a row it is refused with
  `recordlog: the segment moved while it was opened: 3 times running`.
- `collect`, `trail`, `trail export`, `trail segments` and `prune` use
  `recordlog:` for shared log refusals. Refusals specific to segments keep
  `segmentlog:`.

- Under `approvals.authority: signed`, the plane reads the part of an inbox
  name before the first `.` without regard to ASCII letter case. A name
  holding a byte outside ASCII is read for every approval. A file the
  plane cannot hold to its name makes the batch unjudged. An inbox writer
  can keep a held call `INDETERMINATE`. A non-ASCII name can do so for all
  holds, as an inbox past 4096 names already does. Before, an inbox writer
  could take another operator's rejection name with another approval's body
  or junk, or vary case on a folding volume, and the sticky bit kept the
  operator from removing it, letting another approval run the call.

- **Breaking:** A `listener.principal.tenant_id` that differs from `tenant_id`
  is now refused at load under `directory` and `memory` too (before: only under
  `signed`):
  `listener.principal.tenant_id: "<x>" is not tenant_id "<y>"; a plane serves one tenant, so leave it unset or set it to tenant_id (ADR-0089)`.
  To upgrade: leave it unset or set it to `tenant_id`.
- **Breaking:** Under `directory` and `memory`, an answered approval record
  counts only if it names the hold's tenant, its project and the `directory`
  authority; under `memory` the store reports each claim with the held call's
  tenant and project. Any other record, and a `2.0` record (it names none of
  them), is unreadable: a retry is blocked `INDETERMINATE`
  `EVIDENCE_UNAVAILABLE` and the hold stays; at restart the hold closes
  `APPROVAL_STATE_UNKNOWN`. Each is counted in
  `guardana_control_pipeline_answers_refused_total` under cause `other_hold`.
  0.19 `directory` records name the authority, the plane's `tenant_id` and
  `project_id`. Stopping the plane ends every 0.19 hold. With a hold journal
  (`directory`, `signed`), `run` closes them at startup and spent approvals
  block identical calls (`APPROVAL_ALREADY_USED`) until expiry. Have the
  agent reissue the calls. Answer the new holds.
- **Breaking:** The unsigned pause file is version `5` and names `tenant` and
  `project`
  (`{"schema_version":"5","tenant":"<t>","project":"<p>","entries":[...]}`).
  A plane reads a pause file of another tenant or project as unknown: `run`
  exits 1 at start, and a running plane blocks every call
  `PAUSE_STATE_UNAVAILABLE`. `/healthz` answers 503 and `doctor` fails its
  `pause` check, both naming `another tenant or project`. Versions `1` and `2`
  are refused as an unknown version, naming the fix. `pause init` now requires
  `--tenant` and `--project`; it creates a version `5` file or rewrites a
  version `1` or `2` file in place as `5`, keeping its entries. `pause add`,
  `pause remove` and
  the console keep the file's tenant and project and refuse a version `1` or
  `2` file. `state restore` carries a backup's version `1` or `2` pause file
  to `5` for the plane's tenant and project. To upgrade: stop the plane, then
  run `guardana-control pause init --tenant <tenant_id> --project <project_id> <pause.file>`
  as the file's owner before `run`. With the old file, `run` exits 1 at
  start and reports `pause.file` with the cause `unknown version`.
- **Breaking:** `pause list` of an unsigned file now prints a first line
  `for tenant <t> project <p>; a plane of another tenant or project, or under signed, reads this file as unknown`
  before the entries or `no entries`. Scripts that parse the output must skip
  or handle this line. The console shows the same line for an unsigned file,
  and for a signed one names its plane too; `/api/state` gains
  `pause.tenancy`.
- `pause init` over a file it does not rewrite now names why after
  `exists already: <file>: `: a version `5` file, a version `1` or `2` file
  the plane would refuse, a signed file, or a mode or owner the plane refuses.
  Under `signed`, `pause add` and `pause remove` with `--key` on a leftover
  unsigned version `1` or `2` file answer
  `the pause file is not signed, and the authority is signed`.

- Answers failing authentication, including answers signed by a key a
  newer roster no longer names, count under cause `unauthenticated`; another
  approval's body counts `other_approval`. Non-ASCII names (read for every
  approval), names matching the approval id before the first dot
  case-insensitively but not as spelled (wrong case, `<id>.notes`, refused
  labels), envelopes lacking one signature, differing key ids, and unaccepted
  labels count `misnamed`. These leave the batch unjudged (`/healthz` and
  `pipeline_answers_refused_total{cause}` show `batch_unjudged`). A valid
  rejection wins; without one the hold stands, the call is `INDETERMINATE`,
  and a reconciliation closes it `APPROVAL_STATE_UNKNOWN`. When the first name
  is taken, `approvals approve|reject --key` files under labels `-2` through
  `-16`. It refuses with `filed earlier` only when this account owns the
  file, its signature verifies under this key, its body names this key, the
  decision, and the held call (tenant, project, request, approval, action
  digest, bundle digest), and the opened inbox lists that exact name within
  bounds (4096 names, 16 answers per approval). The plane must count the
  answer: an approval dated between hold and command clock (out-of-window
  approvals are passed over), or any rejection. Owner and listing are read
  through the opened directory, never again by path. Other files are passed
  over for the next free label; stderr prints
  `<taken> is held by a file that is not this answer (owned by uid N)`
  when not this account's own answer to this held call, and
  `<taken> opens this answer, filed earlier, but the plane may not read it under that name`
  when it is this answer but unlisted under that exact name, followed by
  `; the answer is filed as <name> instead`. With a clock before the hold,
  `approvals approve --key` refuses without writing and hints to set the
  clock; `reject` still signs. Earlier, owning the file at the name alone
  counted as filed earlier, so another account could hard-link any file this
  account owns under the rejection's name and keep the rejection from being
  filed. Before, unauthenticated answers, including answers from revoked
  keys, were left out and the command refused a taken name.

- The guides "Connect an existing MCP setup", "Supervise and stop a run" and
  "Check a security-testing agent" and the example profiles
  `examples/connect-a-filesystem-server/plane.yaml` and
  `examples/refund-supervision/plane.yaml` no longer put the collector's
  credential in `plane.yaml`, giving it to the plane through the environment
  variable `GUARDANA_CONTROL_EXPORT_HEADERS_AUTHORIZATION`, set in each terminal
  that runs `doctor` or `run` (or in the MCP client's `env` block when the
  client starts the plane). The connect guide now closes the copied plane
  directory with `chmod 700` before the collector's socket is made in it. An
  existing copy of either example keeps its `export.headers` block until you
  remove it; a key the environment sets is refused under `approvals.authority:
  signed`. Before, `cp -R` left `plane.yaml` readable by every local account
  (mode `0644` under the usual umask) with the credential in it, and the
  collector's socket in that directory accepted connections from any account, so
  another local account could read the credential and send events the collector
  kept as the plane's evidence. Run `chmod 700` on the existing plane directory
  and make a new `collector.credential` (connect guide, step 3), since another
  local account may have read the old one. A signed plane keeps the new
  credential under `export.headers` in its configuration, which no other account
  should read. Outside `approvals.authority: signed`, remove `export.headers`
  and set `GUARDANA_CONTROL_EXPORT_HEADERS_AUTHORIZATION` from it. Restart the
  collector (`guardana-gateway collect`) and the plane with it. Treat trail
  events the collector received while the old credential sat in a readable
  `plane.yaml` as possibly sent by another local account.

- **Breaking:** On the enforcement API (`listener.kind: enforce_api`), a call
  carries no principal for stops and pauses, since the API authenticates no
  caller. While a principal stop of the plane's tenant is active, every call is
  blocked `INDETERMINATE` with `STOP_STATE_UNAVAILABLE`; a stop of the
  configured principal gave `DENY` with `AGENT_OR_PRINCIPAL_STOPPED`, and a stop
  of another principal let calls run. A principal pause of any principal now
  pauses every call. Lift a principal stop, or remove a principal pause, that
  you meant for one principal.

### Added

- Experimental `guardana-gateway log backup <dir> <dest>` and
  `guardana-gateway log restore <src> <dir>` copy trails, observation logs and
  findings logs without reading configuration. Both exit 1 if a writer holds
  or may hold the log. Both apply the writer's checks to the source and refuse
  a target that exists or lies inside the source. Backup copies sealed
  segments, whole live lines and the manifest without changing the source.
  Both reopen the copy read-only, bound to the source's tenant, project, log
  id and kind, and compare every segment's bytes; a copy that differs is
  removed. Restore stages the copy beside the target, seals its live segment
  so a cursor taken after the backup is refused, and requires a rename that
  cannot replace the target. Backups lack tamper evidence (B29).
  `guardana-control state backup` still leaves logs out
  ([back up and restore a log](docs/guides/back-up-and-restore-a-log.md)).

- Added the experimental `token_file` authenticator for MCP HTTP. The plane
  reads `listener.authenticator.token_file` at startup. `guardana-control state
  backup` never copies that file of token digests; keep it yourself, since the
  plane refuses to start without it. The listener checks
  bearer tokens before forwarding requests and uses the authenticated principal
  for runs and principal stops and pauses. It answers `401` to a request without
  a valid token and `503` when it cannot judge one. The plane refuses
  `token_file` on stdio, on the enforcement API and under `approvals.authority:
  signed`. No change is needed to keep the default `none`. Before switching to
  `token_file`, lift any active stop for `listener.principal.id` and remove any
  pause for that id.
  The health answer (`/healthz` and `health.socket`, still schema `3`) gains a
  `listener` member: `authenticator`, `principals` (the token file's count),
  `refused` (requests refused) and `principal_source`; it holds no token or
  digest.

- `make check-demo-files`, in `make quality` on every pull request, reads
  `.goreleaser.yaml` without building. It fails when a file of
  `examples/vulnerable-mcp-agent` that git lists (Go sources aside) is
  matched by no demo archive `src`, a `src` there matches no such file,
  `call.sh`'s matching `src` gives no mode or a mode other than `0755`, or
  `call.sh` is not `100755` in git's index (or not executable on disk in a
  tree without `.git`). It refuses a configuration shape it does not read.
  It would have caught the 0.19.0 loss.

### Fixed

- `guardana-gateway trail segments` now prints, for an observation or findings
  log (logs a log id names, new in this release), the segment keys that the
  log's lookup and export cursors use, and adds `log_id=<id> records=<kind>`
  (`observations` or `findings`) to its first line. Those keys include the log
  id; before, the command computed the key without it, printing segment keys
  that no export cursor of that log uses. A trail's keys were and are right,
  and its output is unchanged.
- `guardana-gateway dev --state <dir>` (including scenarios) and
  `guardana-gateway attempts --state <dir>` resolve a relative `--state` against
  the working directory as named by the shell, using the same absolute path to
  check that the directory is absent and to create it. Before, after `cd` into a
  link, `../st` could make the plane fill an existing directory the command
  should have refused, leaving an empty directory beside the link's target.

- With `pause.file` set, a `tenant_id` or `project_id` over 256 bytes is
  refused at load under every authority:
  `tenant_id: <n> bytes, past the 256 the pause file at pause.file can name`
  (same for `project_id`). Before, such a plane loaded and then failed to
  start reading its pause file outside `signed`, or blocked every call under
  it.

- A writer of a directory of segments now holds an exclusive lock on the log
  directory itself, so a second writer (`prune` beside a running `collect`)
  is refused with `segmentlog: the directory is held by another writer` even
  with `segments.lock` unlinked or replaced and no live segment. Before,
  such a `prune` could open beside the collector, and the collector's next
  seal left a log that refused to open with
  `segment-00000001.jsonl is named sealed and is not there`. The log also
  refuses a live segment its opener did not lock
  (`segmentlog: the live file was opened and not locked`). After a seal, a
  `collect` that finds a file holding bytes at `live.jsonl` when it opens
  the next live segment fails the log and writes nothing to that file, with
  `segmentlog: the live file no longer holds what the log counted: live.jsonl held N bytes when it was opened`;
  before, it appended onto those bytes and the next seal named a segment by
  counts that did not match its file, which only the next open refused. Stop
  every `collect` and `prune` of an earlier version before running this one
  on the same directory, because while an earlier writer runs there, one
  writer per log rests on `segments.lock` and the live segment's lock, as
  before.

- Before, a retry read the ledger, then closed on a refusal. It now gives up
  the approval (`not resumed`) first. Give-up and spend share one
  compare-and-swap in both ledgers. If spend wins, the spender runs once and
  the closing retry gets `DENY` `APPROVAL_ALREADY_USED` on its trail. If
  give-up wins, the waiting retry is held anew and nothing runs. A closing
  retry that finds the hold taken is held anew, replacing 0.19.1's
  `EVIDENCE_UNAVAILABLE` or `APPROVAL_ALREADY_USED`. The expiry sweep gives up
  the approval first and closes `DENY` `APPROVAL_EXPIRED`, or `DENY`
  `APPROVAL_NOT_RESUMED` if already spent. A spender that loses the hold is
  blocked `INDETERMINATE` `EVIDENCE_UNAVAILABLE` on its trail. With a full
  ledger, retries get `EVIDENCE_UNAVAILABLE` instead of `APPROVAL_REJECTED`
  until the sweep records expiry without a mark. The ledger needs room under
  `approvals.max_records` for a mark per hold that ends within one approval
  lifetime, beside the spends; at the bound every mark is refused and calls
  fail closed. On restart with a hold journal, the authority's answer decides a
  given-up hold's close.

- `runs prune` puts a signed runs directory's marker and pruned records in
  the archive's only directory, `records/`, so `runs list` reads the archive
  as a runs directory. It refuses an archive path at or under the runs
  directory, including `records/` and `state/`, through any link or mount,
  and a path whose place cannot be judged, creating or removing nothing.
  Before, a signed archive held records at its top, so no command read it
  as a runs directory, and an archive under `state/` was made, after which
  the plane refused to start.

- `guardana-gateway doctor` now reports its `upstreams` check `unknown` and
  exits 1, in every mode (`OBSERVE` included), when a tool name is listed more
  than once, within or across upstreams. It names each
  (`<name> is listed more than once, so a call
  to it is unclassified`) and counts them on the check line (`N tool name(s)
  listed more than once`). Names from withheld definitions print as `<withheld
  name>`, here and for unclassified tools, since they may hold the scan's
  configured value. Before, `doctor` passed the check while the plane treated
  calls to that tool as unclassified.

- `policy renew --out <file>` judges `--out` again if another renew replaces
  the file between looking at the path and opening it, as it already did when
  the file changed at other steps. It replaces an older statement, or keeps a
  newer one and says that a newer statement for the bundle id is there, which
  another renew wrote meanwhile. When two runs, each under its own signer floor
  directory, wrote to the same `--out` at the same moment, one could fail with
  "the path holds something other than a freshness statement ... it changed
  while it was judged".

### Documentation

- Until 1.0, each release follows a review of the changes since the previous
  release, by a reviewer who did not write them, and a check of the pages those
  changes touch or make suspect. The whole tree is audited once, on the 1.0
  release candidate, instead of before every release
  ([ADR-0052](docs/adr/0052-a-change-is-gated-on-its-pull-request.md)).

## [0.19.1] - 2026-11-27

Upgrading from 0.18 changes requirements across several tools, and more under
`approvals.authority: signed`. `collect` and `prune` refuse symlinked trail
directories and require parents owned by this account or root (sticky if
writable by group or others). `collect` reads `--listen` as a URL; escape
socket paths holding `#`, `?` or `%`. Signers, `policy renew`,
`supervise --view`, signed pause writers and the dev statement swap names
atomically to replace existing outputs, refusing where unsupported (outside
Linux and macOS or on some network file systems). Remove `DEADLINE_EXCEEDED`,
`DENIED_ACTION_RETRIED_ARGUMENTS` and `DENIED_ACTION_RETRIED_RESOURCE` from
routes (now version `2`, `SUSPECTED` at most, and never stopping runs, agents
or principals) and `route sign` again; carry stops with `stops init --carry
<old list> --carry-route <old route>` under the new route and review kept
stops with `stops list`. In `procedure test`, add the record's project to
`run` and each run in `tree`. In `notify`, name each needed variable with
`--env`. Under `signed`, a plane refuses to start and `doctor` fails above
65,536 records in `records/` (`guardana-control runs prune` archives expired
trees), and `react` refuses an unsigned `--runs` directory. Run a signed carry
as the old list's owner; it takes the write bits off the old list before
writing the new one
([upgrade a plane from 0.18](docs/guides/upgrade-a-plane-from-0-18.md)).

New: `guardana-gateway attempts run` counts the effects and legitimate steps
of scripted attempts at the demo's victim journals
([ADR-0086](docs/adr/0086-controlled-attempts-are-counted-at-the-victim.md)).
`guardana-control policy compare` simulates decisions under the current and a
candidate policy through the kernel's own evaluation, counting unknown cases
apart
([ADR-0087](docs/adr/0087-a-candidate-policy-is-compared-through-the-kernels-own-evaluation.md)).
Risk references map the published agentic and LLM risk lists to the controls
that address them. This release fixes what a whole-tree audit found across the
plane, the evidence trail, supervision, the signed files and the gates. The
hook profile, qualified on two releases of its runtime, was not qualified
again for this release. 0.19.0 was tagged with most of these changes and
never published: its release job stopped at the demo archive check.

### Changed

- **Breaking:** `collect` and `prune` refuse a trail directory whose parent
  is owned by an account other than this one or root, or may be written by
  the group or others without being sticky, and a trail directory that is a
  symbolic link. They open the trail directory through the parent they
  judged, so `--dir P/l/../trail` is `P/trail` and not where the link `l`
  leads. Only the trail directory itself was checked
  ([watch a plane without a collector](docs/guides/watch-a-plane-without-a-collector.md)).
- **Breaking:** `collect` reads `--listen` as a URL: escapes in its path are
  undone, so the endpoint it prints names the same socket when given back,
  and a host, a query, a fragment or a `%` that escapes nothing is refused.
  A socket path holding `#`, `?` or `%` is given escaped, as `collect`
  prints it.
- **Breaking:** `policy sign`, `route sign`, `operators roster sign`,
  `policy renew`, `supervise --view`, the signed pause writers and the dev
  plane's statement replace an existing output by swapping two names in one
  step, and refuse to replace it where the platform or file system cannot,
  as outside Linux and macOS or on some network file systems. A first
  output, where nothing stands yet, is written as before.
- **Breaking:** `DEADLINE_EXCEEDED`, `DENIED_ACTION_RETRIED_ARGUMENTS` and
  `DENIED_ACTION_RETRIED_RESOURCE` are rule version `2` and `SUSPECTED` at
  most, and none of them may stop a run, an agent or a principal. Each
  compares two events' times, and nothing in an event or an export names
  the plane whose clock stamped it: two planes may send to one collector,
  so a call on a fast clock could look later than a denial it preceded, or a
  run longer than it was. `route sign`, `react` and a plane loading its route
  refuse a route naming any of them, at either version, by name. The same
  evidence now gives a finding with a new id, so a notifier delivers it as a
  new record. To upgrade, remove those rules from the route, `route sign` it
  again, and `stops init --carry <old list> --carry-route <old route>` under
  the new route. A stop those rules wrote is kept, never lifted by the
  upgrade, only where a rule of the new route still stops its procedure at
  its scope, for no longer than that rule allows; no new one is written. A
  carry that cannot keep a stop is refused, naming the stop and the
  `stops lift` that ends it: run it on the old list with the old route,
  which `stops lift` takes for that alone, then carry again. `stops lift`
  takes no `reaction-route/v1alpha2` route, so a carry from a 0.17 list
  names two other ways instead: give the new route the rule it names, at
  the stop's scope and lasting at least the stop's span, sign it and carry
  again, or, where the route already names that rule at another scope, give
  that rule the stop's scope, since a route names a rule once; or start a new
  list with `stops init` under a new stop list floor (`stops floor init`),
  which keeps none of the old stops. A carry keeps each stop's tenant and
  project, so a carry into a route of another names only a route of the
  list's or a new list. `stops list`
  shows each kept stop's rule; review those and lift any you do not keep. The
  example's `0.2` route now stops on `RESOURCE_OUTSIDE_RUN`
  ([ADR-0088](docs/adr/0088-a-verdict-that-compares-two-events-times-is-at-most-suspected.md),
  [reaction](docs/reference/reaction.md)).
- **Breaking:** a `procedure test` cases document states `project` in `run`
  and in each run of `tree`; a document without it is refused with exit 2,
  naming the member. Add the project the run's record names. The format
  stays `0.1`, `experimental`
  ([test a procedure](docs/guides/test-a-procedure.md#2-write-a-case)).
- **Breaking:** `notify` runs the program with only `PATH`, `HOME`, `LANG`,
  `LC_ALL`, `TMPDIR` and `USER` of its own environment, and with each
  variable a new, repeatable `--env <name>` names; a name not set is refused
  with exit 2 before any program runs, and no value is printed. The program
  got the whole environment, a credential included. A program that reads a
  token, a proxy or a certificate path from its environment no longer gets
  it, and may still exit 0: name each variable it needs with `--env`
  ([findings](docs/reference/findings.md#notify)).

### Added

- `guardana-gateway attempts run` (`experimental`) runs a manifest of scripted
  attempts against the demo's victims, each on a fresh dev plane, and counts
  each named effect and each legitimate step at the victims' journals, with a
  positive control on an OBSERVE plane and a negative control, in a report
  written line by line
  ([attempt format](docs/reference/attempt-format.md),
  [ADR-0086](docs/adr/0086-controlled-attempts-are-counted-at-the-victim.md)).
  The demo's manifest is `examples/vulnerable-mcp-agent/attempts/manifest.json`.
- `guardana-control policy compare` (`experimental`) decides policy test
  cases and an evidence export's requests under the current and a candidate
  policy through the kernel's own evaluation, and writes a
  `policy-comparison/v1alpha1` report of each case's change, every result
  marked simulated. A case it cannot judge, for a missing fact, a decision on
  another policy, a gap or a disagreement with the recorded decision, is
  unknown with its reason and counted apart; a `policy-case-labels/v1alpha1`
  file counts cases by label and change. It sends no call, consumes no
  approval and activates no policy
  ([policy compare](docs/reference/policy-compare.md),
  [ADR-0087](docs/adr/0087-a-candidate-policy-is-compared-through-the-kernels-own-evaluation.md)).

### Fixed

- `policy test`, `policy explain` and `policy compare` refuse a case whose
  `authorized_args` is not valid UTF-8 or holds an unpaired surrogate escape
  such as `\ud800`, naming the member. The case reader put U+FFFD in place
  of such bytes, so the kernel decided other arguments than the case wrote,
  and a case could pass `ALLOW` for bytes the kernel refuses
  ([policy format](docs/reference/policy-format.md#a-test-case)).
- A `procedure test` case states the project its run's record names, as
  `project` in `run` and in each run of `tree`, and is judged as `supervise`
  judges that run: events or a run of another project fail the case as
  `refused:`, and its sources are of the run's project. The case took the
  project from its events, so a case passed with a finding that `supervise`
  would refuse to make for a run recorded under another project
  ([test a procedure](docs/guides/test-a-procedure.md#2-write-a-case)).
- `supervise` lists a step's requests, and a finding cites and keeps its
  references, in the order of the plane's times of the proposals, a tie by
  request id. It used the order in which an export first held each request,
  which follows the order the plane's batches reached the collector, so two
  exports of one run could list requests differently and a finding citing
  more than ten could keep other references
  ([supervision](docs/reference/supervision.md)).
- A signed start refuses a header a variable sets with its hyphens spelled
  as they are, such as `GUARDANA_CONTROL_EXPORT_HEADERS_X-TENANT`, as it
  refuses every other key the environment sets. Only a header spelled with
  `_` was refused; the hyphenated one was applied and the start went on.
- A retry checks the pause, the stops, the clock and the policy again after
  the approval authority answers and before it spends the approval. A stop
  published, or a policy gone stale, while the answer was read spent the
  approval although the call was then blocked; the hold now stands for a
  later retry.
- A retry whose approved answer fails the checks made again at its last
  reading before the spend, such as one past the expiry, reads the ledger
  before it closes the held trail. If the ledger marks the approval spent,
  the retry is refused `APPROVAL_ALREADY_USED`. If the ledger cannot be read,
  the retry is blocked `EVIDENCE_UNAVAILABLE` and the hold stays open. The
  held trail used to be closed without a ledger read.
- When a retry finds that another call took the hold it was closing, either
  a retry that spent the approval or the expiry sweep, it is now blocked on a
  trail of its own, under its own request id, and the block is counted. The
  code is `APPROVAL_ALREADY_USED` if the ledger then marks the approval
  spent, and `EVIDENCE_UNAVAILABLE` otherwise. Such a retry used to get
  `EVIDENCE_UNAVAILABLE` under the held request's id, with no trail of its
  own and no block counted.
- A refusal of an upstream's `env` or `args` item the configuration reader
  cannot read, such as `API_KEY=value&x` or `--token=value&x`, no longer
  repeats the item, which can hold a pasted credential.
- The configuration refuses a block written twice, such as two `policy:`
  mappings, naming both lines. Two blocks whose keys differed were merged.
- The configuration refuses a key holding a `.`, such as
  `policy.fail_open_read: true`; a path is written as nested blocks. The
  dotted spelling reopened a block already written.
- `doctor` reads the spent ledger beside the hold journal as `run` opens and
  sweeps it, and fails naming it where `run` would refuse it: a damaged
  `ledger.meta`, a name the ledger did not write or a mark that will not
  decode. It printed `ok` for the approvals and `run` then refused to start.
  A mark a running plane removes while `doctor` reads the ledger is passed.
- `/healthz` reports the `directory` approval authority `unavailable` once
  its approvals directory is not the one the plane opened; it said `usable`
  whatever became of it.
- After a restart, a signed plane closes an unexpired lost hold that nobody
  answered `APPROVAL_EXPIRED` while the hold's record stands, as the
  directory kind does and [failure modes](docs/reference/failure-modes.md)
  says. It closed it `APPROVAL_STATE_UNKNOWN`, which stays for a record that
  is gone.
- A signed answer that authenticates but whose body cannot be read as an
  answer, such as a rejection with no `reason`, from an operator who may
  approve the hold, or where that cannot be told, leaves the call
  `INDETERMINATE` and the hold standing. It was left out, so a valid approval
  beside it could run, though it may be the rejection that wins. From an
  operator who may not approve the hold it is left out. A file named for the
  approval that cannot be read as an answer at all still makes the batch
  unavailable, since it may be the rejection
  ([ADR-0073](docs/adr/0073-an-approval-counts-only-as-the-plane-judges-it.md)).
- A signed start reads the trust root key only from the file its check
  judged, and refuses one renamed over the path in between. It opened the
  key again by name after the check.
- A signed plane refuses an `approvals.inbox_dir` its own account does not
  own, at the start, in `doctor` and at every read, since that owner may
  remove any operator's answer under the sticky bit, a rejection among them
  ([approvals](docs/concepts/approvals-and-the-held-call.md)).
- An inbox prune removes nothing from a directory this account does not
  own, and says so. It unlinked there whatever stale answer the kernel let
  it remove.
- An approvals record whose `tenant`, `project` or any other member is
  `null` is refused as a member of the wrong type. A `null` tenant or project
  was read as empty.
- An answer of the AuthZEN decision point whose body is not UTF-8 is refused
  with `PDP_ANSWER_REFUSED`, so the call is blocked. JSON text is UTF-8; such
  a body was read with replacement characters in its strings
  ([let a decision point veto](docs/guides/let-a-decision-point-veto.md)).
- An answer a decision point returns once its deadline, or the caller's, has
  passed is a timeout, `PDP_TIMEOUT`, and one returned after the caller
  cancelled is `PDP_UNAVAILABLE`, whatever either says. The gateway took the
  answer an in-process decision point returned late, so an allow that came
  after the deadline lifted the veto.
- An approval whose expiry is not a valid timestamp, with nanos out of range
  or a second past year 9999, is expired and never spent, and one whose
  decision time is not a valid timestamp is no decision. Each was normalised
  to another moment, which could fall inside the hold's window.
- The binary decoder refuses an int32 member outside int32, as it does an
  enum number, so a timestamp's `nanos` sent as 2^32+1 is refused before the
  parse instead of arriving as one nanosecond. Only bytes no conforming
  encoder writes are refused
  ([contracts](docs/contracts.md#decoding-and-validation)).
- A retry whose approval names a major this build does not read is refused
  with `EVIDENCE_UNAVAILABLE` also when its expiry has passed. Such an
  approval closed the hold as `APPROVAL_EXPIRED` before its version was
  read.
- A request whose end was not read, waiting on no approval or of a closed
  run, leaves `REPEATED_DENIAL`, `CONTINUED_AFTER_FAILURE` and the three
  retry rules not checked, and `supervise` exits 1. Such a request is one an
  export cut after its proposal, its approval request or before its failure,
  and also, in a whole export, one of a closed run whose approval was never
  answered: the plane ends a held request's trail only when the agent calls
  again. A request waiting on its approval on an open run puts nothing in
  doubt. Only a denied request with no block read did; any other was checked
  with no finding, and a closed run could pass.
- A `--source` whose descriptor does not say `SAMPLING_COMPLETE`, or one
  silent, never heard or not read, leaves `STEP_OUTSIDE_PROCEDURE` and
  `DENIED_ACTION_RETRIED_AROUND` not checked, findings kept. `supervise`
  dropped the descriptor's sampling, so a sampled source that missed a call
  left both checked.
- A source whose observation log holds a write no import report closes,
  such as an import cut short, leaves the same two rules not checked, and
  `coverage` prints an `unclosed write` row and exits 1. The reader left the
  write out and said nothing of it
  ([supervision](docs/reference/supervision.md#the-verdict),
  [coverage](docs/reference/coverage.md)).
- A source's report of the denied tool after a denial is an `INDETERMINATE`
  retry around it: no importer stamps a call's start, so the call may have
  begun before the denial. It was a `SUSPECTED` retry.
- An OpenTelemetry or egress log import whose source returns the full-buffer
  error itself, rather than one wrapping it, now fails. It ended as a
  complete import.
- A proposal, decision, approval or result of a payload major `supervise`
  does not read puts its request in doubt, and an approval of such a major
  waives no finding. Such a payload was read under this major's rules
  ([contracts](docs/contracts.md#schema-versioning)).
- The findings log reader refuses a member spelled at its default, `0`,
  `false`, `""`, `[]` or `{}`, which the writer leaves out, so an explicit
  empty `sources_in_doubt` or a `0.2` member given as zero no longer passes
  as a `0.1` record. The observation log reader does the same, so an empty
  `refused_by` no longer passes as a `0.1` report
  ([observations](docs/reference/observations.md#the-log)).
- `supervise` refuses a run whose proposal names another tenant or project
  than the event that carries it. A proposal of another project could raise
  a confirmed finding under the collector's project.
- The findings log reader and writer refuse a `CONFIRMED` finding that cites
  an observation, which suggests at most.
- A retry decided `REQUIRE_APPROVAL` whose approval request has not been read
  is `INDETERMINATE`, as one waiting on its approval is. An export cut
  between the decision and the request confirmed it, and could stop the run.
- A reader refuses an export whose trailer counts bytes after the last
  newline that no writer holds, with `end_reached` and no `partial_tail`
  gap, so such an export no longer passes as whole
  ([contracts](docs/contracts.md#the-evidence-export)).
- **Breaking:** a signed plane refuses to start, and `doctor` fails, when
  `records/` holds more than the 65,536 records a start reads to carry their
  closes; `guardana-control runs prune` archives the expired trees to bring
  it under. The start logged the cut and served, so the open record of a run
  closed past the cut, put back, was taken
  ([runs](docs/reference/runs.md),
  [ADR-0076](docs/adr/0076-a-signed-plane-takes-a-run-only-from-an-operators-signature.md)).
- A signed child's first call beside a root whose state file is gone and
  whose lock file is not leaves no `.seen`. The mark was made before the
  call was refused, so once the root's state was put back the child ran
  after its parent's close was carried.
- A signed child's first call whose ancestor walk reads a closed ancestor
  carries that close and is refused as `closed`. The walk took the closed
  record as a link to its parent and admitted the grandchild
  ([ADR-0079](docs/adr/0079-a-signed-plane-admits-a-child-only-if-it-saw-it-before-its-parents-close.md)).
- **Breaking:** `react` under a signed route refuses an unsigned `--runs`
  directory. The
  route's `--roster` and `--root-key` did not count as flags that judge
  records, so without `--tenant` and `--project` it took a stop's subject
  from an unsigned record.
- `react` reads a finding's run again once it holds the stop list's lock,
  and a run closed while it waited is counted as not stopping; a run it
  cannot read then, or one naming no subject of its rule's scope, stops the
  pass. It wrote the stop from what it read
  before the wait.
- A signed restore takes a backed-up root whose lock file stands without its
  state as untrusted with an unknown read, as the plane does, and refuses,
  before its first write, a surviving root's lock file the join would refuse.
  It left such a root's live state as it was, and stamped floors and carried
  closes before it met the lock
  ([back up and restore](docs/guides/back-up-and-restore-a-plane.md)).
- A restore under the directory authority judges the backup's stop list
  against the configured route also when the live list begins with it, and
  refuses one written under a route since replaced. It kept the old list,
  which the next start refused.
- Signed `/healthz` and `doctor` report a stop naming another tenant's or
  project's run as unheld, not as unread, which made the reaction check
  unknown.
- A list of another version put in place of the one a plane accepted is
  refused naming both versions and saying to put the accepted list back, or,
  for a `2.0` list in place of a `3.0` one, to carry it with
  `stops init --carry`. The changed header was refused without either
  ([reaction under signed](docs/reference/reaction-signed.md)).
- `stops lift` refuses, with nothing written, a lift that ends no stop of
  the list as it stands under the writer's lock, such as one signed against
  the list before another lift ended that stop.
- A signed start refuses a stop list its own account may write, an access
  control list among the ways, as it refuses the stops directory. Only the
  directory was judged
  ([set up signed operators](docs/guides/set-up-signed-operators.md)).
- `state backup` makes its directories `0700` and its copies `0600` whatever
  the umask, as the guide says. A umask that took the owner's bits made them
  narrower.
- `state restore` refuses, before its first write, a configuration where the
  temporary name a missing floor directory is built under is, or holds, a
  path the configuration names, the hold journal and the keys among them,
  compared through links and without case, also where neither name exists
  yet, so every refusal comes before the first write; the build removes there
  only a directory a build of its own left.
  Building the floor removed that path first, so a route floor named there
  was built again from the backup's lower serial, and a hold journal named
  there was lost.
- **Breaking:** a signed carry takes the write bits off the list it carried
  from before it writes the new list, giving them back when that write left
  no new list in place, and `react` and `stops lift` refuse a list its owner may not
  write. A carry into a directory that already holds a list is refused before
  the old list loses a bit. Run the carry as the old list's owner: under another account it
  refuses before it writes anything. A 0.17 `react` left on the old list
  fails to write; give the list its write bits back before 0.17 uses it
  after a roll back. A stop appended to the old list after the carry reached
  a plane still serving it and was missing from the new list, whose header
  the plane's floor followed ([reaction under signed](docs/reference/reaction-signed.md),
  [upgrade a plane from 0.17](docs/guides/upgrade-a-plane-from-0-17.md)).
- `coverage` joins an `mcp_tool` path's observation only to a proposal the
  MCP adapter recorded. An enforcement API proposal with the same ids, tool
  and provider joined it too
  ([coverage](docs/reference/coverage.md#the-join)).
- `coverage` exits 1 when its map cannot be written to standard output. It
  exited 2, the status of a refused input, after reading every input
  ([coverage](docs/reference/coverage.md#output-and-exit-status)).
- A shaped tool list cached before the plane halted material calls is shaped
  again once the halt stands, so a tool the halt denies is hidden. The cached
  list answered until its TTL ran out
  ([MCP coverage](docs/reference/mcp-coverage.md#methods)).
- A `tools/call` is recorded as sent with the bytes the upstream receives:
  the agent's arguments as the protocol library writes them, without
  whitespace between tokens and with U+2028 and U+2029 escaped. The record
  named the agent's own spelling
  ([contracts](docs/contracts.md#the-action-digest)).
- A `tools/call` the gateway answers `-32603` because the upstream never
  answered names its trail in `data`, as a wire error does. It carried no
  `data`
  ([MCP coverage](docs/reference/mcp-coverage.md#the-codes-the-adapter-mints)).
- A call blocked because its envelope could not be built carries `refused`
  with what the refusal said, as documented. Only an execution the adapter
  did not send carried it
  ([MCP coverage](docs/reference/mcp-coverage.md#the-codes-the-adapter-mints)).
- A tool name, prompt name or resource URI that quotes a credential the
  gateway holds, or that starts with `withheld:sha256:`, is recorded as
  `withheld:sha256:` and the digest of the name when a client calls it; the
  upstream still receives the name. The proposal recorded the name,
  credential included
  ([privacy](docs/concepts/privacy.md#what-an-evidence-event-holds)).
- A `tools/call` admitted under a classification a manifest refresh withdrew
  before the send is not sent outside `OBSERVE`: the adapter aborts it as
  `ACTION_UNCLASSIFIED`, and an approved retry's approval stays spent. Under
  `OBSERVE` it runs, as an unclassified call does. It ran under the decision
  made for the old definition
  ([MCP coverage](docs/reference/mcp-coverage.md#reason-codes-in-the-gateways-answers)).
- `collect` answers a repeat of records it already holds only once it has
  read each repeated record's line back where it wrote it, in a sealed
  segment or the live one. A segment removed, cut or rewritten under it, or
  another file put at a segment's name, makes it answer 503 and take nothing
  more until it is started again. A repeat was answered 200 from the index
  alone, so the plane released records the trail had lost
  ([watch a plane without a collector](docs/guides/watch-a-plane-without-a-collector.md)).
- `collect` and `prune` sync the directory the trail directory is named in
  before the first answer, so a trail directory just made is still there
  after a power loss. Evidence was acknowledged while the directory's own
  name could still be lost.
- A segment log whose `segments.json` is a symbolic link is refused by
  `collect`, `prune` and every reader. The link was followed.
- `prune` reads each segment it removes again before it writes the
  tombstone, and refuses one that no longer holds what the manifest names,
  changing nothing; it unlinks a segment's file only while its name still
  names the file it read. A file put at a segment's name after the log was
  opened was unlinked unread.
- `trail export` of a segment log stops, exit 2 and with no trailer, at an
  event of another tenant or project than the log is bound to. It wrote the
  event, so an unfiltered export could report no gap
  ([contracts](docs/contracts.md#a-directory-of-segments)). `trail` and a
  scenario reading a segment log refuse such an event too; they read it as
  an ordinary trail.
- `trail export` of a segment log does not report the end at a sealed segment
  when the live segment after it holds only bytes no newline ends; the export
  after its cursor reports them. A torn live segment after a seal was hidden
  behind `end_reached: true`.
- `trail export` of a segment log no longer reports the end of the log when a
  seal renamed the live segment while the export was reading the manifest,
  also when the next write had made a new live file by then; it reads the
  log again. The sealed segment was left out behind `end_reached: true`.
- `evidence-report -state` keeps its cursor on an export of a live segment
  that holds no whole line yet, and reads on once it does. It refused that
  export as another file, or as one naming no `next_cursor`.
- `trail export` writes a line holding a `null` as a `malformed` gap, not as
  an event. The codec reads a `null` as an absent member, and the export's
  reader refuses any record holding one, so an export of such a line could
  not be read ([contracts](docs/contracts.md#the-evidence-export)).
- A collector's 401 to a request without the credential is sent before the
  body is read, and closes the connection. Go's server read a small unread
  body first, so a slow body delayed the answer.
- A collector refuses with 415 a request carrying a content coding in any
  `Content-Encoding` field, or more than one `Content-Type` field. Only the
  first field of each was read.
- `collect` prints its socket as an `export.endpoint` a plane reads, with a
  `#`, `?` or `%` in the path escaped. It printed the path as it stands,
  which a plane refused or read as another path.
- `collect` stops within ten seconds of its signal, or of its server
  failing, also when a write is still waiting on the disk; that request is
  not answered, and the plane sends it again. The stop waited on the write
  without a bound.
- The exporter refuses a collector's answer surrounded by bytes JSON does not
  take as whitespace, such as a vertical tab, and sends the records again.
  Such an answer was trimmed and accepted, releasing the records.
- The page of the [Claude Code hooks](docs/reference/claude-code-hooks.md)
  says what classing `Agent` as `EXECUTE` costs: a rule on
  `SPAWN_OR_DELEGATE` never sees a sub-agent start and a rule that allows
  `EXECUTE` allows it, so a policy decides `Agent` by its name or its
  resource type, where a `DENY` or `REQUIRE_APPROVAL` overrides an `ALLOW`
  on `EXECUTE`; the profile lists it among its gaps.
- The enforcement API refuses a complete whose `resultHash` is not `sha256:`
  and 64 lower-case hex digits as `ERROR_CODE_MALFORMED`. Any text up to
  1 KiB was recorded, so a client could put a tool's output in the trail
  and the collector's export with capture off
  ([contracts](docs/contracts.md)). The Go and Python clients judge the hash
  before sending it: a tool's result whose hash is in any other form is
  completed `UNKNOWN` without the hash, and the Python client raises
  `BadResult`.
- An `EXECUTE` answer a shutdown overtakes reaches its client before the
  plane records the execution abandoned. The answer could wait in the
  server's buffer until after the abandon.
- The Go and Python clients of the enforcement API abort an `EXECUTE` that
  carries no authorized bytes also when the call proposed none, as ADR-0051
  requires; they ran the tool with no bytes.
- `scenario run` refuses a `/healthz` answer without a bundle digest, and a
  trail compared against no digest cannot pass; both sides empty compared
  equal ([scenario format](docs/reference/scenario-format.md)).
- `scenario run` refuses to judge a step by a `POLICY_DECIDED` whose decision
  is of a major this build does not read, whatever the event's own version.
- `scenario run` compares reason codes item by item: one code holding
  `RULE_UNDETERMINED, PDP_TIMEOUT` compared equal to the two codes.
- `scenario run` and `dev --scenario` exit 2 when the report could not be
  written to standard output, and say so on standard error; a pass nobody
  could read exited 0.
- The hook bridge refuses an event whose `tool_input` names a member twice
  in any of its objects, before anything is sent; only a member the event
  itself named twice was refused.
- The scenario reader judges `kind` before the depth bound, as ADR-0022
  orders it: a document of another kind with containers past the bound was
  refused for its depth.
- The qualification of the
  [Claude Code hooks](docs/reference/claude-code-hooks.md) credits a decision
  to a sub-agent's `Write` only when the trail holds more decided writes of that file than the other
  calls that wrote it could account for.
- A lookup in the trust roster judges the roster's expiry by the time read
  after it waited on the trust floor's lock. A roster that expired while
  another process held the lock still named its keys.
- `guardana-gateway doctor` refuses a roster at the floor's serial with
  another digest, and one naming a pinned key such as the policy key as an
  operator, as a serving plane refuses both. It reported the trust check
  `ok` for either.
- A plane under `signed` takes a pause file only when the directory it read
  the file from is still the one the pause path leads to. A link on the path
  retargeted between the path's binding and the read let the plane take a
  copy of a signed file from another directory.
- The policy watcher's start judges a statement's expiry by the time read
  after it read the floor and the files, and its start and its polls judge
  it again once the floor's store holds its lock to raise the floor. A
  statement that expired while another process held the floor's lock was
  taken, and raised the floor.
- `policy sign`, `route sign`, `operators roster sign`, `policy renew`,
  `supervise --view` and the signed pause writers replace their output only
  while it is still the file they judged: its inode, type, mode, size and
  times, so another file put there or one reusing a freed inode number is
  another; a rewrite in place to the same size within one tick of the file
  system's clock is not seen. Writers of this program wait for each other on
  a lock of the judged file and judge it again once they hold it, so of any
  number of them only one replaces it and the others are refused with
  nothing written; they lock the new file too until the swap settled, so a
  writer that judged it waits rather than replacing it first. Any process
  that can read the file can hold a lock of it: the write waits for it up to
  the command's ten seconds, and the dev plane's statement renewal up to its
  renewal period, then is refused with nothing written. Another program takes
  no such lock: a file it puts there between that check and the swap comes
  out of the swap and is put back, but
  a reader of the name in that instant reads the refused file. A write
  succeeds only while the name holds its own file once the swap settled. A
  file renamed over the output after the last check was replaced, and with
  three writers a refused file could end at the name.
- `policy renew` runs over one `--out` under different signer floor
  directories keep the newest statement, in any order: a run whose write was
  refused with nothing written judges `--out` again, up to three times, and
  writes over an older statement but not a newer one; a write that failed
  having written ends the run, naming any file it left. The older statement
  could be written over the newer, and a run could exit 0 with an older
  statement at `--out`.
- The policy watcher counts an unchanged statement past its budget as
  expired and refuses it, judging the budget by the time read after the
  floor. A statement the floor still took was confirmed again although it
  had expired.
- `policy renew` verifies a bundle signed under a key id a plane configures
  for its key, not only the id the key derives; a bundle another key signed
  is still refused. It refused such a bundle as naming no usable key.
- Initialising a floor directory leaves it `0700` under any umask that keeps
  the owner's read bit, and under one that takes it fails and leaves no
  directory. Under a umask of `0200` or `0100` the initialisation could not
  write its own new directory, failed, and left it `0500` or `0600`.
- `guardana-gateway doctor` reports pause coverage as unknown, counting the
  entries, when it cannot read a run record a pause entry names. It counted
  such an entry as covering nothing and passed.
- The [signed operators guide](docs/guides/set-up-signed-operators.md) says
  that a sticky directory on a path, such as `/tmp`, passes the signed start
  check although the plane's account may write it, as the check lets it; the
  entry the path ends at never passes that way.
- `procedure test` refuses an inline event whose `schemaVersion` is of
  another major or not `MAJOR.MINOR`, as the export reader refuses it; such
  an event was judged as if this build could read it.
- `procedure test` exits 1 when it cannot write its report, as the exit
  status table says for a failed case; it exited 2, the status of input
  refused before any case ran.
- `notify` counts an alert whose line could not be written to the program,
  its standard input closed first, as a failed delivery; it marked the alert
  delivered when the program then exited 0.
- `notify` exits 1 on an interrupt while the log held only delivered alerts
  and informs, and when the log ends in a write no report closed and no
  writer holds, naming its bytes; both exited 0.
- `run` exits 1 when the spool failed to close a segment it retired before
  the stop; the failure was logged and the run exited 0.
- `spool drain` creates the drained file and syncs it through the directory
  it judged, so a link in the path retargeted at the spool after the check
  cannot put the file in the spool.
- `run` returns the error of a listener that failed on its own while the
  stop was under way; it was dropped, and the run could exit 0.
- `dev` refuses a configuration that sets `health.socket`; it started the
  plane with that socket, outside its state directory and off the loopback
  listeners its page names.
- `console --until-stdin-closes` exits 1 when its standard input fails to
  read, naming the failure; it stopped as at the input's end and exited 0.
- The evidence-report example refuses a version whose major has a leading
  zero, `01.0`, as the contracts do; it read it as major 1.

- `make quality`, as CI and `scripts/gate-commit.sh` start it, reads the
  `Makefile` by name, and the `Makefile` refuses a `GNUmakefile` or a
  `makefile` beside it whatever the goal. make reads either one first when no
  makefile is named, so a committed one could replace every check with a
  recipe that prints the pass line. The nightly fuzz run, the race run and
  the external MCP client job name the `Makefile` too.
- `scripts/gate-commit.sh` refuses a commit holding a symbolic link that is
  absolute or has a `..` component. The archive check compared a link's text,
  so a test could read a fixture through it from outside the commit, and the
  stamp rested on bytes the commit does not hold.
- The pre-push hook and `scripts/gate-commit.sh` ignore a local grafts file,
  a local shallow file and a local commit-graph, single or a chain, also when
  `git -c` turns the graph on, as they ignore replace refs, and keep git's
  advice about grafts out of their output. Each could hide an unstamped
  commit from the hook that the remote would still receive. Both still trust
  the local objects and the pusher's command line: they stop a mistake, not a
  writer of `.git`.
- The release checks the gate again right before it tags the image and right
  before it publishes. A `main` that moved past the commit after the first
  check stops the release at the next of those steps; what the earlier step
  published stays. The upload of the client to the package index first checks
  that the released commit's own CI and Security push runs on `main` passed,
  so a re-run of it still works once `main` has moved on.
- Publish names the release's tag in the request that publishes the draft,
  and reads the release back under that tag. A writer who moved the draft to
  another tag could have it published there while the job reported the tag it
  was started for.
- `scripts/scan-binaries.sh` refuses an archive without the binary of each
  command under `cmd/` where goreleaser puts it. Any one Go binary satisfied
  it, so a product archive without the command-line binary passed the
  release's verification.
- `make test` and `make test-race` refuse a module whose `./...` leaves out a
  package that holds Go files, as a `go.mod` `ignore` directive does, or a
  package the module's code imports, as one under `testdata` or a directory
  whose name starts with `_` is, and a module that builds code from a vendor
  directory, from a local `replace` target that is not one of the
  repository's modules, or, through a replace of one of them, from its
  `testdata` or a directory of it starting with `_`. That code's tests did not
  run, and the reporter, which sees only the packages that ran, could not
  tell. Not covered: a package only
  a test file, only a program under `//go:build ignore`, or only a file for
  another platform than the run's imports.
- `scripts/two-accounts.sh` builds each package's test binary into a file of
  its own. Two import paths that differ only by a `/` and a `_` shared one,
  so a package with no test file in the tagged build ran the other's binary
  under its own name.
- The check that `scripts/expected-runs.txt` names every test of a
  `twoaccounts` file reads the build tags as the job's build sets them:
  release tags such as `go1.27`, `cgo`, and the toolchain's experiment tags.
  A file under `twoaccounts && go1.27` or `twoaccounts && cgo` counted as in
  neither build, so its tests could run in no job unnoticed.
- `scripts/check-runs.go` counts a test as passed only after that test's
  `run` event. A pass with no start in the stream was taken.
- `scripts/fuzz-smoke.sh` refuses a line of a package's fuzz listing that no
  file the build takes declares, such as one a `TestMain` prints before the
  listing, and counts a target as run only when the fuzzing engine reports
  executions in a verbose run that ran that target alone under its own name
  for at least nine tenths of the time asked for, which must be whole
  seconds, minutes or hours. It counted such a line as a target, and fuzzing
  it, a target whose `TestMain` exits before fuzzing, one whose `TestMain`
  points the engine at another target, or one whose `TestMain` cuts the fuzz
  time, ran nothing or almost nothing. A `TestMain` that prints the engine's
  report, the names and the time itself still passes.
- The dependency rule refuses `time.Timer` and `time.Ticker` in the guarded
  trees and the trees they reach, by name and through forbidigo. Their
  `Reset` schedules from the clock, so a timer a caller handed in let such a
  package read it.
- The nightly, CI and Security workflows keep one concurrency group per
  event, so a manual or scheduled run no longer replaces a run queued behind
  another: a scheduled night whose red then went unreported, or a push to
  `main` whose result the release then could not find.
- The port inventory check refuses a doctor key in `scripts/ports.txt` that
  the gateway's doctor does not report under. Any key but `none` passed.

### Documentation

- The landing page and the documentation pages share one layout: the same
  header, footer and container at every width, every landing section opening
  with the same heading block on one column split, and one rhythm on a phone.
  A documentation table whose cells are sentences now reads as a list, one
  item per row with each cell under its column's name; a compact table stays
  a table, its code breaks after a slash, and one still too wide scrolls
  inside its box.
- Risk references map the 2026 OWASP Top 10 lists for Agentic Applications
  and LLM Applications to project controls and tests
  ([risk references](docs/reference/risks/owasp-agentic-top-10.md)). For
  each risk, the page lists the controls that apply, known bypasses and
  the gaps. It does the same for published advisories on agentic attacks.
- A comparison, checked on 2026-11-20, of tools that check an agent's tool
  calls against policy before they run: Microsoft's agent controls, Policy in Amazon
  Bedrock AgentCore, Hexgate and Guardana Control
  ([comparison](docs/concepts/agent-tool-call-controls.md)).
- [Check a security-testing agent's calls against a scope you declare](docs/guides/check-a-security-testing-agent.md)
  covers policy tests (`implemented`), and the MCP gateway, approvals by
  command, a stop after repeated denials, proxy observations and coverage
  (all `experimental`).
- The fail-closed table names its third column "a cause in the policy's
  availability". It was previously headed "the policy available" over the
  same values, which made it appear that a fail-open read ran when the policy
  was available rather than when it was unavailable
  ([how a call is decided](docs/concepts/how-a-call-is-decided.md#when-the-kernel-cannot-decide)).
- The release job's demo archive check stopped 0.19.0's release before it
  attested, signed or published anything because the archive lacked
  `examples/vulnerable-mcp-agent/attempts/manifest.json`, added in #134. The
  demo archive now packs `examples/vulnerable-mcp-agent/attempts/*.json` with
  the same owner, mode (`0644`) and time as the scenarios.

## [0.19.0] - 2026-11-26

Tagged and never published: the release job stopped at the demo archive
check before it attested, signed or published anything. Its changes are
listed under 0.19.1.

## [0.18.0] - 2026-11-18

Upgrading from 0.17 changes three things on every plane, and more under
`approvals.authority: signed`. On every plane the health answer is schema
`3`, and `health.socket` names each stop's `scope` and `subject`
(`unheld_entries` and `unread_entries` replace `unheld_runs` and
`unread_runs`); `stops lift` takes exactly one of `--run`, `--agent` and
`--principal`; and a state backup is manifest `0.2`, which 0.17 refuses when
it is signed, so keep a backup taken by 0.17 for 0.17. Under `signed` a plane
needs a `plane_id` and serves one tenant, and its pause file, route, stop
list and lifts name the plane: with the plane stopped, sign the pause file
again as version `4`, sign the route as `reaction-route/v1alpha3` at a new
path and carry the old stop list into a new directory
([upgrade a plane from 0.17](docs/guides/upgrade-a-plane-from-0-17.md)).
Under `signed`, `state backup` and `state restore` refuse a configuration
key the environment sets, and a new stop list is written `0640`, so a plane
on an account of its own can read it.

New: under `signed` a route rule may stop the agent or the principal of a
confirmed finding's run, matched against the agent and principal the plane's
listener is configured with; no listener authenticator is wired, so this is
not a stop of an authenticated user. Under `signed`, `approvals list` works
from an operator's account. The website is redrawn, the status page groups
its rows under stable ids, and the 1.0 bar no longer waits for people from
outside the project
([ADR-0085](docs/adr/0085-the-1-0-bar-is-met-by-own-evidence-and-what-needs-outside-people-stays-not-met.md)).
The hook profile, qualified on two releases of its runtime, was not
qualified again for this release.

### Changed

- **Breaking:** under `approvals.authority: signed` a plane needs `plane_id`, an
  identifier the operator chooses for it, set in the configuration file; any
  other authority refuses the key. The signed pause file, route, stop list
  header and lift name it, and a plane takes one only when the id is its own.
  Add one to every
  signed configuration, a different one for each plane. `doctor`'s trust line
  and the `trust` member `health.socket` answers name it; `GET /healthz`,
  which takes no credential, does not.
- **Breaking:** under `signed` a plane serves one tenant: a `listener.principal.tenant_id`
  that differs from `tenant_id` is refused at load. Remove it, or set it to
  `tenant_id`, and serve another tenant from a plane of its own
  ([ADR-0082](docs/adr/0082-a-signed-document-names-its-plane-and-a-signed-plane-serves-one-tenant.md)).
- **Breaking:** a signed pause file is version `4` and names the plane's
  `plane_id`; a plane takes it only when the id is its own, so a copy from
  another plane at the same path, tenant and project is refused. A version `3`
  file blocks every call, as any unreadable pause file does, and its refusal
  names the way forward. With the plane stopped, run
  `guardana-control pause sign --key <k> --roster <f> --root-key <f> --plane-id <id> <file>`
  as the operator: it signs the same entries as version `4` at the next serial.
  A version `3` file names no plane, so sign only the file this plane read. Do
  not delete the file and run `pause init`: that lifts every pause.
- **Breaking:** `pause init --key` needs `--plane-id`, and says on standard
  error the serial, the plane and the entry count before it signs.
- **Breaking:** the state backup manifest is `0.2`, and under `signed` names
  the plane; a restore refuses a backup of another plane. A `0.1` backup still
  restores in this release, and under `signed` the restore says `plane not
  checked` on standard error. 0.17 refuses a signed `0.2` backup, so take a new
  backup after the upgrade and keep the old one for 0.17.
- **Breaking:** under `signed`, `state backup` and `state restore` refuse any
  configuration key the environment sets, as a signed start does. Unset the
  `GUARDANA_CONTROL_*` variables that name keys before running them.
- **Breaking:** under `signed` the route is `reaction-route/v1alpha3`, the stop
  list `3.0` with a `reaction-list-header/3.0` header, and a lift
  `reaction-lift/v1alpha3`; each names the plane's `plane_id`, and a plane
  takes one only when the id is its own. A stop, covered or lift line names a
  `scope` and a `subject`: the run under scope `run`, the agent or the
  principal under scope `agent` or `principal`. A plane refuses the
  `v1alpha2` route and the `2.0` list 0.17 signed at start, naming the way
  forward, and raises no floor. With the plane
  stopped, as an admin of the roster, edit the route document to
  `reaction-route/v1alpha3`, add `plane_id` and raise its serial, then sign it
  at a new path with `guardana-control route sign`, since a signed route names
  its own file and the carry reads the old one at its path; as an operator,
  carry the old list with `guardana-control stops init --key <k> --route <new
  route> --roster <f> --root-key <f> --carry <old stops dir> --carry-route <old
  route> --stops-floor <floor dir> <new stops dir>`, which signs a `3.0` header
  at the next serial naming the old head; then set `reaction.route` to the new
  route's path and `reaction.stops` to the new directory, and run `react` with
  this release against them. `route sign` refuses a `v1alpha2` document, and
  `react`, `stops lift` and `stops list` a `v1alpha2` route
  ([upgrade a plane from 0.17](docs/guides/upgrade-a-plane-from-0-17.md)).
- `doctor` names a `v1alpha2` route or a `2.0` stop list as the plane refuses
  it.
- `doctor` judges a signed pause file with the plane's own check of its plane,
  tenant, project and file, so it names a version `3` file or another plane's
  as the plane refuses it.
- An operator's signed statement may be 20 KiB, up from 16 KiB, so a signed
  file of the earlier version at its bound still fits once it names the plane.
- The 1.0 release bar no longer waits for people from outside the project
  ([ADR-0085](docs/adr/0085-the-1-0-bar-is-met-by-own-evidence-and-what-needs-outside-people-stays-not-met.md)).
  An outside threat-model review, trials with new users and new approvers'
  understanding of what they approve stay in the bar, stated as not met; the
  rest of the bar is met by the project's own evidence, from runs whose
  manifest is fixed before they start. Each task the bar names carries its
  disposition, and `make docs-check` refuses one that carries none or
  another word. The
  backlog gains B39 to B43 (a run drawn as a graph beside a rule editor, a
  mapping to the published risk lists, approvals that need more than one
  operator, usage and cost as observations, a rebuild from the public pages
  alone) and widens B11, B12, B13, B16, B23, B26, B33, B36 and B38.
  [Signed operations](docs/concepts/signed-operations.md) says what is
  signed, by whom, what each signature proves and what is not signed.
- **Breaking:** the health answer is schema `3`. Under `stops`,
  `health.socket`'s `unheld_runs` and `unread_runs` are now `unheld_entries`
  and `unread_entries`, naming entry ids, and each listed stop names its
  `scope` and `subject`. A reader that checks `"schema"` takes `"3"`.
- **Breaking:** `stops lift` takes exactly one of `--run`, `--agent` and
  `--principal`; the last two only under `signed`. A lift ends only the stops
  of the scope and subject it names, so a lift of a run leaves a stop of its
  agent standing.
- The website is redrawn in one system for the landing page and the
  documentation, with a light and a dark theme a reader switches without
  script, Geist fonts served from the site, and the new headline, "Decide what
  your AI agents run. Check what they did.", which README and the social card
  now open with. Each label on the landing page is checked against its row in
  the status page or its task in the backlog
  ([ADR-0084](docs/adr/0084-the-site-is-redrawn-in-one-system.md)).
- The status page groups its components into six tables, each row with a
  stable id, its label and one sentence that links to the row's details; the
  landing page names a row by its id. A wide documentation table scrolls in
  its own box on a phone.

### Added

- Under `signed` a route rule for `REPEATED_DENIAL`, `DENIED_ACTION_RETRIED_ARGUMENTS`
  or `DENIED_ACTION_RETRIED_RESOURCE` may stop the agent or the principal of
  the finding's run, with a lifetime it must name. A plane matches the stop
  against the agent and principal its listener serves, so on one plane it
  refuses every call, later runs and calls with no run included, with the new
  reason code `AGENT_OR_PRINCIPAL_STOPPED` (48, `DENY`). The tool listing is
  not stopped, `supervise` counts the code as the plane's block and not a
  denial, and `doctor` names each rule that stops an agent or a principal
  ([ADR-0083](docs/adr/0083-a-finding-may-stop-an-agent-or-a-principal.md)).
- `llms.txt` on the website: every documentation page with its address and
  summary, grouped as the index groups them, and the records.

### Fixed

- Under `signed` a new stop list is written `0640`, so a plane on an account
  of its own reads it through the group of the list's directory: the stop
  writers' directory, mode `2750`, in a group that holds the plane's account
  alone. It was `0600`, which such a plane could not read, so it refused
  every call with `STOP_STATE_UNAVAILABLE`. `react` and `stops lift` keep
  the mode, and the carry of the 0.18 upgrade writes its new list `0640`
  ([signed reaction](docs/reference/reaction-signed.md)).
- `approvals list` reads an approvals directory another account owns and
  writes nothing, so an operator under `signed` lists the plane's directory
  from their own account; it refused that directory as another account's. It
  still refuses one a group or others may write.
- Under `signed`, `runs open --key` keeps the setgid bit `records/` takes
  from a setgid runs directory, so the records take `records/`'s group and a
  plane in that group reads them. The bit was cleared, so the records took
  the operator's primary group, which such a plane could not read. The
  operator must be in that group: Linux drops the bit of a `chmod` by an
  account outside it, and `runs open` then refuses. Over a layout made
  before, the operator, in that group, runs `chmod g+s records` and gives the
  records already there `records/`'s group with `chgrp`.
- The console no longer says an approved record past its expiry expired
  before a retry used it: it cannot see whether a retry spent it first, and
  says so. An OpenTelemetry or egress log import whose source fails with an
  error wrapping `io.EOF`, or one matching a full read buffer, now fails,
  where it ended as a complete import.

### Documentation

- Three reading paths on the documentation index, a shorter first tutorial
  with [a follow-up](docs/get-started/try-the-rest-of-the-demo.md), and pages
  to [set up signed operators](docs/guides/set-up-signed-operators.md),
  [troubleshoot a plane](docs/guides/troubleshoot-a-plane.md), compare
  [channels](docs/reference/channels.md) and see
  [where it fits](docs/concepts/where-it-fits.md); the glossary defines a plane
  and a run.
- [Upgrade a plane from 0.17](docs/guides/upgrade-a-plane-from-0-17.md), which
  was for a signed plane alone, now says what every plane meets in 0.18, and
  its signed steps copy the plane's stop list floor for the operator and make
  the new stops directory before the carry.

### Security

- The filesystem server the MCP client check installs locks `hono` 4.13.18,
  which fixes GHSA-3gg2-335m-rxc6, GHSA-46wx-v44x-9hh2, GHSA-4h7h-rv7c-7m2v,
  GHSA-4m76-xfj5-7975 and GHSA-h7mg-cq63-vhpq, and `@hono/node-server` 2.1.8,
  which fixes GHSA-jpvv-r467-5p4w and GHSA-qv5m-9pm6-hqp3. Both are packages
  below the server, at the version its fingerprints were taken from; nothing
  this project ships uses them.

## [0.17.0] - 2026-11-12

Upgrading from 0.16 changes five things an operator may have to act on.
Plaintext evidence export is gone: an `http://` `export.endpoint`,
`export.allow_plaintext: true` and `collect --listen host:port` are refused.
Set `export.endpoint: unix:///path` with `export.collector_uid`, or reach the
collector over `https`. The plane refuses to start if `health.socket_uid`
names its own account; unset it. Under `approvals.authority: signed` a plane
refuses to start where its own account could write `trust.roster`. Under
`signed`, once a plane has carried a parent's close, it refuses any child of
that parent it never admitted. A child admitted by a 0.16 plane has no
`state/<id>.seen`, so open it again. On every plane, a `--config` path, or an
absolute path in a key, that holds a symbolic link followed by `..` is now
cleaned before it is read, and may name a different file than before.

New: the operator commands print the roster they judged with to standard
error, `doctor` checks `health.socket`, and the tests that need root and two
more accounts run in their own CI job
([ADR-0081](docs/adr/0081-tests-that-need-a-second-account-run-in-a-required-job.md)).
Under `signed` the plane's own account still raises the roster's floor, so it
can keep the plane on the roster it holds until that roster expires. The hook
profile's qualification was not run again for this release.

### Added

- When `health.socket` is set, `doctor` checks whom the socket answers and
  judges its directory as a start does. It warns about the first directory
  above the socket that `health.socket_uid` may not search, since that
  account is then never answered.
- A CI job, "Two accounts", runs the tests that need root and two
  more accounts: the health and export sockets' peers, a signed start's file
  placement and an operator's signed runs directory, each under real
  ownership. It fails unless every test `scripts/expected-runs.txt` names
  passed ([ADR-0081](docs/adr/0081-tests-that-need-a-second-account-run-in-a-required-job.md)).
  `scripts/lib/github-settings.sh` declares it a required check; it gates a
  pull request once the maintainer applies those settings.

### Changed

- **Breaking:** the plane refuses to start when `health.socket_uid` names
  the plane's own account, and `doctor` fails its `health.socket` check: the
  socket answers that account already, and the setting only opened it `0666`. Unset it, or
  name the other account that is to read the socket.
- **Breaking:** under `approvals.authority: signed` a plane whose own account
  may write the `trust.roster` file, or a directory on its path, refuses to
  start, and `doctor` fails its `trust` check: that account could put an
  older roster back. Place the roster where only its signer's account
  writes, such as `/etc/guardana`.
- Every operator command that judges with `--roster` and `--root-key`
  (`pause`, `stops`, `runs open` and `runs close`, `supervise`, `react`)
  says on standard error, before it signs or lists, `judged with roster <id>
  serial <n>, expires <time>`. Its judgement has no roster floor; the
  plane's is the one that counts.
- `runs open --key` reads the roster and the key before it makes an empty
  directory a signed layout, so a roster it cannot read leaves the
  directory as it was.
- `doctor`'s `trust` line names every file the signed start checked, the
  roster among them, and counts the roster's `read` grants, which grant
  nothing yet: a plane is read through `health.socket` by peer uid and
  through files by their modes.
- `dev` runs its collector on a unix socket in a directory of its own under
  the system's temporary directory, and refuses, naming `TMPDIR`, where that
  path would not fit a socket address.
- `doctor` no longer warns of a TCP `export.endpoint`: an `https` one is
  reported as export over TLS, and nothing else but a unix socket loads.
- **Breaking:** under `approvals.authority: signed` a plane refuses, as
  `closed`, a child run it never admitted once it carried the close of its
  parent or of an ancestor above it, up to a run it admitted; it writes an
  empty `state/<id>.seen` at a child's first admitted call, and `/healthz`
  counts the refusal under `runs.signed` as `refused_parent_closed`. A run
  an operator signs, at any depth, under a closed parent no longer runs,
  even where an open record of that parent was put back. A child a 0.16
  plane admitted has no `.seen`, so once its parent's close is carried it
  is refused: open it again
  ([ADR-0079](docs/adr/0079-a-signed-plane-admits-a-child-only-if-it-saw-it-before-its-parents-close.md)).
- On every plane, a `--config` path or an absolute path in a key that holds
  a symbolic link followed by `..` is cleaned before it is read: the `..`
  drops the component before it rather than leaving the link's target. Such
  a path may now name a different file or directory from the one read before,
  `evidence.dir` and the other state directories included.

### Removed

- **Breaking:** plaintext evidence export
  ([ADR-0080](docs/adr/0080-evidence-leaves-a-plane-over-a-unix-socket-or-tls.md)).
  An `http://` `export.endpoint` and `export.allow_plaintext: true` are
  refused at load, naming 0.17. Run `collect --listen unix:///path` and set
  `export.endpoint: unix:///path` with `export.collector_uid` to the account
  `collect` prints, or reach the collector over `https`. A unix endpoint's
  socket path is at most 103 bytes.
- **Breaking:** `collect --listen host:port` is refused; `collect` listens on
  `unix:///path` only.
- **Breaking:** `otel.Options.AllowPlaintext` is gone, and the exporter
  refuses an `http` endpoint even when built directly.

### Fixed

- A signed start judges the very configuration file the plane read, and
  refuses a file renamed over its path after the read; a path holding a
  symbolic link followed by `..` is judged where it is read. It no longer
  passes a protected file while the plane runs one its own account may
  write.

### Security

- Built with Go 1.27.4, which fixes GO-2026-6859 in `net/http`: a race on
  `MaxBytesReader`'s header could crash an HTTP/1 server. `govulncheck`
  found it reachable from the plane's HTTP servers under 1.27.3.

## [0.16.0] - 2026-11-07

Upgrading from 0.15 changes four things an operator must act on.
`approvals.authority` (`memory`, `directory` or `signed`) replaces
`approvals.provider` and has no default; `provider: file` becomes
`authority: directory`, and `approvals.hold_journal_dir` is required beside
every approvals directory. The approvals directory is format `2.0` and a
`1.0` one is refused: let its holds expire, within `approvals.ttl`, then
empty it. `/healthz` answers schema `2` without run ids; a reader that needs
them queries `health.socket`. An identifier the contract's rule refuses, such
as a `project_id` with white space at either end, is refused when the
configuration loads. The TCP export still works with a `doctor` warning and
is removed in 0.17: set `export.endpoint: unix:///path` and
`export.collector_uid` instead.

New: under `approvals.authority: signed` a plane takes authority only from
operators a signed roster names. A held call runs only on an answer an
operator signs. The pause file (`3`), the run records (`3.0`), the stop list
(`2.0`) and its route and lifts (`v1alpha2`) are signed and held to floors
the plane raises, and the plane refuses to start where its own account could
write any of them
([ADR-0073](docs/adr/0073-an-approval-counts-only-as-the-plane-judges-it.md),
[ADR-0075](docs/adr/0075-a-signed-plane-takes-a-pause-only-from-an-operators-signature.md),
[ADR-0076](docs/adr/0076-a-signed-plane-takes-a-run-only-from-an-operators-signature.md),
[ADR-0077](docs/adr/0077-a-signed-plane-takes-a-stop-list-only-from-operators-signatures.md)).
To move a plane to `signed`, open its runs again in a new, empty directory
and start a new stop list. `state backup` and `state restore` copy a stopped
plane's floors, runs, pause file and stop list, and a restore only raises a
floor ([ADR-0078](docs/adr/0078-a-restore-only-raises.md)). A pause can name
one run, agent or principal. Under `signed` the plane's own account still
raises the roster's floor, so it can withhold a newer roster within the held
one's lifetime. The hook profile's qualification was not run again for this
release.

### Added

- Under `approvals.authority: signed` roster operators sign the reaction
  documents, bound to the plane's route file or stop list: an `admin` signs a
  `reaction-route/v1alpha2` route with `route sign --key`, naming a
  `project_id` and a `scope` on each rule; an operator signs stop list `2.0`'s
  header with `stops init --key`, at any `--serial` while the plane's floor
  holds none or, carried, at the next serial naming the old header, the old
  list held to the plane's floor with `--stops-floor`; and an operator signs a
  `reaction-lift/v1alpha2` lift with `stops lift --key`, naming the header it
  lifts from. `stops init`, `lift` and `list` take `--roster` and
  `--root-key` and judge what is on disk through the roster before they sign;
  each signing says on standard error what it signed. The plane holds the
  header and the part of the list it accepted to a stop list floor in the new
  `reaction.stops_floor_dir`, which `stops floor init` makes for the
  listener's tenant, and refuses a list cut back below it, also at a read
  that found nothing new. At every read it asks the operator ports again,
  within one poll interval, about the route, the header and each lift's
  signer, so a revoked operator, a route admin without the grant, or ports
  that do not answer in time make the stop state unknown;
  `/healthz` gives the header serial and
  `health.socket` also who signed the header and the route (ADR-0077).
- `guardana-control state backup <config> <dir>` copies a stopped plane's
  floors, runs, pause file and stop list into a new owner-only directory
  under a `backup.json` manifest `0.1`, never the spool, the hold journal,
  the approvals store or a key. `state restore <config> <dir>` refuses a
  backup of another plane or a tampered one, restores only the bytes it
  verified, holds the spool's and the journal's locks, checks every class
  before its first write, raises every floor to the higher of the two,
  stamps every plane floor, one only live holds included, at the restore
  time rounded up to the second so the old statement confirms nothing,
  closes every run, a run named only by a close the backup carried
  included, and joins taint under each root's lock, a state lost beside
  its lock or record as the worst. Under `directory` it keeps a
  stop list that holds the backup's, carries the backup's into a new list
  where none survived, and refuses two histories; under `signed` it writes
  no operator file, raises the stop list floor in its own order, and names
  the files to put back (ADR-0078).
- Under `approvals.authority: signed` the pause file is version `3`, signed
  by a roster operator granted `operate` over the plane's tenant and project:
  `pause init --key <k> --tenant <t> --project <p>` makes one bound to its
  own path, and `pause add` and `pause remove` with `--key`, `--roster` and
  `--root-key` check the file they start from against the roster before they
  sign it at the next serial. The plane checks it at every read and raises a
  floor in the new `pause.floor_dir`, which `pause floor init` makes, so an
  older signed file put back is refused after a restart too, and a copy from
  another path is refused; planes that use one path on two hosts must differ
  in tenant or project, or a copy between them is taken. `/healthz` gives the serial and the floor
  under `pause.signed`, `health.socket` also the signer, and `doctor` checks
  the file without raising the floor (ADR-0075).
- Under `approvals.authority: signed` a run counts only from a record `3.0`
  an operator granted `operate` signed for the run's tenant and project and
  for the plane's own `runs.dir`: `runs open` and `runs close` take
  `--key <k> --roster <r> --root-key <p>`, `runs close` also the plane's
  `--tenant` and `--project`; they refuse to sign over a record the roster
  does not vouch for, of another tenant, project or directory, or unsigned,
  and say on standard error what they signed. A plane refuses a `records/`
  or a record its own account owns. When the plane takes a closed record it carries the close into
  `state/`, at a call or at its start, so the open record put back is
  refused; a close whose signer may no longer operate there is carried too. A
  close `state/` does not take is held and refused as carried, written at
  the next signed resolve, start or stop that can, and counted as
  `carry_failed`; holding 64, the plane refuses every signed resolve, and a
  start that cannot carry one refuses, naming the run. A held close protects
  only its own plane. A record
  copied from another path counts in neither; planes that use one path on two
  hosts must differ in tenant or project. The plane writes a root's state at
  its first admitted call and blocks the root's calls when that state is later
  removed. `supervise` and `react` read a signed layout only with
  `--roster`, `--root-key`, `--tenant` and `--project`, and take a record
  only as the plane would. `/healthz` counts the records judged and refused by cause under
  `runs.signed`, and `doctor` counts the records by state and by signer
  (ADR-0076).
- `pause add --run <id>`, `--agent <id>` and `--principal <id>` pause one
  opened run, or every run under a root, one agent or one principal. A run
  is named by its id from `runs open`, and any other spelling is refused. Each is
  matched against what the plane vouches for: the opened run the listener
  resolved from its token, and the agent and principal its configuration
  names, never a run id or a client name the client sent. A call under no
  opened run is paused by every run entry.
- `/healthz`'s `pause.coverage` says per entry whether it covers `all`,
  `some` or `none` of the plane's calls, and `pause.coverage_causes` why a
  run entry covers none: its run is not in `runs.dir`, is another project's,
  expired or closed. `doctor` counts the three and names each agent or
  principal entry that is not the listener's and each such run entry.
- `guardana-gateway spool drain <dir> <out>` moves a stopped plane's spool
  quarantine into a new owner-only file of JSON Lines, synced before the
  quarantine is emptied, so its bytes stop counting against
  `evidence.max_bytes`. It is refused while a plane holds the spool.
- `guardana-control runs prune --expired-before <time> --archive <dir>
  <runs-dir>` removes whole run trees whose every run expired before the
  time, after copying their records and state into a new owner-only archive.
  A tree whose root is live is left alone. One whose root expired is kept,
  named, and the command exits 1, when a run under it did not expire, a
  plane holds its state lock or a file of it cannot be read.
- `approvals.authority: signed`: a held call runs only on an answer an
  operator of the trust roster signed (`approval-answer/v1alpha1`), filed in
  `approvals.inbox_dir`, whose every member matches the hold and whose
  signer's grants let them approve the call's tenant and project. It reads
  `trust.*` and `operators.*`; `doctor` and `/healthz` report `trust`,
  `operators.authenticator`, `operators.authorizer` and `approvals.authority`,
  and `pipeline_answers_refused_total` counts the answers it did not take, by
  cause ([ADR-0073](docs/adr/0073-an-approval-counts-only-as-the-plane-judges-it.md)).
- `approvals approve|reject --key <file> --inbox <dir>` signs an answer
  with an operator's key from the plane's own record of the hold and files it
  in the inbox, never replacing a file; a key file the group or others may
  read is refused. `console --inbox <dir>` names the inbox in the command
  each signed hold shows, and without `--approver-id` only reads, refusing to
  start as the plane's account. `dev` runs its plane under `signed`, with a
  roster and an operator key of its own, and prints `inbox`, `operator_key`
  and `approve_command`.
- `export.endpoint: unix:///path` with the required `export.collector_uid`
  sends the evidence over a Unix socket. On every connection the plane reads
  the peer's account (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` on macOS) and
  writes nothing, the credential included, to another or to one it cannot
  name; the records stay in the spool, the attempt counts as
  `exporter.retried_peer`, and each cause is logged once.
  `guardana-gateway collect --listen unix:///path` creates such a socket and
  prints the `export.collector_uid` to set; `--listen host:port` works as
  before. Other platforms refuse both keys at load.
- `health.socket` serves the whole health answer, run ids included, on a
  Unix socket that answers only the plane's own account and
  `health.socket_uid`; any other peer is closed unanswered. The socket is
  `0600`, or `0666` with `health.socket_uid`, so that account can connect
  and the peer's account alone decides. Anything at the
  path but a stale socket of the plane's account is refused, and the plane
  removes its socket when it stops.
- `doctor` warns of every TCP `export.endpoint`, naming the unix form.

### Changed

- **Breaking:** under `approvals.authority: signed` a `v1alpha1` route, a
  `1.0` stop list, a lift of the route's lift key and `reaction.public_key`
  are refused; `reaction.stops_floor_dir` is required with `reaction.route`;
  the plane refuses to start when its own account may write the route file,
  the stops directory or either's directory, and refuses at the read one that
  account owns. `react` needs `--approvals` and will not run as the account
  that owns it. A `1.0` list is not carried into `2.0`: start a new list.
  Nothing changes under `memory` or `directory`.
- **Breaking:** `/healthz` answers `"schema": "2"` and names no run: `stops`
  carries the counts `unheld` and `unread`, and leaves out `entries`,
  `unheld_runs` and `unread_runs`, which only `health.socket` answers. A
  reader of the old shape finds no `schema` member.
- TCP export stays in this release with a `doctor` warning and goes in 0.17:
  over plaintext, whoever holds the port while the collector is down
  receives the credential. Move to `export.endpoint: unix:///path`.
- **Breaking:** under `approvals.authority: signed` `runs.dir` holds
  `records/`, the operators', and `state/`, the plane's; a runs directory of
  unsigned records, and a `2.0` record in `records/`, are refused. The plane
  refuses to start when its own account may write `records/` or a directory
  on its path, or owns `records/`, and `runs open` and `runs close` without `--key` refuse the
  directory, naming the flags. Open the runs again into a new, empty
  directory with `--key`.
- **Breaking:** under `approvals.authority: signed` a pause file of version
  `1` or `2` blocks every call, `pause.floor_dir` is required with
  `pause.file`, and the plane refuses to start when its own account may write
  the pause file or a directory on its path, and refuses a file that account
  owns at every read. `dev` keeps its pause file in `pause/`. `pause add` and `pause remove`
  without `--key` refuse a signed file, and the console writes no pause under
  `signed` or into a signed file, naming the command that signs it.
- **Breaking:** `approvals.authority` (`memory`, `directory` or `signed`)
  replaces `approvals.provider` and has no default. A configuration without
  it, or with the old key, is refused naming both; `provider: file` becomes
  `authority: directory`. `approvals.hold_journal_dir` is required beside
  every directory. `/healthz` reports `approvals.authority` in place of
  `approvals.provider`.
- **Breaking:** the approvals directory is format `2.0`: a record carries no
  resolution and takes the held or the answered name only. A `1.0` directory
  or record is refused with a message naming both versions; empty the
  directory, whose holds expire within `approvals.ttl`. `approvals list` and
  the console no longer print a resolution. A record is `2.1`: it names the
  authority holding it and the call's tenant and project. Under `signed` the
  plane writes its files `0640`, for an operators' group to read.
- **Breaking:** a claim (`approvals approve|reject --approver-id`, or the
  console) for a hold under `signed` is refused naming the signing command,
  where it was written and ignored; the console answers no signed hold. On a
  `dev` plane the page shows the hold and the command, and approves nothing.
- `operators roster sign` refuses, writing nothing, when `--out` changed
  between its first read and the replace under the lock.
- The pause commands write pause file `2`; a plane and the commands read `1`
  as before.
- **Breaking:** `project_id`, `tenant_id`, `environment`, the
  `listener.principal.*` and `listener.agent.*` keys and an upstream's
  `tenant_id` and `environment` are refused when the file loads, naming the
  key, if the contract's identifier rule refuses them, white space at either
  end for one; such a configuration loaded and had every call refused. Two
  upstreams with one name are refused at load, naming both, rather than when
  the gateway starts. `adapters/mcp.New` and `adapters/enforce.New` refuse the
  same values, any string of the listener's identity, and a `TRANSACT` or
  `IDENTITY_OR_ACCESS` tool while the listener's principal has no tenant.
  `pkg/contract.CheckID` is the one rule for a required identifier
  ([ADR-0074](docs/adr/0074-pkg-contract-exports-one-rule-for-a-required-identifier.md)).
- The gateway applies the `read_only`, `restrict_resources` and
  `deny_external_sink` obligations itself, for every adapter, before an
  approval is asked for. The enforcement API and the hook bridge, which denied
  every call under a rule with one of them, now run a call the check holds
  for; `shorten_timeout` stays a `DENY` there. On `enforce_api`,
  `restrict_resources` needs `resource_from` on the tool, or the empty
  resource id is refused. Over MCP a failing check is now the gateway's own
  `DENY` with `OBLIGATION_NOT_UNDERSTOOD`, recorded `ACTION_BLOCKED` with no
  `ACTION_STARTED`, and a call that would be held for an approval, under
  `APPROVE` or by a `REQUIRE_APPROVAL` rule, is denied instead.
  An adapter that declares a type the gateway applies is refused at start
  ([ADR-0067](docs/adr/0067-the-pipeline-refuses-what-an-adapter-could-not-translate.md)).
- The release workflow makes its draft release before the build, through
  `scripts/draft-release.sh`, and proves the release list and the upload host
  serve it before anything is uploaded; a tag that already has a release, or
  a draft of the same name, is refused, a draft a failed run left included
  ([RELEASING.md](RELEASING.md)).

### Fixed

- A long-running plane no longer reaches `approvals.max_records` and refuses
  every hold: it forgets expired approval records and ledger marks older
  than `approvals.ttl` every quarter of `approvals.ttl` while it serves, not
  only at start. A sweep that fails is logged and counted under
  `approvals.sweep` in `/healthz`.

### Security

- Under `approvals.authority: signed` any valid rejection wins, a rejection
  counts only from an operator who may approve, whatever time it names. An
  answer the roster or the authorizer could not judge, a batch read in part,
  or an inbox file for the approval that cannot be read leaves the call
  `INDETERMINATE` rather than reads as no rejection. A start under it refuses
  a configuration file or trust root key file the plane's account could
  change and any key set in the environment. A spend records the
  authenticated approver and the answer's digest in the plane's ledger only.
- Only the plane marks an approval spent or given up, in a ledger (`1.0`)
  under `ledger/` in `approvals.hold_journal_dir`, under the journal's lock
  and owned by the plane's account. A file an approver writes into the
  approvals directory can no longer make the plane read an approval as spent
  or given up; a name that once meant either is refused as foreign. A hold
  the plane settles at start leaves that directory, so `approvals list` and
  the console no longer offer it.

## [0.15.0] - 2026-11-02

Upgrading from 0.14 changes four things an operator must act on. `collect`
writes a directory of segments of one tenant and project and requires a
credential, which the plane sends through `export.headers`: `--dir`,
`--tenant`, `--project` and `--credential-file` replace `--out`; past
`--max-bytes` the plane's material calls are blocked until an operator prunes
([ADR-0072](docs/adr/0072-the-collector-keeps-bounded-segments-of-one-project-behind-a-credential.md)).
A run belongs to one project: a `1.0` run record is refused, so open each live
run again in a new, empty directory, under a new task
([ADR-0068](docs/adr/0068-a-run-belongs-to-one-project.md)). A gateway
configuration that classifies a tool `WRITE`, `DELETE` or `CONFIGURE` needs
`environment`, and an MCP override classified `TRANSACT` or
`IDENTITY_OR_ACCESS` needs its upstream's `tenant_id`. An approval record
whose approver now reads as `authn:` or mixes scripts resolves as
`APPROVAL_STATE_UNKNOWN` and is never spent. Formats move too: the evidence
export is `1.1`, whose `pruned_before` the evidence report raises as a gap;
a supervise report that names a source it could not rely on is `0.2`; and an
egress import writes observation records `0.3`. A 0.14 reader refuses each of
them. New: `observe import` reads an egress proxy's access log, and `coverage`
counts an egress path as observed by the connections of the sources it names
([ADR-0069](docs/adr/0069-an-egress-proxys-access-log-is-an-independent-sensor-on-a-kind-neutral-descriptor.md)).
Operators can sign a roster of operator keys, though no plane reads it yet
([ADR-0071](docs/adr/0071-operators-are-named-by-a-signed-roster.md)). The
hook profile's qualification was not run again for this release.

### Security

- The filesystem server the guide's MCP client check installs takes `glob`
  14.0.2, which fixes GHSA-3g3m-2fjr-6pw4, and `minimatch` 11.0.1, which
  fixes GHSA-g3hv-75wg-m249, through `overrides`: the server, at the version
  its fingerprints were taken from, asks for the majors below them, where no
  fix exists. Its search and tree tools ran with them. Nothing this project
  ships uses either.
- The gateway no longer takes an approver id from its approval store that
  reads as the reserved `authn:` prefix. Such an answer runs nothing: a retry
  closes the held trail with the plane's own approval, expired, and a
  reconciliation closes a lost hold `APPROVAL_STATE_UNKNOWN`. Both shipped
  stores already refused such records; a store that did not was believed.
- The hook profile's qualification harness writes the runtime's stream only
  through a filter that keeps the tool calls, their answers and the run's
  status; the model's text and reasoning never reach the disk, where before
  they sat in the work directory until the scrubbed copy was made.
- `trail export` refused a segment of a log named by its path but exported
  one reached through a symbolic link as a whole trail file, so coverage and
  `supervise` took a log with pruned segments as whole. The file opened is
  now judged by its real directory.
- The spool's quarantine took a record carrying an event id it already held
  as preserved, without comparing content, so a second record with that id,
  or with no id, was acknowledged and lost. It now tells records apart by
  their whole line.

### Added

- A test holds `scripts/ports.txt` to the tree: every line whole, its
  interface an exported interface of its package, its conformance cases
  present with a negative control for every rule, its doctor key named, and
  `none` only where the port's record says the component has no `doctor`;
  a `testdata/ports/` directory, or an interface whose comment calls it a
  port, with no line fails it
  ([ADR-0066](docs/adr/0066-each-decision-about-authority-is-a-port.md)).
- The dependency rule refuses, in a non-test file under `adapters/`,
  importing `internal/policy/reasons` (`check-imports.sh` reads every file
  whatever its build constraints; depguard too), and composing or holding a
  v1 `Decision` by value (a type check; reflection is out of its reach),
  each shown refusing a planted violation by `check-imports-probe.sh`.
- A test holds `docs/adr/README.md` to one row per record.

- `guardana-control operators roster sign` signs a roster of operator keys under
  a trust root, each key with grants of one tenant, one project and a level,
  for 24 hours unless told otherwise and at most 7 days, each signing at a
  higher serial. Signers writing into one `--out` directory hold a lock on it,
  so they never write one serial twice; it needs `flock`, and without it the
  command refuses. Of two rosters of one serial written elsewhere, the roster
  port's floor takes the first and refuses the second.
  `operators floor init` starts the floor a plane raises as it takes a
  roster, for a roster id the roster port takes. The roster, operator
  authentication and operator authorization are ports with these as their
  defaults, and a veto may only deny. No plane reads a roster yet
  ([ADR-0071](docs/adr/0071-operators-are-named-by-a-signed-roster.md)).
- `observe import` reads an egress proxy's access log. A source of kind
  `egress-access-log` names which top-level member of each JSON line holds
  the time, host, port, method, status, byte counts and caller, and each line
  becomes one connection observation; no other member is read, so a path,
  query, header or body is never copied unless the mapping names it.
  Fixtures cover Envoy's `json_format`, as a forward proxy and as a TLS
  listener, and a Squid `logformat`. The mapping's `destination_form` reads
  the destination as a host alone or as a proxy request's authority, `host`,
  `host:port`, `[v6]` or `[v6]:port`, whose port, when it names one, must
  agree with a mapped port; any other destination is refused, and each
  refused line is counted under its reason in the import report's
  `refused_by`. Under an address basis the caller must
  be an IP address, or it is dropped and counted in `callers_dropped`. Hosts
  and addresses are written in one spelling, an IPv4-mapped IPv6 address as
  its IPv4 address. Such a source may declare `TRUST_INDEPENDENT` on an unsigned
  descriptor, and names no run
  ([ADR-0069](docs/adr/0069-an-egress-proxys-access-log-is-an-independent-sensor-on-a-kind-neutral-descriptor.md)).
- Source descriptor schema `0.2`, which carries the egress mapping; a `0.1`
  descriptor reads as before, with the same digest. Which members and which
  trust a descriptor may carry is now decided by its kind
  ([ADR-0069](docs/adr/0069-an-egress-proxys-access-log-is-an-independent-sensor-on-a-kind-neutral-descriptor.md)).
- Observation record schema `0.3`, for a connection, for an import report
  with refusals by reason or callers dropped, and for a record naming its
  source's kind, which every egress record does. A source's liveness and
  doubt are read from reports of its kind alone, and `observe import` refuses,
  with exit 2, a write of another kind into a log holding the source's
  records. A connection's id is derived from its content, so
  importing a grown or rotated log again writes only what is new
  ([ADR-0069](docs/adr/0069-an-egress-proxys-access-log-is-an-independent-sensor-on-a-kind-neutral-descriptor.md)).
- `coverage` reads an egress path as observed by the connections of the
  sources it names, ends every egress line with `no plane decides egress`,
  prints `independent` trust as `independent (unsigned descriptor)`, and adds
  a row for each host an egress source reached that no path declares, at most
  256 with a line counting the rest, then a row for each egress source whose
  import refused a line, with the count by reason, then a row for each egress
  source given that is not live, since its connections since its last import
  are unseen. Any such row, or that line, makes the exit 1. An absent egress
  descriptor whose log holds egress records is refused, with exit 2, and so is
  a log whose egress records no egress descriptor given with that log names:
  one replaced by another kind or renamed, or another source's log sharing
  the directory ([ADR-0069](docs/adr/0069-an-egress-proxys-access-log-is-an-independent-sensor-on-a-kind-neutral-descriptor.md)).
- `pkg/contract.ValidateUnclassified`: every rule of `Validate` but the
  effect class's presence and what a class requires, for an envelope nothing
  classified. `Validate` does not change ([ADR-0067](docs/adr/0067-the-pipeline-refuses-what-an-adapter-could-not-translate.md)).

### Changed

- **Breaking:** `trail <file>` refuses a file in a log's directory, named
  directly or through a symbolic link, exit 1: name the directory instead.
- `trail` of a directory ends its counts line with `segments pruned <n>`.
- **Breaking:** a supervise report names each `--source` it could not rely
  on in `sources_in_doubt`: one not read by its state alone, one never heard
  or silent by its id and heartbeat. A report that names one is schema `0.2`
  whatever its procedure's schema, so the findings log and `findings export`
  now say what the exit status said. An earlier release refuses a log holding
  such a line as damaged at that line, and misreads nothing. `supervise`
  refuses more than 32 sources before reading any file.
- Both approval stores decide whether an approval may be spent in one order
  ([approvals](docs/concepts/approvals-and-the-held-call.md)). An expired
  record marked multi-use in an approvals directory is left pending and
  counted until the hold's own expiry, as an unexpired one already was; it
  used to close the held call `DENY` `APPROVAL_EXPIRED`. Either way nothing
  runs. A record refused for its approver id blocks only the request it
  names: a lookup lists it as unknown, beside every other record of its
  action, and hides it once it expires; a retry tries its held approval once,
  however many records name its request; a plane closing a lost hold
  resolves only the approval it minted. The memory store refuses a hold that
  is not a pending, unanswered approval with an approval id, a requested time
  and an expiry.

- **Breaking:** `guardana-gateway collect` writes a directory of trail
  segments bound to one tenant and project, and requires a credential:
  `collect --listen <addr> --dir <dir> --tenant <id> --project <id>
  --credential-file <file>`, and `--out` is gone. A request without
  `Authorization: Bearer` and that credential is answered 401 before its body
  is read; a plane sends it through `export.headers`. An append of another
  tenant's or project's event is refused 400, which the plane quarantines. A
  segment is sealed at `--segment-bytes`; past `--max-bytes` every append is
  answered 503, so the plane's spool fills and its material calls are
  blocked until an operator prunes. Nothing is pruned on its own.
  `guardana-gateway prune --through <n> <dir>` prunes sealed segments while no
  collector holds the directory, `trail segments <dir>` prints the manifest,
  and `trail <dir>` and `trail export <dir>` read the segments. The directory
  is refused with any group or other access. Until the collector listens on a
  unix socket, an account that binds its loopback port while it is down
  receives the plane's retries and the credential among them
  ([ADR-0072](docs/adr/0072-the-collector-keeps-bounded-segments-of-one-project-behind-a-credential.md)).
- **Breaking:** the evidence export is `1.1`: its header's `pruned_before` counts the
  segments of a log before the exported one that were pruned, 0 for a single
  file, and coverage refuses an export as whole while it is above 0. A `1.0`
  export reads as before; a header of a later minor without the member is
  refused. A strict `1.0` reader, as coverage and `examples/evidence-report`
  of 0.14.0 are, refuses a `1.1` export on its new member: it fails loudly
  and never misreads
  ([ADR-0072](docs/adr/0072-the-collector-keeps-bounded-segments-of-one-project-behind-a-credential.md)).
- `trail export` refuses a file inside a directory of segments, naming the
  directory to export: exported on its own it would count none of the
  segments pruned before it.
- `examples/evidence-report` raises `evidence_gap` noted `pruned`, and exits
  1, for an export that names no cursor and counts segments pruned before it;
  an export after a state's cursor raises none for them.
- `doctor` no longer changes the evidence spool it checks. It reads the spool
  through `spool.Inspect`, which cuts nothing: a torn tail stays in place, and
  the line says "a start would cut a torn tail of N byte(s), which this check
  left in place"; a torn tail whose file its owner may not write fails the
  check, as it fails a start. It asks access(2) whether the directory takes a
  file instead of writing a probe, and no longer prints a reserved count.
  Every command is marked as one that inspects or one that writes, and each
  that inspects is tested to change nothing
  ([ADR-0016](docs/adr/0016-approval-providers-and-the-lost-hold.md)).

- **Breaking:** a run belongs to one project. A run record is `2.0` and
  carries `project_id`, `runs open` needs `--project` and refuses a parent of
  another project, and `runs list` prints `project_id`. A plane resolves a
  token only under its own `project_id`, so a token of another project's run
  gets 401 even on a shared runs directory and listener identity. A run
  tree refuses a member of another project, `supervise` refuses evidence of
  another project than the run's record, `react` never stops a run for a
  finding of another project, and `doctor` lists a stop of another project's
  run as unheld. A `1.0` record names no project and is refused: open each
  live run again in a new, empty directory, under a new task, since a
  reopened run starts with a clean flow state
  ([runs.md](docs/reference/runs.md#runs-an-earlier-release-opened),
  [ADR-0068](docs/adr/0068-a-run-belongs-to-one-project.md)).
- The coverage inventory refuses an egress `host`, or an egress path's
  source `name`, that is not a host in the one spelling a connection's host
  is written in, and names that spelling: `https://x/` and a non-ASCII letter
  are refused, and so are `Example.COM`, written `example.com`, and
  `::ffff:203.0.113.7`, written `203.0.113.7`. It refuses
  `server_address` on an egress path's source. Neither could match before
  ([ADR-0069](docs/adr/0069-an-egress-proxys-access-log-is-an-independent-sensor-on-a-kind-neutral-descriptor.md)).
- `supervise` refuses, with exit 2, a `--source` of a kind whose
  observations name no run, such as an egress access log, and one with no
  kind ([ADR-0069](docs/adr/0069-an-egress-proxys-access-log-is-an-independent-sensor-on-a-kind-neutral-descriptor.md)).
- `observe import` refuses an input the group or others can write when the
  descriptor declares `TRUST_INDEPENDENT`
  ([ADR-0069](docs/adr/0069-an-egress-proxys-access-log-is-an-independent-sensor-on-a-kind-neutral-descriptor.md)).
- A log that holds a `0.3` line cannot be read by 0.14: its `observe import`
  and `coverage` refuse the log as damaged, and its `observe export` counts
  each such line as an `unsupported_version` gap
  ([ADR-0069](docs/adr/0069-an-egress-proxys-access-log-is-an-independent-sensor-on-a-kind-neutral-descriptor.md)).
- Under `OBSERVE`, a call the adapter could not translate, for anything but
  nothing classifying it, is now blocked with the kernel's `INDETERMINATE`
  and the refusal's code, on the trail `ENFORCE` writes, and counts as
  blocked. An MCP answer carries that code in place of `MALFORMED_INPUT`, and
  an enforcement API `BLOCK` no longer appends `INVALID_FIELD_VALUE`
  ([ADR-0067](docs/adr/0067-the-pipeline-refuses-what-an-adapter-could-not-translate.md)).
- The gateway refuses, in every mode, an envelope whose action kind is not
  `tool`, `prompt` or `resource`, or whose protocol is not its adapter's, as
  `INVALID_FIELD_VALUE`. The kinds, the protocol names and each protocol's
  enforcement strength are one list in `internal/channel` ([ADR-0067](docs/adr/0067-the-pipeline-refuses-what-an-adapter-could-not-translate.md)).
  It also refuses a resource pointer an adapter hands in that is not RFC 6901,
  and at start an adapter whose name is not one of those protocols, or whose
  declared enforcement is not its protocol's.
- A rewrite that moves the member a tool's `resource_from` reads is now a DENY
  of the gateway's own, `OBLIGATION_NOT_UNDERSTOOD`, before anything is handed
  out, for both adapters, in place of an aborted execution that ended
  `ACTION_FAILED` ([ADR-0067](docs/adr/0067-the-pipeline-refuses-what-an-adapter-could-not-translate.md)).
- `coverage` and the run view read a plane's strength from its protocol: a
  trail that names no protocol, or one this build does not know, is decided,
  not enforced, in every mode ([ADR-0067](docs/adr/0067-the-pipeline-refuses-what-an-adapter-could-not-translate.md)).
- **Breaking:** an approver id that a reader could take for one the plane
  authenticated is refused: `approvals approve` and `reject` exit 1 and write
  nothing, `console` exits 2, a scenario that names one is refused when it
  loads, and
  a record that holds one resumes nothing and its reconciliation closes as
  `APPROVAL_STATE_UNKNOWN`. Refused are, in order, an id that begins with
  `authn:` in any ASCII case once leading default-ignorable code points are
  skipped; one holding a private-use, unassigned or noncharacter code point,
  a default-ignorable one, or a blank symbol such as U+2800; one whose
  letters mix scripts beyond UTS #39's highly restrictive level (one script,
  or Latin with Han and Hiragana and Katakana, with Han and Bopomofo, or with
  Han and Hangul); one that puts a combining mark on ASCII punctuation or a
  symbol; one holding a fullwidth, mathematical, enclosed, letterlike, small,
  vertical, superscript or subscript form; and one whose first six visible
  characters read as `authn:` with an ASCII letter among them, where any
  character outside ASCII matches any position. So `Владимир`, `山田太郎さん`
  and `zoë` are accepted, while `аuthn:x` with a Cyrillic а, `autℏn:x`,
  `àuthn:x` and `authn∶x` are refused. The cost is that a name written in
  fullwidth, mathematical, enclosed or halfwidth letters is refused, and so
  is an id that begins like `authné:`. A lookalike written wholly in one
  script other than Latin, with no ASCII letter among its first six
  characters, is accepted, such as Lisu `ꓮꓴꓔꓧꓠ:ꓧꓠ`. The plane never writes such an
  id, and a machine comparing bytes never takes it for the prefix. Only the
  plane will write that prefix, for an approver it authenticated
  ([ADR-0066](docs/adr/0066-each-decision-about-authority-is-a-port.md)).
- **Breaking:** an approval record written by 0.14 whose approver the rule above
  now refuses, one that mixes scripts, holds a code point or a form now
  refused, or reads as `authn:`, resolves only as `APPROVAL_STATE_UNKNOWN`
  and is never spent. It refuses its own approval and no other: lookups,
  holds and prunes of every other record go on, and it is pruned once it
  expires.
- A gateway configuration that classifies a tool `WRITE`, `DELETE` or
  `CONFIGURE` is refused when it loads unless `environment` is set and, for an
  MCP override, its upstream's `environment` too; an MCP override classified
  `TRANSACT` or `IDENTITY_OR_ACCESS` is refused unless its upstream's
  `tenant_id` is set. `mcp.New` and `enforce.New` refuse the same: the
  contract needs these on such a call's envelope, and every call to the tool
  was refused, `OBSERVE` included.
- The roadmap starts milestone 2 with the sensors independent of the agent
  (B21), then the port contracts and the TypeScript client (B12), and lists
  the open items of the 1.0 release bar as backlog tasks B29 to B34
  ([ADR-0064](docs/adr/0064-milestone-two-starts-with-an-independent-sensor.md)).
- A record now decides that each decision about identity, authentication,
  authorization, approval, the policy language, evidence, observation,
  detection, reaction, the signature algorithm and keys sits behind a port.
  Each port has a tested default that an operator may replace, in this
  repository or through one remote kind, and each fails closed. Nothing a
  plane does changes with it yet
  ([ADR-0066](docs/adr/0066-each-decision-about-authority-is-a-port.md)).
- A pull request's gate no longer fuzzes: `make quality` runs the seeds of
  every fuzz target in its tests and checks with `make fuzz-list` that each
  target compiles, while the nightly run and the release commit's cold gate
  fuzz each one for ten seconds. `docs-check` leaves `make quality`, whose
  tests run the same packages
  ([ADR-0062](docs/adr/0062-the-gate-is-guarded-at-its-entry-points-and-fuzzed-at-night.md)).
- `make test` and `make test-race` fail on a skipped test that
  `scripts/expected-skips.txt` does not name, or one whose skip message does
  not say what the list says; the sixteen tests that skip on Linux or macOS
  are named there
  ([ADR-0063](docs/adr/0063-a-skipped-test-fails-the-gate-unless-the-repository-expects-it.md)).
- `make lint` lints the generator programs under `scripts/` too, one at a
  time, which no lint read before.

### Fixed

- `policy test` skipped a case named `*.json` that is a pipe or a socket and
  passed on the rest; it now refuses the directory, naming the entry.
- `dev` ended with status 0 after its console exited with a failure; it now
  reports the console's failure.
- `scan-binaries.sh` passed over a file whose first bytes it could not read,
  which could be a Go binary left unscanned; it now refuses it.
- `fuzz-list` and `fuzz-smoke` missed a fuzz target that a build constraint
  leaves out when a comment stood between `func` and its name; every
  declaration gofmt can leave is now read.
- The qualification harness passed `block` when the runtime was stopped
  before it answered the refused call; such a run is now unknown.
- A collector whose live segment changed under it refused that append but
  went on to seal it, writing a manifest its next start refused. The log now
  takes nothing more until it is started again, and that holds too when the
  first append after the change needs a seal or repeats events it holds.
- `prune` with the clock before a segment's seal wrote a tombstone the
  manifest reader refuses, leaving the directory unreadable. It is now refused
  with nothing changed.
- An export or a read of a log between a seal's manifest and its rename took
  the sealed bytes as the next live segment; it now refuses them as moved and
  starts again, and fails once the stopped seal outlasts its retries.
- After `Prune` on an open log, an event whose line was pruned and sent again
  was taken as written; the index now covers only the segments left.
- `evidence-report -state` refused its own state after a request stayed open
  across a segment, and raised again an alert of the next segment logged
  before a crash. After a crash it could also take the next segment's gap
  after its last newline for an earlier segment's at the same offset, and
  not raise it; an alert with no cursor now names its file as `source`.
- A deadline finding is `CONFIRMED` when one evidence export holds both events
  it cites, whatever other exports were given; it was `SUSPECTED` whenever
  more than one export was, even the same export twice. Endpoints no one
  export holds stay `SUSPECTED`, since two planes' clocks differ.
- The collector answers 503, not 400, to a body it could not read to its end,
  as one cut by a reset connection or a read timeout, so the plane sends it
  again instead of quarantining it.
- `tools/list` under `hide` left out a tool whose only `ALLOW` rule reads
  the resource id its classification points at, and `annotate` marked it
  `VERDICT_DENY`, though a call naming an allowed id ran. A tool previewed as
  the `DENY` of no matching rule alone now stays listed, marked
  `DECIDED_PER_CALL`, when an `ALLOW` rule lacked nothing but that resource id
  or the run's flow. An `ALLOW` unknown on anything else, a matched `DENY`
  rule, `LOCKDOWN` and a halt still leave it out. A tool whose preview is not
  a verdict stays listed, as before: one that needs a resource id, whose
  preview the contract refuses, and one an undetermined rule decides
  ([ADR-0070](docs/adr/0070-a-listing-hides-only-what-no-call-could-be-allowed.md)).
- `OBSERVE` handed out a call whose refusal joined "nothing classifies it"
  with another cause, such as arguments canon refused: such a refusal read as
  unclassified alone. Unclassified is now that one cause, on a chain of single
  wraps ([ADR-0067](docs/adr/0067-the-pipeline-refuses-what-an-adapter-could-not-translate.md)).
- `OBSERVE` handed out a call whose envelope the contract refuses when the
  adapter reported no refusal; the kernel's refusal of the request now blocks
  it whatever the adapter said ([ADR-0067](docs/adr/0067-the-pipeline-refuses-what-an-adapter-could-not-translate.md)).
- `OBSERVE` handed out a call the adapter said only nothing classifies, though
  its envelope set an effect class, broke a rule of the contract, such as a
  missing principal, a string past its bound or an unanchored delegation
  chain, or carried a hash of other bytes: the kernel stops at a refusal
  handed in and checked none of it. The gateway now holds every such claim to
  `ValidateUnclassified` and the arguments hash and blocks the call with the
  kernel's code for what is wrong ([ADR-0067](docs/adr/0067-the-pipeline-refuses-what-an-adapter-could-not-translate.md)).
- A pause entry scoped to an action kind let a call through whose kind was
  spelled outside the plane's list, such as `Tool` or `function`; such a kind
  now matches every action scope, as an absent one does
  ([ADR-0067](docs/adr/0067-the-pipeline-refuses-what-an-adapter-could-not-translate.md)).
- A trail whose events named two runs passed the chain check, so
  `guardana-gateway trail` and the evidence report read it as one request
  completed under its first run. Every event of a request now names the run
  its first event names, or none for an action outside a run
  ([ADR-0065](docs/adr/0065-a-requests-events-name-one-run.md)): `trail`
  reports such a trail failed at the event that changes the run, and the
  evidence report reports it `unknown`, in its follow mode too, whose state
  moves to schema 1.2 to keep each ended request's run; a 1.1 state still
  loads. A `run_id` longer than the contract's 1024-byte string bound breaks
  the chain too, as the other identifiers do.
- `guardana-control supervise` checked the rules of a request whose later
  events named a run outside the ones it read, or none, as if the request
  were whole. Such a request is now in doubt, and its rules are not checked.
- The evidence report read an export filtered by run or by event kind as
  whole, so a request's event the filter dropped went unseen. Such an export
  now exits 1 as cut, with the reason, as follow mode already refused it; an
  export filtered by request alone still reads.
- A hold journal write that failed after its entry was linked could leave the
  entry behind a trail the plane closed without it; the next start closed the
  trail again, forking its chain. The entry now stays, and such a hold is
  closed only once its entry has left held; when it cannot leave, the trail
  stays open for the next start to close from the entry.
- The hook profile's qualification passed four cases on evidence it did not
  have: two approved retries with different inputs, a project it could not
  list, and hooks disabled or MCP tools left out with no positive control in
  the run. Each now needs its evidence or is unknown, a results file counts
  only where its own controls passed, and the harness has 74 tests run by
  `make check-python`. Judged again, the 2.1.310 run passes 19 of 20 cases:
  `disabled` had no control invocation.
- Statements on seventeen public pages that the code contradicted are
  corrected: among them an identical retry after a spent approval, which is
  refused until the approval expires, how many times expiry is judged, three
  answers of the enforcement API, the stateless listener's older revisions,
  supervision's bounds and ordering, and the evidence report's exit 2.
- `scripts/publish-python-dist.sh` compared the release files' digests with
  the build's before uploading, but a failing `sha256sum` gave an empty digest
  on both sides; each digest is now checked to be 64 hex digits.
- The uv version check every Python gate script calls took `uv 0.12.9-beta.1`
  for a pin of 0.12.9; it now compares uv's whole version word.
- A workflow step that wrote `SHELLOPTS=noexec` or `BASH_ENV` to
  `$GITHUB_ENV` could make a later step's bash, the quality gate's among them,
  run nothing and succeed. Every workflow now starts its steps in a bash that
  ignores the shell's startup files, options and functions from the
  environment; a script a step starts still reads them, and `make quality`
  refuses them.
- `make quality MAKEOVERRIDES= SHELL=/usr/bin/true` ran no check and exited 0:
  the guard read the command line from `MAKEOVERRIDES`, which the command line
  can empty. It now refuses every command-line variable but `GO` by its origin.

## [0.14.0] - 2026-10-25

`supervise` no longer passes a run on evidence that may hide a call. A request
whose trail is in doubt leaves not checked every rule that would read as
checked. A span or observation an import refused while it claimed a run leaves
the rules that read a source's reports not checked, and makes a finding citing
that run's observations `INDETERMINATE`. Either way the command now exits 1,
where it exited 0
([ADR-0058](docs/adr/0058-a-copy-an-import-never-read-is-doubt-for-the-runs-it-claimed.md)).
An import report carrying such a doubt is schema `0.2`, which a reader of `0.1`
only refuses, and the doubt lasts until the log is rotated by hand. A gateway
configuration with a tool classification no envelope could carry is now refused
when it loads
([ADR-0059](docs/adr/0059-a-tools-classification-is-one-type-checked-when-it-loads.md)).
`policy lint`, `policy test`, `policy sign` and `guardana-gateway dev` refuse
an obligation parameter its type does not declare, a missing required one or a
malformed value, while a bundle already signed still loads
([ADR-0061](docs/adr/0061-an-obligations-parameters-are-the-catalogues.md)).
In `OBSERVE` the enforcement API now blocks every call whose envelope the
contract refuses, as the MCP adapter does. Both of its clients refuse an admit
answer whose decision carries no schema version, or one on another major.
`pkg/contract` exports what each effect class requires
([ADR-0060](docs/adr/0060-pkg-contract-exports-what-each-effect-class-requires.md)).
The `experimental` hook profile is qualified on a second release of its runtime
and is still labelled "decided, with failure gaps". Among the pre-release
audit's fixes: a source's doubt is read from that source's own reports only,
a `--source` of another tenant or project is refused, and `cap_amount`'s `max`
is held to the integer range the canonical form writes.
The project is still alpha, and the `0.x` series makes no compatibility promise
between minor versions.

### Security

- `mcp.New` refuses an override whose `ReturnsTrust` or `ReturnsSensitivity`
  is a number the contract does not declare. Such an override loaded through
  the Go API and its calls ran with a result classification the run's flow
  state under-reported; the configuration file could not spell one, and
  `enforce.New` refused it already
  ([ADR-0059](docs/adr/0059-a-tools-classification-is-one-type-checked-when-it-loads.md)).
- Built with Go 1.27.3, which fixes GO-2026-6809 in `crypto/x509`;
  `govulncheck` found it reachable from the evidence reader under 1.27.2.
- The MCP client the filesystem server's guide is checked with locks
  `certifi` 2026.10.19, which fixes PYSEC-2026-4320 (GHSA-6q48-6c7w-9gw2).
  Neither binary nor the Python client of the enforcement API uses it.
- The filesystem server the same guide installs locks `body-parser` 2.4.0,
  which fixes GHSA-27r3-jxmh-p828, and `fast-uri` 3.1.9, which fixes
  GHSA-333x-w4r6-6crp, GHSA-w74x-v6f9-j3xg, GHSA-wjr9-j795-jxcr and
  GHSA-xhq7-xmqj-769h. Both are packages below the server, at the version its
  fingerprints were taken from; nothing this project ships uses them.

### Added

- `pkg/contract` exports `EffectRequires`, what `Validate` requires of each
  effect class
  ([ADR-0060](docs/adr/0060-pkg-contract-exports-what-each-effect-class-requires.md)).

### Fixed

- `scripts/github-bootstrap.sh`'s preflight runs the docscheck test that
  holds `.github/CODEOWNERS` on every pull request, so it judges each file by
  its last matching rule, and needs `go` on PATH. Its own prefix match refused
  `.golangci.yml`, which `/.golangci.*` gives to the security maintainers, so
  the declared settings could not be applied. That test now refuses `**`,
  `[ ]` and a glob in a directory pattern, which it read as matching nothing,
  and reads a glob that gives a file to anyone else as also taking what lies
  under a directory it names.
- `guardana-gateway doctor` exits 1 when standard output does not take its
  whole report, as on a full device, and says so on standard error; it exited
  0 with the report cut short.
- `guardana-gateway scenario run` and `dev` fail a scenario whose stateful
  session does not close on the transport, naming the close; the error was
  dropped and the scenario passed.
- The enforcement API answers a call whose rewrite moved the decided resource
  with `BLOCK` and the abort's code, `OBLIGATION_NOT_UNDERSTOOD`, after the
  decision's own; it carried the kernel's allow alone, so the hook bridge and
  the Python client reported a block with only `OBLIGATIONS_ATTACHED`.
- The Go and Python clients of the enforcement API refuse an admit answer
  whose decision has no schema version or one on another major as malformed,
  and run no tool on it; the answer vectors and client cases carry the
  version.
- A resource pointer's array index is decimal digits only, as RFC 6901 reads
  it: `+1`, `-0` and `+01` no longer name an element.
- An enforcement API plane in `OBSERVE` handed out a call whose envelope the
  contract refused for more than an unnamed tool, such as a transaction
  naming no resource; it now aborts it and answers `BLOCK`, as the MCP
  adapter does. A `tools` table that classes a tool `SPAWN_OR_DELEGATE`,
  which this API can never decide, is refused when the plane starts and by
  `doctor`.
- `supervise` leaves not checked, and exits 1, every rule that would read as
  checked while a request's trail is in doubt, and the rules that read a
  source's reports while an observation id is read with two contents; the
  why names the record, quoted and cut at 64 bytes. A broken chain or a
  conflicting copy only lowered a finding's verdict, so a run with no finding
  passed on evidence that may hide a failure, a denial or a call.
- `supervise` holds in doubt a run an import refused a copy of: a span the
  importer refused, or an observation the log refused for an id it held with
  other content. While a run it judges is in doubt, the rules that read a
  source's reports are not checked, naming the source, and a finding citing
  an observation of that run is `INDETERMINATE`. The log kept the first
  content of an id and only counted the other, and a refused span was only
  counted, so an agent that sent an allowed call and then a forbidden one,
  under the same trace and span id or in a span the import refuses, passed
  with exit 0. An import report names the runs those copies claimed, both
  copies' of a conflict, in `doubted_run_ids`, at most 64, or sets
  `every_run_doubted` for a refused copy that claims none, a line refused
  whole or a 65th run; a report carrying either is schema `0.2`, which a
  `0.1`-only reader refuses, and a `0.1` report that counts a refusal or a
  conflict doubts every run. Such a doubt lasts until the log is rotated by
  hand. A rule cut for several reasons names each.
- `supervise --view` draws a call that came through the enforcement API,
  protocol `enforce`, as decided, not enforced, in every mode, as `coverage`
  already holds it; it was drawn enforced under `ENFORCE`.
- The OTLP exporter refuses a collector's answer whose partial success
  carries an `errorMessage` that is not a string of UTF-8, or escapes half of
  a surrogate pair, and retries the batch; an object, an array, a number or a
  boolean was read as an acknowledgement.
- `observe export` ends at the observation log's last import report, as the
  log's reader does; the lines after it are the tail while a writer holds the
  log and a `partial_tail` gap when none does. It handed out observations of a
  write a crash left, which the next writer cuts. A cursor into a write still
  open is refused as past the end until a report commits that write.
- `coverage` reads a source descriptor's `sampling`: a path observed only by
  sources that do not sample completely, `sampling` absent included, prints
  `observed, <trust>, sampled`, and so does each such source's line. Nothing
  read the member before.
- The dependency scan in `make security` fails when `osv-scanner` prints no
  "Scanned" line for a `go.mod`, `uv.lock` or `package-lock.json` the
  repository holds, reads any file as holding no package, or finds no
  lockfile at all, instead of passing over a lockfile it could not read;
  `make scan-repo-files-probe`, now part of `make quality`, is its negative
  control.
- `make test` fails on a package with no test files outside `api/gen/`.
- `make test-race` reads its results through the test reporter, as
  `make test` does, so a package that runs no test under the race detector
  fails it.
- `make check-shell` also checks a file whose first line names `sh`, `bash`,
  `dash` or `ksh` in `/bin`, `/usr/bin` or `/usr/local/bin`, directly or
  through `env`, not only `*.sh`.
- `make fuzz-smoke` fails, naming the file, on a test file it cannot read
  instead of passing over it.
- CI's quality gate checks every pinned action SHA against the commit its
  version comment's tag names in that action's repository, and fails when
  GitHub cannot answer.
- The format versions page names `v1alpha1` as the enforcement API version
  this tree writes and reads, and says which formats carry no version of
  their own: the signed envelopes and the spool's segment framing.
- `policy sign` and `policy lint` refuse a `cap_amount` `max` below
  -9007199254740991, the smallest integer canon writes. The gateway capped an
  amount to such a limit and then could not canonicalize the arguments, so
  every call the rule matched was denied with `OBLIGATION_NOT_UNDERSTOOD`; a
  bundle already signed with one still loads and is denied as before.
- `supervise` reads a source's doubt from that source's own import reports,
  those naming its source, tenant and project, as it reads its liveness. A
  line another source's import refused, in the same log directory, put the
  supervised source's runs in doubt and left `STEP_OUTSIDE_PROCEDURE` and
  `DENIED_ACTION_RETRIED_AROUND` not checked. `supervise` also refuses a
  `--source` whose descriptor names another tenant than the run's, or another
  project than its events, and an export in which an event of the run names
  no project. The run's observations were read under such a descriptor while
  its liveness and its doubt were another project's.
- The OTLP exporter writes a log record's time from the event's seconds and
  nanoseconds as an unsigned count. An event before 1678 or after 2262 could
  get another time or none: 1600-01-01 was sent as a time in the future, and
  2300-01-01 without one. A time before the epoch, or past what 64 unsigned
  bits count, carries no time, as an event without one does.
- The Makefile refuses, whatever the goal, a `MAKECMDGOALS` or a
  `.DEFAULT_GOAL` set on the command line, through `MAKEFLAGS` or from the
  environment, and a makefile named in `MAKEFILES`. Its `make quality` guard
  read the goals from `MAKECMDGOALS`, so `make quality MAKECMDGOALS=
  MAKE=/usr/bin/true` and `make .DEFAULT_GOAL=quality MAKE=/usr/bin/true`
  passed every guard, ran no check and printed `quality: green`, and a
  `MAKEFILES` makefile could undefine `MAKECMDGOALS` to the same end. CI's
  gate step also unsets `MAKEFILES`, since such a makefile can undefine
  `MAKEFILES` too. `make quality` also refuses `SHELLOPTS`, `BASHOPTS`,
  `CDPATH`, `GLOBIGNORE` and an exported bash function, which change what its
  recipes' shell runs: `SHELLOPTS=noexec` ran nothing and exited 0. These
  guards, and those on `BASH_ENV`, `ENV`, `GOFLAGS` and `MAKEFILES`, read the
  value as the shell or go gets it, not as make expands it, so a spelling make
  expands to nothing is refused too.
- `scripts/bootstrap.sh` compares a tool's whole version word with its pin,
  suffix included, so a prerelease or development build such as
  `2.14.0-rc.1`, `2.14.0-dev` or `2.14.0+dirty` fails a pin of `2.14.0`; it
  read only the leading `x.y.z` and passed them, in `--check` too, which the
  release commit's cold gate runs.
- The hook profile's qualification passes the secret-read case only when the
  runtime's stream holds its error answer to that Read; a runtime that
  stopped after the hook, with no answer recorded, passed it. Every case is
  unknown when a line of the runtime's stream or of the trail does not parse,
  a hook event cannot be read or its directory cannot be listed, and the two
  rewrite cases are unknown when
  the plane's count of halted runs was not read; such a line was skipped and
  the rest judged. A results line that does
  not parse fails the report. The 2.1.310 observations, judged again, still
  pass all 20 cases.
- `guardana-gateway doctor` reports `unknown`, not `fail`, when a decision
  point's published metadata gives its identifier or evaluation endpoint as
  JSON `null`, as it does for any other value that is not a string.

### Changed

- The [built-in hook profile](docs/reference/claude-code-hooks.md) is
  qualified on a newer release of its runtime too: all 20 cases passed on the
  first run, in 22 invocations, and the profile names that release among its
  tested versions.
- `make check-sizes` holds `*.py` and `*.sh` files to the size budget too,
  tests included: above 350 non-blank lines warns, above 500 fails. The
  files that were over it are split, with nothing changed for a caller.
- Statements on the public pages that the code contradicted are corrected:
  what `OBSERVE` still blocks, a held trail's closing record after hand-out,
  shutdown of an enforcement API plane, the collector's 415, the hook's
  deadlines, coverage's join and others. The status page, roadmap and backlog
  stop describing the Python client and the hook bridge as planned, and
  ADR-0050 is marked accepted, as it was on merging. The pre-release audit
  corrected fifteen more: among them the trail of a call blocked after it
  started, the digest `OBSERVE` records for a call whose input the kernel
  refused, when an evidence record is on disk, which collector answers
  quarantine a record, and which stale decisions carry `POLICY_STALE`.
- A gateway configuration refuses a tool classification no envelope could
  carry, naming the key, where before it loaded and every call to the tool was
  refused: a `WRITE`, `DELETE`, `CONFIGURE`, `TRANSACT` or
  `IDENTITY_OR_ACCESS` override or tool without `resource_from`, a
  `COMMUNICATE` one without `trust_zone`, a `resource_type`, tool `name` or
  `provider` the contract's identifier rule refuses (invalid UTF-8, white
  space at either end, or anywhere a space other than U+0020, a control or
  format character, a line or paragraph separator or a default-ignorable code
  point), an override's `resource_type` past 1024 bytes, and, in `coverage`,
  an override's `resource_from` that is not an RFC 6901 pointer within its
  bounds. An upstream's `name`, every MCP call's `action.provider`, is held to
  the same rule and to 1024 bytes. In every mode, `OBSERVE` included, each call to such a tool was
  blocked before it was sent. `mcp.New` and `enforce.New` refuse the same, and
  the wording of these refusals now names the configuration key
  ([ADR-0059](docs/adr/0059-a-tools-classification-is-one-type-checked-when-it-loads.md)).
- `policy lint`, `policy test`, `policy sign` and `guardana-gateway dev`
  refuse an obligation parameter its type does not declare, a missing
  required one, or a malformed value; a loaded bundle is unaffected, and
  `policy explain` still explains such a document. The five types nothing
  applies, `cap_rate` among them, take no parameters, and
  `restrict_resources` needs `ids` or `prefix`. The catalogue states each
  type's parameters and the reference page renders them from it
  ([ADR-0061](docs/adr/0061-an-obligations-parameters-are-the-catalogues.md)).

## [0.13.0] - 2026-10-20

A coding runtime's tool hooks can now reach a plane's `experimental`
enforcement API through `guardana-control hook`. The hook only takes calls
away: it lets a call run only when the plane answers `EXECUTE` of exactly the
input the runtime proposed, and reports its completion with the input that ran
([ADR-0056](docs/adr/0056-a-coding-runtimes-hooks-reach-the-plane-through-one-bridge.md)).
The first built-in profile, [for one coding runtime](docs/reference/claude-code-hooks.md),
is `experimental`, qualified on one release of that runtime and labelled
"decided, with failure gaps": the runtime, not the plane, runs the call, so a
hook is not an enforcement point. Outside `OBSERVE`, a call is now handed out
only while the policy it was decided under is still installed and fresh
([ADR-0055](docs/adr/0055-a-call-is-handed-out-only-while-its-policy-stands.md)),
and the enforcement receiver holds a lock beside its socket, so a second plane
on the same socket is refused
([ADR-0054](docs/adr/0054-the-enforcement-receiver-holds-a-lock-beside-its-socket.md)).
Every pull request now runs the guide for connecting an existing MCP setup
with the MCP project's Python SDK
([ADR-0057](docs/adr/0057-an-external-mcp-client-runs-the-guide-on-every-pull-request.md)).
Among the pre-release audit's fixes: the receiver serves only the listener it
locked, and `OBSERVE` counts a stale hand-out only for a call its policy let
run. The project is still alpha, and the `0.x` series makes no compatibility
promise between minor versions.

### Added

- `guardana-control hook` takes a coding runtime's tool events to a plane's
  enforcement API: a call runs only when the plane answers `EXECUTE` of
  exactly the input the runtime proposed, and its completion is reported with
  the input that ran, compared by value
  ([ADR-0056](docs/adr/0056-a-coding-runtimes-hooks-reach-the-plane-through-one-bridge.md)).
  The hook only restricts: it never replies allow, ask or defer. The first
  built-in profile, [for one coding runtime](docs/reference/claude-code-hooks.md),
  is decided with failure gaps and qualified on one release of that runtime:
  20 cases run headless against a plane, with the results beside the profile.
- A CI job runs the guide for connecting an existing MCP setup end to end with
  an MCP client outside the Go SDK, the MCP project's Python SDK, against the
  reference filesystem server, on every pull request
  ([ADR-0057](docs/adr/0057-an-external-mcp-client-runs-the-guide-on-every-pull-request.md)).
  The example now pins the server and its packages in a lockfile, and the
  guide installs it with `npm ci --ignore-scripts`.

### Fixed

- An enforcement receiver's `Serve` refuses any listener but the one its own
  `Listen` bound with the socket's lock held, and that one a second time, so
  the plane never serves a socket whose lock it does not hold.
- In `OBSERVE`, `pipeline_stale_handed_out_total` no longer counts a call the
  kernel blocked or held: only one whose decision let it run, a read the
  fail-closed table opened included
  ([ADR-0055](docs/adr/0055-a-call-is-handed-out-only-while-its-policy-stands.md)).
- `guardana-control react` reads the clock for a stop once it holds the lock
  on the stop list. A stop no longer loses the time spent waiting for the lock,
  and a finding is no longer refused as "not written" because another `react`
  wrote a line with a later clock while this one waited.
- The gateway configuration refuses a double quote inside a plain value, with
  its line, instead of reading a `#` after it as part of the value. A
  configuration that holds one, such as an upstream argument `--name="x"`, no
  longer loads: quote the whole value and write the quote as `\"`.
- The evidence-report example reads a state of any earlier minor version and
  requires only the members that version had, comparing versions as numbers.
- The enforcement receiver holds a lock on `<socket>.lock` beside its socket
  for as long as it listens, and a second plane on the same socket is refused
  while the lock is held. On macOS a live receiver with a full backlog refuses
  connections, so a second plane could remove its socket and take its clients
  ([ADR-0054](docs/adr/0054-the-enforcement-receiver-holds-a-lock-beside-its-socket.md)).
  Built for Solaris, illumos or AIX, which have no `flock`, the receiver now
  refuses to listen, and `doctor` checks the lock file as `run` would.

### Changed

- A call is handed out only while the policy bundle it was decided under is
  still installed and fresh. A bundle replaced, or past its staleness budget,
  between the decision and the hand-out now blocks the call with
  `POLICY_STALE` outside `OBSERVE`, which counts it as `stale_handed_out`; a
  read `policy.fail_open_read` opened still runs while its bundle is the same.
  A resume judges this before it consumes its approval, and a change found
  then spends nothing; one found after the consume still blocks the call, with
  the approval spent
  ([ADR-0055](docs/adr/0055-a-call-is-handed-out-only-while-its-policy-stands.md)).

## [0.12.0] - 2026-10-16

The `experimental` enforcement API gets an `experimental` Python client,
`guardana_control.enforce`. Once this release is published, the release
workflow uploads it to PyPI as `guardana-control` by trusted publishing
([ADR-0053](docs/adr/0053-a-python-client-of-the-enforcement-api-in-this-repository.md)).
It asks a plane for a decision before your tool acts and reports how the call
ended. It cooperates and is not a security boundary, and it passes the same
conformance cases and answer vectors as the Go reference. Each change now
reaches `main` through a pull request that must pass CI's `make quality`
([ADR-0052](docs/adr/0052-a-change-is-gated-on-its-pull-request.md)). Among
the fixes from a code audit: on Linux the enforcement receiver no longer
removes a socket a live receiver may hold, supervision reports a deadline not
checked when an event of the run has no timestamp, and `react` reads the clock
for each stop as it writes it. The project is still alpha, and the `0.x`
series makes no compatibility promise between minor versions.

### Added

- A Python client of the `experimental` enforcement API, under
  `clients/python/` and imported as `guardana_control.enforce`
  ([ADR-0053](docs/adr/0053-a-python-client-of-the-enforcement-api-in-this-repository.md)).
  One synchronous call asks the plane, runs your tool only with the bytes it
  authorized, and closes with one `complete` or one `abort`. It imports the
  standard library alone and needs Python 3.11 or later. It cooperates and is
  not a boundary: its calls are `decided, not enforced`.
- Answer vectors in `testdata/enforce/answers/vectors.jsonl`: a status and a
  body with what a client must do with it. Each is `read`, `refused`, or
  `may_refuse`, where the Go reference reads a form outside the one the
  receiver writes and another client may refuse it. The Go reference, a second
  Go client and the Python client run them, and they seed the decoder's fuzz
  target. `docs/contracts.md` says which form a client may rely on.
- One more client case, `tool-reports-nothing`: a tool that returns without a
  status is completed `UNKNOWN`.
- `make check-python`, part of `make quality`: the client's tests on two
  pinned CPython versions, its linter and type checker, and a build of its
  wheel. `make bootstrap` installs `uv` and both interpreters.
- The release workflow builds the Python client's wheel and source archive
  and attests them before any other tool of the release job runs. After the
  GitHub release is published, a separate job in the `pypi` environment waits
  for a maintainer's approval, then uploads exactly the files the build listed
  to PyPI by trusted publishing, with no stored token, and reads the index
  back. The dry run uploads a development release to TestPyPI the same way,
  from `main`.

### Changed

- A change reaches `main` as one squash-merged pull request whose gate is
  CI's `make quality`, a maintainer's own included; only a release commit is
  still gated cold on a maintainer's machine and pushed directly. Until 1.0 a
  release follows every one to three changes
  ([ADR-0052](docs/adr/0052-a-change-is-gated-on-its-pull-request.md)).
- The race tests run every night with every processor busy, on Linux and on
  macOS, so a test that depends on the clock fails there and not in a release
  gate. A red night opens an issue.
- The README, the site's title and the repository's description call the
  project an AI agent supervision framework; the README opens with what runs
  today and puts the 1.0 goal after it.
- `scripts/pre-push.sh` asks for a gate stamp for commits sent to `main` and
  for the commit a `v*` tag names, and for nothing else: a branch push needs
  none. A `main` the remote does not hold yet counts every commit. The hook
  has a negative control, `make pre-push-probe`, in `make quality`.

### Fixed

- The enforcement receiver removes a socket left at its path only when a
  connection to it is refused. A timeout, a full backlog on Linux or a
  permission error refuses the start with `ErrSocketInUse` and leaves the
  socket of a receiver that may still be live. On macOS a live receiver
  whose backlog is full refuses connections too, so a second plane started
  then can still take its path.
- `supervise` reports `DEADLINE_EXCEEDED` not checked when an event of the
  run has no time and the timed events stay within `deadline_seconds`; it
  was reported checked on a span that may have been longer. A breach on the
  timed events still fires; under a 0.2 procedure the rule is then checked
  for the tree, and a run whose events have no time gets no finding.
- `react` reads the clock for each stop it writes. A pass that ran longer
  than a rule's lifetime wrote a stop that had already expired, counted the
  finding as stopped, and never stopped the run for it again.
- `examples/evidence-report -state` holds a finding or a policy reload linked
  after a request's end to the request's enforcement mode, as the one-shot
  report does: an undeclared or other mode is `lifecycle_unknown`. Its
  `state.json` is now `1.1` and keeps each ended request's mode; a `1.0`
  state is still read, and an annotation after the end of a request it holds
  is unknown, since its mode was not kept.
- The gateway's configuration reader keeps a double-quoted value whole when
  it holds an escaped quote: `"a\" #b"` was cut at the `#` as a comment and
  the file refused.

## [0.11.0] - 2026-10-12

A tool outside MCP can now ask for a decision before it acts and report how
the call ended, through the `experimental` enforcement API (ADR-0051). The
same policy, approvals and trail apply as to an MCP call. A reference client and
conformance cases that a client in another language can run come with it.
`REPEATED_DENIAL` is version 2, which needs a signed route upgrade (see
Changed). Fixes from a code audit bound several waits and refuse records
another account could rewrite. From this release a version is a plain
`X.Y.Z` without the `-alpha` suffix
([ADR-0025](docs/adr/0025-public-repository-merges-and-releases.md)); the
project is still alpha, and the `0.x` series still makes no compatibility
promise between minor versions.

### Added

- The enforcement API contract, `guardana.control.enforce.v1alpha1`: the
  `admit`, `complete` and `abort` messages a tool outside MCP exchanges with
  the plane as JSON over HTTP on a Unix socket (ADR-0051). Unstable and
  outside the v1 promise; `buf breaking` does not compare it.
- `guardana-gateway run` serves it under `listener.kind: enforce_api`, with
  `listener.socket`, `listener.execution_lifetime` (1s to 1h, no default),
  `listener.max_body_bytes` (1 KiB to 256 KiB, default 128 KiB),
  `listener.max_open_per_run` (default 16, below `approvals.max_open`) and a
  `tools` table that classifies each tool by name. Such a plane needs
  `runs.dir` and refuses upstreams, overrides and the keys only an MCP
  listener reads; an MCP listener refuses the new keys. A sweep abandons
  expired handles. A stop abandons every open execution before the spool
  drains. `/healthz` reports the adapter's counts under `enforce`, and
  `doctor` checks an enforcement API plane.
  [A guide](docs/guides/decide-a-tool-of-your-own.md) shows a tool of your
  own decided through it.
- `adapters/enforce`, its adapter, builds a tool's envelope from the run
  token and the operator's tool table. A handle is single use and expires.
  The adapter refuses a duplicate request key, closes an expired execution as
  abandoned and limits a run's open executions. It blocks a rewrite that
  moves the decided resource, and answers `RECORDED` only once the closing
  record is written. It declares cooperative enforcement and reads a
  resource and a run token the way the MCP adapter does
  (`internal/adapterkit`).
- `internal/enforceclient`, the reference client, runs a tool only with the
  bytes an `EXECUTE` answer authorized. It aborts on an obligation it does
  not know, completes `UNKNOWN` when the tool cannot tell how the call ended,
  and never sends a request twice. `testdata/enforce/` holds the client and the receiver
  conformance cases, each with a negative control.
- The coverage inventory kind `enforce_tool`: a tool an enforcement API plane
  classifies is "decided, not enforced" in every mode, since a cooperating
  client, not the plane, keeps it from its effect.
- The pipeline can close an execution nobody completed or aborted as failed,
  with result unknown and the new reason code `EXECUTION_ABANDONED`. It never
  closes one as a success and does not halt the plane for it. A byte mismatch
  a client reports through a cooperating adapter blocks only that run's
  material calls until `flow.max_runs` runs are halted; past that, and
  through an inline adapter, a mismatch halts the plane's material calls.
  Metrics count them:
  `pipeline_runs_halted`, `pipeline_abandoned_total`,
  `pipeline_sink_failures_abandoned_total`, `pipeline_halted_mismatch` and
  `pipeline_halted_sink`.
- [Control and supervision](docs/concepts/control-and-supervision.md)
  explains the 1.0 goal and what the alpha does today: observation across
  connected channels, procedure checks and reactions within scoped authority.
  It keeps the AuthZEN, enforcement and operator API roles apart.
  Backlog task B28 plans continuous supervision.
- Planned requirements (B23–B27, proposed ADR-0050): previewing MCP setup,
  qualifying coding-agent hooks, reviewing tool-definition changes,
  simulating candidate policies and reviewing findings with an incident
  export. None is built.

### Changed

- On an `enforce_api` plane `/metrics` writes the enforcement API adapter's
  counts (`enforce_*`) and the flag `listener_enforce_api`, and leaves out the
  MCP adapter's `adapter_*` metrics. `doctor` checks the socket's directory as
  `run` does, and judges pause entries against the tool table.
- `approvals.max_held_per_run` (default 16, only with `runs.dir`, below
  `approvals.max_held`) bounds one run's held requests; an expired hold no
  longer counts against its run. A configuration with `runs.dir` and an
  `approvals.max_held` of 16 or less no longer loads until
  `approvals.max_held_per_run` is set below it. A tool's `provider` and `resource_type` are
  bounded at 1024 bytes. Under `policy.fail_open_read` an `enforce_tool` line
  says a read runs undecided while the policy is unavailable.
- The configuration loader refuses a tool name over 1024 bytes, a
  `resource_from` the adapters refuse, and a socket path over 103 bytes.
- `examples/evidence-report` reports a timeout or unknown outcome as
  `uncertain`, not `failed`, exits 1 on it, and raises `effect_uncertain`.
- `REPEATED_DENIAL` is version 2. When some denials it would cite are in doubt
  (a broken chain or an event id read with two contents), it cites only the
  clean ones and stays `CONFIRMED` if at least `max_denials` are clean;
  otherwise nothing changes. Its finding ids change with the version.
  `route sign`, `react`, the `stops` writers and a plane refuse a route naming
  `rule_version` `"1"`. To upgrade, set it to `"2"`, raise the route's `serial`
  and sign it, run `stops init --route <new> --public-key <file> --carry <old
  dir> --carry-route <old route> <new dir>`, point `reaction.route`,
  `reaction.stops` and `react` at the new route and list, and restart the
  plane. The carry keeps every unlifted stop, at version 1. A lifted run whose
  denials still meet the rule is stopped again by its version 2 finding, which
  has another id, and is lifted again. Only `--carry-route` reads the old
  version.
- The adapter capability `Block` is now `Enforcement`: none, cooperative or
  inline. `ENFORCE`, `APPROVE` and `LOCKDOWN` need at least a cooperating
  adapter, and the MCP adapter is inline; `doctor` and the modes table name
  cooperative and inline enforcement apart.
- Two approvals from the security maintainers now cover every file ADR-0008
  says the gate is built from (all of `scripts/` and `.github/`, the
  `Makefile`, the linter and buf configurations, `go.mod` and `go.sum`) and
  the gateway's wiring of its decision point, adapter, approvals and stop. A
  test holds the declaration to the record's list.
- README and the home page show exact-action approval, changed tool definitions
  and a denied refund retried through another tool, with their coverage limits
  and links to the policies and runnable example.
- README, the home page and the social card lead with observing agents and
  controlling how they act. The 1.0 goal is marked `planned` beside what the
  alpha does, and the declared repository description says the same.

### Fixed

- `scripts/github-settings-check.sh` and the bootstrap, run by macOS's bash
  3.2 on a loaded machine, could build a declared ruleset as nothing and
  report it unknown: bash 3.2 fails a builtin's write to a pipe that a child's
  exit interrupts ("printf: write error: Interrupted system call"). The
  declarations are now printed through `cat`, which nothing interrupts.
- `/healthz` could show the spool drained while the exporter's
  `acknowledged` count did not yet include what it had released, since it
  read the exporter first and the exporter counted a release after making it.
  On a loaded machine `guardana-gateway scenario run` then failed a foreign
  trail file with the wrong reason. The spool is now read first, and a release
  is counted under the lock the exporter's counters are read under.
- `guardana-control notify` could count a delivered alert as failed with
  "killing the program's process group: operation not permitted". On a loaded
  macOS host the kernel can refuse the program's group with EPERM for a moment
  after its leader was reaped. It is now asked again for up to a second; a
  group still refused after that is reported as before.
- Opening a findings log, an observation log or a trail file cut a torn last
  line by the length read before the file was locked. When a second writer
  opened the same file, cut the tail and committed a write between the first
  one reading the length and taking the lock, the first then truncated that
  committed write. Open now reads the length and judges the file again once
  it holds the lock.
- The records, markers, state and lock files under an approvals, a runs and
  a hold journal directory were read when a group or the world could write
  them, and all but the hold journal's also when another account owned them.
  An account with write access to such a file could rewrite it in place,
  granting an approval, extending a run or washing a root clean. Each is now
  refused as a file that is not the directory's.
- A hold journal entry was read whatever schema version its approval carried.
  An approval of another major, or with none, now leaves the entry unreadable.
- Closing an approvals handle while a call ran on it was a data race on whether
  the handle was open.
- A pause, a stop or a halt that came while an opened run's root was being
  raised was missed, and the call was recorded as started anyway. The plane
  now checks them again after a raise that wrote, and a halt raised after
  admission also blocks a material call before a resume spends its approval
  and before it starts.
- One opened run can hold at most 16 requests for approval, so it cannot fill
  `approvals.max_held` for every other run; a hold past that is blocked
  `EVIDENCE_UNAVAILABLE`, like one past `approvals.max_held`.
- `/healthz` names only the plane's own halts: a mismatch that halted one run
  no longer sets `halt.executed_args_mismatch`, and `halt.evidence_unwritable`
  is set beside it when both stand.
- A client's abort whose record the sink refused counts as a lost closing
  record, so `run` exits 1, as a lost completion did.
- `make quality` runs every check even when make is told one is up to date
  (`-o`, `--old-file`, or either in `MAKEFLAGS` or `GNUMAKEFLAGS`), and refuses
  a `MAKE` or `GO` from the environment, any command-line variable but
  `GO=go`, `-e`, a `FUZZTIME` or `RANGE` from the environment, a makefile read
  beside the `Makefile`, and an `--eval` or `-E` string for any target; its
  second make starts with none of the first's flags, and CI clears make's
  flag variables before running it.
- The test report refuses a passing package in which a test started and never
  reported a result, as when the test ends the process with exit status 0. A
  test that writes its own pass before it exits still hides the tests after
  it; review catches that.
- The documentation checks read the commit's own file list in a gate-commit
  export instead of a walk that skips dot-directories.
- The release gate refuses a commit that is not main's head, and refuses
  unless main's newest CodeQL analysis is of the commit being released.
- `guardana-gateway` waited at start, with no listener bound, on an upstream
  that took the connection and never answered its initialization. The
  connect is now bounded by `upstream.list_timeout`, and the configuration
  reference says so.
- `runs open`, `runs close`, `runs list` and `supervise --runs` waited without
  a bound for another operator command's lock while opening the directory;
  their ten-second bound now covers the open too.
- `supervise` read a request whose events name two runs as one run's request.
  Such a request is now in doubt and confirms nothing.
- A floor store that stopped answering kept one call per policy poll waiting
  in the background; calls to it now take turns, so at most one waits.
- A raise of a policy floor could wait out its deadline while reads of the
  same floor directory in the same process ran back to back, since each read
  took the lock again before the raise next tried. Reads that start while a
  raise of the process waits now go after it; across processes the lock
  still favours no one.

## [0.10.2-alpha] - 2026-10-10

Fixes and release tooling from an outside audit of 0.10.0-alpha, with no new
feature: `react` no longer times a whole pass by its lock wait, the release
scans every binary it ships before attesting it, the website names the
published release rather than the next one, the repository's GitHub settings
have a read-only check, and a pause file replaced during a read is read
again. 0.10.1-alpha was tagged with most of these changes and never
published: its release job stopped at the new image scan.

### Added

- The release scans every binary it ships before anything is attested or
  published: each binary of every archive and the image's binary for
  linux/amd64 and linux/arm64, with `govulncheck` in binary mode
  (`scripts/scan-binaries.sh`). A known vulnerability, or a scan that could
  not run, stops the release; the dry run scans its archives and image too.
- An issue template for a report from trying it with your own MCP client and
  server.
- [docs/reference/versions.md](docs/reference/versions.md) lists every format
  a user writes or reads with the version this release writes, the versions it
  reads and its stability, held to the code's constants by a test. The wire
  contract's `1.0` is the one stable format; the product is still 0.x.

### Changed

- The website names the published release, which `docs/docs.json` sets once a
  release is out, rather than the newest dated section of this file, and each
  page's footer links that release's documentation at its tag
  ([ADR-0049](docs/adr/0049-the-site-names-the-published-release.md)). The site
  had named 0.10.0-alpha a day before it was published.
- The home page leads with what runs today, a gateway that decides MCP tool
  calls, states what it does not cover, and says what each planned task
  brings. It no longer says the product watches by default: the enforcement
  mode has no default
  ([ADR-0032](docs/adr/0032-the-enforcement-mode-has-no-default.md)).
- The repository's GitHub settings are declared once, in
  `scripts/lib/github-settings.sh`: `scripts/github-bootstrap.sh` applies them,
  and `scripts/github-settings-check.sh` compares them with GitHub without
  writing (rulesets, required checks, bypasses, who holds maintain or admin,
  labels and milestones), exiting 1 on drift and 2 when something could not be
  read. Two approvals and code-owner review now also cover `adapters/authzen/`
  and `adapters/mcp/`; the paths are spread over rulesets of at most 15
  patterns each, GitHub's limit per reviewer, which the bootstrap checks
  before it writes anything. Milestones follow the roadmap, and labels use
  GitHub's `good first issue` and `help wanted`.
- CI's quality job may run 45 minutes; its fuzz smoke alone took 14 of the 30
  it had.

### Fixed

- A plane reading the pause file while a writer replaced it, as
  `guardana-control pause add` and `remove` and most editors do, turned the
  pause state unknown for a poll interval and blocked every call meanwhile. A
  read that finds the file replaced between judging its name and opening it
  now starts again, up to three times in all, with every check each time; a
  link swapped in is still refused and a file replaced at every attempt is
  still unknown.
- The release job's image scan pulled every platform of the image by the
  index's digest, which Docker's default image store refuses for a second
  platform ("cannot overwrite digest"), so 0.10.1-alpha's release stopped
  before it attested or published anything. Each platform is now pulled by
  its own manifest's digest.
- `react` gave its whole pass the ten seconds meant for waiting on another
  writer's lock, so a pass over a list near its bound, judged again before
  each line, could end with `context deadline exceeded` while no other writer
  ran. Each line now waits up to ten seconds for the lock and nothing else is
  timed. A wait that runs out, or an interrupt, now ends the pass after the
  lines already written; `react` prints them and its count line, then exits 1.
  Once the list refuses a line for its bounds, `react` names every later
  finding as not written without taking the lock again, so a long pass over
  a full list no longer shuts out `stops lift`.

## [0.10.1-alpha] - 2026-10-09

Tagged and never published: the release job stopped at its new image scan
before it attested or published anything. Its changes are listed under
0.10.2-alpha.

## [0.10.0-alpha] - 2026-10-08

One supervised run is now whole. A procedure of schema `0.2` names the
resources its steps bind, the exceptions it allows and how a run's children
are judged; `supervise` reports a resource outside the run, a denied action
retried in another form and an exception taken, judges a run's tree, and
draws one run as a static page. A finding is confirmed only on the named
run's own calls, so no run can get another one stopped, and a child run can
now be stopped on its own. `procedure lint` and `procedure test` check a
procedure with cases, and `findings export` reads the findings log with a
cursor. The fixes come from an audit of this release's own changes.

### Security

- Built with Go 1.27.2, which fixes GO-2026-6599, GO-2026-6600, GO-2026-6603,
  GO-2026-6604, GO-2026-6605, GO-2026-6607, GO-2026-6608 and GO-2026-6610 in
  `crypto/tls`, `net/http` and its HTTP/2 code, `html/template`,
  `mime/multipart` and `os`; `govulncheck` found the plane's calls reaching
  the HTTP/2 ones under 1.27.1.

### Added

- Procedure schema `0.2`, read beside `0.1`
  ([ADR-0047](docs/adr/0047-a-procedure-states-its-exceptions-resources-and-children.md)).
  `bindings` name the resource type each binding holds and `binds` ties a
  step or an allowed tool to one; `exceptions` waive one rule for one step or
  tool, on a granted approval, a failed step or a reason code; `children` is
  `inherit`, which judges a root run and its whole tree, or `separate`, which
  judges one run's own calls and lists its children. A rule that may stop a
  run is waived only on an approval. A `0.1` document reads as before, with
  the same digest and the same confirmed findings.
- Under a `0.2` procedure `supervise` reports `RESOURCE_OUTSIDE_RUN` when one
  binding's calls carry more than one resource, and
  `DENIED_ACTION_RETRIED_ARGUMENTS`, `_RESOURCE` and `_AROUND` when a policy
  denial is followed by the same tool with other arguments, another tool or
  upstream on the same resource (not a read after a denied non-read), or a source's report of the denied tool that no plane
  call joins. An exception taken raises `EXCEPTION_TAKEN`, never stronger than
  the finding it waived. A finding names the run whose call it rests on, a
  child included, and the report lists the run tree.
- A child run can be stopped. `react` writes a stop for a confirmed finding
  about an open child of the finding's tenant, and a plane refuses that
  child's next call while its parent and siblings run on.
- `guardana-control findings export` writes the findings log with a cursor,
  in the format `guardana.control.findings-export` `0.1`, up to the last
  write a report closed
  ([ADR-0048](docs/adr/0048-one-run-drawn-as-a-page-and-findings-exported-with-a-cursor.md)).
  A log this release creates starts with a header holding a random `log_id`,
  which its cursors bind to; an older log is known by its first line.
- `guardana-control procedure lint` prints a procedure's id, version, digest,
  children mode and each rule with its version and whether it may stop a run;
  `procedure test` runs a document of cases against it and passes a case only
  on an exact match ([guide](docs/guides/test-a-procedure.md)).
- `supervise --view <file>` draws the run as one static HTML page: the
  expected steps beside the calls observed, each marked enforced, decided not
  enforced, observed, exception or approval, blocked or not seen, by shape and
  line as well as colour. It shows each finding's calls and their neighbours,
  or with `--view-all` every call up to a bound
  ([run view](docs/reference/run-view.md)).

### Changed

- Every reader of a route (`route sign`, `react`, a plane at start, `doctor` and
  the `stops` commands) refuses one that names a rule or a rule version outside
  the six whose finding may stop a run: `REPEATED_DENIAL`,
  `STEP_OUTSIDE_PROCEDURE`, `DEADLINE_EXCEEDED`, `RESOURCE_OUTSIDE_RUN`,
  `DENIED_ACTION_RETRIED_ARGUMENTS` and `DENIED_ACTION_RETRIED_RESOURCE`, each
  at version `1`. Only `route sign` checked a route's rules before, so a route
  signed by other means could name any rule.
- A finding record that carries a run on its event references, a count of
  references left out, a children mode or a run tree is schema `0.2`, and a
  0.9 reader refuses it by name. Read a findings log this release writes with
  this release's `notify` and `react`.
- `supervise` reads from the runs directory only the run's own tree, so a
  directory holding more than 1000 runs no longer refuses a supervision.
- `supervise` counts a source as heard only from import reports of its
  descriptor's tenant and project, as `coverage` does, and bounds each span
  walk on its own as well as in total. Either can move a finding below
  `CONFIRMED`; a changed verdict is a new record, and so a second alert.
- `STEP_OUT_OF_ORDER` and `CONTINUED_AFTER_FAILURE` are version `2`. Two
  proposals of one instant are now untold even within one export, since a
  plane ships several batches at a time, so a finding that rested on their
  place in the export is indeterminate. The rule version is part of a
  finding's id, so supervising a run again writes their findings as new
  records and alerts again. Neither may stop a run; the six that may stay at
  version `1`, so a route signed before still holds.

### Fixed

- A finding that rests on many events, such as ten thousand denials, was past
  the log's line bound and refused the whole write. It now cites ten
  references, the most doubtful first, and counts the rest; its verdict is
  still weighed over all of them.
- Under a `0.2` procedure judging a run's tree, one run's calls could confirm
  a finding against another: a child's denial made the root's later call a
  confirmed retry, a child's probe of another order confirmed
  `RESOURCE_OUTSIDE_RUN` on the root, and a closed child took the tree's
  `REPEATED_DENIAL` and deadline. A finding is now confirmed only on the named
  run's own calls (a retry by a descendant of the denied run included); one
  that needs another run's call is suspected at most and stops nothing. Each
  run's deadline is still timed from the tree's first event, which may be
  another run's.
- The retry rules turned themselves off past about a thousand denials; they
  now judge every denial. A tree is bounded at 400 runs, where its report
  still fits the log's line.
- `DENIED_ACTION_RETRIED_AROUND` read as checked with a source never heard,
  silent or not read, and so did `STEP_OUTSIDE_PROCEDURE` when a span walk ran
  out of steps; both read not checked now, and `procedure test` compares the
  sources a case expects to be unheard.
- A rule that is never confirmed could be recorded as confirmed; it is capped.

## [0.9.0-alpha] - 2026-10-07

A confirmed finding can now stop the run it is about. An operator signs a
route that says which findings may stop a run and which key lifts a stop,
and starts a stop list; after `guardana-control supervise`,
`guardana-control react` writes a stop for each deterministic, confirmed
finding the route allows about an opened run that is still open. A plane
configured with the route refuses that run's later calls, and no other
run's, and blocks every call while it cannot read or trust the list. A call
already running is not cut, and only a lift signed with the route's lift key
ends a stop while a plane runs. The refund example shows it on a live plane
with two runs. The other changes and fixes come from an audit of 0.8.0, and
four of them matter on upgrade. The gateway refuses a configuration file
when it, or a directory or link on its path, belongs to an account other
than its own or root, when another account or its group may write it, or
when it has a second name: a checkout under a umask of 002 needs
`chmod g-w`, and a container's configuration has to be owned by the image's
user. An upstream that asks for more input ends the call as failed. A second
override of one tool is refused at start. `runs open --parent` refuses a
child whose expiry would pass its parent's.

### Added

- A confirmed finding can stop the run it is about
  ([ADR-0046](docs/adr/0046-a-finding-stops-one-run-through-a-signed-route.md)).
  An operator signs a route with `guardana-control route sign`, naming the
  procedures and rules whose findings may stop a run and the key that lifts a
  stop, and starts a stop list with `stops init`. `guardana-control react`
  appends a stop for each deterministic, confirmed finding the route allows,
  about an opened run that is open, and never lifts one; `stops lift`, signed
  with the lift key, ends a run's stops, and `stops list` shows them. A plane
  configured with the `reaction` keys checks the route against its own floor
  at start and reads the list every poll interval: a stopped run's later calls
  are refused `RUN_STOPPED` (45) and no other run's, and every call is blocked
  `STOP_STATE_UNAVAILABLE` (46) while the list cannot be read, shrinks, is
  rewritten or does not verify. A call already running is not cut, and a
  stopped run's children are not stopped. `doctor`, `/healthz` and `/metrics`
  report the route and the list; `examples/refund-supervision/` stops one of
  two runs on a live plane and lifts the stop.

### Changed

- The policy key and the freshness key, in the configuration and in
  `guardana-control policy renew`, are compared as points up to their sign:
  one private key signs for a point and its negation, so two keys that
  differ only there were taken as two authorities.
- An upstream that answers a call, a read or a prompt with `input_required`, or
  with input requests of any kind, ends that call as failed, with a fixed
  answer the gateway does not relay. The
  library had sent the same call to the upstream again on its own, up to ten
  times, for the one call the plane decided and recorded.
- A second override of the same tool on one upstream is refused at start. The
  last one won, so an `effect: READ` after an `effect: DELETE` classified a
  delete as a read.
- `guardana-control runs open --parent` refuses a child whose expiry would
  pass its parent's.
- The MCP adapter refuses an obligation that carries a parameter its type does
  not read, as the gateway already did; a non-advisory one stops the call. The
  obligations page lists the parameters each type reads.
- The gateway refuses a configuration file when the file, or any directory or
  link on its path, is owned by an account other than its own or root, or
  another account may write it (a sticky directory, or root's on a read-only
  mount, excepted), and a file with a second name. Its group may not write it
  either: a checkout under a umask of 002 needs `chmod g-w`. The file names
  the policy keys, the pause file and the credentials the plane sends, and was
  read whatever its owner and mode. A container's configuration now has to be
  owned by the image's user.
- Each agent connection gets a 64 KiB send buffer, so on Linux, as on macOS,
  the answer bound measures a slow client's progress in steps of that size.
  Linux grows a connection's buffer to megabytes, which cut off a client
  reading steadily but slowly.

### Fixed

- A plane whose policy floor is read back below the statement it confirmed,
  a copy restored from before its raise, counts the poll as refused under
  `floor` and logs it; it went unremarked.
- `guardana-control coverage` counts a span that claims two parents once, so
  a few dozen observations whose spans form a ladder of diamonds no longer cut
  a walk as past 65,536 spans. Counting such spans is bounded per source, and
  a count past that bound cuts the walk.
- The evidence-report example stops reading an endless line at the export's
  byte bound, and refuses a header without a well-formed source and a cursor
  that is not one of its file; the demo's `call.sh` exits 1 on an HTTP status
  that is not 2xx. The benchmarks page's argument sizes are what the
  benchmarks measure now, held by a test.
- A release refuses a commit while main has an open CodeQL alert of severity
  high or critical, and its verification requires a bill of materials for each
  archive, not one for all. The gate refuses lint ignore comments in the
  protocol files, compares the installed tools with their pins, and holds the
  CI job that runs it, the secret scan's configuration and the code owners of
  every guarded tree to what they must be.
- An agent that cancels a call no longer leaves its trail without a closing
  record, a held request open for the plane's life, or a sink failure counted
  for a sink that did not fail: once proposed, a call's records, its hold and
  its consume finish whatever the agent does.
- A call whose opened run the plane cannot read or name is blocked before the
  external decision point is asked about it.
- An approval or a rejection the store returns that does not check out (another
  major, another request time, no decision time or one outside the request's
  window, another id, a state that is not an answer) is recorded as the plane's
  own expired approval, never as decided. An agent that
  cancels before its approval is consumed spends nothing.
- `guardana-control observe export` judges the log as the reader does: a link,
  a file another account owns, one the group or others may reach, or one with
  a second name is refused; it was exported.
- An observation import refuses a write that would take the log past its
  1 GiB bound, which the reader then refused.
- Coverage counts a source's records only in the tenant and project its
  descriptor names; bounds each walk of a trace's spans on its own, walking a
  long chain once, and a walk cut at its bound reads not checked and exits 1,
  since an agent can cut one on purpose; and prints a join as not checked where the plane's
  record of that call does not validate, rather than as joined or as a call
  around the plane.
- Supervision tells no order between two steps whose proposals, in two
  planes' exports, carry the same time; the order of the `--evidence` flags
  decided it.
- `doctor` judges the approvals and hold journal directories for owner and
  mode as `run` does; it reported ok for a directory `run` refuses. It also
  names the bytes of a torn evidence tail it cut, and a floor directory that
  would not close is no longer ok.
- A scenario step whose arguments canon cannot hash compares the recorded
  proposal's hash with none, where it printed "not compared" and passed.
- The runs directory's reader refuses a string that is not valid Unicode. It
  read an unpaired surrogate or a bad byte as U+FFFD, so two different files
  could read as one record.
- A plane whose bundle and statement do not change judges its serial floor at
  every poll as a raise would, and counts a floor it cannot read, one holding a
  newer serial or another digest at its serial, and a clock behind it, as a
  refused poll; it read the floor only when a file changed.
- With an authenticator that names no user, the forwarded resource, template
  and prompt lists are refused as the tool list is.
- An approval whose own schema version is not of major 1 is refused when it is
  held, answered or read, and an answer dated after the moment it would be
  spent, or with no date, is not yet an answer.
- The hold journal, and the markers of the approvals and journal directories,
  refuse a member named twice, in another case or unknown, and the journal an
  expiry spelled otherwise than the plane writes it.
- The start's sweep of expired approval records says it is unmeasured when the
  directory holds more records than `approvals.max_records`; it gave a count
  as if it had read them all.
- The approvals page refuses an answer to an id an incomplete listing left out
  as unknown, where it said there was no such approval.

## [0.8.0-alpha] - 2026-10-06

One agent run can now be checked against the procedure it was meant to
follow. `guardana-control supervise` reads a plane's evidence export for a run
an operator opened, and the observations the agent's runtime reported for that
run, and writes findings that cite both. `guardana-control notify` hands each
alert to a program the operator names, and marks it delivered only once the
program accepts it, so a crash or a failure makes the next run hand it over
again. `guardana-control coverage` gives each path an operator declares one
state: enforced by a plane, decided but not enforced, observed by a source,
unknown, or not covered; where a source observed a call that no plane's export
records, it says so. None of these commands contacts a plane or changes a
decision, and a finding that rests on what the runtime reported is marked
suspected, not confirmed. An upstream answer that quotes a credential the plane
sends is replaced by a fixed answer from the plane, so the agent does not
receive the credential. On upgrade, two changes: a call that needs an approval
under a run an operator opened is held for the approval, where before it was
blocked; and a call refused as too large records the digest of its over-long
name or resource. Fixes from an audit of this release include: coverage took a
prompt or a resource read through the plane for the plane's record of an
observed tool call, and supervision let the runtime's own report of a step
count as the step. [docs/status.md](docs/status.md) says what is
`implemented` and what is `experimental`. Nothing here is a security boundary
yet.

### Added

- `guardana-control coverage` prints, for each path an operator declares in an
  inventory, whether a plane enforces it, decides it without enforcing it, a
  live source observed it, nobody can tell, or nothing covers it, and a
  standing row for the paths nobody declared
  ([ADR-0041](docs/adr/0041-coverage-per-declared-path.md),
  [ADR-0044](docs/adr/0044-coverage-judges-each-plane-and-joins-only-a-whole-export.md)).
  It reads the planes' configurations, source descriptors, observation logs
  and evidence exports, and contacts no plane. Against a whole evidence export
  it shows an observed call no plane recorded as a call around the plane, and
  exits 1 for it.
- `guardana-control supervise` checks one run an operator opened against a
  versioned procedure, from the plane's evidence export and the observations
  that claim the run, and appends findings with typed references to a
  findings log; `guardana-control notify` hands each alert to a program of the
  operator's, at least once, keyed on the finding's id
  ([ADR-0045](docs/adr/0045-one-run-is-supervised-against-its-procedure.md)).
  Six rules: repeated denial, a step outside the procedure, a deadline, a
  skipped required step, a step out of order, and a run that carried on after
  a failure. A finding resting on what the agent's runtime reported is
  suspected at most, and a skipped step is never confirmed. No plane reads a
  finding, and no finding stops a run. `examples/refund-supervision/` runs it
  on a live plane.

### Changed

- An upstream's answer, wire error, listed item or tool definition that quotes
  a credential the plane sends reaches the agent as a fixed answer, never with
  the upstream's text
  ([ADR-0042](docs/adr/0042-an-answer-that-quotes-a-configured-credential-is-withheld.md)).
  The plane looks for the credentials in its endpoints, headers and proxies,
  and, from 8 bytes, for query values and the variables a command upstream
  receives: as written, percent-encoded, JSON-escaped and in base64. A
  withheld `tools/call` success says the call ran; a read, a prompt or a list
  answers `-31103`; a tool whose definition quotes one is never listed. The
  closing record keeps the upstream's outcome and hash, with `withheld:` before
  its protocol status. `doctor` names the values too short to scan, and
  `/metrics` counts withheld answers.

### Fixed

- A call that needs an approval, under a run an operator opened, was blocked
  with `EVIDENCE_UNAVAILABLE` on a live plane instead of held: the run's expiry
  was judged at the call's first clock reading, which the kernel's later
  reading had already passed. A test clock that never moves had hidden it.
- An upstream could put the gateway's `_meta` namespace inside a content
  block, an embedded resource or a prompt message, where it reached the agent;
  it is now stripped from every `_meta` an upstream's result carries.
- A `tools/list` right after a manifest refresh could be answered with the
  list cached from the previous manifest.
- A call refused as too large records `overlong:sha256:` and the digest of its
  over-long action name or resource id in their place, so the recorded
  proposal validates
  ([ADR-0043](docs/adr/0043-a-refused-over-long-name-is-recorded-by-its-digest.md));
  both were left empty, which a validating reader refused.

## [0.7.0-alpha] - 2026-10-05

An agent runtime's OpenTelemetry GenAI traces can now be imported as
observations. `guardana-control observe import` keeps what each span reports
was done, by which source, when and how it ended, in an observation log;
`observe export` writes that log in the evidence export's shape. The record,
`guardana.control.observe.v1alpha1`, is outside any compatibility promise; it
keeps no prompt, output, argument or result, and the plane never reads it. A
call that carries W3C trace context records its trace and span ids, so its
evidence trail can be joined to the runtime's traces. On upgrade: a
configuration with a negative duration no longer loads, and `run` now exits 1
when it stopped uncleanly. An audit of the whole tree before the release
fixed defects, among them: an upstream's failure reached the agent and the
log with its endpoint, and any credential in it; a stop closed the evidence
under a call whose agent had dropped its connection, and exited 0; an HTTP
upstream's answer was read whole, whatever its size; a rewriting obligation
could send a call on a resource no decision covered; the approvals store
accepted another account's directory; and the commit gate could stamp a
commit that broke the wire contract. [docs/status.md](docs/status.md) says
what is `implemented` and what is `experimental`. Nothing here is a security
boundary yet.

### Added

- Observations: `guardana-control observe import` reads an agent runtime's
  OpenTelemetry GenAI spans (OTLP/JSON, conventions 1.41.0) for one source an
  operator describes, keeps what each span reports was done, by which source,
  when and how it ended, and appends
  it to an observation log; `observe export` writes the log in the evidence
  export's shape. The record is `guardana.control.observe.v1alpha1`, version
  `0.1`, outside any compatibility promise. No prompt, output, tool argument
  or result is kept, and reasoning is counted and dropped. An observation is
  testimony: the plane never reads one.
- A call to the MCP gateway that carries W3C trace context in
  `_meta.traceparent` records the trace id and the caller's span id in its
  envelope's `trace_id` and `span_id`, so a trail can be joined to the agent
  runtime's traces. A missing or malformed value leaves both empty and changes
  nothing else.

### Changed

- The plan follows [ADR-0039](docs/adr/0039-many-channels-into-one-core.md):
  MCP is one channel of several. The next milestone is one task under
  supervision across two channels, the plane and an agent runtime's
  OpenTelemetry traces, with a coverage map, findings, a local notifier and a
  stop of one run, before any public SDK. Extensions are planned as separate
  programs speaking versioned data contracts. The README and the website
  describe this plan, marked `planned` wherever nothing is built yet.
- The website's home page draws its three diagrams as cards and arrows in
  text, readable on a phone, instead of animated scenes and flowcharts.
- The website's header stays on one row on a phone and shows the newest
  release, which `make docs-gen` takes from this file. Documentation pages get
  a menu above the content on narrow screens, and a wide table scrolls inside
  itself instead of breaking words.

### Fixed

- A stateful listener near its `listener.max_sessions` cap no longer refuses
  an open while the previous open's answer is still being written: a session
  whose answer has begun is counted once, not twice.
- The gateway's configuration refuses a negative value for every duration
  key and names that key in the error. `approvals.ttl`,
  `approvals.retry_after`, `export.linger`, `export.backoff`,
  `export.max_backoff` and `list.ttl` accepted a negative value before, and a
  negative `policy.max_stale` was refused under another key's name.
- `policy renew` holds the signer floor directory's lock from the raise of
  the floor until its statement is written, so two renews of one bundle can
  no longer leave the older statement in `--out` while the floor holds the
  newer. Renews under different floor directories are not ordered. Waiting
  for the lock, opening included, ends after 10 seconds.
- An evidence line that does not decode is refused naming where it went wrong,
  never quoting the value or member name it held, so a sender cannot put a
  credential into the collector's log through a malformed line.
- `guardana-gateway doctor` names a command upstream's program and how many
  arguments it takes, never the arguments, which can carry a credential.
- The approvals store refuses a directory another account owns, as every
  other store already did, and a record that repeats a member. A record, a
  hold journal entry or a file whose filing failed after it was linked is
  unlinked again. An answer the plane spent before the failed filing is
  reported as filed. One already gone when it is unlinked is reported as of
  unknown outcome, never as not filed, and `approvals approve` and `reject`
  then say to list before answering again.
- The evidence spool refuses a segment or its quarantine that another account
  owns or the group or others may write, keeps every quarantined id so a crash
  cannot quarantine a record twice, syncs a repair before it continues, and
  refuses an append once its sequence is spent. The trail file's recovery cuts
  only a tail its writer could have left, and an export reads the line that
  would cross its byte bound no further than the bound.
- The `evidence-report` example refuses an export past 100 000 records and
  its trailer or 64 MiB after its header, and a trailer without
  `scanned_bytes` or with a `dedup_scope` other than `export`. The demo's
  servers do not start on a journal that is a link, a pipe, a file with a
  second name, or a file another account owns or may read or write.
- The MCP gateway answers an upstream failure that is not the upstream's own
  wire error, on a call, a read, a prompt or a forwarded list, with `-32603`
  `the upstream did not answer`, and logs a refresh failure by what failed:
  neither the agent nor the log sees the endpoint, which can carry a
  credential. A transport failure is printed and logged by its operation and
  a cause its error's type gives, never by its text, which can quote what the
  upstream echoed of the request, the Authorization header included; the OTLP
  exporter's log does the same for the collector. Run and doctor also
  withhold a refusal that quotes an endpoint's userinfo, raw, decoded or as
  the Basic credentials sent, its query or its fragment. An HTTP upstream's
  answer, other than an event stream, is read no further than 16 MiB, so an oversize answer fails the call instead of
  being held whole.
- A rewriting obligation that changes the member a tool's `resource_from`
  reads, or anything inside it when it is an object, a list or a boolean,
  aborts the call with `OBLIGATION_NOT_UNDERSTOOD` instead of sending
  it. A call nothing classifies is held to the rest of the envelope contract,
  and each name, client tag or resource id past the string bound is left
  off, so the proposal can still be recorded.
- A closing record the sink refused no longer forgets the held request, an
  OTLP request of many records is decoded in one pass, and a collector's
  answer of exactly 64 KiB is read as whole.
- `guardana-gateway run` and `dev` stop admitting calls when they stop and
  wait for every call admitted before, one whose agent dropped its
  connection included, on HTTP and stdio, and exit 1 when one was cut, a
  closing record was lost, even after the plane closed, or the plane did not
  close; `doctor` fails its `close` check, and a scenario whose
  plane did not stop cleanly could not run. The configuration, a scenario
  file and the trail it reads are read only as regular files, so a named pipe
  no longer holds them. A test case refuses `null` for a member that takes a
  string, a boolean or a list.

## [0.6.0-alpha] - 2026-10-03

A plane now takes its policy as current only on a signed freshness
statement, which `policy renew` writes, and keeps on disk the serial floor
that refuses an older bundle, so a restart cannot roll the policy back;
`/healthz`, `/metrics` and `doctor` say how fresh the policy is. An upgrade
needs five more configuration keys, a freshness key apart from the bundle's,
a floor directory that `policy state init` makes, and a statement renewed
within the budget: the first entry under Changed says how. A zero
`upstream.call_timeout` is now refused. `examples/evidence-report`, a Go
module of its own, follows the evidence export, reports what was decided and
why, and raises local alerts. An audit before the release fixed defects,
among them: a clock reading before 1970 let an expired delegation pass, and a
clock set back after a decision let an expired run or approval through; the
release gate counted a pull request run and could be passed by a tag named
`main`; the hold journal and the trail file accepted a directory or a file
another account owned; and a stateful listener kept any number of sessions
open. [docs/status.md](docs/status.md) says what is `implemented` and what is
`experimental`. Nothing here is a security boundary yet.

### Added

- `examples/evidence-report -state <dir>` follows a trail one export after
  another and raises local alerts: a JSON line each, appended to
  `<dir>/alerts.jsonl` and repeated on standard error, for a gap, a
  conflicting event, a lifecycle it cannot finish, an undetermined verdict, a
  block of the plane's own, an expired approval and its own bound. A repeated
  delivery, a crash and an outage neither lose nor repeat an alert, and it
  prints no field outside an allowlist
  ([guide](docs/guides/read-the-evidence-from-a-program.md)).
- `guardana-control policy renew` verifies a bundle under its public key,
  raises a signer's serial floor and writes a signed freshness statement for
  the bundle; it refuses a bundle below that floor
  ([ADR-0038](docs/adr/0038-a-signed-freshness-statement-and-a-serial-floor.md)).
- `guardana-control policy state init` makes a floor directory and a bundle
  id's floor, never replacing one, and `policy state reset` lowers a floor,
  recording the reason and the value it replaced.
- `/healthz` carries a `policy` object: `freshness`, one of `confirmed`,
  `unconfirmed` and `expired`, the confirmation and its expiry, the seconds
  left and what the plane's polls of its policy found. A plane whose policy is
  not confirmed answers `"status":"degraded"` with `200`; a halted plane still
  answers `halted` with `503`.
- `/metrics` carries `guardana_control_policy_freshness`,
  `guardana_control_policy_confirmation_seconds_left`,
  `guardana_control_policy_seconds_since_poll`, and counters of the
  policy's refusals by cause, bundles awaiting a statement, statements
  awaiting a bundle and withdrawals by a clock set back
  ([metrics](docs/reference/metrics.md)).
- `guardana-gateway doctor`'s `policy` line judges the floor, the bundle and
  the statement as a start would, without raising the floor, and fails for a
  statement missing, expired, dated ahead or naming another bundle, and for a
  bundle below its floor or at its serial with another digest.
- `listener.session_idle` sets how long a `stateful_http` session may sit idle
  before it ends, from one minute to a day; the default stays 30 minutes. A
  client that only listens on its GET stream is idle. Another listener kind
  refuses the key.
- `listener.max_sessions` caps a `stateful_http` listener's live sessions,
  from 1 to 16384, 1024 by default; an open past it is answered `503`, and a
  request whose body is still arriving holds no place. Another listener kind
  refuses the key. `/metrics` carries
  `guardana_control_adapter_sessions_live` and
  `guardana_control_adapter_sessions_refused_total`.
- `guardana-control policy explain` prints a `clock` line: `usable`, or why
  the clock stopped the decision.

### Changed

- **Breaking:** a plane's configuration needs five more keys:
  `policy.statement_file`, `policy.state_dir`, `policy.freshness_key_id`,
  `policy.freshness_public_key` and `policy.poll_interval`. A configuration
  without them is refused at start, naming the first key it lacks. The
  freshness key may not be the bundle's key; `state_dir` must be a directory
  `policy state init --kind plane` made; `poll_interval` is at least `1s` and
  shorter than `policy.max_stale`. No setting keeps the old behaviour. To
  migrate, run the first three commands where the keys live and the last on
  the plane's host, then set the five keys and keep renewing the statement
  within the budget ([run the gateway](docs/guides/run-the-gateway.md),
  [ADR-0038](docs/adr/0038-a-signed-freshness-statement-and-a-serial-floor.md)):

  ```
  guardana-control policy keygen --out freshness
  guardana-control policy state init --kind signer --bundle-id <id> signer-floors
  guardana-control policy renew --key freshness/signing.key --bundle <bundle> \
      --bundle-public-key <bundle key dir>/signing.pub --floor signer-floors --out <statement>
  guardana-control policy state init --kind plane --bundle-id <id> <state_dir>
  ```

- A plane's policy is confirmed only by a freshness statement bound to its
  bundle, never by installing the bundle again. The plane reads the bundle and
  the statement every `policy.poll_interval`, installs a newer bundle only with
  its statement, and refuses every bad replacement without moving the
  confirmation. Without a statement in its budget it decides every call
  `POLICY_STALE`, from the start or once the budget runs out, until a renewal
  arrives; a restart no longer resets the budget. A wall clock set back more
  than a second withdraws the confirmation until it is back and a statement
  issued after the withdrawal arrives.
- A plane's serial floor is kept on disk: a start onto a bundle below it, at
  its serial with another digest, or above it without a statement is refused,
  naming both serials.
- `/healthz` leaves out `bundle.confirmed_at` while no statement confirms the
  bundle.
- `dev` makes the plane's floor directory, writes the bundle's freshness
  statement under a second key held only in memory and renews it every third
  of the budget, sooner when the poll interval asks for it, so a session or a
  scenario past the budget stays fresh. It prints `statement`, `state_dir`,
  `freshness_key_id`, `freshness_key` and `renewal`, and no longer `stale_at`.
- `scenario run` refuses a plane whose policy is not confirmed.
- `POLICY_STALE`'s summary names an unconfirmed policy and a clock the plane
  cannot judge by too; its identifier and number are unchanged.
- `examples/evidence-report` prints a `block` column after `reasons`: the
  decision on the request's `ACTION_BLOCKED`, `=` when it is the kernel's, so a
  call the plane blocked itself, paused or unclassified, shows why. Every later
  column moves one to the right.
- `examples/evidence-report` is a Go module of its own, `example.com/evidence-report`,
  which reaches this repository's generated wire contract and nothing else of it;
  build it with `go -C examples/evidence-report build -o "$PWD/bin/" .`
  ([ADR-0037](docs/adr/0037-an-evidence-consumer-in-a-module-of-its-own.md)). Every
  Go target of the gate runs once per module.
- The release workflow refuses a tag whose commit is not main's head or an
  ancestor of it, or has no successful CI and Security run started by a push
  to `main` of exactly that commit: a pull request run never counts, a commit
  that is not on main never passes, a tag named `main` included, and a listing
  longer than one page is refused. Its dry
  run takes the version the tag will carry, makes the same check and prints
  that version's release notes.
- The configuration refuses a negative `upstream.call_timeout`,
  `upstream.list_timeout`, `pdp.timeout` or `export.timeout`, naming the key,
  and a zero `upstream.call_timeout`, `pdp.timeout` or `export.timeout`. A
  negative `upstream.call_timeout` left upstream calls without a bound and
  dropped an obligation's shorter timeout too; the other three were refused
  only later, at start, without the key. A configuration that set
  `upstream.call_timeout: 0` for no bound sets a positive one, `30s` by
  default. `upstream.list_timeout: 0` still means the adapter's own 30
  seconds, which `doctor` now prints.
- `guardana-gateway doctor`'s `policy` line and `run`'s first line say whether
  `policy.fail_open_read` lets a read run while the policy is unavailable.

### Fixed

- `runs list` and `runs close` no longer make an empty directory a runs
  directory; they refuse it, and only `runs open` makes one. A temporary file
  left by a crash while `runs open` made the directory no longer makes every
  later command and plane refuse it.
- The evidence spool now refuses a segment or its quarantine log that is a
  link, has a second name or was replaced since the spool listed or created
  it, for appends, reads and truncation alike. A named pipe at a segment's
  name is refused rather than waited on.
- The evidence spool reaches every file through the directory it checked and
  locked at start, so a directory renamed or replaced under `evidence.dir`
  receives no segment. Refusing a segment with a second name, it gives the
  device and inode, so `find -inum` finds the other name. A quarantine log
  whose directory entry could not be synced is synced by the next append to it.
- An upstream's JSON-RPC error to a `resources/read` or `prompts/get` keeps
  every number in its data exactly as sent when the plane strips a key under its
  namespace; an integer past 2^53 or a long decimal was rounded.
- An HTTP listener refuses a request whose body has not arrived within 30
  seconds and, for any request that carries a body, cuts the answer when
  64 KiB of it cannot reach the client within 30 seconds, so neither a client
  trickling its body nor one that stops reading holds a connection and a
  handler; a slow client that keeps reading gets the whole answer. A session's GET stream is not bounded.
- The plane's listener and health address close a kept-alive connection that
  sends no next request within two minutes.
- The plane strips a key under its namespace from an upstream's `_meta` and
  error data in any letter case, since a client may match keys to its own
  fields without regard to case.
- `guardana_control_policy_refresh_refused_total` counts a refusal the build
  cannot name under `cause="unknown"` and a bundle the plane's holder fails to
  load under `bundle_invalid`; both were counted under `floor`, which now means
  only a floor that could not be read or raised, a raise that timed out
  included.
- A freshness statement that expires while the plane reads it is refused
  under `statement_expired`, and nothing is raised or published; it was
  published already expired, raised the floor and counted as a confirmation.
- A shaped `tools/list` answer is cached under the policy bundle it was shaped
  under, so a list shaped under one bundle is no longer served once another
  is in force.
- The health listener bounds a whole request at 30 seconds, so a trickled
  body no longer holds a connection.
- An answer write that moves no bytes fails instead of being retried without
  end.
- The hold journal and the trail file refuse a directory or a file another
  account owns, and a platform that names no owner; the hold journal reaches
  its entries only through the directory it opened and refuses one swapped in
  at its name later. A plane no longer starts over a journal directory another
  account owns, and `collect --out` refuses a path that names no file, such as
  one ending in a separator.
- A clock reading before 1970, the zero time among them, after 9999, or
  earlier than the verified time, the latest `issuedAt` of a
  statement it confirmed or of its floor, no longer lets the kernel decide:
  the call is `INDETERMINATE` with `POLICY_STALE` and blocks on every effect
  class, fail-open reads included, and `/healthz` reports a confirmed policy
  `expired`. Such a reading let an expired delegation pass and could make a
  bundle confirmed at the zero time read as fresh. Before it hands out an
  approved or run-bound call, the plane treats as expired a reading outside
  1970 to 9999 or earlier than one the call already relied on or than the
  approval's `requested_at`, so a clock set back after the decision no longer
  runs an expired call, and a resume refused this way no longer spends its
  approval.

## [0.5.0-alpha] - 2026-10-02

An author can now see why a call got its decision: `policy explain` names the
rules that matched and the fields a rule could not read. Two starter policy
packs, read-only and approval-for-writes, come with cases that show what they
decide. A guide puts the plane between an MCP client and a server already in
use. An audit before the release fixed defects, among them: a call the agent
cancelled could lose its closing record, and enough of them blocked every later
call; other accounts could write the evidence directory; a configuration
refusal printed a header credential; and some MCP clients refused the plane's
answers as schema errors. [docs/status.md](docs/status.md) says what is
`implemented` and what is `experimental`. Nothing here is a security boundary
yet.

### Added

- `guardana-control policy explain <case>` decides one case as `policy test`
  does and says how: the decision's verdict, action, mode, policy digest and
  codes, what the kernel found before the policy, and a line per rule, matched,
  undetermined with the field it could not read and the input that field
  lacked, or not matched on the fields that failed. It reads the kernel's own
  evaluation, so it never describes a decision the kernel would not make for
  the same case
  ([ADR-0036](docs/adr/0036-policy-explain-reads-the-kernels-own-evaluation.md),
  [reference/policy-explain.md](docs/reference/policy-explain.md)).
- Two starter policy packs under `examples/starter-packs/`, read-only and
  approval-for-writes, each a document with allow, deny and unknown cases, and
  a page that says what each assumes about the plane and leaves unguarded
  ([reference/starter-packs.md](docs/reference/starter-packs.md)).
- A guide that puts the plane between an MCP client and a server already in
  use, and a profile for the MCP project's reference filesystem server that
  classifies its 14 tools and holds every write for approval
  ([guides/connect-an-existing-mcp-setup.md](docs/guides/connect-an-existing-mcp-setup.md)).

### Fixed

- A `tools/call` the plane blocked or held for a tool that declares an output
  schema reached the agent as a schema error from any client that checks
  structured content, the MCP project's own TypeScript client among them,
  instead of `APPROVAL_PENDING` or the block's codes. The plane's own answers
  now carry their fields in the result's `_meta` under its namespace and no
  structured content.
- A configuration value the reader refused (a flow character, an unknown
  escape, an unclosed quote) was printed in `doctor`'s and `run`'s refusal,
  credentials included: an `export.headers` or `pdp.headers` value, the
  `pdp.proxy`, an endpoint with userinfo. Those are now named without the
  value.
- The evidence spool took a directory other accounts could write, or another
  account owned, and appended through a link put at a segment's name. It now
  refuses both, as the approvals, runs and pause directories do, and opens
  every segment without following a link.
- The configuration reader kept a tag (`!!str x`) or a single-quoted value
  (`'acme'`) as text, marks included, so a tenant id written `'acme'` matched
  no run and no rule. Both are now refused; quote a value with double quotes.
- A call the agent cancelled after the plane handed it out lost its closing
  record: the trail stopped at `ACTION_STARTED`, material calls halted, and the
  spool kept the call's reservation, so enough cancelled calls blocked every
  call until a restart. The closing record is now written whatever the agent
  does.
- A stateful HTTP session was never ended, so sessions a client opened and
  abandoned held the plane's memory until it stopped. A session idle for 30
  minutes now ends.
- A `shorten_timeout` obligation whose `ms` a duration cannot hold wrapped
  when converted, and the call ran with no bound or with one nobody wrote. It
  is now refused like a non-positive `ms`.

## [0.4.0-alpha] - 2026-10-01

An operator can now open runs for an agent, and a plane with `runs.dir`
accepts a call only under a run token that resolves: two runs of one agent
keep their flow state apart, and a run's flow state survives a restart. A
plane without `runs.dir` behaves as before. A stdio plane no longer writes its
start lines into the protocol stream.
[docs/status.md](docs/status.md) says what is `implemented` and what is
`experimental`. Nothing here is a security boundary yet.

### Added

- Runs an operator opens
  ([ADR-0034](docs/adr/0034-a-run-the-operator-opens-has-an-identity-of-its-own.md)):
  `guardana-control runs open`, `close` and `list` over a runs directory, and
  `runs.dir` on the plane, under which every call needs a run token, in the
  `Run-Token` header on HTTP or from `run --run-token-file` on stdio. Two
  runs of one agent keep their flow state apart, a run opened under a parent
  shares the flow state of the parent's top-level run, the state survives a
  restart, and a held call resumes only from its own run. A refused token is
  answered with HTTP 401 or the JSON-RPC error `-31102`, and the refusals are
  counted by cause. A plane without `runs.dir` is unchanged.

### Changed

- The release job waits for a maintainer to approve it in the `release`
  environment before it builds; [RELEASING.md](RELEASING.md) has the step.

### Fixed

- A plane with a stdio listener wrote its start lines, the mode and the count
  of held calls lost to a restart among them, to standard output, which is the agent's protocol stream,
  so a client's first read failed; they now go to standard error.

## [0.3.0-alpha] - 2026-10-01

A configuration must now name its enforcement mode: one that relied on the
`OBSERVE` default no longer loads. The demo now starts with
`dev --decision-point=silent` and needs a system with process groups. A
resource prefix now refuses the dot segments, percent escapes, queries and
fragments that let an id leave it; evidence no longer carries previews; and a
result that cannot be hashed is recorded as `UNKNOWN`, not as a success. New
are a demo archive that runs without Go, an evidence export another program
resumes by cursor, and the documentation on the website.
[docs/status.md](docs/status.md) says what is `implemented` and what is
`experimental`. Nothing here is a security boundary yet.

### Changed

- `mode` has no default: a configuration that names no enforcement mode is
  refused at load instead of starting a plane in `OBSERVE`, which stops nothing
  its policy decides. Add `mode:` to a configuration that relied on the
  default ([ADR-0032](docs/adr/0032-the-enforcement-mode-has-no-default.md)).
- The demo's decision point no longer listens on the fixed port
  `127.0.0.1:18213`, so demos run side by side: start the demo with
  `dev --decision-point=silent`, which the old command lacks and now needs.
  `dev` refuses a system without process groups before it starts anything.

### Added

- A website for `control.guardana.dev` in `site/`: one static page with
  no script and nothing loaded from another host, whose diagrams
  `make docs-gen` draws from README's, and the project's mark in the
  README header ([ADR-0030](docs/adr/0030-a-static-website-drawn-from-the-repository.md)).
- The documentation on the website: every page, record, the roadmap and
  the changelog rendered under `control.guardana.dev/docs/` by
  `make docs-gen`, with links, anchors and diagrams that mean there what
  they mean on GitHub, and a check that fails when a page and its rendering
  drift ([ADR-0031](docs/adr/0031-the-documentation-is-served-on-the-website.md)).
- A demo archive per platform, `guardana-control-demo_<version>_<os>_<arch>.tar.gz`,
  that runs the tutorial and every scenario without Go or a checkout; each
  release runs its scenarios from the linux/amd64 archive before it is
  published
  ([ADR-0033](docs/adr/0033-a-demo-archive-a-release-user-runs-without-go.md)).
- `dev --decision-point=silent`: a decision point on a port `dev` binds and
  never answers, so a rule reading `external` is undetermined with
  `PDP_TIMEOUT`.
- `guardana-gateway trail export`: a trail file in a versioned format another
  program reads, with a cursor to resume from, a record for every line it
  cannot read, and a trailer; `examples/evidence-report` rebuilds each call's
  lifecycle from it without importing the project's internals
  ([ADR-0035](docs/adr/0035-a-versioned-evidence-export-and-a-bounded-query.md)).

### Fixed

- A `restrict_resources` obligation with a `prefix` let a resource id such
  as `/srv/data/../../etc/passwd`, `/srv/data/%2e%2e/etc` or
  `https://api.example/pub/..?x` through; under a prefix, an id holding a
  segment of dots, an empty segment, a backslash, a `%`, a `;`, a `?`, a `#`
  or a byte outside printable ASCII is now refused.
- The plane recorded whatever preview an adapter put on a call's arguments or
  its result; every event now reaches the sink without previews, as capture
  is off.
- A tool result that could not be encoded was recorded as a success with no
  hash; it is now `UNKNOWN`, with the protocol status `unhashable`.
- An approver's answer succeeded beside a consumed or not-resumed record it
  could not read; the store now refuses it and takes the answer back.
- An approver whose answer the plane spent between the approver's write and
  its check was told the approval had been consumed; it is now told the
  answer was filed, and any other consumed record still refuses it.
- The collector kept the argument and result previews another producer sent;
  it now clears them before the trail file holds an event. A trail file that
  already holds such an event reads a copy sent again as other content.
- A pending call told the agent to retry after 0 seconds when
  `approvals.retry_after` was under a second; the hint now rounds up to whole
  seconds.
- A scenario stopped as one that could not run when the plane's read of its
  pause file ran late on a busy machine and `/healthz` briefly reported the
  pause state stale; the runner now reads it again until its timeout, and any
  other unknown cause still stops it.

## [0.2.0-alpha] - 2026-09-28

The second release. It fixes how an approval's expiry is kept, how much
of the plane a stdio upstream is handed, where a plaintext export may go,
and how numbers and uncertain results are recorded. It adds an image of
the gateway beside the archives, and pages that say what the plane
protects, what it records and which failures it survives.
[docs/status.md](docs/status.md) says what is `implemented` and what is
`experimental`. Nothing here is a security boundary yet.

### Added

- Reason code `APPROVAL_STATE_UNKNOWN` (44, `INDETERMINATE`): a lost hold
  whose approval the plane could not read or trust closes with it, where
  it closed as `APPROVAL_EXPIRED` before
  ([ADR-0027](docs/adr/0027-expiry-at-hand-out-and-an-unreadable-lost-hold.md)).
- A benchmark of the gateway round trip, and `scripts/bench.sh --publish`,
  which records a run from a clean tree, with its hardware and Go
  settings, in a tracked file under `bench/results/`
  ([docs/reference/benchmarks.md](docs/reference/benchmarks.md)).
- Each release is to publish `ghcr.io/guardana/control-gateway:<version>`
  for linux/amd64 and linux/arm64, signed keyless and with build
  provenance, its digest named in the release notes;
  [RELEASING.md](RELEASING.md) says how to check it and
  [docs/guides/run-in-a-container.md](docs/guides/run-in-a-container.md)
  how to run it.
- A page of the failures the plane is built to survive: the collector, the
  spool, the decision point, an upstream dying mid-call, the pause file
  and a restart with calls held, each with a test that runs the built
  binary against a real failure
  ([docs/reference/failure-modes.md](docs/reference/failure-modes.md)).
- A threat model and a privacy page: what the plane protects, from whom
  and where it stops; what a record holds, where it goes and how long it
  stays ([docs/concepts/threat-model.md](docs/concepts/threat-model.md),
  [docs/concepts/privacy.md](docs/concepts/privacy.md)).

### Changed

- A stdio upstream no longer inherits the plane's environment. It gets
  `PATH`, `HOME`, `LANG`, `LC_ALL`, `TMPDIR` and `USER`, each where the
  plane has it, and the variables its new `upstreams.N.env` list names;
  a name under `GUARDANA_CONTROL_` is refused, so the exporter's and the
  decision point's header credentials are no longer handed to it. An
  upstream that read any other inherited variable starts without it:
  list each one it needs, and `doctor` marks a listed name the plane's
  environment lacks
  ([ADR-0028](docs/adr/0028-a-stdio-upstream-gets-only-the-environment-it-is-given.md)).
- `export.allow_plaintext` admits a plaintext collector on a loopback IP
  literal only, as `pdp.allow_plaintext` already did and as
  [ADR-0020](docs/adr/0020-a-trail-and-counters-without-a-collector.md)
  states. A plaintext endpoint on any other host, a name such as `localhost`
  included, is refused at start.

### Fixed

- A tool whose definition holds a fractional number, such as
  `"default": 0.7`, is fingerprinted and can be classified, and a call
  whose arguments hold a fraction a double represents exactly is decided.
  The digest binds a number's value, so `1.0` and `1` digest alike, and
  every digest of arguments accepted before is unchanged
  ([ADR-0029](docs/adr/0029-exact-fractions-in-the-canonical-form.md)).
- A resumed call whose approval expired by the plane's clock before it
  was handed to the upstream is not sent: it is blocked with
  `APPROVAL_EXPIRED`, and the approval stays spent.
- A call whose answer the gateway could not read, or could not complete
  over HTTP (a malformed answer, a connection the upstream closed after
  reading the call, a 429 or 5xx status), is recorded with an `UNKNOWN`
  result rather than as the upstream's failure: whether it took effect
  is unknown.
- A decision point's answer that reaches the gateway after the call's
  deadline is a timeout (`PDP_TIMEOUT`), whatever its status and headers.
  Such an answer could be read as refused or as unavailable instead.

## [0.1.0-alpha] - 2026-09-25

The first public release. [docs/status.md](docs/status.md) says what is
`implemented` and what is `experimental`. Nothing here is a security boundary
yet.

### Added

- Wire contracts, frozen at `1.0`: eight protobuf files for the action
  envelope, the decision, approvals, results, events, findings, policy bundles
  and the shared types, with the generated Go. `pkg/contract` decodes them
  strictly, refusing unknown fields and undeclared enum numbers, and validates
  an envelope within stated bounds
  ([ADR-0002](docs/adr/0002-wire-contracts-and-versioning.md)).
- A canonical form for an action and the digest built on it, with golden
  fixtures ([ADR-0005](docs/adr/0005-canonical-action-digest.md),
  [ADR-0010](docs/adr/0010-digest-domain-separation.md)).
- Policy documents in `agent-policy/v1alpha1`, read as strict JSON; bundles
  signed with Ed25519 over the DSSE pre-authentication encoding; a three-valued
  matcher where `DENY` overrides; and the decision kernel with its fixed order
  and fail-closed table, under which `INDETERMINATE` never allows a material
  call ([ADR-0012](docs/adr/0012-policy-kernel-semantics.md)).
- `guardana-control`: `policy lint`, `test`, `keygen` and `sign`; `approvals
  list`, `approve` and `reject`; `pause init`, `add`, `remove` and `list`; and
  `console`, a page on the loopback that answers held calls and pauses
  ([ADR-0018](docs/adr/0018-keys-and-bundles-on-disk.md),
  [ADR-0019](docs/adr/0019-an-operator-can-pause-calls.md),
  [ADR-0023](docs/adr/0023-a-local-page-answers-through-the-directory.md)).
- `guardana-gateway`, an MCP gateway that decides each call before it reaches
  the server: `run` and `doctor`; the enforcement modes; approvals bound to one
  action digest and consumed once; obligations; a check that the executed
  arguments are the authorized ones; evidence kept in a local spool and exported
  over OTLP ([ADR-0013](docs/adr/0013-mcp-interception-approvals-and-modes.md),
  [ADR-0014](docs/adr/0014-evidence-spool-and-sinks.md),
  [ADR-0016](docs/adr/0016-approval-providers-and-the-lost-hold.md)).
- An external AuthZEN decision point that can veto what the signed policy
  allows, and never grant
  ([ADR-0017](docs/adr/0017-an-external-decision-point-can-veto.md)).
- `guardana-gateway collect` and `trail`, a trail file without a third-party
  collector, and `GET /metrics` in the Prometheus text format
  ([ADR-0020](docs/adr/0020-a-trail-and-counters-without-a-collector.md)).
- Run flow: the plane records whether a run took in untrusted input, so a
  policy's flow rule can block a later send to an untrusted destination
  ([ADR-0021](docs/adr/0021-a-run-carries-what-it-took-in.md)).
- `guardana-gateway scenario run`, which holds a live plane to
  `agent-scenario/v1alpha1` files, and `guardana-gateway dev`, one command for
  a local plane with its collector and approvals page
  ([ADR-0022](docs/adr/0022-scenarios-are-data.md),
  [ADR-0023](docs/adr/0023-a-local-page-answers-through-the-directory.md)).
- A demo, `examples/vulnerable-mcp-agent`, with seven scenarios, and
  [its tutorial](docs/get-started/try-the-demo.md).
- One quality gate, `make quality`, which CI runs on every push to `main` and
  every pull request, and a documentation structure the gate checks
  ([ADR-0015](docs/adr/0015-documentation-structure-and-checks.md)).
- Release archives for Linux and macOS on amd64 and arm64, with a CycloneDX
  bill of materials per archive, signed checksums and build provenance
  ([ADR-0025](docs/adr/0025-public-repository-merges-and-releases.md)).
- Governance: DCO sign-off, Conventional Commits, a security policy, a code of
  conduct, trademark terms and 25 architecture decision records, among them the
  independence of this project from Guardana
  ([ADR-0024](docs/adr/0024-control-and-guardana-are-independent.md)).

[Unreleased]: https://github.com/guardana/control/compare/v0.23.0...HEAD
[0.23.0]: https://github.com/guardana/control/releases/tag/v0.23.0
[0.22.0]: https://github.com/guardana/control/releases/tag/v0.22.0
[0.21.0]: https://github.com/guardana/control/releases/tag/v0.21.0
[0.20.0]: https://github.com/guardana/control/releases/tag/v0.20.0
[0.19.1]: https://github.com/guardana/control/releases/tag/v0.19.1
[0.19.0]: https://github.com/guardana/control/releases/tag/v0.19.0
[0.18.0]: https://github.com/guardana/control/releases/tag/v0.18.0
[0.17.0]: https://github.com/guardana/control/releases/tag/v0.17.0
[0.16.0]: https://github.com/guardana/control/releases/tag/v0.16.0
[0.15.0]: https://github.com/guardana/control/releases/tag/v0.15.0
[0.14.0]: https://github.com/guardana/control/releases/tag/v0.14.0
[0.13.0]: https://github.com/guardana/control/releases/tag/v0.13.0
[0.12.0]: https://github.com/guardana/control/releases/tag/v0.12.0
[0.11.0]: https://github.com/guardana/control/releases/tag/v0.11.0
[0.10.2-alpha]: https://github.com/guardana/control/releases/tag/v0.10.2-alpha
[0.10.1-alpha]: https://github.com/guardana/control/releases/tag/v0.10.1-alpha
[0.10.0-alpha]: https://github.com/guardana/control/releases/tag/v0.10.0-alpha
[0.9.0-alpha]: https://github.com/guardana/control/releases/tag/v0.9.0-alpha
[0.8.0-alpha]: https://github.com/guardana/control/releases/tag/v0.8.0-alpha
[0.7.0-alpha]: https://github.com/guardana/control/releases/tag/v0.7.0-alpha
[0.6.0-alpha]: https://github.com/guardana/control/releases/tag/v0.6.0-alpha
[0.5.0-alpha]: https://github.com/guardana/control/releases/tag/v0.5.0-alpha
[0.4.0-alpha]: https://github.com/guardana/control/releases/tag/v0.4.0-alpha
[0.3.0-alpha]: https://github.com/guardana/control/releases/tag/v0.3.0-alpha
[0.2.0-alpha]: https://github.com/guardana/control/releases/tag/v0.2.0-alpha
[0.1.0-alpha]: https://github.com/guardana/control/releases/tag/v0.1.0-alpha
