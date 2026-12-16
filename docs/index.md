---
title: Documentation
summary: Every page, grouped by the question it answers, and every decision record.
type: project
covers: [docs/**]
generated: scripts/gen-index.go
---

# Documentation

Rendered from every page's own frontmatter, the records and the reading paths
in `docs/docs.json`. Rebuild it with `make docs-gen`; an edit made here does
not survive the next run.

## Reading paths

### You run one MCP server

Put the plane in front of a server you use, decide its calls from a policy you can test, and know what happens when a part fails.

1. [Try the demo](get-started/try-the-demo.md)
2. [Connect an existing MCP setup](guides/connect-an-existing-mcp-setup.md)
3. [Starter policy packs](reference/starter-packs.md)
4. [Write and test a policy](guides/write-and-test-a-policy.md)
5. [Failure modes](reference/failure-modes.md)

### You evaluate its security

What it defends against, what each channel sees and keeps, what each mode enforces, how an approval binds, and what is measured.

1. [Threat model](concepts/threat-model.md)
2. [Channels](reference/channels.md)
3. [Privacy](concepts/privacy.md)
4. [Enforcement modes](concepts/enforcement-modes.md)
5. [MCP enforcement coverage](reference/mcp-coverage.md)
6. [Approvals and the held request](concepts/approvals-and-the-held-call.md)
7. [Failure modes](reference/failure-modes.md)
8. [Benchmarks](reference/benchmarks.md)
9. [Implementation status](status.md)

### You integrate a tool, a runtime or a sensor

Have a tool ask before it acts or a sensor report what happened, hold a client to the wire contracts and their conformance cases, and bring a runtime's hooks.

1. [Decide a tool of your own](guides/decide-a-tool-of-your-own.md)
2. [Watch an egress proxy](guides/watch-an-egress-proxy.md)
3. [Observations](reference/observations.md)
4. [Wire contracts](contracts.md)
5. [Adding a coding runtime's hooks](extending/runtime-profiles.md)

## Get started

- [Try the demo](get-started/try-the-demo.md): Start a plane in front of two vulnerable MCP servers, watch it allow a read, block a refund and hold an update for your approval, and read the trail.
- [Try the rest of the demo](get-started/try-the-rest-of-the-demo.md): On the demo's running plane, pause a server, read the counters, run the seven scenarios and make one fail on purpose.

## Guides

- [Authenticate the callers of an MCP listener](guides/authenticate-mcp-callers.md): Give each caller of an MCP HTTP listener its own bearer token, so a principal stop or pause names one caller instead of the whole plane.
- [Back up and restore a log](guides/back-up-and-restore-a-log.md): Back up a stopped trail, observation log or findings log and restore it to a new directory.
- [Back up and restore a plane](guides/back-up-and-restore-a-plane.md): Copy a stopped plane's floors, runs, pause file and stop list, and after a loss raise them back so no floor ends lower, every run is closed and no hold resumes.
- [Check a security-testing agent's calls against a scope you declare](guides/check-a-security-testing-agent.md): Test the policy (implemented). Check MCP calls through the plane, stop the run after four denials and compare proxy logs with the host list (experimental).
- [Compare a candidate policy](guides/compare-a-candidate-policy.md): Before signing a changed policy, decide your cases and a plane's evidence under both versions, and read what changes and what cannot be judged.
- [Connect an existing MCP setup](guides/connect-an-existing-mcp-setup.md): Put the plane between an MCP client and a server you already use, classify the server's tools, hold its writes for approval, and end in a local report.
- [Count controlled attempts](guides/count-controlled-attempts.md): Run the demo's attempt manifest, read what its victims received, and write a manifest of your own.
- [Decide a tool of your own](guides/decide-a-tool-of-your-own.md): Serve the enforcement API, classify your tools by name, and have a client ask before each call and report how it ended, under one policy and trail.
- [Keep two tasks apart](guides/keep-two-tasks-apart.md): Open a run per task in a runs directory, point a plane at it, and give each agent its token, so what one task took in never decides another's calls.
- [Let a decision point veto calls](guides/let-a-decision-point-veto.md): Point the gateway at an AuthZEN decision point, write the two rules that let it veto a scope, test what each answer does, and check the plane before it serves.
- [Read the evidence from a program](guides/read-the-evidence-from-a-program.md): Export a trail file in the versioned format, resume where the last export stopped, and rebuild each call's lifecycle without importing the project's internals.
- [Run the gateway in a container](guides/run-in-a-container.md): Run the release image of the gateway with Docker, with its evidence on a volume and its port reachable from the host alone.
- [Run the gateway](guides/run-the-gateway.md): Set up a plane's policy files, start the MCP gateway in OBSERVE, keep its policy confirmed, read its health, classify the tools it sees, and move it to ENFORCE.
- [Set up signed operators](guides/set-up-signed-operators.md): Lay out the accounts and directories of a signed plane, sign and renew its operator roster, revoke a key, and approve or pause as a named operator.
- [Sign a plane's trail](guides/sign-a-planes-trail.md): Make a plane's checkpoint key and floor, turn signing on, watch its integrity, and verify the trail from the collector.
- [Supervise and stop a run](guides/supervise-and-stop-a-run.md): Run the refund example by hand on a live plane, supervise the run against its procedure, read its page, and stop it on a confirmed finding.
- [Test a procedure](guides/test-a-procedure.md): Lint a procedure document, then prove what supervise finds with cases that state a run, its evidence and every expected finding.
- [Troubleshoot a plane](guides/troubleshoot-a-plane.md): Why a call was refused in OBSERVE, why an approval did not let a call run, why health says degraded with HTTP 200, and why a signed plane will not start.
- [Upgrade a plane from 0.17](guides/upgrade-a-plane-from-0-17.md): What every plane meets in 0.18, and how a signed plane signs its pause file, route and stop list again for its plane_id and carries its stops.
- [Upgrade a plane from 0.18](guides/upgrade-a-plane-from-0-18.md): What a plane meets in 0.19, the route's deadline and retry rules first, and the steps a signed plane adds for its records, inbox and stop list.
- [Upgrade a plane from 0.19](guides/upgrade-a-plane-from-0-19.md): Upgrade a plane's configuration, pause file, reaction route, stop list and observation and findings logs from 0.19 to 0.20.
- [Upgrade a plane from 0.20](guides/upgrade-a-plane-from-0-20.md): Upgrade a plane, its collector and its operator commands from 0.20 to 0.21.
- [Upgrade a plane from 0.21](guides/upgrade-a-plane-from-0-21.md): Upgrade a plane, its collector and its operator commands from 0.21 to 0.22, and roll back.
- [Upgrade a plane from 0.22](guides/upgrade-a-plane-from-0-22.md): Upgrade a plane, its collector, its operator commands and its enforcement clients from 0.22 to 0.23, and roll back.
- [Watch a plane without a collector](guides/watch-a-plane-without-a-collector.md): Run the collector the gateway binary ships, point a plane at it with its credential, read each request's trail in the segments it writes, and prune them.
- [Watch an egress proxy](guides/watch-an-egress-proxy.md): Have Envoy or Squid write their access log as JSON lines, import it as observations, and see in the coverage map the destinations the proxy logged.
- [Write and test a policy](guides/write-and-test-a-policy.md): Write an agent-policy/v1alpha1 document, lint it, prove what it decides with cases, sign it into the bundle a plane loads, and vouch that the bundle is current.

## Concepts

- [Which tools check AI agent tool calls against policy?](concepts/agent-tool-call-controls.md): A comparison of where tool call policies run, how people approve calls, what gets recorded, and how each product is deployed.
- [Approvals and the held request](concepts/approvals-and-the-held-call.md): What the enforcement point holds when a call needs an approval, what a retry must equal to resume it, and the ways a hold ends.
- [Architecture](concepts/architecture.md): The system in context, its containers, the request path from a proposed action to a decision and its evidence, the dependency rule, and where it is going.
- [Control and supervision](concepts/control-and-supervision.md): The 1.0 goal for connected observation, procedure checks and scoped reactions, with today's alpha and the three API roles kept explicit.
- [Enforcement modes](concepts/enforcement-modes.md): What each mode does with the kernel's decision, what it needs from an adapter, and which modes this build runs.
- [Evidence and the spool](concepts/evidence-and-the-spool.md): The trail every call leaves, the order its events may take, and how the spool keeps them on disk before an exporter sees them.
- [Glossary](concepts/glossary.md): One name per concept, as the pages and the code use it, with the symbol or path that defines each.
- [How a call is decided](concepts/how-a-call-is-decided.md): From a proposed action to one of five verdicts and the action enforced for it, including what happens when the kernel cannot decide.
- [The MCP gateway](concepts/mcp-gateway.md): How a tools/call becomes a decision, an authorized set of bytes and a trail, before the server sees it.
- [Observations, coverage, supervision and a stop](concepts/observations-coverage-and-supervision.md): How what a source reports, the coverage map, the supervisor's findings and a stop of one run fit together, and what each promises and does not.
- [Privacy](concepts/privacy.md): What the plane records about a call, where each record goes and who can read it, how long it stays, and that nothing goes to the project.
- [Signed operations](concepts/signed-operations.md): What is signed in Guardana Control, by whom, what each signature proves, what is not signed, and what a signature never proves.
- [Threat model](concepts/threat-model.md): What the plane protects, from whom, what it does about each attacker today with the code and the test behind it, and where it stops.
- [Where it fits](concepts/where-it-fits.md): When this project fits an agent's tool calls, when an authorization service, a model gateway or operating-system isolation fits instead, and how they combine.

## Reference

- [Attempt format](reference/attempt-format.md): Every member of an attempt manifest and an attempt report, how attempts run counts outcomes at the victim, and what it exits with.
- [Benchmarks](reference/benchmarks.md): What three calls on the authorization path and one tool call through the gateway cost on one machine, how they are measured, and what the numbers are not.
- [Channels](reference/channels.md): For each way an agent's actions reach the plane, what it sees, what it keeps, what it decides, what it enforces, and the bypasses that remain.
- [Claude Code hooks](reference/claude-code-hooks.md): What the claude-code hook profile covers, the hook settings it needs, what the bridge reads and answers per event, and the gaps it leaves.
- [Command line](reference/cli.md): The two binaries, what each prints as its help, and the exit statuses they share.
- [Configuration](reference/configuration.md): Every key the gateway reads, with its environment variable, kind, default, whether it is required and the spellings it takes.
- [The approvals page](reference/console.md): What guardana-control console serves, what it prints, what it refuses and what it cannot tell you.
- [Coverage of runs' egress](reference/coverage-runs.md): How guardana-control coverage --runs counts each run's egress connections from an egress proxy's authenticated callers, its rows and its exit status.
- [Coverage](reference/coverage.md): What guardana-control coverage reads, its inventory, the state of declared paths, undeclared egress hosts and executables, the join, and its exit status.
- [Outside detectors](reference/detectors.md): How an outside detector is admitted by an authority-signed descriptor, sends signed batches of findings, and where they land.
- [Dev mode](reference/dev.md): What guardana-gateway dev lays out, refuses, prints and stops, and how --scenario runs each scenario on a plane of its own.
- [Egress access log](reference/egress-access-log.md): The descriptor of an egress proxy's access log, how its lines map to connection observations, what is never read, each refusal, and the trust it claims.
- [Failure modes](reference/failure-modes.md): What a plane does when its collector, spool, decision point, upstream, pause file, stop list, freshness statement or clock fails, or it is killed holding calls.
- [Findings](reference/findings.md): The finding records and reports supervise writes to the findings log, and how react, notify and findings export read them.
- [Host process events](reference/host-process-events.md): The descriptor of a host process log, how its lines map to process observations, what is never read, each refusal, and the trust it claims.
- [Incident packages](reference/incident.md): How incident export packages one finding, group or run with each input stated complete, gapped or missing, and how presets and coverage lines feed it.
- [MCP enforcement coverage](reference/mcp-coverage.md): Per revision, transport and method, what the gateway enforces today and what it does not.
- [Metrics](reference/metrics.md): Every metric a plane answers on /metrics, with its type, its label, the statistic it reads and what it counts.
- [Notices and webhooks](reference/notices.md): How guardana-control notify formats notices for findings and held calls and posts them to a webhook.
- [Obligations](reference/obligations.md): The catalogue of obligation types a policy rule may name, the parameters each takes, and what the tree does with one.
- [Observation records](reference/observation-records.md): The descriptor of an observation record source, what its lines carry, how their ids are derived, and how refusals are counted.
- [Observations](reference/observations.md): The source descriptor and its kinds, what an import of OpenTelemetry GenAI spans keeps and drops, the observation log and its export.
- [Policy compare](reference/policy-compare.md): What `policy compare` reads, how it decides each case under two policies, its report and labels file, its counts, bounds and exit statuses.
- [Policy explain](reference/policy-explain.md): What `guardana-control policy explain` reads, every line it prints, which rule decided and which input a rule could not read, and its bounds.
- [Policy document format](reference/policy-format.md): Every member of an agent-policy/v1alpha1 document, the values each admits, the bounds, and the members of a policy test case.
- [Signed reaction](reference/reaction-signed.md): How a signed plane takes its route, stop list header and lifts from roster operators, holds them to a stop list floor, and which commands sign them.
- [Reaction](reference/reaction.md): The signed route, the stop list and the commands that write them, and how a plane refuses a stopped run's calls and reports its stops.
- [Reason codes](reference/reason-codes.md): Every reason code a decision may carry, with its number and the verdict it usually accompanies.
- [Finding reviews](reference/reviews.md): How an operator records the review state of a finding or a group of findings, signed or as a claim, and reads its history.
- [Advisories on agentic attacks](reference/risks/advisories.md): What the FBI, Google, and WorkOS reported, which parts apply to agents you run, and the tests and limits of the relevant controls.
- [OWASP Top 10 for Agentic Applications](reference/risks/owasp-agentic-top-10.md): The 2026 agentic risks, the tests that exercise Guardana Control's controls, the paths around them, and the remaining gaps.
- [OWASP Top 10 for LLM Applications](reference/risks/owasp-llm-top-10.md): The 2026 LLM risks, tests for effects on connected tools, and gaps in the model, its data, and the application that uses its output.
- [Run view](reference/run-view.md): The page guardana-control supervise --view draws for one run, what each mark on it means, and what the command refuses to overwrite.
- [Runs](reference/runs.md): The runs directory, what runs open, close, list and prune print and refuse, and what a plane with runs.dir does with a token.
- [Scenario format](reference/scenario-format.md): Every member of an agent-scenario/v1alpha1 document, how scenario run holds a live plane to one, and what it exits with.
- [Starter policy packs](reference/starter-packs.md): The read-only and approval-for-writes packs, what each decides, what it assumes about the plane, the cases that prove it, and what it leaves unguarded.
- [Supervision](reference/supervision.md): The procedure document, what guardana-control supervise checks for one opened run, its verdicts and its exit status.
- [Format versions](reference/versions.md): Every versioned file and message a user writes or reads, the version this tree writes, the versions it reads, and how stable each is.
- [action_envelope.proto](reference/wire/action_envelope.md): The messages and enums of action_envelope.proto as the compiled descriptor declares them, each field with its number, cardinality and type.
- [approval.proto](reference/wire/approval.md): The messages and enums of approval.proto as the compiled descriptor declares them, each field with its number, cardinality and type.
- [bundle.proto](reference/wire/bundle.md): The messages and enums of bundle.proto as the compiled descriptor declares them, each field with its number, cardinality and type.
- [common.proto](reference/wire/common.md): The messages and enums of common.proto as the compiled descriptor declares them, each field with its number, cardinality and type.
- [decision.proto](reference/wire/decision.md): The messages and enums of decision.proto as the compiled descriptor declares them, each field with its number, cardinality and type.
- [event.proto](reference/wire/event.md): The messages and enums of event.proto as the compiled descriptor declares them, each field with its number, cardinality and type.
- [finding.proto](reference/wire/finding.md): The messages and enums of finding.proto as the compiled descriptor declares them, each field with its number, cardinality and type.
- [result.proto](reference/wire/result.md): The messages and enums of result.proto as the compiled descriptor declares them, each field with its number, cardinality and type.

## Specification

- [Wire contracts](contracts.md): What the v1 messages are versioned by, what a receiver refuses them for, and how the evidence events chain.
- [Trail verification](spec/trail-verification.md): The checkpoint, its envelope, export and anchor, and how `guardana-gateway trail verify` judges evidence exports against signed checkpoints.

## Extending

- [Writing an adapter](extending/adapters.md): The internal seam a protocol adapter implements, the capabilities it declares, and the conformance each one owes.
- [Adding a coding runtime's hooks](extending/runtime-profiles.md): The profile a coding runtime's hook protocol is described by, what the hook bridge does with it, and what a profile needs before its page may claim anything.

## Project

- [Adoption and incident workflows](adoption-and-incident-workflows.md): Planned acceptance requirements for MCP setup, coding hooks, tool-definition review and incident review, and the one policy comparison was built against.
- [Delivery backlog](backlog.md): Planned work ordered by user value, with dependencies and observable acceptance checks.
- [Dependencies](dependencies.md): Every direct dependency and pinned tool of the module, why the standard library will not do, its licence and whether it sits in the request path.
- [Implementation status](status.md): What exists in this repository today, component by component, the one inventory every other page points to.

## Decision records

- [ADR-0001: Go, one pinned compiler version](adr/0001-language-and-toolchain.md): accepted
- [ADR-0002: Protobuf contracts, generated code committed](adr/0002-wire-contracts-and-versioning.md): accepted
- [ADR-0003: Structured predicates, deny-overrides, external PDP over AuthZEN](adr/0003-policy-model-and-external-pdp.md): accepted
- [ADR-0004: Evidence defaults to metadata; content capture is opt-in](adr/0004-evidence-and-privacy-defaults.md): accepted
- [ADR-0005: One canonical digest identifies an action](adr/0005-canonical-action-digest.md): accepted
- [ADR-0006: The product name is a working name and can be switched](adr/0006-product-name-switch.md): accepted
- [ADR-0007: Repository layout and the dependency rule for the decision path](adr/0007-repository-layout-and-dependency-rule.md): accepted
- [ADR-0008: Protected main, DCO, semver, releases built by CI](adr/0008-branching-and-release-policy.md): accepted
- [ADR-0009: Everything in this repository is Apache-2.0 and stays open](adr/0009-open-core-boundary.md): accepted
- [ADR-0010: The digest domain tag is fixed and carries no product name](adr/0010-digest-domain-separation.md): accepted
- [ADR-0011: Corrections to the v1 contract before it is first published](adr/0011-contract-corrections-before-publication.md): accepted
- [ADR-0012: How the built-in policy kernel decides](adr/0012-policy-kernel-semantics.md): accepted
- [ADR-0013: The MCP gateway intercepts a call before it happens](adr/0013-mcp-interception-approvals-and-modes.md): accepted
- [ADR-0014: Evidence goes to a local spool first, and the spool decides what blocks](adr/0014-evidence-spool-and-sinks.md): accepted
- [ADR-0015: The documentation is a checked structure](adr/0015-documentation-structure-and-checks.md): accepted
- [ADR-0016: An approver outside the plane answers, and a lost hold is closed](adr/0016-approval-providers-and-the-lost-hold.md): accepted
- [ADR-0017: An external decision point can veto what the signed policy allows](adr/0017-an-external-decision-point-can-veto.md): accepted
- [ADR-0018: A policy key and a signed bundle each have one format on disk](adr/0018-keys-and-bundles-on-disk.md): accepted
- [ADR-0019: An operator can pause calls, and a pause the plane cannot read blocks](adr/0019-an-operator-can-pause-calls.md): accepted
- [ADR-0020: A plane's trail can land in a local file, and its counters in /metrics](adr/0020-a-trail-and-counters-without-a-collector.md): accepted
- [ADR-0021: The plane keeps what each run took in, so a flow rule can fire](adr/0021-a-run-carries-what-it-took-in.md): accepted
- [ADR-0022: A scenario is data a live plane is held to](adr/0022-scenarios-are-data.md): accepted
- [ADR-0023: A local page answers through the directory](adr/0023-a-local-page-answers-through-the-directory.md): accepted
- [ADR-0024: Guardana Control and Guardana are independent](adr/0024-control-and-guardana-are-independent.md): accepted
- [ADR-0025: The public repository: who pushes, who merges, who releases](adr/0025-public-repository-merges-and-releases.md): accepted
- [ADR-0026: First value and readable evidence come before the supervisor's breadth](adr/0026-first-value-and-external-extension-paths.md): accepted
- [ADR-0027: An approval's expiry holds until the call is handed out, and an unreadable lost hold is unknown](adr/0027-expiry-at-hand-out-and-an-unreadable-lost-hold.md): accepted
- [ADR-0028: A stdio upstream gets only the environment it is given](adr/0028-a-stdio-upstream-gets-only-the-environment-it-is-given.md): accepted
- [ADR-0029: The canonical form accepts a fraction a double holds exactly, and a tool definition any finite number](adr/0029-exact-fractions-in-the-canonical-form.md): accepted
- [ADR-0030: A static website drawn from the repository](adr/0030-a-static-website-drawn-from-the-repository.md): accepted
- [ADR-0031: The documentation is served on the website](adr/0031-the-documentation-is-served-on-the-website.md): accepted
- [ADR-0032: The enforcement mode has no default](adr/0032-the-enforcement-mode-has-no-default.md): accepted
- [ADR-0033: A demo archive a release user runs without Go](adr/0033-a-demo-archive-a-release-user-runs-without-go.md): accepted
- [ADR-0034: A run the operator opens has an identity of its own](adr/0034-a-run-the-operator-opens-has-an-identity-of-its-own.md): accepted
- [ADR-0035: A versioned evidence export and a bounded query](adr/0035-a-versioned-evidence-export-and-a-bounded-query.md): accepted
- [ADR-0036: `policy explain` reads the kernel's own evaluation](adr/0036-policy-explain-reads-the-kernels-own-evaluation.md): accepted
- [ADR-0037: An evidence consumer in a module of its own](adr/0037-an-evidence-consumer-in-a-module-of-its-own.md): accepted
- [ADR-0038: A signed freshness statement and a serial floor that outlives the process](adr/0038-a-signed-freshness-statement-and-a-serial-floor.md): accepted
- [ADR-0039: Many channels into one core: what each may see, claim and do](adr/0039-many-channels-into-one-core.md): accepted
- [ADR-0040: Observations: a record, a source descriptor, a log and one importer](adr/0040-observations-a-record-a-log-and-one-importer.md): accepted
- [ADR-0041: Coverage per declared path](adr/0041-coverage-per-declared-path.md): accepted
- [ADR-0042: An answer that quotes a configured credential is withheld](adr/0042-an-answer-that-quotes-a-configured-credential-is-withheld.md): accepted
- [ADR-0043: A refused over-long name is recorded by its digest](adr/0043-a-refused-over-long-name-is-recorded-by-its-digest.md): accepted
- [ADR-0044: Coverage judges each plane and joins only a whole export](adr/0044-coverage-judges-each-plane-and-joins-only-a-whole-export.md): accepted
- [ADR-0045: One run is supervised against its procedure](adr/0045-one-run-is-supervised-against-its-procedure.md): accepted
- [ADR-0046: A finding stops one run through a signed route](adr/0046-a-finding-stops-one-run-through-a-signed-route.md): accepted
- [ADR-0047: A procedure states its exceptions, resources and children](adr/0047-a-procedure-states-its-exceptions-resources-and-children.md): accepted
- [ADR-0048: One run drawn as a page, and findings exported with a cursor](adr/0048-one-run-drawn-as-a-page-and-findings-exported-with-a-cursor.md): accepted
- [ADR-0049: The site names the published release](adr/0049-the-site-names-the-published-release.md): accepted
- [ADR-0050: Adoption workflows preserve authority and evidence](adr/0050-adoption-workflows-preserve-authority-and-evidence.md): accepted
- [ADR-0051: A tool outside MCP is admitted, completed and aborted through an enforcement API](adr/0051-a-tool-outside-mcp-is-admitted-completed-and-aborted-through-an-enforcement-api.md): accepted
- [ADR-0052: A change is gated on its pull request, and releases keep a rhythm](adr/0052-a-change-is-gated-on-its-pull-request.md): accepted
- [ADR-0053: A Python client of the enforcement API lives in this repository](adr/0053-a-python-client-of-the-enforcement-api-in-this-repository.md): accepted
- [ADR-0054: The enforcement receiver holds a lock beside its socket](adr/0054-the-enforcement-receiver-holds-a-lock-beside-its-socket.md): accepted
- [ADR-0055: A call is handed out only while the policy it was decided under stands](adr/0055-a-call-is-handed-out-only-while-its-policy-stands.md): accepted
- [ADR-0056: A coding runtime's hooks reach the plane through one bridge, by value](adr/0056-a-coding-runtimes-hooks-reach-the-plane-through-one-bridge.md): accepted
- [ADR-0057: An MCP client outside the Go SDK runs the guide on every pull request](adr/0057-an-external-mcp-client-runs-the-guide-on-every-pull-request.md): accepted
- [ADR-0058: A copy an import never read is doubt for the runs it claimed](adr/0058-a-copy-an-import-never-read-is-doubt-for-the-runs-it-claimed.md): accepted
- [ADR-0059: A tool's classification is one type, checked when it loads](adr/0059-a-tools-classification-is-one-type-checked-when-it-loads.md): accepted
- [ADR-0060: pkg/contract exports what each effect class requires](adr/0060-pkg-contract-exports-what-each-effect-class-requires.md): accepted
- [ADR-0061: An obligation's parameters are the catalogue's](adr/0061-an-obligations-parameters-are-the-catalogues.md): accepted
- [ADR-0062: The gate is guarded at its entry points, and fuzzed at night](adr/0062-the-gate-is-guarded-at-its-entry-points-and-fuzzed-at-night.md): accepted
- [ADR-0063: A skipped test fails the gate unless the repository expects it](adr/0063-a-skipped-test-fails-the-gate-unless-the-repository-expects-it.md): accepted
- [ADR-0064: Milestone 2 starts with an independent sensor, and the 1.0 bar is a list of tasks](adr/0064-milestone-two-starts-with-an-independent-sensor.md): accepted
- [ADR-0065: A request's events name one run](adr/0065-a-requests-events-name-one-run.md): accepted
- [ADR-0066: Each decision about authority is a port with a default, and none fails open](adr/0066-each-decision-about-authority-is-a-port.md): accepted
- [ADR-0067: The pipeline refuses what an adapter could not translate](adr/0067-the-pipeline-refuses-what-an-adapter-could-not-translate.md): accepted
- [ADR-0068: A run belongs to one project](adr/0068-a-run-belongs-to-one-project.md): accepted
- [ADR-0069: An egress proxy's access log is an independent sensor on a kind-neutral descriptor](adr/0069-an-egress-proxys-access-log-is-an-independent-sensor-on-a-kind-neutral-descriptor.md): accepted
- [ADR-0070: A listing hides only what no call could be allowed](adr/0070-a-listing-hides-only-what-no-call-could-be-allowed.md): accepted
- [ADR-0071: Operators are named by a signed roster, and authorized by its grants](adr/0071-operators-are-named-by-a-signed-roster.md): accepted
- [ADR-0072: The collector keeps bounded segments of one project, behind a credential](adr/0072-the-collector-keeps-bounded-segments-of-one-project-behind-a-credential.md): accepted
- [ADR-0073: An approval counts only as the plane judges it, from an authority it names](adr/0073-an-approval-counts-only-as-the-plane-judges-it.md): accepted
- [ADR-0074: pkg/contract exports one rule for a required identifier](adr/0074-pkg-contract-exports-one-rule-for-a-required-identifier.md): accepted
- [ADR-0075: A signed plane takes a pause only from an operator's signature](adr/0075-a-signed-plane-takes-a-pause-only-from-an-operators-signature.md): accepted
- [ADR-0076: A signed plane takes a run only from an operator's signature](adr/0076-a-signed-plane-takes-a-run-only-from-an-operators-signature.md): accepted
- [ADR-0077: A signed plane takes a stop list only from operators' signatures](adr/0077-a-signed-plane-takes-a-stop-list-only-from-operators-signatures.md): accepted
- [ADR-0078: A restore only raises](adr/0078-a-restore-only-raises.md): accepted
- [ADR-0079: A signed plane admits a child only if it saw it before its parent's close](adr/0079-a-signed-plane-admits-a-child-only-if-it-saw-it-before-its-parents-close.md): accepted
- [ADR-0080: Evidence leaves a plane over a unix socket or TLS](adr/0080-evidence-leaves-a-plane-over-a-unix-socket-or-tls.md): accepted
- [ADR-0081: Tests that need a second account run in a required job](adr/0081-tests-that-need-a-second-account-run-in-a-required-job.md): accepted
- [ADR-0082: A signed document names its plane, and a signed plane serves one tenant](adr/0082-a-signed-document-names-its-plane-and-a-signed-plane-serves-one-tenant.md): accepted
- [ADR-0083: A finding may stop an agent or a principal](adr/0083-a-finding-may-stop-an-agent-or-a-principal.md): accepted
- [ADR-0084: The site is redrawn: one system for the landing page and the docs, a light and a dark theme, llms.txt](adr/0084-the-site-is-redrawn-in-one-system.md): accepted
- [ADR-0085: The 1.0 bar is met by the project's own evidence, and what needs outside people stays not met](adr/0085-the-1-0-bar-is-met-by-own-evidence-and-what-needs-outside-people-stays-not-met.md): accepted
- [ADR-0086: Controlled attempts are counted at the victim, by an executor of their own](adr/0086-controlled-attempts-are-counted-at-the-victim.md): accepted
- [ADR-0087: A candidate policy is compared through the kernel's own evaluation, and what a case cannot show stays unknown](adr/0087-a-candidate-policy-is-compared-through-the-kernels-own-evaluation.md): accepted
- [ADR-0088: A verdict that compares two events' times is at most suspected](adr/0088-a-verdict-that-compares-two-events-times-is-at-most-suspected.md): accepted
- [ADR-0089: Outside signed, every receiver holds its input to the plane's one tenant and project](adr/0089-outside-signed-every-receiver-holds-its-input-to-the-planes-one-tenant-and-project.md): accepted
- [ADR-0090: A listener authenticator names the principal a stop and a pause match](adr/0090-a-listener-authenticator-names-the-principal-a-stop-and-a-pause-match.md): accepted
- [ADR-0091: The record log port moves to its consumers, with a read interface](adr/0091-the-record-log-port-moves-to-its-consumers-with-a-read-interface.md): accepted
- [ADR-0092: The observation and finding logs are segment logs of one project](adr/0092-the-observation-and-finding-logs-are-segment-logs-of-one-project.md): accepted
- [ADR-0093: One segment bound per kind](adr/0093-one-segment-bound-per-kind.md): accepted
- [ADR-0094: An egress connection names its run through the proxy's authentication](adr/0094-an-egress-connection-names-its-run-through-the-proxys-authentication.md): accepted
- [ADR-0095: Process events from the agent's host are a second independent sensor](adr/0095-process-events-from-the-agents-host-are-a-second-independent-sensor.md): accepted
- [ADR-0096: The trail is hash-linked and sealed by signed checkpoints](adr/0096-the-trail-is-hash-linked-and-sealed-by-signed-checkpoints.md): accepted
- [ADR-0097: A stateless listener ignores a client's session id](adr/0097-a-stateless-listener-ignores-a-clients-session-id.md): accepted
- [ADR-0098: A TypeScript client checks the digest and the enforcement API with no dependency](adr/0098-a-typescript-client-checks-the-digest-and-the-enforcement-api-with-no-dependency.md): accepted
- [ADR-0099: Process ports are programs held to published suites](adr/0099-process-ports-are-programs-held-to-published-suites.md): accepted
- [ADR-0100: An outside detector is admitted by an authority-signed descriptor](adr/0100-an-outside-detector-is-admitted-by-an-authority-signed-descriptor.md): accepted
- [ADR-0101: A held call is announced by a notice and a signed webhook](adr/0101-a-held-call-is-announced-by-a-notice-and-a-signed-webhook.md): accepted
- [ADR-0102: A finding's review is a signed or claimed revision in a reviews log of its own](adr/0102-a-findings-review-is-a-signed-or-claimed-revision-in-a-reviews-log-of-its-own.md): accepted
- [ADR-0103: An incident package states what it holds and what it does not](adr/0103-an-incident-package-states-what-it-holds-and-what-it-does-not.md): accepted
- [ADR-0104: A component is promoted by a checklist whose evidence the gate resolves](adr/0104-a-component-is-promoted-by-a-checklist-whose-evidence-the-gate-resolves.md): accepted
- [ADR-0105: Every format names its owner, its class and the rule an upgrade reads it by](adr/0105-every-format-names-its-owner-its-class-and-the-rule-an-upgrade-reads-it-by.md): accepted
- [ADR-0106: The observation and finding contracts move to v1, and 0.x records stay readable](adr/0106-the-observation-and-finding-contracts-move-to-v1-and-0x-records-stay-readable.md): accepted
- [ADR-0107: The enforcement API moves to v1 with the same messages and the same refusal](adr/0107-the-enforcement-api-moves-to-v1-with-the-same-messages-and-the-same-refusal.md): accepted
- [ADR-0108: The newest checkpoint is anchored by a copy kept off the collector's host](adr/0108-the-newest-checkpoint-is-anchored-by-a-copy-kept-off-the-collectors-host.md): accepted
