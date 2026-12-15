# Roadmap

Guardana Control is meant to observe and supervise an organization's AI
agents across connected channels, then react within the operator's authority;
MCP is the first channel ([ADR-0039](docs/adr/0039-many-channels-into-one-core.md)).

Everything here is `planned`, in delivery order, unless named as existing. Finished tasks leave the [backlog](docs/backlog.md);
[status](docs/status.md) is the inventory of what exists.

## The 1.0 target: observation, supervision and authorized reaction

1.0 targets observing a proposed action through its known or uncertain
outcome, with coverage, gaps and source trust visible.
[Control and supervision](docs/concepts/control-and-supervision.md) explains
the model and its limits.

Until 1.0, work is limited to the release bar, promotions under
[ADR-0104](docs/adr/0104-a-component-is-promoted-by-a-checklist-whose-evidence-the-gate-resolves.md)
and the first integration set: MCP client setup for desktop and editor clients
(B23); [Claude Code hooks](docs/reference/claude-code-hooks.md) and Codex CLI
hooks; LangGraph (B11); Slack and email (B12); OpenTelemetry; AuthZEN; the
Python and TypeScript clients on PyPI and npm. B16, B25, B37, B39, B41, B42,
B44 and B45 follow 1.0. The 1.0 boundary claim covers only MCP gateway calls,
under a published threat model; the enforcement API, hooks and framework
clients are cooperative.

| Area | Target for 1.0 | Delivery path |
| --- | --- | --- |
| Observe | Join tool and API evidence with runtime, proxy and process observations; show coverage, sampling and silence. | Existing sensors, sensor contract |
| Supervise | Check procedures, permissions, resources, exceptions and child runs; report deviations and uncertain outcomes. | Existing supervision, detector findings, reviews and incident packages, B28 |
| React | Inform, alert, request review, approve one exact action, pause calls or stop later actions within authenticated run, agent or principal scopes. | Existing controls, notices and signed webhooks, B12, B13, B28, B38 |
| Integrate | MCP and custom tools share policy, approvals and evidence; publish each integration's enforcement and bypasses. | Existing hook bridge, port contracts and TypeScript client, B11, B12 |

## 1. First value in one project

A new user sees an allow, a block with its reason and an exact-action
approval within ten minutes of downloading the demo: a target to measure.
Connecting an existing MCP setup ends in a local report stating coverage and
identity assumptions; B23 previews, applies and undoes it without widening
authority.

## 2. Integrations without a fork

Continuous supervision (B28) builds on the [port
contracts](docs/contracts.md#process-ports) and TypeScript client. LangGraph
(B11), chat and mail notifiers (B12) and ports for the remaining decisions
about authority (B36) come before 1.0.

## 3. A small team

Authenticated operators have scoped read, approve, pause and stop rights.
Finding reviews change no verdict, lift no stop and grant no approval;
incident packages state their gaps. After 1.0, approvals may need several
operators (B41) and a run is drawn as a graph beside a rule editor (B39).

## 4. A fleet and wider protocols, when adopters need them

After 1.0, multiple planes feed a self-hosted inventory with signed
distribution and tenant isolation (B16), HTTP and agent-to-agent adapters
preserve authority across handoffs, and outcome and cost analysis grants
nothing (B42). The [Guardana bridge](docs/adr/0024-control-and-guardana-are-independent.md)
stays off unless configured.

## Release bar for 1.0

Supported coverage and reactions require conformance suites, adversarial
tests, explicit bounds and visible failures. 1.0 also requires migration
policies, a second digest implementation, two integrations qualified against
independently maintained upstreams, evidence integrity, isolation, offline
use, recovery, sustained tail latency and an exercised disclosure process.
Content capture stays off by default; hidden reasoning is never stored.
Feature counts do not meet this bar.

The 1.0 release notes record an outside threat-model review, trials with new
users and new approvers' understanding as `not met`; a model reading a page is
a simulation with zero human participants. The rest is met by the project's own evidence
([ADR-0085](docs/adr/0085-the-1-0-bar-is-met-by-own-evidence-and-what-needs-outside-people-stays-not-met.md)).
Its items are B06, B11, B23, B29, B31 to B34, B38 and B43; the
[backlog](docs/backlog.md#release-bar-for-10) gives each its disposition.
