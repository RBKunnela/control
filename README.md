<div align="center">

# <img src="site/assets/control/mark.svg" height="30" alt=""> Guardana Control

**Decide what your AI agents run. Check what they did.**

Guardana Control puts your rules between an AI agent and its tools.
In an enforcing mode, each routed call is allowed, blocked or held for a
person before it runs.

[![CI](https://github.com/guardana/control/actions/workflows/ci.yml/badge.svg)](https://github.com/guardana/control/actions/workflows/ci.yml)
[![Security](https://github.com/guardana/control/actions/workflows/security.yml/badge.svg)](https://github.com/guardana/control/actions/workflows/security.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/guardana/control/badge)](https://scorecard.dev/viewer/?uri=github.com/guardana/control)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/15118/badge)](https://www.bestpractices.dev/projects/15118)
[![Release](https://img.shields.io/github/v/release/guardana/control?sort=semver)](https://github.com/guardana/control/releases)
[![Go 1.27](https://img.shields.io/badge/go-1.27-00ADD8.svg)](go.mod)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache_2.0-blue.svg)](LICENSE)
[![Status: alpha](https://img.shields.io/badge/status-alpha-orange.svg)](docs/status.md)

[Website](https://control.guardana.dev) · [Try the demo](docs/get-started/try-the-demo.md) · [Docs](docs/index.md) · [Status](docs/status.md) · [Roadmap](ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

</div>

## What you can do today

- Put the gateway in front of an MCP server and decide each tool call from a
  signed policy before it runs (`experimental`).
- Hold a risky call for a person. An approval covers one exact call, expires
  and works once (`implemented`). The approval page does not yet show the
  call's arguments (`planned`, [B38](docs/backlog.md)).
- Let your existing authorization service veto calls over AuthZEN without
  widening what your policy allows (`experimental`).
- Have your tool ask before acting via the enforcement API or a coding agent's
  hooks. Your client enforces the answer (`experimental`).
- Check a recorded run against its procedure, and stop later calls for that
  run, agent or principal through a signed route (`experimental`).
- Compare current and candidate policies on test cases and recorded evidence
  with kernel evaluation. Changed decisions are marked simulated, unjudged
  cases are counted apart, and no policy activates (`experimental`).
- See policy versions on recorded decisions and map coverage gaps for declared
  paths (`experimental`).

[Status](docs/status.md) is the one inventory of what exists.

## Try the demo

The demo needs no Go and no model key. On Linux or macOS:

1. From the [latest release](https://github.com/guardana/control/releases/latest),
   download `guardana-control-demo_<version>_<os>_<arch>.tar.gz`, check it as
   [RELEASING.md](RELEASING.md) shows, extract it and enter its directory.
2. Start the gateway in front of the demo's two servers:

   ```
   bin/guardana-gateway dev --decision-point=silent \
     --config examples/vulnerable-mcp-agent/demo.yaml \
     --policy examples/vulnerable-mcp-agent/policy.json
   ```

3. In a second terminal, set `MCP` to the `mcp` address it printed and call
   the tools as an agent would:

   ```
   examples/vulnerable-mcp-agent/call.sh "$MCP" read_order '{"id":"ord-1"}'
   examples/vulnerable-mcp-agent/call.sh "$MCP" refund '{"id":"ord-1","amount":"500.00"}'
   examples/vulnerable-mcp-agent/call.sh "$MCP" update_order '{"id":"ord-1","status":"cancelled"}'
   ```

   The read runs, the refund is blocked, and the update waits for a person.
   Approve it with the `approve_command` the gateway printed, then send the same
   call again: it runs once.

[The tutorial](docs/get-started/try-the-demo.md) repeats the demo with its call
trail, and [its follow-up](docs/get-started/try-the-rest-of-the-demo.md) covers
a pause, the counters and the demo's scenarios.

## How to use it

```
guardana-gateway run --config <file>
guardana-control policy test <dir>
guardana-control policy sign --key <file> --out <file> <document>
guardana-control policy compare --current <document> --candidate <document> \
  --cases <dir> --report <file>
guardana-control supervise --procedure <file> --runs <dir> --run <run-id> \
  --findings <dir> --evidence <export>
```

- `run` puts the gateway between your agent and its MCP servers:
  [connect an existing MCP setup](docs/guides/connect-an-existing-mcp-setup.md).
- `policy test` proves what your policy decides, case by case, and
  `policy sign` makes the bundle the gateway loads:
  [write and test a policy](docs/guides/write-and-test-a-policy.md).
- [Export the trail](docs/guides/supervise-and-stop-a-run.md#7-export-the-trail)
  for `supervise` to check against the procedure.

Read the risk references for [agentic applications](docs/reference/risks/owasp-agentic-top-10.md),
[LLM applications](docs/reference/risks/owasp-llm-top-10.md), and
[recent advisories](docs/reference/risks/advisories.md).

Each release has archives of both binaries for Linux and macOS on amd64 and
arm64, with a signed `checksums.txt`. With Go 1.27.5 or later:

```bash
go install github.com/guardana/control/cmd/guardana-gateway@latest
go install github.com/guardana/control/cmd/guardana-control@latest
```

## What it is not

It is an AI agent supervision framework in alpha, not a security boundary: do
not deploy it as one. It decides only the calls that go through it. The
caller's principal comes from configuration or an MCP HTTP listener's token
file, not a login. Signed checkpoints seal recorded events.
`guardana-gateway trail anchor` writes an anchor (`experimental`) to keep off
the plane and collector hosts. `trail verify --anchor` checks an export
against it. See [verification limits](docs/spec/trail-verification.md#known-limits).
Supervision runs when you start it, and a stop refuses later calls without
undoing what already ran. No model grants authority, and prompt and tool
content capture is off by default.

## Related project: Guardana

[Guardana](https://github.com/guardana/guardana) verifies AI systems before
and after deployment. Control decides and checks what agents do while they
run. The projects are independent.

[Governance](GOVERNANCE.md) · [Decision records](docs/adr/README.md) ·
[Code of conduct](CODE_OF_CONDUCT.md) · [Trademarks](TRADEMARKS.md)

[Star Guardana Control on GitHub](https://github.com/guardana/control) to help others find it.
