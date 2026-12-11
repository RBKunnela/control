# ADR-0099: Process ports are programs held to published suites

Status: accepted
Date: 2026-12-09

## Context

Sensors, detectors, notifiers and reactions are programs outside the
plane that exchange versioned files with it.
[ADR-0039](0039-many-channels-into-one-core.md) names these ports.

These process ports have no Go interfaces, so the authority-port rules
in `scripts/ports.txt` cannot hold them. Those rules require a Go
interface and a doctor key under
[ADR-0066](0066-each-decision-about-authority-is-a-port.md).

## Decision

List process ports in `scripts/process-ports.txt`. Each line gives the
port's name, format name, suite directory, publication status (`yes` or
`no`) and one or more runners. Format names come from
[versions.md](../reference/versions.md).

A runner is a test file that reads every case in its suite and fails on
any case it did not run. Publish a port only when it has runners in two
languages.

The first port is the sensor. An outside sensor writes one observation
record per ended span in the log's JSON lines form. The experimental
`observation-records` kind imports those records. The sensor suite
specifies what the importer takes and what the sensor writes.

## Security / compatibility impact

The unsigned sensor descriptor may not declare `TRUST_INDEPENDENT`. The
importer takes the source from the descriptor and sets the received time.
It refuses a line that states either or whose tenant or project differs
from the descriptor. It derives the observation id and checks it against
the sensor's id. Observations name no run. Content, reasoning and a
nonzero `contentAttributesDropped` are refused.

A record is `0.5` exactly when it is an observation or an import report
naming `observation-records`. Builds before `0.22` refuse `0.5` records
because readers refuse versions they do not read.

## Alternatives considered

- List process ports in `scripts/ports.txt`. Its rules require a Go
  interface and a doctor key that process ports lack.
- Sign the sensor descriptor now. There is no verifier for it yet, and
  an unsigned kind cannot claim independence.
- Write one record per stage and put the stage in the id. This would turn
  a span into several observations. The OpenTelemetry kind already
  records only ended spans.

## Consequences

The sensor, detector, notifier, reaction and incident ports are published with
runners in Go and TypeScript. Both runners read every notice line and signed
post of the notifier suite and check the same outcome. For the sensor suite, Go
alone checks what the importer takes and refuses, compares each record with
`want.records` as a JSON value, and checks the import report. TypeScript checks
the lines a sensor writes. For the detector suite, Go runs every batch through
the importer, and TypeScript builds every batch with the client's builder and
judges the log rules. Both reaction runners judge every list, and both incident
runners read every package. The detector, reaction and incident runners compare
each suite's `about` member with their own tables.

```
sensor guardana.control.observe.v1alpha1 testdata/ports/sensor yes internal/ingest/obsrecords/conformance_test.go clients/typescript/test/sensor.test.ts
detector detector-batch/v1alpha1 testdata/ports/detector yes cmd/guardana-control/findings_import_port_test.go clients/typescript/test/detector.test.ts
notifier notifier/v1alpha1 testdata/ports/notifier yes internal/notify/conformance_test.go clients/typescript/test/notifier.test.ts
reaction reaction-route/v1alpha4 testdata/ports/reaction yes internal/reaction/conformance_test.go clients/typescript/test/reaction.test.ts
incident incident-package/v1alpha1 testdata/ports/incident yes internal/incident/port_test.go clients/typescript/test/incident.test.ts
```

## Validation

`internal/docscheck/process_ports_test.go` and `process_runners_test.go` check
that each suite directory exists and holds `cases.json`, each runner exists,
every published port has runners in two languages, and every case directory
under `testdata/ports` is listed in one of the two manifests. The port gate
checks that each TypeScript runner's suite is among the tests the TypeScript run
requires and fails if the run skips a runner.
`TestTypeScriptRunnersAreCountedByTheRun` plants refusals and controls to check
this.

A runner counts only where `make quality` runs it. A Go runner is a
`_test.go` file with no build constraint. It imports `testing` by that path and has a
top-level test function with no receiver, no results, and one
`*testing.T` parameter. The function names its suite directory in a
string literal. A TypeScript runner is
`clients/typescript/test/<name>.test.ts` beside the `run.ts` that runs
it. A Python runner is `clients/python/tests/test<name>.py`. The gate
drops comments and docstrings before checking for the suite path in a
quoted string. Its tests include each rejected shape and a passing
control for each language. The gate's comment says the static check
cannot tell whether a test that names the suite actually reads it or
whether the test skips.

`TestTheImporterPassesTheSensorSuite` runs 41 cases over 15 rules, each
with a negative control. `TestOnlyAnEndedSpanIsKept` checks the stage
rule, and `TestASensorsContentCountIsRefused` checks the content count.
`TestTheBatchBoundRefusesOnlyTheLinesPastIt` checks the 65536-line bound,
whose input is too large for the suite. `FuzzImport` fuzzes the importer.
