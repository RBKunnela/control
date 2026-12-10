# Conformance cases for the incident port

`cases.json` names port `incident`, format `0.1`, and holds 39 cases for reading
an `incident-package/v1alpha1` package. Each case gives the package records in
`lines` and the expected refusal or input states in `want`. The suite covers
reading a package only.

The rules are `bounds`, `checkpoint-verification`, `input-once`, `input-state`,
`kind-version`, `never-stored`, `no-verdict`, `order`, `record-origin`,
`strict-object`, `trailer-counts` and `unknown-member`.

To run the suite in another language, read every case and write its `lines` as
JSON with one record and a newline per line. Give those bytes to your reader and
compare the result with `want`. Fail on a rule you do not know or any case you
did not run. `go test ./internal/incident/` runs the suite in Go.

The port is unpublished until a runner in a second language runs every case in
the suite.
[ADR-0099](../../../docs/adr/0099-process-ports-are-programs-held-to-published-suites.md)
