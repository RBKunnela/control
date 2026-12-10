# Conformance cases for the incident port

`cases.json` names port `incident`, format `0.1`, and holds 49 cases for reading
an `incident-package/v1alpha1` package. Each case gives the package records in
`lines` and the expected refusal or input states in `want`. The suite covers
reading a package only.

The rules are `bounds`, `checkpoint-verification`, `input-once`, `input-state`,
`integer`, `kind-version`, `never-stored`, `no-verdict`, `order`,
`record-origin`, `strict-object`, `trailer-counts`, `unknown-member` and
`utf-8`.

To run the suite in another language, read every case. Write each entry in
`lines` as compact JSON if it is an object, or use the exact bytes of its value
if it is a string. The string form preserves inputs such as a repeated member, a
null, or a name in a different case. End each line with a newline. A `repeat`
member with `line` and `times` writes the line at that index a total of `times`
times. A `pad` member with `line`, `member`, and `bytes` lengthens the named
string member on that line until the whole package is `bytes` bytes long. An
`insert` member with `line`, `member` and `hex` writes the bytes spelled by
`hex` at the start of the named string member's value on that line, so the line
can contain bytes that are not valid UTF-8. Give those bytes to your reader and
compare the result with `want`. Compare `about` with your reader's tables for
the kind, the bounds, the record types in order and their members, and the
inputs never stored. Fail on a rule you do not know or any case you did not run.
`go test ./internal/incident/` runs the suite in Go.
`clients/typescript/test/incident.test.ts` runs it in TypeScript.

The port is published. The Go and TypeScript runners each run every case in the
suite.
[ADR-0099](../../../docs/adr/0099-process-ports-are-programs-held-to-published-suites.md)
