# Conformance cases for the sensor port

`cases.json` holds the cases an importer of kind `observation-records` passes:
a source descriptor, an arrival time and the input lines of one import, and
either the member a descriptor refusal names or the records the import
yields. Its `about` member states how to build the input, how to compare the
records and in which order a refused line's reasons are tried. A sensor
reads the same cases for the lines it writes: a kept line is one the
importer takes, with the id the sensor must derive.

Kept lines are written at record version `1.0`. Input lines are `0.5`,
which the importer still reads, but for one kept at `1.0` and two refused at
`0.4` and `1.1`.

A line is an ended span, its stage completed or failed. Its id names the
span, not a stage of it, so a sensor writes one record per span when the
span ends; a proposed or started span is refused.

An import judges at most 65536 lines; every line past them is read and
refused as `over_batch`. No case holds that bound, since its input would be
65537 lines; `go test ./internal/ingest/obsrecords/` holds it in Go.

To check an importer in another language, read every case, import its input,
and compare each record with `want.records` as a JSON value. Fail on a rule
you do not know and on any case you did not run.
`go test ./internal/ingest/obsrecords/` runs the suite in Go.

`make check-typescript` runs the TypeScript sensor runner, which holds the
sensor side: each kept line must match the line its builder writes,
observation id included. For stage, run, text, dropped-content and record
refusals it checks the builder's reason; for other refusals, that the builder
writes no line. It leaves the import report unchecked.
