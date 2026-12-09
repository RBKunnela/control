# Conformance cases for the sensor port

`cases.json` holds the cases an importer of kind `observation-records` passes:
a source descriptor, an arrival time and the input lines of one import, and
either the member a descriptor refusal names or the records the import
yields. Its `about` member states how to build the input, how to compare the
records and in which order a refused line's reasons are tried. A sensor
reads the same cases for the lines it writes: a kept line is one the
importer takes, with the id the sensor must derive.

A line is an ended span, its stage completed or failed. Its id names the
span, not a stage of it, so a sensor writes one record per span when the
span ends; a proposed or started span is refused.

An import judges at most 65536 lines; every line past them is read and
refused as `over_batch`. No case holds that bound, since its input would be
65537 lines; `go test ./internal/ingest/obsrecords/` holds it in Go.

To run it in another language, read every case, import its input with your
importer, compare each record with `want.records` as a JSON value, and fail
on a rule you do not know and on any case you did not run.
`go test ./internal/ingest/obsrecords/` runs it in Go.
