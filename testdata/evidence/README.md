# Evidence line golden

`lines.jsonl` is the bytes `EncodeJSONL` in `internal/evidence` writes for the
events `goldenEvents` in `internal/evidence/golden_test.go` builds, one line
each. A collector keeps only a line spelled this way, and a link digests these
bytes, so a change of the protobuf library or the toolchain that spells an
event otherwise has to fail a test rather than reach a trail.

Provenance: written once by `EncodeJSONL` with `google.golang.org/protobuf
v1.36.12` and read line by line before it was kept; the test compares the
encoder's output with the file and never writes it. A deliberate change of
spelling replaces the file in the same change that makes it.

What the lines pin: member names in camelCase and in field-number order; enums
by name; 64-bit integers as decimal strings, at both bounds; map keys sorted;
timestamps in UTC with zero, three, six or nine fraction digits, before 1970
and at year 1; `<`, `>`, `&`, `/` and non-ASCII letters raw; the C0 controls,
DEL, the C1 controls, U+2028, U+2029 and the bidirectional controls as
lower-case `\u` escapes; and an event with nothing set as `{}`.
