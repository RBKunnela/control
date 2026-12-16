# Conformance cases for the detector port

`cases.json` names port `detector`, format `0.1`, and holds 86 cases across 24
rules for importing an outside detector's signed batch. Three cases carry
findings at record version `1.0`, which the importer writes, and two under
rule `log-version` carry `1.1` and `2.0`, which it refuses; the rest carry
`0.4`, which it still reads from a detector of an earlier release. Each case gives `now`,
a descriptor (`signer` and `members`), an optional `floor`, batches imported
`before`, and the `batch` (`signer`, `members`, and optional `repeat`). The
`want` field gives either the importer's refusal in `refused` (for example,
`batch bad_signature` or `bound findings`) or what is imported in `imported`.

`about` gives a second runner the keys, payload types, the importer's eight
checks in order, and the log's nine rules for a finding record. Each Ed25519
key uses a 32-byte seed filled with one byte. The bytes are `0x52` for `route`,
`0x64` for `detector`, and `0x73` for `stranger`. `KEY:<name>` stands for a key
ID, `DESCRIPTOR_DIGEST` for the descriptor's digest, and `ID:<rule>` for the
finding ID derived for that rule.

To run the suite in another language, build each case's descriptor and batch
and sign them with the seeded keys. Replay `before` for an importer run. Give
the signed inputs to your importer or check your builder's refusals, and
compare with `want`. Fail on any rule you do not know or case you did not run.

`go test ./cmd/guardana-control/` runs the cases through the Go importer.
`clients/typescript/test/detector.test.ts` uses the client's batch builder,
which refuses batch defects and leaves unknown keys, the floor, and the log's
holder to the importer.

Both runners run every case. The port is published. See
[ADR-0099](../../../docs/adr/0099-process-ports-are-programs-held-to-published-suites.md)
and [detectors](../../../docs/reference/detectors.md).
