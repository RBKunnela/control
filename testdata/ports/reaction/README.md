# Conformance cases for the reaction port

`cases.json` gives the verdict for a signed route, stop list, plane clock, and
tolerance. It gives the stops active at that clock, each with its scope and
subject, or the required refusal, the line or member it names, and any other
allowed refusals. `about` explains how to read cases and records as data each
document's members, payload type and kind, the canonical form, rule tables,
lifetimes, entry id, check order, and refusals that name a member. `refusals`
defines what each refusal rejects. Both runners compare `about` with their own
tables.

In `route-key`, the route key signs the `reaction-route/v1alpha4` route, the
list is `4.0`, and the route's lift key signs lifts. In `signed`, an operator
signs the `reaction-route/v1alpha3` route for one plane. The list is `3.0`, and
operators sign its header and lifts. The Go runner signs the `operators` table
into a trust roster under the root with seed `72` and judges using the roster
voucher. A `2.0` list is read only to refuse it and name the carry.

Every key uses Ed25519 and a 32-byte seed made by repeating the byte `seed`.
Each signature can be reproduced from its seed.

No case tests byte or line limits. `go test ./internal/reaction/...` tests
those limits, a voucher requested again at a later poll, and an operator port
that cannot answer.

In another language, read every case, judge its list, compare the verdict with
`want`, and fail on unknown rules or skipped cases. `go test
./internal/reaction/` runs the suite in Go and
`clients/typescript/test/reaction.test.ts` in TypeScript.
