# Conformance cases for the reaction port

`cases.json` holds what a stop-list judge decides: given a signed route, a
stop list, the plane's clock and a tolerance, either the stops still active
at that clock, each with its scope and subject, or the refusal the verdict
must hold, those it may hold besides, and the line or member it names. Its
`about` member states how to read a case, and `refusals` what each refusal
refuses.

Under layout `route-key` the route is a `reaction-route/v1alpha4` route
signed with the route key, its list is `4.0` and its lifts are signed with
the route's lift key. Under `signed` the route is a `reaction-route/v1alpha3`
route an operator signed for one plane, its list is `3.0`, and its header and
lifts are signed by operators. The Go runner signs the `operators` table
into a trust roster under the root whose seed is `72` and judges through the
roster voucher. A `2.0` list is read only to be refused, naming the carry.

Every key is an Ed25519 key whose 32-byte seed is the byte `seed` repeated.
Ed25519 signing is deterministic, so each signature in the suite can be made
again from its seed.

No case holds a bound of bytes or lines, of the route or of the list, for
the size of its input; `go test ./internal/reaction/...` holds them in Go,
with the voucher asked again at a later poll, an operator port that cannot
answer, and the stop list floor's hold on the accepted part.

To run it in another language, read every case, judge its list with your
judge, compare the verdict with `want`, and fail on a rule you do not know
and on any case you did not run. `go test ./internal/reaction/` runs it in
Go.
