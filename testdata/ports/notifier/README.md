# Conformance cases for the notifier port

`cases.json` holds the cases a sender and a receiver of
`notifier/v1alpha1` notices agree on: the notice line, the member a reader
refuses one over, the delivery key and notice id of each source, and the
signature a webhook post carries. Its `about` member states the shape of a
notice, how the notice id and the signature are computed, and the
receiver's window of 300 seconds either way of its clock, outside which it
refuses a post.

`notify --format notice` hands a program these lines, and `notify
--webhook` posts them. Delivery is at least once: a receiver drops a notice
id it has seen. A held notice's `tool_name` and `principal` are read from
the hold's projection, which is not bound to its action digest.

To run it in another language, read every case, read each notice line with
your reader or check each signed post with your receiver, compare with
`want`, and fail on a rule you do not know and on any case you did not run.
`go test ./internal/notify/` runs it in Go.
