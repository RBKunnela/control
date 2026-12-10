// Package reviewlog keeps the reviews log: the reviews of the findings of
// one tenant and project, each line one review of the finding-review format
// of internal/reviewlog/review, under the record log port. The log is a
// directory of segments, named by a log id its manifest holds and of the kind
// LogKind, appended to by one writer holding it.
//
// Each review makes one revision of its target, a finding or a group,
// counted within the log: the writer takes revision n only over revision n-1
// of that target as the log holds it, and revision 1 only of a target it
// holds no review of. A base it does not hold is refused, never counted as a
// first review. A reviews log is never pruned, and one whose manifest names
// a pruned segment is refused, as a revision needs every review before it.
//
// The first review a log takes binds it to its authority: a log of claims
// takes no signed review, so no operator signs over a revision nobody
// vouched for, and a log of reviews signed under a roster takes neither a
// claim nor a review signed under another roster.
//
// Nothing in a plane, a reaction, a stop list or an approval reads this log;
// a review changes no verdict and grants nothing.
package reviewlog
