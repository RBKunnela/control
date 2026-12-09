// Package obsrecords imports observation records an outside sensor wrote as
// JSON lines in the record's own form: each line one observation record of
// observe/v1alpha1, read by the record codec's strict decoder.
//
// What a line may not state is what makes a record trustworthy: its source,
// trust and descriptor digest come from the descriptor, its arrival time
// from the importer, and a line that spells either is refused. Its tenant and
// project must be the descriptor's. Its id must be observe.RecordsID of the
// members that identify the event, which the importer derives itself, so a
// line is an ended span, completed or failed: a span has one id, and a record
// per stage would make the later ones conflicts. Its observations name no
// run, so a line naming one, or a basis other than none, is refused. The
// record holds no content, so a line carrying content or reasoning is refused
// as an unknown member, and one stating how much content its sensor dropped
// is refused too: the importer cannot check that count.
//
// A refused line is counted under the first reason that applies, in the
// order of the reasons below. It is pure: it reads only the reader it is
// given and takes the arrival time as an argument.
package obsrecords
