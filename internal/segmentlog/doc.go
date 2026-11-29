// Package segmentlog is the segments kind of the record log port of
// internal/recordlog: a directory of segment files and a manifest that names
// each one, sealed or pruned. Open is the port's Log, Inspect its Reader.
//
// Appends go to one live segment. At its byte bound the live segment is
// sealed: the manifest names it first, then it is renamed, so a crash between
// the two is completed at the next open. At the log's byte bound an append is
// refused; nothing is pruned automatically. Pruning is an operator's act on
// sealed segments only, and it writes the tombstone before it unlinks.
package segmentlog
