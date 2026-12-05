// Package findinglog keeps the findings log. The log is a directory of
// segments under the record log port, bound to one tenant and project and
// named by a log id its manifest holds, appended to by one writer holding
// it. Each line is one record of the finding contract, v1alpha1, of schema
// "0.1", "0.2" or "0.3": a finding, or the report that closes one supervision's
// write. The writer keys every finding of the segments not pruned on its id
// and verdict with its content digest, so a finding written again is counted
// as a duplicate and one with other content as a conflict, and neither is
// appended. The single-file log, findings.jsonl, whose first line may be a
// header holding a random log id, is read and exported, never written.
// Export reads the committed part of a log in ADR-0048's format, a cursor at
// a time. See ADR-0045, ADR-0047, ADR-0048, ADR-0092 and ADR-0094.
package findinglog
