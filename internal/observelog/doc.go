// Package observelog keeps the observation log and writes its export. The log
// is a directory of segments under the record log port, bound to one tenant
// and project and named by a log id its manifest holds, appended to by one
// writer holding it. Each line is one observe record: an observation, or the
// report an import leaves. The writer keeps every observation id of the
// segments not pruned with its content digest, so an observation read again
// is counted as a duplicate and one resent with other content as a conflict,
// and neither is appended. The single-file log, observations.jsonl, is read
// and exported, never written.
//
// The export is ADR-0035's shape under its own format name, with records of
// type observation and import_report. See ADR-0040 and ADR-0092.
package observelog
