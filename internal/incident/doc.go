// Package incident writes and reads the incident package: the metadata the
// operator's findings, reviews, trail export, coverage lines, stop list and
// checkpoint log hold about one finding, group or run of one tenant's
// project, each record built member by member from what the format allows,
// and each input stated complete, gapped or missing. It reconstructs
// nothing, decides nothing and grants nothing.
//
// It is pure: the caller reads every file and passes what it read.
package incident
