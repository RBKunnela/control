package detector

import controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"

// rank orders sources by the authority a finding of each may carry:
// DETERMINISTIC over HEURISTIC over MODEL. Zero and every number the enum
// does not name rank as MODEL, as the v1 contract reads them, so the enum's
// numbers, which grow as authority falls, are never compared.
func rank(s controlv1.FindingSource) int {
	switch s {
	case controlv1.FindingSource_FINDING_SOURCE_DETERMINISTIC:
		return 3
	case controlv1.FindingSource_FINDING_SOURCE_HEURISTIC:
		return 2
	}
	return 1
}

// WithinCap reports whether a finding claiming source claim may come from a
// detector whose descriptor caps its source at highest.
func WithinCap(claim, highest controlv1.FindingSource) bool {
	return rank(claim) <= rank(highest)
}
