package incident

// lowerName reports whether s is spelled only with lower-case ASCII letters,
// digits and underscores. Every member of the package and preset formats is,
// and refusing any other name keeps encoding/json from matching "Verdict", or
// a name holding a character that folds to a letter, to a field ignoring case.
func lowerName(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}
