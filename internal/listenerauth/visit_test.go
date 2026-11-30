package listenerauth_test

import (
	"fmt"
	"testing"
)

// TestEveryLineIsComparedWhateverMatches: a token of the first line, of the
// last line and of none is compared with all 300 lines, so how long a token
// takes says nothing about where its line stands.
func TestEveryLineIsComparedWhateverMatches(t *testing.T) {
	lines := make([]string, 300)
	for i := range lines {
		lines[i] = line(fmt.Sprintf("p%d", i), fmt.Sprintf("token-%d", i), "2026-07-01T00:00:00Z")
	}
	a := authenticator(t, file(lines...), fixed(noon))
	n := a.CountCompares()
	for _, token := range []string{"token-0", "token-299", "token-none"} {
		*n = 0
		a.Authenticate(t.Context(), token)
		if *n != 300 {
			t.Errorf("%s: %d comparisons, want 300", token, *n)
		}
	}
}
