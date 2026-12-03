package segmentlog

import "testing"

// lowerSegmentBound lowers the kind's segment bound to n until the test ends.
func lowerSegmentBound(t *testing.T, n int) {
	t.Helper()
	was := maxSegments
	maxSegments = n
	t.Cleanup(func() { maxSegments = was })
}
