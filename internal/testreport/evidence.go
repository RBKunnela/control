package testreport

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
)

// ErrEvidenceNotPassed is returned when a test the evidence names did not
// pass in the stream: it skipped, even as an expected skip, failed, never
// started or never ended, or the evidence names no test at all.
var ErrEvidenceNotPassed = errors.New("testreport: an evidence test did not pass")

// SummarizeEvidence judges a stream as Summarize does, with the same
// generated prefix and expected skips, and on top of that requires every
// test of evidence to pass: a test whose promotion evidence it is may not
// skip where another test may. It writes one line per evidence test that did
// not pass and a count of those that did. An empty evidence list is refused,
// never passed.
func SummarizeEvidence(r io.Reader, w io.Writer, generated string, expected ExpectedSkips, evidence ExpectedRuns) (Summary, error) {
	if len(evidence) == 0 {
		return Summary{}, fmt.Errorf("%w: the evidence names no test", ErrEvidenceNotPassed)
	}
	raw, err := io.ReadAll(r)
	if err != nil {
		return Summary{}, fmt.Errorf("testreport: reading the stream: %w", err)
	}
	sum, err := Summarize(bytes.NewReader(raw), w, generated, expected)
	passed := passes(raw)
	var missing []string
	for _, want := range evidence {
		if passed[want] {
			continue
		}
		missing = append(missing, want.Package+" "+want.Test)
		if _, werr := fmt.Fprintf(w, "%sEVIDENCE NOT PASSED %s %s\n", label, want.Package, want.Test); werr != nil {
			err = errors.Join(err, fmt.Errorf("testreport: writing the transcript: %w", werr))
		}
	}
	if _, werr := fmt.Fprintf(w, "%s%d of %d evidence test(s) passed\n", label, len(evidence)-len(missing), len(evidence)); werr != nil {
		err = errors.Join(err, fmt.Errorf("testreport: writing the transcript: %w", werr))
	}
	if len(missing) > 0 {
		err = errors.Join(err, fmt.Errorf("%w: %s", ErrEvidenceNotPassed, strings.Join(missing, ", ")))
	}
	return sum, err
}
