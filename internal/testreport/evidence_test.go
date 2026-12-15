package testreport_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/guardana/control/internal/testreport"
)

// evidenceStream is a passing run of example.com/p in which TestA and TestB
// pass and TestC skips with a message the expected skips name.
const evidenceStream = `{"Action":"start","Package":"example.com/p"}
{"Action":"run","Package":"example.com/p","Test":"TestA"}
{"Action":"pass","Package":"example.com/p","Test":"TestA"}
{"Action":"run","Package":"example.com/p","Test":"TestB"}
{"Action":"pass","Package":"example.com/p","Test":"TestB"}
{"Action":"run","Package":"example.com/p","Test":"TestC"}
{"Action":"output","Package":"example.com/p","Test":"TestC","Output":"    c_test.go:9: needs root\n"}
{"Action":"skip","Package":"example.com/p","Test":"TestC"}
{"Action":"output","Package":"example.com/p","Output":"ok  \texample.com/p\t0.1s\n"}
{"Action":"pass","Package":"example.com/p"}
`

var evidenceSkips = testreport.ExpectedSkips{{Package: "example.com/p", Test: "TestC"}: "needs root"}

func runOfP(test string) testreport.Run { return testreport.Run{Package: "example.com/p", Test: test} }

func TestSummarizeEvidencePassesWhenEveryEvidenceTestPassed(t *testing.T) {
	var out bytes.Buffer
	evidence := testreport.ExpectedRuns{runOfP("TestA"), runOfP("TestB")}
	got, err := testreport.SummarizeEvidence(strings.NewReader(evidenceStream), &out, "", evidenceSkips, evidence)
	if err != nil {
		t.Fatalf("SummarizeEvidence: %v", err)
	}
	if got != (testreport.Summary{Events: 10, Packages: 1, Skipped: 1}) {
		t.Errorf("Summary = %+v", got)
	}
	if want := "test: 2 of 2 evidence test(s) passed\n"; !strings.HasSuffix(out.String(), want) {
		t.Errorf("transcript %q does not end with %q", out.String(), want)
	}
}

// TestSummarizeEvidenceRefusesWhatDidNotPass is the negative control: in
// each stream the evidence test TestA does not pass in its own way, and the
// run is refused naming it, beside whatever else Summarize refuses.
func TestSummarizeEvidenceRefusesWhatDidNotPass(t *testing.T) {
	passA := `{"Action":"pass","Package":"example.com/p","Test":"TestA"}`
	cases := map[string]struct {
		stream string
		also   error
	}{
		"a skip, even an expected one": {strings.Replace(evidenceStream, passA,
			`{"Action":"output","Package":"example.com/p","Test":"TestA","Output":"    a_test.go:3: needs root\n"}`+"\n"+
				`{"Action":"skip","Package":"example.com/p","Test":"TestA"}`, 1), nil},
		"a failure": {strings.Replace(strings.Replace(evidenceStream, passA,
			`{"Action":"fail","Package":"example.com/p","Test":"TestA"}`, 1),
			`{"Action":"pass","Package":"example.com/p"}`, `{"Action":"fail","Package":"example.com/p"}`, 1), testreport.ErrFailed},
		"an absence": {strings.Replace(evidenceStream,
			`{"Action":"run","Package":"example.com/p","Test":"TestA"}`+"\n"+passA+"\n", "", 1), nil},
		"a subtest's pass without the test's own": {strings.Replace(evidenceStream, passA,
			`{"Action":"run","Package":"example.com/p","Test":"TestA/sub"}`+"\n"+
				`{"Action":"pass","Package":"example.com/p","Test":"TestA/sub"}`, 1), testreport.ErrUnfinished},
		"a pass of the name in another package": {strings.ReplaceAll(evidenceStream, "example.com/p", "example.com/q"), nil},
	}
	evidence := testreport.ExpectedRuns{runOfP("TestA"), runOfP("TestB")}
	skips := testreport.ExpectedSkips{
		{Package: "example.com/p", Test: "TestA"}: "needs root",
		{Package: "example.com/p", Test: "TestC"}: "needs root",
		{Package: "example.com/q", Test: "TestC"}: "needs root",
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			_, err := testreport.SummarizeEvidence(strings.NewReader(tc.stream), &out, "", skips, evidence)
			if !errors.Is(err, testreport.ErrEvidenceNotPassed) {
				t.Fatalf("err = %v, want %v", err, testreport.ErrEvidenceNotPassed)
			}
			if tc.also != nil && !errors.Is(err, tc.also) {
				t.Errorf("err = %v, want it to hold %v too", err, tc.also)
			}
			if !strings.Contains(err.Error(), "example.com/p TestA") {
				t.Errorf("err = %v, does not name example.com/p TestA", err)
			}
			if strings.Contains(err.Error(), "example.com/p TestB") != (name == "a pass of the name in another package") {
				t.Errorf("err = %v names TestB wrongly", err)
			}
			if !strings.Contains(out.String(), "test: EVIDENCE NOT PASSED example.com/p TestA\n") {
				t.Errorf("transcript %q does not name TestA as not passed", out.String())
			}
		})
	}
}

func TestSummarizeEvidenceRefusesAnEmptyList(t *testing.T) {
	_, err := testreport.SummarizeEvidence(strings.NewReader(evidenceStream), &bytes.Buffer{}, "", evidenceSkips, nil)
	if !errors.Is(err, testreport.ErrEvidenceNotPassed) {
		t.Fatalf("err = %v, want %v", err, testreport.ErrEvidenceNotPassed)
	}
}

func TestSummarizeEvidenceKeepsEverySummarizeRule(t *testing.T) {
	unexpected := strings.Replace(evidenceStream, "needs root", "something else", 1)
	evidence := testreport.ExpectedRuns{runOfP("TestA")}
	_, err := testreport.SummarizeEvidence(strings.NewReader(unexpected), &bytes.Buffer{}, "", evidenceSkips, evidence)
	if !errors.Is(err, testreport.ErrUnexpectedSkip) || errors.Is(err, testreport.ErrEvidenceNotPassed) {
		t.Fatalf("err = %v, want %v alone", err, testreport.ErrUnexpectedSkip)
	}
}
