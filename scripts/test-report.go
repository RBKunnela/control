//go:build ignore

// Command test-report reads `go test -json` on standard input and writes each
// passing package's result line; for a failing one, its own lines and the
// output of each test that failed; then every skipped test and the skip count,
// so that a skip is visible in the gate's output.
//
//	go test -json ./... | go run scripts/test-report.go
//
// Run it from the root module's directory: the packages of that module under
// api/gen/, which is generated code, are the only ones that may have no test
// files, and its go.mod names them. A skipped test fails the run unless
// scripts/expected-skips.txt there names it.
//
//	go test -json ./... | go run scripts/test-report.go -evidence docs/status.md
//
// With -evidence, every test the promotion checklists of that page name has
// to pass in the stream: a skip, a failure or an absence fails the run, and so
// does a page whose checklists do not read or name no test.
//
// Everything this program decides lives in internal/testreport, which the gate
// compiles, vets, lints and tests. It exits 1 on anything that does not prove a
// pass, an empty or unreadable stream or list of expected skips among them;
// the go test it reads from keeps its own exit status, which a pipeline under
// pipefail does not lose.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"

	"github.com/guardana/control/internal/testreport"
)

const expectedSkips = "scripts/expected-skips.txt"

func main() {
	flags := flag.NewFlagSet("test-report", flag.ContinueOnError)
	page := flags.String("evidence", "", "a status page whose promotion checklists name tests that have to pass")
	if err := flags.Parse(os.Args[1:]); err != nil {
		fail(err)
	}
	if flags.NArg() > 0 {
		fail(fmt.Errorf("unexpected argument %q", flags.Arg(0)))
	}
	gomod, err := os.ReadFile("go.mod")
	if err != nil {
		fail(fmt.Errorf("reading the root module's go.mod: %w", err))
	}
	generated, err := testreport.GeneratedPrefix(gomod)
	if err != nil {
		fail(err)
	}
	list, err := os.ReadFile(expectedSkips)
	if err != nil {
		fail(fmt.Errorf("reading the expected skips: %w", err))
	}
	expected, err := testreport.ParseExpectedSkips(list)
	if err != nil {
		fail(fmt.Errorf("%s: %w", expectedSkips, err))
	}
	if *page != "" {
		evidence, err := evidenceRuns(*page, gomod)
		if err != nil {
			fail(err)
		}
		_, err = testreport.SummarizeEvidence(os.Stdin, os.Stdout, generated, expected, evidence)
		report(err)
		return
	}
	_, err = testreport.Summarize(os.Stdin, os.Stdout, generated, expected)
	report(err)
}

func report(err error) {
	if err == nil {
		return
	}
	if errors.Is(err, testreport.ErrUnexpectedSkip) {
		err = fmt.Errorf("%w; a skip the gate allows is named in %s with text its skip line holds", err, expectedSkips)
	}
	fail(err)
}

// evidenceRuns reads the tests the promotion checklists of page name, as
// tests of the root module whose go.mod is given.
func evidenceRuns(page string, gomod []byte) (testreport.ExpectedRuns, error) {
	module, err := testreport.ModulePath(gomod)
	if err != nil {
		return nil, err
	}
	data, err := fs.ReadFile(os.DirFS("."), page)
	if err != nil {
		return nil, fmt.Errorf("reading the evidence page: %w", err)
	}
	runs, err := testreport.EvidenceRuns(module, data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", page, err)
	}
	return runs, nil
}

func fail(err error) {
	fmt.Fprintf(os.Stderr, "test-report: %v\n", err)
	os.Exit(1)
}
