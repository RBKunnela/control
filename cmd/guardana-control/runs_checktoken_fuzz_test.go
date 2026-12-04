package main

import (
	"bufio"
	"strings"
	"testing"
)

// FuzzHelperLine: a line the proxy sends is a request only when it holds
// exactly one space with a field on each side; the user it reads holds no
// separator, so the token it makes splits back into the user and the
// password; and the reader returns a line of at most maxHelperLine bytes or
// reports it over, never both.
func FuzzHelperLine(f *testing.F) {
	for _, seed := range []string{
		"run-0123456789abcdef0123456789abcdef AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"%72un-0123456789abcdef0123456789abcdef AAAA%41", "a b c", "a  b", " b", "a ", "", " ",
		"%zz b", "a %zz", "a%2Eb c", "a.b c", "a b\n", strings.Repeat("a", maxHelperLine+1),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, line string) {
		requireParsedAsRequest(t, line)
		requireReadAsLine(t, line)
	})
}

// requireParsedAsRequest holds parseHelperLine to two fields around one
// space, and the user it reads to one the token splits back into.
func requireParsedAsRequest(t *testing.T, line string) {
	t.Helper()
	user, password, ok := parseHelperLine(line)
	fields := strings.Split(line, " ")
	switch {
	case !ok && user+password != "":
		t.Fatalf("%q refused, and still read as %q %q", line, user, password)
	case !ok:
		return
	case len(fields) != 2 || fields[0] == "" || fields[1] == "":
		t.Fatalf("%q read as a request with %d fields", line, len(fields))
	}
	if u, p, _ := strings.Cut(user+"."+password, "."); u != user || p != password {
		t.Fatalf("%q read as %q %q, whose token splits as %q %q", line, user, password, u, p)
	}
}

// requireReadAsLine holds readHelperLine to the first line of what it reads,
// or to over and nothing where that line is over the bound.
func requireReadAsLine(t *testing.T, line string) {
	t.Helper()
	got, over, _ := readHelperLine(bufio.NewReaderSize(strings.NewReader(line), maxHelperLine+1))
	first, _, _ := strings.Cut(line, "\n")
	switch {
	case over != (len(first) > maxHelperLine):
		t.Fatalf("a first line of %d bytes read with over %v", len(first), over)
	case over && got != nil:
		t.Fatalf("a line over the bound returned %d bytes", len(got))
	case !over && string(got) != first:
		t.Fatalf("read %q, want the first line %q", got, first)
	}
}
