package listenerauth_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/guardana/control/internal/listenerauth"
)

func TestParseKindTakesTheTwoKindsAndRefusesEveryOther(t *testing.T) {
	for _, s := range []string{"none", "token_file"} {
		if k, err := listenerauth.ParseKind(s); err != nil || string(k) != s {
			t.Errorf("ParseKind(%q) = %q, %v", s, k, err)
		}
	}
	for _, s := range []string{"", "None", "oauth", "token-file", "token_file "} {
		if _, err := listenerauth.ParseKind(s); !errors.Is(err, listenerauth.ErrUnknownKind) {
			t.Errorf("ParseKind(%q): %v, want ErrUnknownKind", s, err)
		}
	}
}

// TestATokenAuthenticatesThePrincipalItsLineNames: each token names its own
// line's principal, a rotated principal by either token; a token no line
// names and the empty token are refused, and each refusal is counted.
func TestATokenAuthenticatesThePrincipalItsLineNames(t *testing.T) {
	a := authenticator(t, sample(), fixed(noon))
	for token, want := range map[string]string{"alice-first": "alice", "alice-second": "alice", "bob-only": "bob"} {
		got := a.Authenticate(t.Context(), token)
		if got.State != listenerauth.Authenticated || got.PrincipalID != want {
			t.Errorf("%s: %+v, want %s authenticated", token, got, want)
		}
	}
	if got := a.Authenticate(t.Context(), "alice-second").Expires; !got.Equal(time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("the second line's answer expires at %v", got)
	}
	for _, token := range []string{"alice-third", "", "Bob-only", "bob-only ", digestOf("bob-only")} {
		if got := a.Authenticate(t.Context(), token); got.State != listenerauth.Refused || got.PrincipalID != "" {
			t.Errorf("%q: %+v, want refused naming nobody", token, got)
		}
	}
	if s := a.Status(); s.Kind != listenerauth.KindTokenFile || s.Principals != 2 || s.Refusals != 5 {
		t.Errorf("Status = %+v, want token_file, 2 principals, 5 refusals", s)
	}
}

// TestAnExpiredLineNeverAuthenticates: a line authenticates up to the second
// before its expiry and is refused from that instant on.
func TestAnExpiredLineNeverAuthenticates(t *testing.T) {
	expires := time.Date(2026, 6, 1, 12, 0, 1, 0, time.UTC)
	for at, want := range map[time.Time]listenerauth.State{
		expires.Add(-time.Nanosecond): listenerauth.Authenticated,
		expires:                       listenerauth.Refused,
		expires.Add(time.Hour):        listenerauth.Refused,
	} {
		if got := authenticator(t, sample(), fixed(at)).Authenticate(t.Context(), "bob-only"); got.State != want {
			t.Errorf("at %v: %v, want %v", at, got.State, want)
		}
	}
}

func TestACancelledCallIsUnavailable(t *testing.T) {
	ctx, cancel := contextCancelled(t)
	defer cancel()
	if got := authenticator(t, sample(), fixed(noon)).Authenticate(ctx, "bob-only"); got.State != listenerauth.Unavailable {
		t.Errorf("%+v, want unavailable", got)
	}
}

func TestNewRefusesNoClockAndNoLine(t *testing.T) {
	lines, err := listenerauth.Parse(sample())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := listenerauth.New(lines, nil); !errors.Is(err, listenerauth.ErrNoClock) {
		t.Errorf("no clock: %v", err)
	}
	if _, err := listenerauth.New(nil, fixed(noon)); !errors.Is(err, listenerauth.ErrFormat) {
		t.Errorf("no line: %v", err)
	}
}

func TestNoneAuthenticatesNobody(t *testing.T) {
	a := listenerauth.None()
	if got := a.Authenticate(t.Context(), "alice-first"); got.State != listenerauth.Unavailable {
		t.Errorf("%+v", got)
	}
	if s := a.Status(); s != (listenerauth.Status{Kind: listenerauth.KindNone}) {
		t.Errorf("%+v", s)
	}
	var zero listenerauth.Answer
	if zero.State != listenerauth.Unavailable {
		t.Error("the zero answer is not unavailable")
	}
}

// TestParseRefusesEachMalformedFile: each file differs from sample in one
// thing, and sample itself is the negative control.
func TestParseRefusesEachMalformedFile(t *testing.T) {
	ok := line("carol", "carol-token", "2026-07-01T00:00:00Z")
	if _, err := listenerauth.Parse(file(ok)); err != nil {
		t.Fatalf("the control was refused: %v", err)
	}
	for name, raw := range map[string][]byte{
		"another format line":         []byte(strings.Replace(string(file(ok)), "v1alpha1", "v1alpha2", 1)),
		"no format line":              []byte(ok + "\n"),
		"a line without an expiry":    file("carol " + digestOf("carol-token")),
		"a fourth field":              file(ok + " extra"),
		"two spaces":                  file(strings.Replace(ok, " ", "  ", 1)),
		"a tab":                       file(strings.Replace(ok, " ", "\t", 1)),
		"no digest prefix":            file(strings.Replace(ok, "sha256:", "", 1)),
		"another digest algorithm":    file(strings.Replace(ok, "sha256:", "sha512:", 1)),
		"upper-case hex":              file(strings.Replace(ok, digestOf("carol-token"), "sha256:"+strings.ToUpper(digestOf("carol-token")[7:]), 1)),
		"63 hex digits":               file(strings.Replace(ok, digestOf("carol-token"), digestOf("carol-token")[:70], 1)),
		"65 hex digits":               file(strings.Replace(ok, digestOf("carol-token"), digestOf("carol-token")+"0", 1)),
		"an expiry with an offset":    file(strings.Replace(ok, "00:00:00Z", "00:00:00+00:00", 1)),
		"an expiry with a fraction":   file(strings.Replace(ok, "00:00:00Z", "00:00:00.5Z", 1)),
		"an expiry that is no date":   file(strings.Replace(ok, "2026-07-01", "2026-02-30", 1)),
		"an expiry in lower case":     file(strings.Replace(ok, "T00:00:00Z", "t00:00:00z", 1)),
		"an id refused as an id":      file(strings.Replace(ok, "carol", "car\u200bol", 1)),
		"an empty id":                 file(strings.TrimPrefix(ok, "carol")),
		"a carriage return":           []byte(strings.ReplaceAll(string(file(ok)), "\n", "\r\n")),
		"a blank line":                file(ok, ""),
		"no final newline":            []byte(strings.TrimSuffix(string(file(ok)), "\n")),
		"no token line":               file(),
		"invalid UTF-8 in an id":      file(strings.Replace(ok, "carol", "car\xffol", 1)),
		"a principal id of 257 bytes": file(line(strings.Repeat("p", 257), "carol-token", "2026-07-01T00:00:00Z")),
	} {
		if _, err := listenerauth.Parse(raw); !errors.Is(err, listenerauth.ErrFormat) {
			t.Errorf("%s: %v, want ErrFormat", name, err)
		}
	}
	if _, err := listenerauth.Parse(file(line(strings.Repeat("p", 256), "carol-token", "2026-07-01T00:00:00Z"))); err != nil {
		t.Errorf("a principal id of 256 bytes was refused: %v", err)
	}
}

// TestNamesIsAnUnexpiredLineOfThePrincipal: a principal is named while one
// of its lines has not expired, through a rotation and up to the instant its
// last line expires; a principal no line names, in any spelling, is not.
func TestNamesIsAnUnexpiredLineOfThePrincipal(t *testing.T) {
	a := authenticator(t, sample(), fixed(noon))
	bobExpires := time.Date(2026, 6, 1, 12, 0, 1, 0, time.UTC)
	for _, c := range []struct {
		id   string
		at   time.Time
		want bool
	}{
		{"alice", noon, true},
		{"alice", time.Date(2026, 7, 15, 0, 0, 0, 0, time.UTC), true},
		{"alice", time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC), false},
		{"bob", bobExpires.Add(-time.Nanosecond), true},
		{"bob", bobExpires, false},
		{"carol", noon, false},
		{"Alice", noon, false},
	} {
		if got := a.Names(c.id, c.at); got != c.want {
			t.Errorf("Names(%q) at %v = %v, want %v", c.id, c.at, got, c.want)
		}
	}
}

// TestLineOfCountsTheFormatLineAsTheFirst: the first line naming a principal
// is numbered as the file numbers it; a principal no line names has none.
func TestLineOfCountsTheFormatLineAsTheFirst(t *testing.T) {
	a := authenticator(t, sample(), fixed(noon))
	for id, want := range map[string]int{"alice": 2, "bob": 4} {
		if got, ok := a.LineOf(id); !ok || got != want {
			t.Errorf("LineOf(%q) = %d, %v; want %d", id, got, ok, want)
		}
	}
	if got, ok := a.LineOf("carol"); ok {
		t.Errorf("LineOf(carol) = %d, true", got)
	}
}

// TestParseRefusesTheEmptyTokensDigest: a line holding the SHA-256 of the
// empty token is a format error naming its line; sample, whose lines hold
// other tokens' digests, is the control.
func TestParseRefusesTheEmptyTokensDigest(t *testing.T) {
	raw := file(line("alice", "alice-first", "2026-07-01T00:00:00Z"), line("carol", "", "2026-07-01T00:00:00Z"))
	_, err := listenerauth.Parse(raw)
	if want := "line 3: the digest is the SHA-256 of the empty token"; !errors.Is(err, listenerauth.ErrFormat) || err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("a line of the empty token's digest: %v, want ErrFormat saying %q", err, want)
	}
	if _, err := listenerauth.Parse(sample()); err != nil {
		t.Errorf("the control was refused: %v", err)
	}
}

// TestADigestGivenTwiceIsRefused: two lines with one digest are refused,
// whoever they name; one principal on two lines of two digests is the
// control.
func TestADigestGivenTwiceIsRefused(t *testing.T) {
	for name, raw := range map[string][]byte{
		"two principals": file(line("alice", "shared", "2026-07-01T00:00:00Z"), line("bob", "shared", "2026-07-01T00:00:00Z")),
		"one principal":  file(line("alice", "shared", "2026-07-01T00:00:00Z"), line("alice", "shared", "2026-08-01T00:00:00Z")),
	} {
		_, err := listenerauth.Parse(raw)
		if !errors.Is(err, listenerauth.ErrDuplicate) || !strings.Contains(err.Error(), "lines 2 and 3") {
			t.Errorf("%s: %v, want ErrDuplicate naming lines 2 and 3", name, err)
		}
		if err != nil && strings.Contains(err.Error(), digestOf("shared")[7:]) {
			t.Errorf("%s: the refusal spells the digest: %v", name, err)
		}
	}
	if _, err := listenerauth.Parse(sample()); err != nil {
		t.Errorf("one principal on two digests was refused: %v", err)
	}
}

// TestTheLineBound: a file of 1024 lines, the format line among them, is
// read; one of 1025 is refused.
func TestTheLineBound(t *testing.T) {
	lines := make([]string, 1024)
	for i := range lines {
		lines[i] = line("p", fmt.Sprintf("token-%d", i), "2026-07-01T00:00:00Z")
	}
	if got, err := listenerauth.Parse(file(lines[:1023]...)); err != nil || len(got) != 1023 {
		t.Errorf("1024 lines: %d, %v", len(got), err)
	}
	if _, err := listenerauth.Parse(file(lines...)); !errors.Is(err, listenerauth.ErrFormat) {
		t.Errorf("1025 lines: %v, want ErrFormat", err)
	}
}

// TestTheByteBound: a file of exactly 262144 bytes is read and one of 262145
// is refused, each under the line bound.
func TestTheByteBound(t *testing.T) {
	exact := fileOfBytes(t, 262144)
	if _, err := listenerauth.Parse(exact); err != nil {
		t.Errorf("a file of 262144 bytes was refused: %v", err)
	}
	if _, err := listenerauth.Parse(fileOfBytes(t, 262145)); !errors.Is(err, listenerauth.ErrFormat) {
		t.Errorf("a file of 262145 bytes: %v, want ErrFormat", err)
	}
}

// fileOfBytes is a valid token file of exactly size bytes, in 800 lines.
func fileOfBytes(t *testing.T, size int) []byte {
	t.Helper()
	const n = 800
	head := len("listener-tokens/v1alpha1\n")
	fixedPart := len(" sha256:") + 64 + len(" 2026-07-01T00:00:00Z\n")
	idBytes := size - head - n*fixedPart
	lines := make([]string, n)
	for i := range lines {
		id := idBytes / n
		if i < idBytes%n {
			id++
		}
		lines[i] = line(strings.Repeat("q", id), fmt.Sprintf("t%d", i), "2026-07-01T00:00:00Z")
	}
	raw := file(lines...)
	if len(raw) != size {
		t.Fatalf("built %d bytes, want %d", len(raw), size)
	}
	return raw
}
