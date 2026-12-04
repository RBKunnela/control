package holdjournal

import (
	"bytes"
	"strings"
	"testing"

	"github.com/guardana/control/internal/evidence"
)

// beforeTheLink is an entry body as a plane before the link wrote it: version
// 1.0, every member that version has, and no line digest.
const beforeTheLink = `{"schema_version":"1.0","state":"held","request_id":"req-1","run_id":"run-1",` +
	`"project_id":"proj-1","tenant_id":"tenant-1","last_event_id":"evt-1","binding":"sha256:aaaa|sha256:bbbb",` +
	`"approval":{"schemaVersion":"1.0","approvalId":"appr-1","requestId":"req-1","state":"APPROVAL_STATE_PENDING",` +
	`"requestedAt":"2026-03-01T12:00:00Z","expiresAt":"2026-03-01T12:15:00Z"},"expires":"2026-03-01T12:15:00Z"}`

// keysBeforeTheLink are the members a 1.0 reader names, spelled out here so
// the test does not take them from the list this build reads.
var keysBeforeTheLink = []string{
	"schema_version", "state", "request_id", "run_id", "project_id", "tenant_id",
	"last_event_id", "binding", "approval", "expires",
}

// TestAnEntryCarriesTheDigestOfItsLastLine: the entry this build writes is
// version 1.1, names the digest, and gives it back.
func TestAnEntryCarriesTheDigestOfItsLastLine(t *testing.T) {
	entry := seedEntry()
	raw, err := encodeEntry(entry, DefaultMaxEntryBytes)
	if err != nil {
		t.Fatal(err)
	}
	body := raw[headerBytes:]
	for _, want := range []string{`"schema_version":"1.1"`, `"last_line_digest":"` + entry.LastLineDigest + `"`} {
		if !bytes.Contains(body, []byte(want)) {
			t.Errorf("the body %s holds no %s", body, want)
		}
	}
	back, err := decodeEntry(raw, DefaultMaxEntryBytes)
	if err != nil {
		t.Fatal(err)
	}
	if back.LastLineDigest != entry.LastLineDigest || back.SchemaVersion != "1.1" {
		t.Errorf("the entry came back at %q with digest %q, want 1.1 with %q", back.SchemaVersion, back.LastLineDigest, entry.LastLineDigest)
	}
}

// TestAnEntryBeforeTheLinkReadsWithNoDigest: a 1.0 entry reads with an empty
// digest and everything else it says, and is written back as 1.0 still, so
// a flip of it neither invents a digest nor turns it into an entry an older
// plane refuses.
func TestAnEntryBeforeTheLinkReadsWithNoDigest(t *testing.T) {
	old, err := decodeEntry(withBody([]byte(beforeTheLink)), DefaultMaxEntryBytes)
	if err != nil {
		t.Fatalf("a 1.0 entry was refused: %v", err)
	}
	if old.LastLineDigest != "" || old.LastEventID != "evt-1" || old.SchemaVersion != SchemaVersionNoLink {
		t.Fatalf("the 1.0 entry read as %+v", old)
	}
	old.State = StateClosing
	again, err := encodeEntry(old, DefaultMaxEntryBytes)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(again, []byte("last_line_digest")) || !bytes.Contains(again, []byte(`"schema_version":"1.0"`)) {
		t.Errorf("a flipped 1.0 entry was written as %s", again[headerBytes:])
	}
	if err := checkMembers(again[headerBytes:], keysBeforeTheLink...); err != nil {
		t.Errorf("a flipped 1.0 entry is refused by a 1.0 reader: %v", err)
	}
}

// TestAnOlderReaderRefusesTheNewEntry: a 1.0 reader refuses an entry this
// build writes as a member it cannot name, so it never reads one as if it
// had no digest.
func TestAnOlderReaderRefusesTheNewEntry(t *testing.T) {
	raw, err := encodeEntry(seedEntry(), DefaultMaxEntryBytes)
	if err != nil {
		t.Fatal(err)
	}
	assertOnly(t, checkMembers(raw[headerBytes:], keysBeforeTheLink...), ErrUnknownField)
}

// TestTheVersionAndTheDigestAgree: an entry whose version and digest
// disagree is refused, whichever way, and so is a digest not spelled as the
// link is.
func TestTheVersionAndTheDigestAgree(t *testing.T) {
	digest := evidence.LineDigest([]byte("a line"))
	newer := strings.Replace(beforeTheLink, `"schema_version":"1.0"`, `"schema_version":"1.1"`, 1)
	withDigest := func(body, d string) string {
		return strings.Replace(body, `"binding"`, `"last_line_digest":"`+d+`","binding"`, 1)
	}
	cases := map[string]struct {
		body string
		want Error
	}{
		"a 1.1 entry without one":     {newer, ErrMalformed},
		"a 1.0 entry with one":        {withDigest(beforeTheLink, digest), ErrMalformed},
		"a 1.1 entry with an empty":   {withDigest(newer, ""), ErrEntry},
		"upper-case hex":              {withDigest(newer, strings.ToUpper(digest)), ErrEntry},
		"another prefix":              {withDigest(newer, "sha512:"+digest[len("sha256:"):]), ErrEntry},
		"a digit short":               {withDigest(newer, digest[:len(digest)-1]), ErrEntry},
		"a 1.1 entry spelled as null": {strings.Replace(newer, `"binding"`, `"last_line_digest":null,"binding"`, 1), ErrMalformed},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := decodeEntry(withBody([]byte(tc.body)), DefaultMaxEntryBytes)
			assertOnly(t, err, tc.want)
		})
	}
	if _, err := decodeEntry(withBody([]byte(withDigest(newer, digest))), DefaultMaxEntryBytes); err != nil {
		t.Fatalf("a 1.1 entry with its digest was refused: %v", err)
	}
	for name, e := range map[string]Entry{
		"a 1.1 entry without one": func() Entry { e := seedEntry(); e.LastLineDigest = ""; return e }(),
		"a 1.0 entry with one":    func() Entry { e := seedEntry(); e.SchemaVersion = SchemaVersionNoLink; return e }(),
		"a malformed digest":      func() Entry { e := seedEntry(); e.LastLineDigest = "sha256:x"; return e }(),
	} {
		t.Run("encoding "+name, func(t *testing.T) {
			_, err := encodeEntry(e, DefaultMaxEntryBytes)
			assertOnly(t, err, ErrEntry)
		})
	}
}
