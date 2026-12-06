package holdjournal

import (
	"bytes"
	"strings"
	"testing"

	"github.com/guardana/control/internal/evidence"
)

// chained is seedEntry with the chain its trail stands in.
func chained() Entry {
	e := seedEntry()
	e.ChainStartDigest, e.EventCount = evidence.LineDigest([]byte("the proposal")), 3
	return e
}

// TestAnEntryCarriesItsChainStartAndCount: a 1.1 entry names the digest of
// its chain's first line and the chain's events so far, and gives both back.
func TestAnEntryCarriesItsChainStartAndCount(t *testing.T) {
	entry := chained()
	raw, err := encodeEntry(entry, DefaultMaxEntryBytes)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"chain_start_digest":"` + entry.ChainStartDigest + `"`, `"event_count":3`} {
		if !bytes.Contains(raw[headerBytes:], []byte(want)) {
			t.Errorf("the body %s holds no %s", raw[headerBytes:], want)
		}
	}
	back, err := decodeEntry(raw, DefaultMaxEntryBytes)
	if err != nil {
		t.Fatal(err)
	}
	if back.ChainStartDigest != entry.ChainStartDigest || back.EventCount != 3 {
		t.Errorf("the entry came back with chain %q and count %d", back.ChainStartDigest, back.EventCount)
	}
	plain, err := encodeEntry(seedEntry(), DefaultMaxEntryBytes)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(plain, []byte("chain_start_digest")) || bytes.Contains(plain, []byte("event_count")) {
		t.Errorf("an entry with no chain names one: %s", plain[headerBytes:])
	}
}

// TestAChainIsRefusedWhereItCannotBeCountedOn: a start without a count, a
// count without a start, either spelled as null, a start that is no link, a
// count of 0, and a chain in a 1.0 entry are each refused.
func TestAChainIsRefusedWhereItCannotBeCountedOn(t *testing.T) {
	start := evidence.LineDigest([]byte("the proposal"))
	newer := strings.Replace(beforeTheLink, `"schema_version":"1.0"`, `"schema_version":"1.1"`, 1)
	newer = strings.Replace(newer, `"binding"`, `"last_line_digest":"`+evidence.LineDigest([]byte("x"))+`","binding"`, 1)
	with := func(body, members string) string { return strings.Replace(body, `"binding"`, members+`,"binding"`, 1) }
	cases := map[string]struct {
		body string
		want Error
	}{
		"a start and no count":    {with(newer, `"chain_start_digest":"`+start+`"`), ErrEntry},
		"a count and no start":    {with(newer, `"event_count":3`), ErrEntry},
		"a null start":            {with(newer, `"chain_start_digest":null,"event_count":3`), ErrMalformed},
		"a null count":            {with(newer, `"chain_start_digest":"`+start+`","event_count":null`), ErrMalformed},
		"a start that is no link": {with(newer, `"chain_start_digest":"sha256:x","event_count":3`), ErrEntry},
		"a count of 0":            {with(newer, `"chain_start_digest":"`+start+`","event_count":0`), ErrEntry},
		"a negative count":        {with(newer, `"chain_start_digest":"`+start+`","event_count":-1`), ErrFieldType},
		"a chain in a 1.0 entry":  {with(beforeTheLink, `"chain_start_digest":"`+start+`","event_count":3`), ErrEntry},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := decodeEntry(withBody([]byte(tc.body)), DefaultMaxEntryBytes)
			assertOnly(t, err, tc.want)
		})
	}
	whole := with(newer, `"chain_start_digest":"`+start+`","event_count":3`)
	if _, err := decodeEntry(withBody([]byte(whole)), DefaultMaxEntryBytes); err != nil {
		t.Fatalf("a 1.1 entry with its chain was refused: %v", err)
	}
	noCount := chained()
	noCount.EventCount = 0
	if _, err := encodeEntry(noCount, DefaultMaxEntryBytes); err == nil {
		t.Error("an entry with a start and no count was written")
	}
}
