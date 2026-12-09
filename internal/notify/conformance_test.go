package notify

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"
)

const notifierSuite = "../../testdata/ports/notifier/cases.json"

// notifierRules are the rules this runner knows; a case of any other rule
// fails, so a rule added to the suite is never passed unread.
var notifierRules = []string{
	"notice-shape", "unknown-kind", "unknown-source", "no-arguments", "held-approval-id",
	"member-value", "notice-id", "delivery-key", "signature",
}

type notifierWant struct {
	Refused  string `json:"refused,omitempty"`
	Key      string `json:"key,omitempty"`
	NoticeID string `json:"notice_id,omitempty"`
}

type signedPost struct {
	HMAC      string `json:"hmac"`
	Timestamp string `json:"timestamp"`
	Body      string `json:"body"`
	Header    string `json:"header"`
	Now       string `json:"now"`
}

type notifierCase struct {
	Rule      string        `json:"rule"`
	Case      string        `json:"case"`
	Control   bool          `json:"control,omitempty"`
	Notice    *string       `json:"notice,omitempty"`
	Signature *signedPost   `json:"signature,omitempty"`
	Want      *notifierWant `json:"want"`
}

type notifierSuiteFile struct {
	Port   string         `json:"port"`
	Format string         `json:"format"`
	About  string         `json:"about"`
	Cases  []notifierCase `json:"cases"`
}

func readNotifierSuite(t *testing.T) notifierSuiteFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Clean(notifierSuite))
	if err != nil {
		t.Fatal(err)
	}
	var doc notifierSuiteFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if doc.Port != "notifier" || doc.Format != "0.1" || len(doc.Cases) == 0 {
		t.Fatalf("port %q format %q with %d cases", doc.Port, doc.Format, len(doc.Cases))
	}
	return doc
}

// TestTheNotifierPassesTheNotifierSuite runs every case of the suite: each
// notice line through ReadNotice, each signed post through Signature and
// VerifySignature; it fails on a case it did not run.
func TestTheNotifierPassesTheNotifierSuite(t *testing.T) {
	cases := readNotifierSuite(t).Cases
	ran := map[string]bool{}
	for _, c := range cases {
		id := c.Rule + "/" + c.Case
		if !slices.Contains(notifierRules, c.Rule) {
			t.Errorf("%s: rule %q is not one this runner knows", id, c.Rule)
			continue
		}
		if ran[id] {
			t.Errorf("%s: two cases share this id", id)
		}
		t.Run(id, func(t *testing.T) {
			switch {
			case c.Want == nil:
				t.Fatal("the case states no want")
			case (c.Notice == nil) == (c.Signature == nil):
				t.Fatal("the case gives neither or both of a notice and a signed post")
			case c.Notice != nil:
				noticeCase(t, *c.Notice, *c.Want)
			default:
				signatureCase(t, *c.Signature, *c.Want)
			}
		})
		ran[id] = true
	}
	for _, c := range cases {
		if id := c.Rule + "/" + c.Case; !ran[id] {
			t.Errorf("%s: not run", id)
		}
	}
	if len(ran) != len(cases) {
		t.Errorf("ran %d case(s) of %d", len(ran), len(cases))
	}
}

func noticeCase(t *testing.T, line string, want notifierWant) {
	t.Helper()
	n, err := ReadNotice([]byte(line))
	var r *NoticeRefusal
	switch {
	case want.Refused != "":
		if !errors.As(err, &r) || r.Member != want.Refused {
			t.Fatalf("ReadNotice = %+v, %v; want refused over %q", n, err, want.Refused)
		}
	case err != nil:
		t.Fatalf("ReadNotice = %v", err)
	case want.Key == "" || want.NoticeID == "":
		t.Fatal("a notice the reader takes states no key or notice id")
	case n.Key() != want.Key || n.NoticeID != want.NoticeID || NoticeID(n.TenantID, n.ProjectID, n.Source, want.Key) != want.NoticeID:
		t.Fatalf("key %q notice id %q, want %q and %q", n.Key(), n.NoticeID, want.Key, want.NoticeID)
	}
}

func signatureCase(t *testing.T, p signedPost, want notifierWant) {
	t.Helper()
	now, err := strconv.ParseInt(p.Now, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	key, body := []byte(p.HMAC), []byte(p.Body)
	if want.Refused == "" {
		ts, err := strconv.ParseInt(p.Timestamp, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		if got := Signature(key, ts, body); got != p.Header {
			t.Fatalf("Signature = %s, the case's header %s", got, p.Header)
		}
	}
	err = VerifySignature(key, p.Timestamp, p.Header, body, time.Unix(now, 0))
	got := ""
	switch {
	case err == nil:
	case errors.Is(err, ErrTimestamp):
		got = "timestamp"
	case errors.Is(err, ErrWindow):
		got = "window"
	case errors.Is(err, ErrSignature):
		got = "signature"
	default:
		t.Fatalf("VerifySignature = %v, a refusal the suite does not name", err)
	}
	if got != want.Refused {
		t.Fatalf("VerifySignature refused %q (%v), want %q", got, err, want.Refused)
	}
}
