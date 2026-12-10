package notify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

// The notices these tests read, spelled out. Their notice ids were computed
// apart from this package, as the suite's about member states.
const (
	findingLineA = `{"kind":"notifier/v1alpha1","notice_id":"ntc-501e5ce6fce7f9435ca58caa35a4ed3b","source":"finding",` +
		`"tenant_id":"tenant-a","project_id":"project-a","finding_id":"` + idA + `","verdict":"FINDING_VERDICT_CONFIRMED",` +
		`"rule_id":"repeated_denial","rule_version":"1","run_id":"` + runID + `","procedure_id":"refund","procedure_version":"1"}`
	heldLineWaiting = `{"kind":"notifier/v1alpha1","notice_id":"ntc-a279c523cc6dfb79a0a58a2f962ba8e8","source":"held",` +
		`"tenant_id":"tenant-1","project_id":"proj-1","approval_id":"WAITING",` +
		`"action_digest":"sha256:` + digestHex + `","tool_name":"refund","principal":"user-1","expires_at":"2026-12-09T10:00:00Z"}`
	digestHex = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

func refusedOver(t *testing.T, line, member string) {
	t.Helper()
	_, err := ReadNotice([]byte(line))
	var r *NoticeRefusal
	if !errors.As(err, &r) || !errors.Is(err, ErrNotice) || r.Member != member {
		t.Errorf("ReadNotice(%s) = %v, want a refusal over %q", line, err, member)
	}
}

// TestReadNoticeTakesTheCanonicalLinesOfBothSources: the two notices are
// read with every member, with or without their newline.
func TestReadNoticeTakesTheCanonicalLinesOfBothSources(t *testing.T) {
	for _, c := range []struct {
		line string
		want Notice
	}{
		{findingLineA + "\n", Notice{Kind: "notifier/v1alpha1", NoticeID: "ntc-501e5ce6fce7f9435ca58caa35a4ed3b", Source: "finding",
			TenantID: "tenant-a", ProjectID: "project-a", FindingID: idA, Verdict: "FINDING_VERDICT_CONFIRMED",
			RuleID: "repeated_denial", RuleVersion: "1", RunID: runID, ProcedureID: "refund", ProcedureVersion: "1"}},
		{heldLineWaiting, Notice{Kind: "notifier/v1alpha1", NoticeID: "ntc-a279c523cc6dfb79a0a58a2f962ba8e8", Source: "held",
			TenantID: "tenant-1", ProjectID: "proj-1", ApprovalID: "WAITING", ActionDigest: "sha256:" + digestHex,
			ToolName: "refund", Principal: "user-1", ExpiresAt: "2026-12-09T10:00:00Z"}},
	} {
		if n, err := ReadNotice([]byte(c.line)); err != nil || n != c.want {
			t.Errorf("ReadNotice(%s) = %+v, %v\nwant %+v", c.line, n, err, c.want)
		}
	}
	if n, _ := ReadNotice([]byte(heldLineWaiting)); n.Key() != "WAITING:held" {
		t.Errorf("the held notice's key is %q", n.Key())
	}
}

// TestReadNoticeRefusesWhatItDoesNotRead: each change to a valid notice is
// refused over the member it touches.
func TestReadNoticeRefusesWhatItDoesNotRead(t *testing.T) {
	for _, c := range []struct{ name, line, member string }{
		{"another kind", strings.Replace(findingLineA, "notifier/v1alpha1", "notifier/v1alpha2", 1), "kind"},
		{"another source", strings.Replace(findingLineA, `"source":"finding"`, `"source":"stop"`, 1), "source"},
		{"arguments beside the members", strings.Replace(findingLineA, `"procedure_version":"1"}`, `"procedure_version":"1","arguments":"x"}`, 1), "arguments"},
		{"a held member in a finding notice", strings.Replace(findingLineA, `"procedure_version":"1"}`, `"procedure_version":"1","approval_id":"A1"}`, 1), "approval_id"},
		{"a held notice without its approval id", strings.Replace(heldLineWaiting, `"approval_id":"WAITING",`, "", 1), "approval_id"},
		{"a notice id of another key", strings.Replace(findingLineA, "ntc-501e5ce6fce7f9435ca58caa35a4ed3b", "ntc-1a92a750c2969a70b52abe6aecf64e52", 1), "notice_id"},
		{"an unset verdict", strings.Replace(findingLineA, "FINDING_VERDICT_CONFIRMED", "FINDING_VERDICT_UNSPECIFIED", 1), "verdict"},
		{"a digest of another shape", strings.Replace(heldLineWaiting, "sha256:"+digestHex, "sha256:"+digestHex[1:], 1), "action_digest"},
		{"an expiry with a fraction", strings.Replace(heldLineWaiting, "10:00:00Z", "10:00:00.5Z", 1), "expires_at"},
		{"a value with a control character", strings.Replace(heldLineWaiting, `"user-1"`, `"user-1\u0007"`, 1), "principal"},
		{"a number for a string", strings.Replace(findingLineA, `"rule_version":"1"`, `"rule_version":1`, 1), "rule_version"},
		{"a member twice", strings.Replace(findingLineA, `"rule_id":"repeated_denial",`, `"rule_id":"repeated_denial","rule_id":"other",`, 1), "line"},
		{"white space", strings.Replace(findingLineA, `","source"`, `", "source"`, 1), "line"},
		{"another order", strings.Replace(findingLineA, `"tenant_id":"tenant-a","project_id":"project-a"`, `"project_id":"project-a","tenant_id":"tenant-a"`, 1), "line"},
		{"an escaped letter", strings.Replace(findingLineA, `"refund"`, `"r\u0065fund"`, 1), "line"},
		{"a member name of invalid UTF-8", strings.Replace(findingLineA, `"procedure_id"`, "\"proc\xffedure_id\"", 1), "line"},
		{"a member name escaping an unpaired surrogate", strings.Replace(findingLineA, `"procedure_id"`, `"proc\ud800edure_id"`, 1), "line"},
	} {
		t.Run(c.name, func(t *testing.T) { refusedOver(t, c.line, c.member) })
	}
}

// TestAValueIsAnyIdentifierUpTo1024Bytes: a value of 1024 bytes is a
// notice and one of 1025 is refused over its member, whichever it is; a
// letter beyond ASCII, a quote and a backslash are carried, the last two
// escaped; a control or format character and leading white space are
// refused.
func TestAValueIsAnyIdentifierUpTo1024Bytes(t *testing.T) {
	waiting := Notice{Source: SourceHeld, TenantID: "tenant-1", ProjectID: "proj-1", ApprovalID: "WAITING",
		ActionDigest: "sha256:" + digestHex, ToolName: "refund", Principal: "user-1", ExpiresAt: "2026-12-09T10:00:00Z"}
	for _, member := range []string{"tenant_id", "project_id", "tool_name", "principal"} {
		boundedAt1024(t, waiting, member)
	}
	n := waiting
	n.Principal = `ops"lead\eu`
	line, err := MarshalNotice(n)
	if err != nil || !strings.Contains(string(line), `"principal":"ops\"lead\\eu"`) {
		t.Errorf("a quote and a backslash: %q, %v", line, err)
	}
	for name, principal := range map[string]string{
		"a bell": "user-1\a", "a zero-width space": "user-1\u200b", "a leading space": " user-1", "a no-break space": "user\u00a01",
	} {
		n.Principal = principal
		var r *NoticeRefusal
		if _, err := MarshalNotice(n); !errors.As(err, &r) || r.Member != "principal" {
			t.Errorf("%s in the principal: %v, want refused over principal", name, err)
		}
	}
}

// boundedAt1024 holds member of n to 1024 bytes taken and 1025 refused over
// that member.
func boundedAt1024(t *testing.T, n Notice, member string) {
	t.Helper()
	field := map[string]*string{"tenant_id": &n.TenantID, "project_id": &n.ProjectID, "tool_name": &n.ToolName, "principal": &n.Principal}[member]
	*field = strings.Repeat("v", 1024)
	if _, err := MarshalNotice(n); err != nil {
		t.Errorf("a %s of 1024 bytes: %v", member, err)
	}
	*field += "v"
	var r *NoticeRefusal
	if _, err := MarshalNotice(n); !errors.As(err, &r) || r.Member != member {
		t.Errorf("a %s of 1025 bytes: %v, want refused over %s", member, err, member)
	}
}

// TestAFindingNoticeCarriesUnicodeAndLongIdentifiers: a procedure id beyond
// ASCII is written as itself, a tenant id of 300 bytes is carried and names
// the notice id, and a rule id of 1025 bytes is refused over rule_id.
func TestAFindingNoticeCarriesUnicodeAndLongIdentifiers(t *testing.T) {
	n := Notice{Source: SourceFinding, TenantID: "tenant-a", ProjectID: "project-a", FindingID: idA,
		Verdict: "FINDING_VERDICT_CONFIRMED", RuleID: "repeated_denial", RuleVersion: "1", RunID: runID,
		ProcedureID: "zwrot-p\u0142atno\u015bci", ProcedureVersion: "1"}
	line, err := MarshalNotice(n)
	if want := strings.Replace(findingLineA, `"procedure_id":"refund"`, `"procedure_id":"zwrot-płatności"`, 1) + "\n"; err != nil || string(line) != want {
		t.Errorf("MarshalNotice = %q, %v\nwant %q", line, err, want)
	}
	n.ProcedureID, n.TenantID = "refund", strings.Repeat("t", 300)
	got, err := MarshalNotice(n)
	if r, rerr := ReadNotice(got); err != nil || rerr != nil || r.NoticeID != "ntc-9a255a581545f15b7794cb7da2e205c1" {
		t.Errorf("a 300-byte tenant: %q, %v, %v", got, err, rerr)
	}
	n.TenantID, n.RuleID = "tenant-a", strings.Repeat("r", 1025)
	var r *NoticeRefusal
	if _, err := MarshalNotice(n); !errors.As(err, &r) || r.Member != "rule_id" {
		t.Errorf("a 1025-byte rule id: %v, want refused over rule_id", err)
	}
}

// TestMarshalNoticeWritesTheLineSpelledOut: the writer's line is the one
// spelled out here, byte for byte.
func TestMarshalNoticeWritesTheLineSpelledOut(t *testing.T) {
	line, err := MarshalNotice(Notice{Source: SourceFinding, TenantID: "tenant-a", ProjectID: "project-a",
		FindingID: idA, Verdict: "FINDING_VERDICT_CONFIRMED", RuleID: "repeated_denial", RuleVersion: "1",
		RunID: runID, ProcedureID: "refund", ProcedureVersion: "1"})
	if err != nil || string(line) != findingLineA+"\n" {
		t.Errorf("MarshalNotice = %q, %v\nwant %q", line, err, findingLineA+"\n")
	}
}

// TestHeldKeysNeverMeetFindingKeys: a held key is never a key the findings
// list holds, and a finding key never one the held list holds, even for an
// approval id spelled as a finding id; their notice ids differ by source.
func TestHeldKeysNeverMeetFindingKeys(t *testing.T) {
	findingKey := idA + ":FINDING_VERDICT_CONFIRMED"
	heldKey := HeldKey(idA)
	if heldKey != idA+":held" {
		t.Fatalf("HeldKey = %q", heldKey)
	}
	switch {
	case !findingKeys.valid(findingKey), !heldKeys.valid(heldKey):
		t.Errorf("a list refuses its own key")
	case findingKeys.valid(heldKey):
		t.Errorf("the findings list takes the held key %q", heldKey)
	case heldKeys.valid(findingKey):
		t.Errorf("the held list takes the finding key %q", findingKey)
	}
	if got := NoticeID("tenant-1", "proj-1", SourceHeld, heldKey); got != "ntc-dddfb1992cd4f5b50eae067a48bcb3a5" {
		t.Errorf("NoticeID(held, %s) = %s", heldKey, got)
	}
	held := NoticeID("tenant-1", "proj-1", SourceHeld, heldKey)
	for name, other := range map[string]string{
		"source":  NoticeID("tenant-1", "proj-1", SourceFinding, heldKey),
		"tenant":  NoticeID("tenant-2", "proj-1", SourceHeld, heldKey),
		"project": NoticeID("tenant-1", "proj-2", SourceHeld, heldKey),
		"length":  NoticeID("tenant-1p", "roj-1", SourceHeld, heldKey),
	} {
		if other == held {
			t.Errorf("the %s does not reach the notice id", name)
		}
	}
}

// independentSignature is the signature computed here, apart from the
// package: HMAC-SHA256 over "v1.", the timestamp, ".", and the body.
func independentSignature(key []byte, ts string, body string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("v1." + ts + "." + body))
	return "v1=" + hex.EncodeToString(mac.Sum(nil))
}

// TestASignatureVerifiesOnlyOverItsTimestampAndBodyInsideTheWindow: the
// package signs what the receiver computes; a changed body or timestamp
// fails; the window holds at 300 seconds either way and refuses at 301.
func TestASignatureVerifiesOnlyOverItsTimestampAndBodyInsideTheWindow(t *testing.T) {
	key := []byte(strings.Repeat("k", MinHMACKeyBytes))
	body := findingLineA + "\n"
	const ts = 1765000000
	sig := Signature(key, ts, []byte(body))
	if want := independentSignature(key, "1765000000", body); sig != want {
		t.Fatalf("Signature = %s, want %s", sig, want)
	}
	at := time.Unix(ts, 0)
	for _, c := range []struct {
		name, ts, sig, body string
		now                 time.Time
		want                error
	}{
		{"as sent", "1765000000", sig, body, at, nil},
		{"300 seconds later", "1765000000", sig, body, at.Add(300 * time.Second), nil},
		{"300 seconds earlier", "1765000000", sig, body, at.Add(-300 * time.Second), nil},
		{"301 seconds later", "1765000000", sig, body, at.Add(301 * time.Second), ErrWindow},
		{"301 seconds earlier", "1765000000", sig, body, at.Add(-301 * time.Second), ErrWindow},
		{"another body", "1765000000", sig, strings.Replace(body, "tenant-a", "tenant-b", 1), at, ErrSignature},
		{"another timestamp", "1765000001", sig, body, at, ErrSignature},
		{"a timestamp with a sign", "+1765000000", sig, body, at, ErrTimestamp},
		{"no prefix", "1765000000", strings.TrimPrefix(sig, "v1="), body, at, ErrSignature},
	} {
		err := VerifySignature(key, c.ts, c.sig, []byte(c.body), c.now)
		if !errors.Is(err, c.want) || (err == nil) != (c.want == nil) {
			t.Errorf("%s: VerifySignature = %v, want %v", c.name, err, c.want)
		}
	}
}

// TestTheTextScanFindsEveryUnpairedSurrogate holds the scan to each way an
// escape can leave a surrogate unpaired, and to the pairs and the escaped
// backslashes it must pass.
func TestTheTextScanFindsEveryUnpairedSurrogate(t *testing.T) {
	for in, want := range map[string]bool{
		`"\ud800"`:             true,
		`"\udbff"`:             true,
		`"\udc00"`:             true,
		`"\udfff"`:             true,
		`"\udc00\udc00"`:       true,
		`"\udc00\ud800"`:       true,
		`"\ud800\u0041"`:       true,
		`"\ud800\ud800"`:       true,
		`"\ud800\\udc00"`:      true,
		`"\\\ud800"`:           true,
		`"\ud800\udc00\udc00"`: true,
		`"\ud800\udc00"`:       false,
		`"\udbff\udfff"`:       false,
		`"\ud83d\ude00"`:       false,
		`"\ud7ff\ue000"`:       false,
		`"\\ud800"`:            false,
		`"\u0041"`:             false,
		`"plain"`:              false,
	} {
		if got := unpairedSurrogate([]byte(in)); got != want {
			t.Errorf("unpairedSurrogate(%s) = %v, want %v", in, got, want)
		}
	}
}
