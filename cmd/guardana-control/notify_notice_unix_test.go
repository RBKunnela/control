//go:build unix

package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/guardana/control/internal/brand"
)

// ntNotice is the alert's notifier/v1alpha1 notice, spelled out; its notice
// id was computed apart from the code under test.
const ntNotice = `{"kind":"notifier/v1alpha1","notice_id":"ntc-501e5ce6fce7f9435ca58caa35a4ed3b","source":"finding",` +
	`"tenant_id":"tenant-a","project_id":"project-a","finding_id":"` + ntAlertID + `","verdict":"FINDING_VERDICT_CONFIRMED",` +
	`"rule_id":"repeated_denial","rule_version":"1","run_id":"` + ntRunID + `","procedure_id":"refund","procedure_version":"1"}` + "\n"

// ntCredential is an Authorization value no output of the command may hold.
const ntCredential = "Bearer cli-test-credential-not-real" //nolint:gosec // G101: a test value that no receiver takes

// TestNotifyHandsANoticeOnlyWhenAskedTo: --format notice hands the program
// the alert's notice, keyed as the record line would be.
func TestNotifyHandsANoticeOnlyWhenAskedTo(t *testing.T) {
	r := newNotifyRig(t)
	status, stdout, stderr := r.notify(t, "ok", "--init", "--format", "notice")
	wantNotify(t, "a notice run", status, stdout, stderr, exitOK,
		"helper-stdout\n1 delivered, 0 already delivered, 0 failed, 1 inform left\n")
	if got := r.received(t); got != ntNotice {
		t.Errorf("the program received\n%q\nwant\n%q", got, ntNotice)
	}
	status, stdout, stderr = r.notify(t, "ok", "--format", "record")
	wantNotify(t, "the record run after it", status, stdout, stderr, exitOK, "0 delivered, 1 already delivered, 0 failed, 1 inform left\n")
}

// ntCredentialFile writes the credential to an owner-only file.
func ntCredentialFile(t *testing.T, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(ntOwnerDir(t), "auth")
	if err := os.WriteFile(path, []byte(ntCredential+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestNotifyRefusesAWebhookItCannotSendBeforeAnyPost: each malformed
// combination is a usage error naming no credential, and nothing is posted.
func TestNotifyRefusesAWebhookItCannotSendBeforeAnyPost(t *testing.T) {
	var hits int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
	}))
	t.Cleanup(srv.Close)
	r := newNotifyRig(t)
	auth := ntCredentialFile(t, 0o600)
	linked := filepath.Join(t.TempDir(), "hmac")
	if err := os.Link(auth, linked); err != nil {
		t.Fatal(err)
	}
	base := []string{"notify", "--findings", r.findings, "--state", r.state, "--init"}
	for name, args := range map[string][]string{
		"a webhook and a program":     {"--webhook", srv.URL, "--", "/bin/true"},
		"a webhook of record lines":   {"--webhook", srv.URL, "--format", "record"},
		"a webhook and --env":         {"--webhook", srv.URL, "--env", "PATH"},
		"a webhook twice":             {"--webhook", srv.URL, "--webhook", srv.URL},
		"an auth file with a program": {"--auth-file", auth, "--", "/bin/true"},
		"a format of neither kind":    {"--format", "json", "--", "/bin/true"},
		"held calls as record lines":  {"--held", r.findings, "--", "/bin/true"},
		"a group-readable auth file":  {"--webhook", srv.URL, "--auth-file", ntCredentialFile(t, 0o640)},
		"a webhook over ftp":          {"--webhook", "ftp://127.0.0.1/", "--auth-file", auth},
		"one file for both":           {"--webhook", srv.URL, "--auth-file", auth, "--hmac-file", auth},
		"a link of one file for both": {"--webhook", srv.URL, "--auth-file", auth, "--hmac-file", linked},
	} {
		var stdout, stderr bytes.Buffer
		status := run(append(append([]string(nil), base...), args...), &stdout, &stderr)
		if want := brand.CLI + ": notify: "; status != exitUsage || stdout.Len() != 0 || !strings.HasPrefix(stderr.String(), want) ||
			strings.Contains(stderr.String(), "cli-test-credential") {
			t.Errorf("%s: status %d, stdout %q, stderr %q; want %d and a refusal without the credential", name, status, stdout.String(), stderr.String(), exitUsage)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if hits != 0 {
		t.Errorf("a refused command line posted %d time(s)", hits)
	}
}

// TestNotifyPostsToAWebhookAndNeverPrintsItsCredential: a receiver that
// answers 204 takes the notice with the file's Authorization value; one
// that answers 500 every time is a failure, exit 1, and neither run prints
// the value.
func TestNotifyPostsToAWebhookAndNeverPrintsItsCredential(t *testing.T) {
	var mu sync.Mutex
	var bodies, auths []string
	status := http.StatusNoContent
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		mu.Lock()
		defer mu.Unlock()
		bodies, auths = append(bodies, string(body)), append(auths, req.Header.Get("Authorization"))
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	r := newNotifyRig(t)
	auth := ntCredentialFile(t, 0o600)
	args := []string{"notify", "--findings", r.findings, "--state", r.state, "--init", "--webhook", srv.URL + "/hook", "--auth-file", auth}
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	wantNotify(t, "a post answered 204", code, stdout.String(), stderr.String(), exitOK, "1 delivered, 0 already delivered, 0 failed, 1 inform left\n")
	if len(bodies) != 1 || bodies[0] != ntNotice || auths[0] != ntCredential {
		t.Errorf("the receiver had %q with Authorization %q", bodies, auths)
	}

	other := newNotifyRig(t)
	status = http.StatusInternalServerError
	stdout.Reset()
	stderr.Reset()
	start := time.Now()
	code = run([]string{"notify", "--findings", other.findings, "--state", other.state, "--init", "--webhook", srv.URL + "/hook", "--auth-file", auth}, &stdout, &stderr)
	if code != exitFail || !strings.Contains(stdout.String(), "failed "+ntAlertKey+": attempt 3 of 3: notify: the webhook answered outside 2xx: 500") {
		t.Errorf("a receiver answering 500: status %d, stdout %q, stderr %q (in %s)", code, stdout.String(), stderr.String(), time.Since(start))
	}
	if strings.Contains(stdout.String()+stderr.String(), "cli-test-credential") {
		t.Errorf("the command printed the credential: %q %q", stdout.String(), stderr.String())
	}
}

// TestNotifyRefusesHeldCallsFromAnAccountThatMayApprove: the account that
// owns the approvals directory may write it, so --held as that account is
// refused before anything is delivered, naming the directory.
func TestNotifyRefusesHeldCallsFromAnAccountThatMayApprove(t *testing.T) {
	dir, p := signedStore(t)
	hold(t, p, waitingID, clockNow().Add(time.Hour))
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	r := newNotifyRig(t)
	status, stdout, stderr := r.notify(t, "ok", "--init", "--format", "notice", "--held", dir)
	wantNotify(t, "--held as the directory's owner", status, stdout, stderr, exitUsage, "")
	if !strings.Contains(stderr, "this account may write the approvals directory: "+dir) {
		t.Errorf("stderr = %q, want the refusal naming %s", stderr, dir)
	}
	if got := r.received(t); got != "" {
		t.Errorf("a refused run delivered %q", got)
	}
}
