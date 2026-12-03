//go:build unix

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/guardana/control/internal/core"
	"github.com/guardana/control/internal/gateway"
)

// fileCredential is the collector's credential a test writes into a file;
// no output may hold it.
const fileCredential = "sentinel-file-credential-91c2"

// exportLines adds lines under export in the tree's configuration.
func exportLines(t *testing.T, tr tree, lines string) {
	t.Helper()
	const endpoint = "  endpoint: https://127.0.0.1:4318/v1/logs\n"
	raw, err := os.ReadFile(tr.config)
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.Replace(string(raw), endpoint, endpoint+lines, 1)
	if doc == string(raw) {
		t.Fatal("the fixture has no export endpoint to add beside")
	}
	if err := os.WriteFile(tr.config, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
}

// authorizationFile names a credential file holding value at mode in the tree,
// and returns its path.
func authorizationFile(t *testing.T, tr tree, value string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(tr.dir, "collector.credential")
	if err := os.WriteFile(path, []byte(value+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	exportLines(t, tr, "  authorization_file: collector.credential\n")
	return path
}

// runOutput runs the tree's plane over an upstream nothing answers, which it
// refuses to start, and returns what it wrote.
func runOutput(t *testing.T, tr tree) string {
	t.Helper()
	setEnv(t, "listener.address", "127.0.0.1:0")
	setEnv(t, "health.address", "")
	var stdout, stderr bytes.Buffer
	if status := serve(context.Background(), tr.config, "", &stdout, &stderr); status != exitFail {
		t.Fatalf("run answered %d over an upstream nothing answers; it must refuse to start", status)
	}
	return stdout.String() + stderr.String()
}

// TestRunWarnsOfACredentialOthersMayRead: a header the configuration file
// sets is named at start, with the file and its mode and never the value,
// while the file's group or others may read it, also when the environment
// sets it again, and not once neither may.
func TestRunWarnsOfACredentialOthersMayRead(t *testing.T) {
	tr := newTree(t)
	exportLines(t, tr, "  headers:\n    Authorization: Bearer "+fileCredential+"\n")
	if err := os.Chmod(tr.config, 0o644); err != nil { //nolint:gosec // G302: the mode run must warn of
		t.Fatal(err)
	}
	out := runOutput(t, tr)
	want := "run: warning: export.headers.Authorization is set in " + tr.config + ", which its group or others may read (mode 0644)"
	if !strings.Contains(out, want) || !strings.Contains(out, "put the collector's credential in export.authorization_file") {
		t.Errorf("run over a configuration others may read says:\n%s\nwant %q", out, want)
	}
	if strings.Contains(out, fileCredential) {
		t.Errorf("run printed the credential:\n%s", out)
	}

	if err := os.Chmod(tr.config, 0o600); err != nil {
		t.Fatal(err)
	}
	if out := runOutput(t, tr); strings.Contains(out, "warning: export.headers") {
		t.Errorf("run over a configuration of mode 0600 warns:\n%s", out)
	}

	if err := os.Chmod(tr.config, 0o644); err != nil { //nolint:gosec // G302: the mode run must warn of
		t.Fatal(err)
	}
	setEnv(t, "export.headers.Authorization", "Bearer "+fileCredential)
	if out := runOutput(t, tr); !strings.Contains(out, want) {
		t.Errorf("run over a file's header the environment sets again says:\n%s\nwant %q", out, want)
	}
}

// TestRunDoesNotWarnOfACredentialTheFileDoesNotSet: a configuration others
// may read draws no warning for a header only the environment sets, nor for
// a credential read from export.authorization_file.
func TestRunDoesNotWarnOfACredentialTheFileDoesNotSet(t *testing.T) {
	fromEnv := newTree(t)
	setEnv(t, "export.headers.Authorization", "Bearer "+fileCredential)
	if err := os.Chmod(fromEnv.config, 0o644); err != nil { //nolint:gosec // G302: a configuration others may read
		t.Fatal(err)
	}
	if out := runOutput(t, fromEnv); strings.Contains(out, "warning: export.headers") {
		t.Errorf("run warns of a header the environment sets:\n%s", out)
	}
	clearProductEnvironment(t)

	fromFile := newTree(t)
	authorizationFile(t, fromFile, "Bearer "+fileCredential, 0o600)
	if err := os.Chmod(fromFile.config, 0o644); err != nil { //nolint:gosec // G302: a configuration others may read
		t.Fatal(err)
	}
	if out := runOutput(t, fromFile); strings.Contains(out, "warning: export.headers") || strings.Contains(out, fileCredential) {
		t.Errorf("run over a credential file of mode 0600 says:\n%s", out)
	}
}

// exportWarning is doctor's warning of an export without a credential.
const exportWarning = "       warning: export: no value in export.headers.Authorization and no export.authorization_file, " +
	"so the export carries no credential and the collector may refuse it\n"

// TestDoctorWarnsOfAnExportWithoutACredential: doctor's export check stays
// ok and warns of an export that carries no Authorization header, and not of
// one that carries it from the environment or the credential file, whose
// value it never prints; the exit status is the same either way.
func TestDoctorWarnsOfAnExportWithoutACredential(t *testing.T) {
	bare := newTree(t)
	var stdout, stderr bytes.Buffer
	bareStatus := doctor(context.Background(), bare.config, &stdout, &stderr)
	out := stdout.String()
	if !strings.Contains(out, exportWarning) || !strings.HasPrefix(reportLine(out, "export"), "ok ") {
		t.Errorf("doctor over an export with no credential:\n%s", out)
	}

	fromEnv := newTree(t)
	setEnv(t, "export.headers.Authorization", "Bearer "+fileCredential)
	stdout.Reset()
	envStatus := doctor(context.Background(), fromEnv.config, &stdout, &stderr)
	if out := stdout.String(); strings.Contains(out, "warning: export:") || strings.Contains(out, fileCredential) {
		t.Errorf("doctor over a credential from the environment:\n%s", out)
	}
	clearProductEnvironment(t)

	blank := newTree(t)
	setEnv(t, "export.headers.Authorization", " \t ")
	stdout.Reset()
	doctor(context.Background(), blank.config, &stdout, &stderr)
	if out := stdout.String(); !strings.Contains(out, exportWarning) {
		t.Errorf("doctor over an Authorization header of spaces alone:\n%s", out)
	}
	clearProductEnvironment(t)

	fromFile := newTree(t)
	authorizationFile(t, fromFile, "Bearer "+fileCredential, 0o600)
	stdout.Reset()
	stderr.Reset()
	fileStatus := doctor(context.Background(), fromFile.config, &stdout, &stderr)
	out = stdout.String() + stderr.String()
	if strings.Contains(out, "warning: export:") || strings.Contains(out, fileCredential) ||
		!strings.Contains(out, "export.headers.Authorization set, not printed") ||
		!strings.Contains(out, "export.authorization_file    collector.credential") {
		t.Errorf("doctor over a credential file:\n%s", out)
	}
	if bareStatus != envStatus || envStatus != fileStatus {
		t.Errorf("doctor exits %d without a credential, %d and %d with one", bareStatus, envStatus, fileStatus)
	}
}

// TestNoRefusalOfACredentialFileRepeatsIt: run and doctor refuse a
// credential file others may read, naming the file and never what it holds.
func TestNoRefusalOfACredentialFileRepeatsIt(t *testing.T) {
	tr := newTree(t)
	path := authorizationFile(t, tr, "Bearer "+fileCredential, 0o644)
	for command, out := range map[string]string{"run": runOutput(t, tr), "doctor": doctorOutput(t, tr.config)} {
		if !strings.Contains(out, "export.authorization_file: "+path) || strings.Contains(out, fileCredential) {
			t.Errorf("%s says:\n%s\nwant a refusal naming %s and no credential", command, out, path)
		}
	}

	for _, value := range []string{fileCredential, "Bearer " + fileCredential} {
		pasted := newTree(t)
		setEnv(t, "export.authorization_file", value)
		for command, out := range map[string]string{"run": runOutput(t, pasted), "doctor": doctorOutput(t, pasted.config)} {
			if !strings.Contains(out, "export.authorization_file") || strings.Contains(out, fileCredential) {
				t.Errorf("%s over a credential set as the file's path says:\n%s\nwant a refusal without it", command, out)
			}
		}
		clearProductEnvironment(t)
	}
}

// TestAPlaneSendsTheCredentialFileToTheCollector: a plane whose collector
// requires a credential, which only export.authorization_file holds,
// delivers its records.
func TestAPlaneSendsTheCredentialFileToTheCollector(t *testing.T) {
	socket := shortSocketPath(t)
	out := filepath.Join(t.TempDir(), "trail")
	c := startUnixCollect(t, socket, out, "acme", "orders")
	defer c.stop(t)
	tr := newTree(t)
	authorizationFile(t, tr, "Bearer "+collectToken, 0o600)
	setEnv(t, "export.endpoint", "unix://"+socket)
	setEnv(t, "export.collector_uid", strconv.Itoa(os.Geteuid()))
	p := tr.plane(t)
	if d := p.pipeline.Admit(context.Background(), gateway.Admission{Envelope: readEnvelope(), Arguments: []byte(`{"id":"ord-1"}`)}); d.Action != core.Execute {
		t.Fatalf("the fixture policy did not allow a read: %v", d.Decision)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- p.exporter.Run(ctx) }()
	for p.exporter.Stats().Acknowledged == 0 && ctx.Err() == nil {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("Run = %v", err)
	}
	if st := p.exporter.Stats(); st.Acknowledged == 0 || st.Quarantined != 0 || st.RetriedPeer != 0 {
		t.Fatalf("the exporter counted %+v", st)
	}
}
