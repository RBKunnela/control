//go:build unix

package main

import (
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// withTokenLines writes, in the tree, a token file of the format line and
// lines, and sets the listener's authenticator to it.
func (tr tree) withTokenLines(t *testing.T, lines ...string) {
	t.Helper()
	doc := "listener-tokens/v1alpha1\n" + strings.Join(lines, "")
	if err := os.WriteFile(filepath.Join(tr.dir, "listener.tokens"), []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	setEnv(t, "listener.authenticator.kind", "token_file")
	setEnv(t, "listener.authenticator.token_file", "listener.tokens")
}

// TestATokenLineOfTheConfiguredPrincipalRefusesTheStartAndFailsDoctor: a
// token line naming listener.principal.id would give that caller the
// principal every stop and pause written before the token file meant for the
// whole plane, so the start refuses the file and doctor's line fails, naming
// the line and the step. The control: a file naming alice and bob starts.
func TestATokenLineOfTheConfiguredPrincipalRefusesTheStartAndFailsDoctor(t *testing.T) {
	later := time.Now().Add(time.Hour)
	want := "listener.authenticator.token_file: line 3 names principal agent-runner, which is listener.principal.id; give that caller another principal id"
	tr := newTree(t)
	tr.withTokenLines(t, tokenLine("alice", aliceToken, later), tokenLine(runsPrincipal, "runner-listener-token", later))
	if p, err := build(tr.load(t), slog.New(slog.DiscardHandler), time.Now(), roleServe, ""); err == nil || !strings.Contains(err.Error(), want) {
		if err == nil {
			_ = p.close()
		}
		t.Errorf("build over a token line of agent-runner = %v, want %q", err, want)
	}
	if status, out, _, line := doctorRun(t, tr, "fail    listener.authenticator"); status != exitFail || !strings.Contains(line, want) ||
		!strings.HasSuffix(line, "; run refuses to start on it") {
		t.Errorf("doctor over the same tree = %d, listener.authenticator line %q:\n%s", status, line, out)
	}

	tr.withBothTokens(t)
	if _, out, _, line := doctorRun(t, tr, "ok      listener.authenticator"); !strings.Contains(line, "names 2 principal(s)") {
		t.Errorf("doctor over a file naming alice and bob: %q:\n%s", line, out)
	}
	_ = tr.plane(t)
}

// TestUnderATokenFileAPauseOfAPrincipalNoLineNamesCoversNone: on a serving
// plane whose token file names alice and bob, a pause of mallory written while
// it serves pauses neither's call, and the health answer says the entry
// covers none, and why; a pause of alice is the control, covering some.
func TestUnderATokenFileAPauseOfAPrincipalNoLineNamesCoversNone(t *testing.T) {
	var path string
	p, url, reached := servedTokenPlane(t, func(tr tree) {
		path = tr.withPauseFile(t, pauseClear, time.Second)
		tr.withBothTokens(t)
	})
	writePauseFile(t, path, pauseDocument(pauseEntry("p-mallory", `{"kind":"principal","id":"mallory"}`)))
	p.poller.Poll()
	for _, caller := range []callerTransport{{bearer: aliceToken}, {bearer: bobToken}} {
		if res := callAs(t, url, caller); res.IsError {
			t.Errorf("a call under a pause of mallory was refused: %v", reasonCodes(res))
		}
	}
	if n := reached.Load(); n != 2 {
		t.Errorf("the calls reached the upstream %d time(s), want twice", n)
	}
	covers, causes := coverageOf(t, p)
	if !maps.Equal(covers, map[string]any{"p-mallory": "none"}) || !maps.Equal(causes, map[string]any{"p-mallory": "no unexpired token line names it"}) {
		t.Errorf("a pause of mallory covers %v with causes %v, want none and why", covers, causes)
	}
	writePauseFile(t, path, pauseDocument(pauseEntry("p-alice", `{"kind":"principal","id":"alice"}`)))
	p.poller.Poll()
	if covers, causes := coverageOf(t, p); !maps.Equal(covers, map[string]any{"p-alice": "some"}) || len(causes) != 0 {
		t.Errorf("a pause of alice covers %v with causes %v, want some", covers, causes)
	}
}

// TestUnderATokenFileAStopOrPauseOfAPrincipalNoUnexpiredLineNamesIsUnheld:
// the tree's token file names alice and bob, whose one line has expired. A
// stop of mallory, a typo no line names, and one of bob are unheld in the
// health answer and in doctor, with the reason; a pause of bob covers none in
// doctor's pause line. A stop and a pause of alice are the controls.
func TestUnderATokenFileAStopOrPauseOfAPrincipalNoUnexpiredLineNamesIsUnheld(t *testing.T) {
	for _, c := range []struct {
		principal string
		unheld    bool
	}{{"mallory", true}, {"bob", true}, {"alice", false}} {
		t.Run(c.principal, func(t *testing.T) {
			tr := newTree(t)
			tr.withPrincipalStop(t, c.principal)
			tr.withPauseFile(t, pauseDocument(pauseEntry("p-1", `{"kind":"principal","id":"`+c.principal+`"}`)), time.Second)
			tr.withTokenFile(t, 0o600)
			why := "       stop of principal " + c.principal + ": no unexpired token line names it, so the stop matches no call\n"
			pauseWhy := `       pause entry p-1 names principal "` + c.principal + `": no unexpired token line names it, so it pauses no call this plane runs` + "\n"
			shares := "0 covering all of this plane's calls, 0 some, 1 none"
			if !c.unheld {
				shares = "0 covering all of this plane's calls, 1 some, 0 none"
			}
			_, out, _, line := doctorRun(t, tr, "ok      reaction")
			if line == "" || strings.Contains(out, why) != c.unheld || strings.Contains(out, pauseWhy) != c.unheld || !strings.Contains(out, shares) {
				t.Errorf("doctor over a stop and a pause of %s, reaction line %q, want the reason %v and %q:\n%s", c.principal, line, c.unheld, shares, out)
			}
			_, body := tr.plane(t).healthAt(time.Now())
			stops, _ := body["stops"].(map[string]any)
			if unheld, _ := stops["unheld_entries"].([]any); (len(unheld) == 1) != c.unheld || stops["active"] != float64(1) {
				t.Errorf("the health answer holds %v active, %v unheld; want 1, unheld %v", stops["active"], stops["unheld_entries"], c.unheld)
			}
		})
	}
}

// TestTheHealthAnswerNamesWhereACallsPrincipalComesFrom: the listener member
// of the health answer says configured on an MCP listener without an
// authenticator, authenticated on one with a token file, and none on the
// enforcement API.
func TestTheHealthAnswerNamesWhereACallsPrincipalComesFrom(t *testing.T) {
	source := func(p *plane) any {
		_, body := p.healthAt(time.Now())
		listener, _ := body["listener"].(map[string]any)
		return listener["principal_source"]
	}
	t.Run("no authenticator", func(t *testing.T) {
		if got := source(newTree(t).plane(t)); got != "configured" {
			t.Errorf("principal_source %v, want configured", got)
		}
	})
	t.Run("a token file", func(t *testing.T) {
		tr := newTree(t)
		tr.withTokenFile(t, 0o600)
		if got := source(tr.plane(t)); got != "authenticated" {
			t.Errorf("principal_source %v, want authenticated", got)
		}
	})
	t.Run("the enforcement API", func(t *testing.T) {
		if got := source(servedEnforcer(t, newEnforceTree(t, "30s", "unix://"+exportSocket(t)))); got != "none" {
			t.Errorf("principal_source %v, want none", got)
		}
	})
}
