//go:build unix

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/guardana/control/internal/brand"
)

// planeVariables puts the plane's credential under its prefix, the same
// name in lower case, and one variable of its own into the environment, and
// returns that variable's line as a child is to receive it.
func planeVariables(t *testing.T) string {
	t.Helper()
	t.Setenv(brand.Env("EXPORT_HEADERS_AUTHORIZATION"), "Bearer "+headerSentinel)
	t.Setenv(strings.ToLower(brand.Env("PDP_HEADERS_AUTHORIZATION")), "Bearer "+pdpHeaderSentinel)
	t.Setenv("SENTINEL_KEPT", unrelatedSentinel)
	return "SENTINEL_KEPT=" + unrelatedSentinel
}

// noPlaneVariable fails the test for a line of env's output under the
// plane's prefix in any case, or holding a credential, and when kept is
// missing, which would pass an empty environment as a filtered one.
func noPlaneVariable(t *testing.T, env, kept string) {
	t.Helper()
	lines := strings.Split(env, "\n")
	for _, line := range lines {
		if strings.HasPrefix(strings.ToUpper(line), brand.EnvPrefix) ||
			strings.Contains(line, headerSentinel) || strings.Contains(line, pdpHeaderSentinel) {
			t.Errorf("the child received %q", line)
		}
	}
	found := false
	for _, line := range lines {
		found = found || line == kept
	}
	if !found {
		t.Errorf("the child did not receive %q of the plane's environment:\n%s", kept, env)
	}
}

// TestASiblingGetsNoVariableOfThePlane: the approver's binary the plane's
// commands run holds the rest of their environment and nothing under the
// plane's prefix.
func TestASiblingGetsNoVariableOfThePlane(t *testing.T) {
	kept := planeVariables(t)
	out, err := sibling{path: script(t, "env"), timeout: childWait}.run(context.Background())
	if err != nil {
		t.Fatalf("running the sibling: %v", err)
	}
	noPlaneVariable(t, out, kept)
}

// TestDevsPageGetsNoVariableOfThePlane: the approver's page dev starts holds
// the rest of dev's environment and nothing under the plane's prefix.
func TestDevsPageGetsNoVariableOfThePlane(t *testing.T) {
	kept := planeVariables(t)
	report := filepath.Join(t.TempDir(), "environment")
	var stderr syncBuffer
	pg, err := startPage(fakePage(t, "env > "+report+"; echo 'page: http://127.0.0.1:4242/#t="+validToken+"'; cat >/dev/null"),
		devState{dir: t.TempDir()}, &stderr)
	if err != nil {
		t.Fatalf("starting the page: %v", err)
	}
	if err := pg.halt(); err != nil {
		t.Fatalf("stopping the page: %v", err)
	}
	env, err := os.ReadFile(report) //nolint:gosec // G304: a file this test names
	if err != nil {
		t.Fatal(err)
	}
	noPlaneVariable(t, string(env), kept)
}
