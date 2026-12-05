package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestSuperviseLooksUpCallersOnASignedLayoutByItsRoster: on a signed layout
// read under the roster and root key, a connection naming another run whose
// record the roster admits is that run's and uncounted; one naming a run no
// record holds, one signed by a key the roster does not hold, and one whose
// record was copied from another layout are each unnamed.
func TestSuperviseLooksUpCallersOnASignedLayoutByItsRoster(t *testing.T) {
	l := newJudgedLayout(t)
	admitted := openRunOK(t, l.s, tenantP1)
	tr := newSupTree(t)
	tr.runs, tr.run = l.s.dir, l.taken
	raw, err := os.ReadFile(envoyDescriptor)
	if err != nil {
		t.Fatal(err)
	}
	descriptor, log := filepath.Join(tr.dir, "proxy.json"), filepath.Join(tr.dir, "proxy-log")
	writeFixture(t, descriptor, strings.NewReplacer(`"egress-envoy"`, `"proxy"`, `"tenant-a"`, `"t1"`, `"project-a"`, `"p1"`,
		`"CALLER_BASIS_ADDRESS"`, `"CALLER_BASIS_AUTHENTICATED"`, `"downstream_remote_address"`, `"user"`).Replace(string(raw)))
	if err := os.Mkdir(log, 0o700); err != nil {
		t.Fatal(err)
	}
	when := time.Now().Add(30 * time.Minute)
	importEgress(t, tr, descriptor, log,
		egressLine("admitted.example.com", admitted, when),
		egressLine("absent.example.com", "run-ffffffffffffffffffffffffffffffff", when),
		egressLine("alien.example.com", l.alien, when),
		egressLine("copied.example.com", l.copied, when))
	code, stdout, stderr := invoke(t, tr.args("--source", descriptor, "--log", log,
		"--roster", l.s.roster, "--root-key", l.s.root, "--tenant", "t1", "--project", "p1")...)
	if code != exitFail {
		t.Fatalf("supervise: exit %d, stderr %q, stdout\n%s", code, stderr, stdout)
	}
	if got, want := reportEgress(t, tr.findings), "0.3 proxy:0/0/0/3"; got != want {
		t.Errorf("report %q, want %q", got, want)
	}
	if want := "\negress proxy: 0 attributed, 0 outside the window, 0 of unknown run, 3 naming no run\n"; !strings.Contains(stdout, want) {
		t.Errorf("stdout does not hold %q:\n%s", want, stdout)
	}
}
