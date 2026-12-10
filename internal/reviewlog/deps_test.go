package reviewlog_test

import (
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/guardana/control/internal/brand"
)

// TestTheLogReachesNoPlaneReactionOrApprovalCode: a review records a state
// and authorizes nothing, so neither the plane, a reaction, a stop list, an
// approval, the operators' authority nor the supervisor is within this log's
// reach, on this platform or on Windows.
func TestTheLogReachesNoPlaneReactionOrApprovalCode(t *testing.T) {
	refused := []string{"/internal/gateway", "/internal/evidence", "/internal/reaction", "/internal/approvals", "/internal/operators",
		"/internal/supervise", "/internal/notify", "/internal/observe", "/internal/ingest", "/adapters", "/cmd"}
	for _, goos := range []string{runtime.GOOS, "windows"} {
		cmd := exec.Command("go", "list", "-deps", "-f", "{{.ImportPath}}", ".")
		cmd.Env = append(os.Environ(), "GOOS="+goos)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("GOOS=%s go list -deps: %v", goos, err)
		}
		deps := strings.Fields(string(out))
		if !slices.Contains(deps, brand.ModulePath+"/internal/segmentlog") {
			t.Fatalf("GOOS=%s: go list -deps reached %d package(s) and not internal/segmentlog; nothing was examined", goos, len(deps))
		}
		for _, dep := range deps {
			for _, tree := range refused {
				if dep == brand.ModulePath+tree || strings.HasPrefix(dep, brand.ModulePath+tree+"/") {
					t.Errorf("GOOS=%s: this package reaches %s", goos, dep)
				}
			}
		}
	}
}
