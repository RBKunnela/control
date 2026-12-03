package gatewayconfig

import (
	"os/exec"
	"testing"
)

// TestAnAuthorizationFileEveryoneMayReadByItsListIsRefused: on Darwin a
// credential file of mode 0600 whose access control list lets everyone read
// it is refused.
func TestAnAuthorizationFileEveryoneMayReadByItsListIsRefused(t *testing.T) {
	config, cred := credentialTree(t, "Bearer "+credentialSentinel+"\n", 0o600)
	if out, err := exec.Command("chmod", "+a", "everyone allow read", cred).CombinedOutput(); err != nil { //nolint:gosec // G204: chmod on a file this test made
		t.Fatalf("chmod +a: %v: %s", err, out)
	}
	_, err := LoadPlane(config, nil)
	refusedCredential(t, err, errAuthorizationACL, cred)
}
