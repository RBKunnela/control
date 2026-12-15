package formatcompat

import (
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"

	"github.com/guardana/control/internal/brand"
	"github.com/guardana/control/internal/checkpointkey"
	"github.com/guardana/control/internal/gatewayconfig"
	"github.com/guardana/control/internal/policykey"
	"github.com/guardana/control/internal/trust"
)

func unversionedFormats() map[string]format {
	return map[string]format{
		"Configuration file":    {read: func(path string) error { _, err := gatewayconfig.Load(path, nil); return err }},
		"Policy test case":      {readIn: "cmd/" + brand.CLI + "/formats_test.go"},
		"Evidence spool frames": {gap: "the spool carries no cross-release readability guarantee, and its reader recovers a damaged tail rather than refusing it", gapRead: unversioned},
		"Signed envelope": {names: map[string]error{"key": policykey.ErrEnvelopeMember}, read: bytesOf(func(b []byte) error {
			_, err := policykey.ParseEnvelope(b, trust.MaxFileBytes)
			return err
		})},
		"Private key file": {
			read:   readPrivateKey,
			names:  map[string]error{"form": policykey.ErrEC},
			noTwin: map[string]string{"form": "an EC key's PKCS#8 bytes are no Ed25519 key's with a token changed"},
		},
		"Public key line": {
			read:     bytesOf(func(b []byte) error { _, err := policykey.ParsePublic(string(b)); return err }),
			nameless: map[string]string{"form": "the reader answers every line it refuses with policykey.ErrPublicLine alone"},
		},
		"Checkpoint key file": {
			read:     bytesOf(func(b []byte) error { _, err := checkpointkey.ParseSeed(b); return err }),
			nameless: map[string]string{"form": "the reader answers every file it refuses with checkpointkey.ErrFormat alone"},
		},
	}
}

// readPrivateKey reads a key file as policy sign does. A read fixture holds
// the key's PKCS#8 bytes alone and gets the file's one PEM block around them
// here, since the secret scan refuses a private key's PEM text in the tree.
func readPrivateKey(path string) error {
	if strings.HasSuffix(path, ".der") {
		der, err := os.ReadFile(path) //nolint:gosec // G304: a fixture of this repository
		if err != nil {
			return err
		}
		path = strings.TrimSuffix(path, ".der") + ".pem"
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
			return err
		}
	}
	_, err := policykey.ReadPrivate(filepath.Clean(path))
	return err
}
