package gatewayconfig

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/guardana/control/pkg/contract"
)

// TestThePlaneIDIsAnIdentifier: plane_id is held to the contract's
// identifier rule, naming the key and not repeating the value; an inner
// space and an id at the bound load as written.
func TestThePlaneIDIsAnIdentifier(t *testing.T) {
	const marker = "plane-HUNTER2"
	for _, c := range []struct {
		name, value string
		want        error
	}{
		{"a leading space", " " + marker, contract.ErrInvalidValue},
		{"a NUL", marker + "\x00", contract.ErrInvalidValue},
		{"a trailing ideographic space", marker + "　", contract.ErrInvalidValue},
		{"past the bound", strings.Repeat("p", contract.MaxStringBytes+1), contract.ErrTooLarge},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := loadWith(t, compose(signedBlock), map[string]string{"plane_id": c.value})
			switch {
			case err == nil:
				t.Fatal("accepted")
			case !strings.HasPrefix(err.Error(), "plane_id: ") || !errors.Is(err, c.want):
				t.Errorf("the refusal %q does not name plane_id with %v", err, c.want)
			case strings.Contains(err.Error(), marker):
				t.Errorf("the refusal repeats the value: %v", err)
			}
		})
	}
	for _, value := range []string{"plane a", strings.Repeat("p", contract.MaxStringBytes)} {
		cfg, err := loadWith(t, compose(signedBlock), map[string]string{"plane_id": value})
		if err != nil {
			t.Fatalf("plane_id of %d bytes was refused: %v", len(value), err)
		}
		if cfg.PlaneID != value {
			t.Errorf("plane_id loaded as %q", cfg.PlaneID)
		}
	}
	if cfg := load(t, write(t, signedBlock)); cfg.PlaneID != "plane-a" {
		t.Errorf("plane_id from the file = %q, want plane-a", cfg.PlaneID)
	}
}

// TestAPlaneServesOneTenantUnderEveryAuthority: under every authority a
// listener principal's tenant that differs from tenant_id is refused,
// naming both keys; the same tenant, or none, loads.
func TestAPlaneServesOneTenantUnderEveryAuthority(t *testing.T) {
	principal := func(tenant string) string {
		return strings.Replace(document, "  principal:\n    id: agent-runner\n",
			"  principal:\n    id: agent-runner\n    tenant_id: "+tenant+"\n", 1)
	}
	if principal("x") == document || !strings.Contains(document, memoryAuthority) {
		t.Fatal("the document names no listener principal to extend or no memory authority to replace")
	}
	authorities := map[string]func(string) string{
		"signed":    func(doc string) string { return strings.Replace(doc, memoryAuthority, "", 1) + signedBlock },
		"directory": func(doc string) string { return strings.Replace(doc, memoryAuthority, "", 1) + fileProvider },
		"memory":    func(doc string) string { return doc },
	}
	for name, under := range authorities {
		t.Run(name, func(t *testing.T) {
			_, err := Load(writeDocument(t, under(principal("globex"))), os.Environ())
			if err == nil {
				t.Fatal("a listener tenant apart from tenant_id was accepted")
			}
			for _, want := range []string{"listener.principal.tenant_id", `"globex"`, `tenant_id "acme"`, "one tenant"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("the refusal %q does not say %q", err, want)
				}
			}
			for _, near := range []string{"acmf", "Acme", "ACME"} {
				if _, err := Load(writeDocument(t, under(principal(near))), os.Environ()); err == nil {
					t.Errorf("the listener tenant %q beside tenant_id acme was accepted", near)
				}
			}
			for _, doc := range []string{principal("acme"), document} {
				cfg, err := Load(writeDocument(t, under(doc)), os.Environ())
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				if got := cfg.ListenerTenant(); got != "acme" {
					t.Errorf("the listener's tenant is %q, want acme", got)
				}
			}
		})
	}
}
