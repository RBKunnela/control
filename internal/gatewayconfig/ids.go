package gatewayconfig

import (
	"fmt"

	"github.com/guardana/control/pkg/contract"
)

// checkIdentifiers refuses a key an envelope carries that contract.CheckID
// refuses, naming the key: the plane's project, tenant, environment and id,
// the listener's principal and agent, and an upstream's tenant and
// environment.
// Validate holds each of these fields to the identifier rule and its bound,
// so the contract would refuse every call instead. An empty optional key is
// unset; checkRequired has refused an empty required one.
func (c *Config) checkIdentifiers() error {
	type key struct{ path, value string }
	l := c.Listener
	keys := []key{
		{"project_id", c.ProjectID}, {"tenant_id", c.TenantID}, {"environment", c.Environment},
		{"listener.principal.id", l.PrincipalID}, {"listener.principal.type", l.PrincipalType},
		{"listener.principal.tenant_id", l.PrincipalTenant},
		{"listener.agent.id", l.AgentID}, {"listener.agent.framework", l.AgentFramework}, {"listener.agent.version", l.AgentVersion},
	}
	for i, up := range c.Upstreams {
		keys = append(keys, key{fmt.Sprintf("upstreams.%d.tenant_id", i), up.TenantID},
			key{fmt.Sprintf("upstreams.%d.environment", i), up.Environment})
	}
	for _, k := range keys {
		if k.value == "" {
			continue
		}
		if err := contract.CheckID(k.value); err != nil {
			return fmt.Errorf("%s: %w", k.path, err)
		}
	}
	if c.PlaneID != "" {
		return CheckPlaneID(c.PlaneID)
	}
	return nil
}

// CheckPlaneID refuses a plane_id a configuration refuses, naming the key,
// so what is made for a plane, such as its checkpoint floor, names one a
// plane can carry.
func CheckPlaneID(id string) error {
	if err := contract.CheckID(id); err != nil {
		return fmt.Errorf("plane_id: %w", err)
	}
	return nil
}

// checkOneTenant refuses a listener tenant apart from the plane's under every
// authority: answers and pauses are judged under tenant_id, runs and stops
// under the listener's tenant, and one plane serves one tenant.
func (c *Config) checkOneTenant() error {
	if t := c.Listener.PrincipalTenant; t != "" && t != c.TenantID {
		return fmt.Errorf("listener.principal.tenant_id: %q is not tenant_id %q; a plane serves one tenant, so leave it unset or set it to tenant_id (ADR-0089)",
			t, c.TenantID)
	}
	return nil
}
