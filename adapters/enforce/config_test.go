package enforce_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/guardana/control/adapters/enforce"
	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/classify"
	"github.com/guardana/control/internal/gateway"
)

func validConfig() enforce.Config {
	return enforce.Config{
		Socket: "/run/plane/enforce.sock", ExecutionLifetime: time.Minute,
		ProjectID: "proj-1", TenantID: "tenant-1", Environment: "prod",
		Identity: listenerIdentity(), Runs: newFakeRuns(), Tools: tools(),
		Clock: base, NewID: func() string { return "id" },
	}
}

func TestNewAcceptsAValidConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name string
		mut  func(*enforce.Config)
	}{
		{"as built", func(*enforce.Config) {}},
		{"the longest socket path", func(c *enforce.Config) { c.Socket = "/" + strings.Repeat("a", 102) }},
		{"the shortest lifetime", func(c *enforce.Config) { c.ExecutionLifetime = enforce.MinExecutionLifetime }},
		{"the longest lifetime", func(c *enforce.Config) { c.ExecutionLifetime = enforce.MaxExecutionLifetime }},
		{"the default body bound", func(c *enforce.Config) { c.MaxBodyBytes = 0 }},
		{"the smallest body bound", func(c *enforce.Config) { c.MaxBodyBytes = enforce.MinBodyBytes }},
		{"the largest body bound", func(c *enforce.Config) { c.MaxBodyBytes = enforce.MaxBodyBytes }},
		{"a tool naming no resource", func(c *enforce.Config) { c.Tools[1].ResourceFrom = "" }},
		{"a pointer of eight tokens", func(c *enforce.Config) { c.Tools[0].ResourceFrom = "/a/b/c/d/e/f/g/h" }},
		{"a pointer token of 64 bytes", func(c *enforce.Config) { c.Tools[0].ResourceFrom = "/" + strings.Repeat("t", 64) }},
		{"escaped pointer tokens", func(c *enforce.Config) { c.Tools[0].ResourceFrom = "/a~0b/c~1d" }},
		{"a tool name at the bound", func(c *enforce.Config) { c.Tools[0].Name = strings.Repeat("n", 1024) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validConfig()
			tc.mut(&cfg)
			if _, err := enforce.New(cfg); err != nil {
				t.Fatalf("New refused: %v", err)
			}
		})
	}
}

func TestNewRefusesAnIncompleteConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name string
		mut  func(*enforce.Config)
		want error
	}{
		{"no socket", func(c *enforce.Config) { c.Socket = "" }, enforce.ErrSocket},
		{"a relative socket", func(c *enforce.Config) { c.Socket = "run/enforce.sock" }, enforce.ErrSocket},
		{"a socket past the address bound", func(c *enforce.Config) { c.Socket = "/" + strings.Repeat("a", 103) }, enforce.ErrSocket},
		{"no lifetime", func(c *enforce.Config) { c.ExecutionLifetime = 0 }, enforce.ErrLifetime},
		{"a lifetime under the bound", func(c *enforce.Config) { c.ExecutionLifetime = enforce.MinExecutionLifetime - 1 }, enforce.ErrLifetime},
		{"a lifetime over the bound", func(c *enforce.Config) { c.ExecutionLifetime = enforce.MaxExecutionLifetime + 1 }, enforce.ErrLifetime},
		{"a negative body bound", func(c *enforce.Config) { c.MaxBodyBytes = -1 }, enforce.ErrBodyBound},
		{"a body bound under the bound", func(c *enforce.Config) { c.MaxBodyBytes = enforce.MinBodyBytes - 1 }, enforce.ErrBodyBound},
		{"a body bound over the bound", func(c *enforce.Config) { c.MaxBodyBytes = enforce.MaxBodyBytes + 1 }, enforce.ErrBodyBound},
		{"no principal", func(c *enforce.Config) { c.Identity.Principal = nil }, enforce.ErrIdentity},
		{"no principal id", func(c *enforce.Config) { c.Identity.Principal = &controlv1.Principal{TenantId: "tenant-1"} }, enforce.ErrIdentity},
		{"no agent", func(c *enforce.Config) { c.Identity.Agent = nil }, enforce.ErrIdentity},
		{"no agent id", func(c *enforce.Config) { c.Identity.Agent = &controlv1.Agent{} }, enforce.ErrIdentity},
		{"no run resolver", func(c *enforce.Config) { c.Runs = nil }, enforce.ErrNoRuns},
		{"no tools", func(c *enforce.Config) { c.Tools = nil }, enforce.ErrTool},
		{"a tool with no name", func(c *enforce.Config) { c.Tools[0].Name = "" }, enforce.ErrTool},
		{"a tool name past the bound", func(c *enforce.Config) { c.Tools[0].Name = strings.Repeat("n", 1025) }, enforce.ErrTool},
		{"two tools with one name", func(c *enforce.Config) { c.Tools[1].Name = c.Tools[0].Name }, enforce.ErrTool},
		{"no effect", func(c *enforce.Config) { c.Tools[0].Effect = controlv1.EffectClass_EFFECT_CLASS_UNSPECIFIED }, enforce.ErrTool},
		{"an undeclared effect", func(c *enforce.Config) { c.Tools[0].Effect = 99 }, enforce.ErrTool},
		{"a spawn the API cannot decide", func(c *enforce.Config) { c.Tools[0].Effect = controlv1.EffectClass_EFFECT_CLASS_SPAWN_OR_DELEGATE }, enforce.ErrTool},
		{"no provider", func(c *enforce.Config) { c.Tools[0].Provider = "" }, enforce.ErrTool},
		{"no resource type", func(c *enforce.Config) { c.Tools[0].ResourceType = "" }, enforce.ErrTool},
		{"a pointer without a slash", func(c *enforce.Config) { c.Tools[0].ResourceFrom = "account" }, enforce.ErrTool},
		{"a pointer of nine tokens", func(c *enforce.Config) { c.Tools[0].ResourceFrom = "/a/b/c/d/e/f/g/h/i" }, enforce.ErrTool},
		{"a pointer token of 65 bytes", func(c *enforce.Config) { c.Tools[0].ResourceFrom = "/" + strings.Repeat("t", 65) }, enforce.ErrTool},
		{"a bare tilde", func(c *enforce.Config) { c.Tools[0].ResourceFrom = "/a~b" }, enforce.ErrTool},
		{"a trailing tilde", func(c *enforce.Config) { c.Tools[0].ResourceFrom = "/a~" }, enforce.ErrTool},
		{"an undeclared trust zone", func(c *enforce.Config) { c.Tools[0].TrustZone = 99 }, enforce.ErrTool},
		{"an undeclared result trust", func(c *enforce.Config) { c.Tools[0].ReturnsTrust = 99 }, enforce.ErrTool},
		{"an undeclared sensitivity", func(c *enforce.Config) { c.Tools[0].ReturnsSensitivity = 99 }, enforce.ErrTool},
		{"a negative spent bound", func(c *enforce.Config) { c.MaxSpent = -1 }, enforce.ErrBound},
		{"a negative open bound per run", func(c *enforce.Config) { c.MaxOpenPerRun = -1 }, enforce.ErrBound},
		{"a negative sweep bound", func(c *enforce.Config) { c.SweepMax = -1 }, enforce.ErrBound},
		{"a negative request timeout", func(c *enforce.Config) { c.RequestTimeout = -1 }, enforce.ErrBound},
		{"no clock", func(c *enforce.Config) { c.Clock = nil }, enforce.ErrNoClock},
		{"no id source", func(c *enforce.Config) { c.NewID = nil }, enforce.ErrNoIDSource},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validConfig()
			tc.mut(&cfg)
			a, err := enforce.New(cfg)
			if !errors.Is(err, tc.want) || a != nil {
				t.Fatalf("New = %v, %v; want %v", a, err, tc.want)
			}
		})
	}
}

// TestNewRefusesAToolWhoseEnvelopeKeyIsEmpty: a tool whose class needs, by
// the contract's table, the environment is refused while Environment is
// empty, and one that needs the resource's tenant while TenantID is, naming
// the field; a read needs neither.
func TestNewRefusesAToolWhoseEnvelopeKeyIsEmpty(t *testing.T) {
	write := classify.Classification{Effect: controlv1.EffectClass_EFFECT_CLASS_WRITE, ResourceType: "account", ResourceFrom: "/account"}
	for _, tc := range []struct {
		name string
		mut  func(*enforce.Config)
		want string
	}{
		{"a write with every key", func(c *enforce.Config) { c.Tools[1].Classification = write }, ""},
		{"a write with no environment", func(c *enforce.Config) { c.Tools[1].Classification = write; c.Environment = "" }, "tools[1]: WRITE needs Environment, which is empty"},
		{"a transact with no tenant", func(c *enforce.Config) { c.TenantID = "" }, "tools[0]: TRANSACT needs TenantID, which is empty"},
		{"a read with neither", func(c *enforce.Config) { c.Tools = c.Tools[1:2]; c.Environment, c.TenantID = "", "" }, ""},
		{"a transact with no principal tenant", func(c *enforce.Config) { c.Identity.Principal.TenantId = "" }, "tools[0]: TRANSACT needs Identity.Principal.TenantId, which is empty"},
		{"an identity change with no principal tenant", func(c *enforce.Config) {
			c.Tools[1].Classification = classify.Classification{Effect: controlv1.EffectClass_EFFECT_CLASS_IDENTITY_OR_ACCESS, ResourceType: "role", ResourceFrom: "/role"}
			c.Tools = c.Tools[1:2]
			c.Identity.Principal.TenantId = ""
		}, "tools[0]: IDENTITY_OR_ACCESS needs Identity.Principal.TenantId, which is empty"},
		{"a read and a message with no principal tenant", func(c *enforce.Config) { c.Tools = c.Tools[1:]; c.Identity.Principal.TenantId = "" }, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validConfig()
			tc.mut(&cfg)
			_, err := enforce.New(cfg)
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("New refused: %v", err)
			case tc.want != "" && (!errors.Is(err, enforce.ErrTool) || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("New = %v; want ErrTool saying %q", err, tc.want)
			}
		})
	}
}

// TestNewRefusesAPlaneKeyNoEnvelopeCarries: the project, the tenant, the
// environment and the identity every envelope carries are held to
// contract.CheckID when they are set, so a Go caller that pads one learns it at New rather than at the
// first call. An inner space and a value at the bound are the controls.
func TestNewRefusesAPlaneKeyNoEnvelopeCarries(t *testing.T) {
	for _, tc := range []struct {
		name, field string
		mut         func(*enforce.Config)
		want        error
	}{
		{"a project led by a space", "ProjectID", func(c *enforce.Config) { c.ProjectID = " proj-1" }, enforce.ErrPlaneKey},
		{"a project past the bound", "ProjectID", func(c *enforce.Config) { c.ProjectID = strings.Repeat("p", 1025) }, enforce.ErrPlaneKey},
		{"a tenant ending in a NUL", "TenantID", func(c *enforce.Config) { c.TenantID = "tenant-1\x00" }, enforce.ErrPlaneKey},
		{"a tenant ending in a no-break space", "TenantID", func(c *enforce.Config) { c.TenantID = "tenant-1\u00a0" }, enforce.ErrPlaneKey},
		{"an environment led by an ideographic space", "Environment", func(c *enforce.Config) { c.Environment = "\u3000prod" }, enforce.ErrPlaneKey},
		{"a principal id ending in a space", "Identity.Principal.Id", func(c *enforce.Config) { c.Identity.Principal.Id = "user-1 " }, enforce.ErrIdentity},
		{"a principal type with a line break", "Identity.Principal.Type", func(c *enforce.Config) { c.Identity.Principal.Type = "user\n" }, enforce.ErrIdentity},
		{"a principal tenant ending in a space", "Identity.Principal.TenantId", func(c *enforce.Config) { c.Identity.Principal.TenantId = "tenant-1 " }, enforce.ErrIdentity},
		{"an agent id past the bound", "Identity.Agent.Id", func(c *enforce.Config) { c.Identity.Agent.Id = strings.Repeat("a", 1025) }, enforce.ErrIdentity},
		{"an agent framework with a bidi override", "Identity.Agent.Framework", func(c *enforce.Config) { c.Identity.Agent.Framework = "fw\u202e" }, enforce.ErrIdentity},
		{"an agent version led by a space", "Identity.Agent.Version", func(c *enforce.Config) { c.Identity.Agent.Version = " 1.0" }, enforce.ErrIdentity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validConfig()
			tc.mut(&cfg)
			a, err := enforce.New(cfg)
			if a != nil || !errors.Is(err, tc.want) || !strings.Contains(err.Error(), tc.field+":") {
				t.Fatalf("New = %v, adapter returned %t; want %v naming %s", err, a != nil, tc.want, tc.field)
			}
		})
	}
	cfg := validConfig()
	cfg.ProjectID, cfg.TenantID = "proj 1", strings.Repeat("t", 1024)
	cfg.Identity.Agent.Framework, cfg.Identity.Agent.Version = "my framework", "1.0"
	if _, err := enforce.New(cfg); err != nil {
		t.Errorf("an inner space and a tenant at the bound were refused: %v", err)
	}
}

// TestANameOrProviderNoEnvelopeCarriesIsRefused: the two strings a tool puts
// in an envelope beside its classification are held to the contract's string
// rule, and the refusal names the key; one byte under the bound and an inner
// space are the controls.
func TestANameOrProviderNoEnvelopeCarriesIsRefused(t *testing.T) {
	for _, tc := range []struct {
		name, key string
		mut       func(*enforce.Tool)
	}{
		{"a provider past the bound", "provider", func(tool *enforce.Tool) { tool.Provider = strings.Repeat("p", 1025) }},
		{"a provider led by a space", "provider", func(tool *enforce.Tool) { tool.Provider = " payments" }},
		{"a zero-width provider", "provider", func(tool *enforce.Tool) { tool.Provider = "pay\u200bments" }},
		{"a zero-width name", "name", func(tool *enforce.Tool) { tool.Name = "re\u200bfund" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validConfig()
			tc.mut(&cfg.Tools[0])
			_, err := enforce.New(cfg)
			var ce *classify.Error
			if !errors.Is(err, enforce.ErrTool) || !errors.As(err, &ce) || ce.Key != tc.key || !errors.Is(err, classify.ErrString) {
				t.Fatalf("New = %v; want ErrTool naming %s", err, tc.key)
			}
		})
	}
	for _, provider := range []string{strings.Repeat("p", 1024), "pay ments"} {
		cfg := validConfig()
		cfg.Tools[0].Provider = provider
		if _, err := enforce.New(cfg); err != nil {
			t.Errorf("a provider of %d bytes: %v", len(provider), err)
		}
	}
}

func TestTheAdapterCooperatesAndPresentsRuns(t *testing.T) {
	a, err := enforce.New(validConfig())
	if err != nil {
		t.Fatal(err)
	}
	got := a.Capabilities()
	if got.Enforcement != gateway.EnforcementCooperative || !got.PresentsRuns || !got.ObserveRequest || !got.ObserveResult ||
		!got.SeeResourceIDs || got.Authenticates || got.BindEndUser || got.SeeDelegation || len(got.Obligations) != 0 {
		t.Fatalf("Capabilities = %+v", got)
	}
	if a.Name() != "enforce" {
		t.Fatalf("Name = %q", a.Name())
	}
}

// TestAPipelineOverTheAdapterTakesOnlyTheUnauthenticatedPrincipalSource: the
// enforcement API's calls carry no caller the plane can name, so gateway.New
// over the adapter refuses the configured and the authenticated principal
// source and passes the unauthenticated one on to its later checks; the rig's
// pipeline, built over that source, is the control.
func TestAPipelineOverTheAdapterTakesOnlyTheUnauthenticatedPrincipalSource(t *testing.T) {
	a, err := enforce.New(validConfig())
	if err != nil {
		t.Fatal(err)
	}
	if !a.Capabilities().UnnamedCaller {
		t.Errorf("Capabilities = %+v, want UnnamedCaller", a.Capabilities())
	}
	for _, s := range []gateway.PrincipalSource{gateway.SourceConfigured, gateway.SourceAuthenticated} {
		if _, err := gateway.New(gateway.Config{Mode: modeEnforce, Adapter: a, ListenerPrincipal: s}); !errors.Is(err, gateway.ErrPrincipalSource) {
			t.Errorf("source %d over the enforcement adapter: %v, want ErrPrincipalSource", s, err)
		}
	}
	if _, err := gateway.New(gateway.Config{Mode: modeEnforce, Adapter: a, ListenerPrincipal: gateway.SourceUnauthenticated}); errors.Is(err, gateway.ErrPrincipalSource) {
		t.Errorf("the unauthenticated source over the enforcement adapter: %v", err)
	}
	_ = newRig(t, defaults())
}

func TestStartTakesOnePipelineOnce(t *testing.T) {
	a, err := enforce.New(validConfig())
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Start(nil); !errors.Is(err, enforce.ErrNoPipeline) {
		t.Fatalf("Start(nil) = %v", err)
	}
	r := newRig(t, defaults())
	if err := a.Start(r.p); err != nil {
		t.Fatalf("Start = %v", err)
	}
	if err := a.Start(r.p); !errors.Is(err, enforce.ErrStarted) {
		t.Fatalf("second Start = %v", err)
	}
}
