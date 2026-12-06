package main

import (
	"crypto/rand"
	"fmt"
	"log/slog"
	"time"

	"github.com/guardana/control/adapters/authzen"
	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/core"
	"github.com/guardana/control/internal/gateway"
	"github.com/guardana/control/internal/gatewayconfig"
	"github.com/guardana/control/internal/pause"
	"github.com/guardana/control/internal/pause/signedpause"
	"github.com/guardana/control/internal/spool"
)

// pipelineConfig is the pipeline's configuration over the seams this plane
// holds, the adapter and the decision point's client.
func (p *plane) pipelineConfig(adapter gateway.Adapter, mode controlv1.EnforcementMode, pdp *authzen.Client) gateway.Config {
	c := gateway.Config{
		Mode:    mode,
		Adapter: adapter,
		KernelOptions: core.Options{
			MaxStale:     p.cfg.Policy.MaxStale,
			FailOpenRead: p.cfg.Policy.FailOpenRead,
		},
		Policy:               p.holder,
		Pause:                p.pauseSource(),
		Stops:                p.stopSource(),
		Sink:                 p.evidenceSink(),
		Approvals:            p.store,
		Authority:            p.authority,
		AuthorityKind:        p.authorityKind,
		Ledger:               planeLedger(p.holds),
		Journal:              p.holds,
		ReconcileMax:         p.cfg.Approvals.ReconcileMax,
		Clock:                time.Now,
		NewID:                newID,
		ApprovalTTL:          p.cfg.Approvals.TTL,
		RetryAfter:           p.cfg.Approvals.RetryAfter,
		MaxHeld:              p.cfg.Approvals.MaxHeld,
		MaxHeldPerRun:        p.cfg.Approvals.MaxHeldPerRun,
		MaxOpen:              p.cfg.Approvals.MaxOpen,
		MaxRuns:              p.cfg.Flow.MaxRuns,
		AllowReadsUnrecorded: p.cfg.Evidence.OnUnwritable == gatewayconfig.UnwritableAllowReads,
	}
	if p.runsDir != nil {
		c.Runs = planeRuns(p.cfg, p.runsDir)
	}
	c.Listener = gateway.RunIdentity{TenantID: listenerTenant(p.cfg), PrincipalType: p.cfg.Listener.PrincipalType,
		PrincipalID: p.cfg.Listener.PrincipalID, AgentID: p.cfg.Listener.AgentID}
	c.ListenerPrincipal = principalSource(p.cfg)
	if p.signed != nil {
		c.Authenticator, c.Authorizer = p.signed.authn, p.signed.authz
	}
	withDecisionPoint(&c, pdp, p.cfg.PDP.Timeout)
	return c
}

// pauseSource is what the pipeline reads the pause state from. A nil poller
// is never handed over as a source: it would be a non-nil interface serving
// the unknown state, which blocks every call of a plane that configured no
// pause at all.
func (p *plane) pauseSource() gateway.PauseSource {
	if p.poller == nil {
		return gateway.PauseDisabled()
	}
	return p.poller
}

// openPause opens the reader of the pause file, whose first read has to find
// a state it can serve: a plane never starts on a pause state it cannot read
// (ADR-0019). Under the signed authority each read is judged by authority
// and raises the pause floor, and a file the plane's own account owns is
// refused unless planeOwned, which only a dev plane passes; otherwise the
// reader takes no lock and writes nothing. It logs with each change the entries unlisted names. Without
// pause.file there is nothing to read and it returns nil.
func openPause(cfg *gatewayconfig.Config, logger *slog.Logger, unlisted func([]pause.Entry) []string, judge pause.Judge, planeOwned bool) (*pause.Poller, error) {
	if cfg.Pause.File == "" {
		return nil, nil
	}
	poller, err := pause.Open(pause.Options{
		Path:         cfg.Resolve(cfg.Pause.File),
		Tenancy:      planeTenancy(cfg),
		Interval:     cfg.Pause.PollInterval,
		Clock:        time.Now,
		Logger:       logger,
		Judge:        judge,
		PlaneOwned:   planeOwned,
		UnlistedOnly: unlisted,
	})
	if err != nil {
		return nil, fmt.Errorf("pause.file: %w", err)
	}
	return poller, nil
}

// planeTenancy is the tenant and project an unsigned pause file has to name
// for this plane to take it.
func planeTenancy(cfg *gatewayconfig.Config) pause.Tenancy {
	return pause.Tenancy{Tenant: cfg.TenantID, Project: cfg.ProjectID}
}

// signedPause reports whether cfg's pause file is read under the signed
// authority, which needs the operator ports before it can be opened.
func signedPause(cfg *gatewayconfig.Config) bool {
	return cfg.Pause.File != "" && cfg.Approvals.Authority == gatewayconfig.AuthoritySigned
}

// pauseJudge is what a serving plane under the signed authority judges its
// pause file by: its operator ports, its own id, tenant, project and pause
// file, and its pause floor.
func (p *plane) pauseJudge() (pause.Judge, error) {
	j, err := signedpause.New(p.signed.authn, p.signed.authz, p.cfg.PlaneID, p.cfg.TenantID, p.cfg.ProjectID,
		p.cfg.Resolve(p.cfg.Pause.File), p.cfg.Resolve(p.cfg.Pause.FloorDir))
	if err != nil {
		return nil, fmt.Errorf("pause.floor_dir: %w", err)
	}
	return j, nil
}

func openSpool(cfg *gatewayconfig.Config) (*spool.Spool, error) {
	sp, err := spool.Open(evidenceOptions(cfg))
	if err != nil {
		return nil, fmt.Errorf("evidence: %w", err)
	}
	return sp, nil
}

// evidenceOptions is the spool cfg names, as run opens it and doctor
// inspects it.
func evidenceOptions(cfg *gatewayconfig.Config) spool.Options {
	fsync := spool.FsyncEveryRecord
	if cfg.Evidence.Fsync == gatewayconfig.FsyncInterval {
		fsync = spool.FsyncInterval
	}
	return spool.Options{
		Dir:            cfg.Resolve(cfg.Evidence.Dir),
		MaxBytes:       cfg.Evidence.MaxBytes,
		SegmentBytes:   cfg.Evidence.SegmentBytes,
		ClosingReserve: cfg.Evidence.ClosingReserve,
		Fsync:          fsync,
		Interval:       cfg.Evidence.FsyncInterval,
	}
}

// newID names decisions, events, approvals and executions. Every call returns
// a fresh value; the pipeline probes that at start.
func newID() string { return rand.Text() }
