package gateway

import (
	"context"

	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/pause"
	"github.com/guardana/control/internal/reaction"
	"github.com/guardana/control/pkg/contract"
)

// planeState is what the plane's own causes to block a call are a function
// of: the call, the mode, the pause and stop snapshots the call took, the
// halts, and whether the call's run is one the plane can vouch for.
type planeState struct {
	mode         controlv1.EnforcementMode
	material     bool
	unclassified bool
	paused       bool
	pauseUnknown bool
	// stops: the kinds of active stop that name the call: its opened run as
	// the plane vouched for it (ADR-0046), or the agent or principal the
	// plane serves (ADR-0083).
	stops        reaction.StopMatch
	stopUnknown  bool
	sinkHalt     bool
	mismatchHalt bool
	// runHalt: a caller reported bytes that were not the authorized ones for
	// an execution of the call's opened run (ADR-0051).
	runHalt bool
	// runRefused: the call needs an opened run the plane cannot vouch for or
	// read, or a local run the id source could not name (ADR-0034).
	runRefused bool
}

// cause is one reason the plane blocks a call whatever the policy decides,
// with the verdict it carries.
type cause struct {
	code    string
	verdict controlv1.Verdict
}

// planeCauses names, in the order a decision lists them, every cause the
// plane has to block a call whatever the policy says: the DENY causes first,
// then the INDETERMINATE ones (ADR-0019, ADR-0046). None means the policy
// decides.
func planeCauses(s planeState) []cause {
	var out []cause
	for _, c := range []struct {
		on bool
		cause
	}{
		{s.paused, cause{codePaused, verdictDeny}},
		{s.stops.Has(reaction.StopRun), cause{codeRunStopped, verdictDeny}},
		{s.stops.Has(reaction.StopWider), cause{codeSubjectStopped, verdictDeny}},
		{s.material && (s.mismatchHalt || s.runHalt), cause{codeExecutedArgsMismatch, verdictDeny}},
		{s.material && s.mode == modeLockdown, cause{codeLockdown, verdictDeny}},
		{s.pauseUnknown, cause{codePauseStateUnavailable, verdictIndeterminate}},
		{s.stopUnknown, cause{codeStopStateUnavailable, verdictIndeterminate}},
		{(s.material && s.sinkHalt) || s.runRefused, cause{codeEvidenceUnavailable, verdictIndeterminate}},
		{s.unclassified && s.mode != modeObserve, cause{codeActionUnclassified, verdictIndeterminate}},
	} {
		if c.on {
			out = append(out, c.cause)
		}
	}
	return out
}

// verdictOf is DENY when any cause denies, and INDETERMINATE otherwise.
func verdictOf(causes []cause) controlv1.Verdict {
	for _, c := range causes {
		if c.verdict == verdictDeny {
			return verdictDeny
		}
	}
	return verdictIndeterminate
}

// newCall starts one admission under the pause and stop states and the
// clock as it takes them now.
func (p *Pipeline) newCall(ctx context.Context, a Admission) *call {
	c := &call{p: p, ctx: ctx, in: a}
	c.checkTranslation()
	c.takeStates()
	return c
}

// takeStates takes the pause and stop states and the installed policy, and
// then reads the clock the call judges their age by. The other order would
// let a poll or a confirmation published between the two date a state ahead
// of the call and block it as unreadable. A disabled stop state served by a
// source other than StopsDisabled is one the plane cannot vouch for.
func (c *call) takeStates() {
	snap := c.p.cfg.Pause.Current()
	stops := c.p.cfg.Stops.Current()
	c.installed = c.p.cfg.Policy.Current()
	c.now = c.p.cfg.Clock()
	c.reliedOn(c.now)
	c.pause = snap.At(c.now)
	if _, disabled := c.p.cfg.Stops.(disabledStops); stops.State() == reaction.Disabled && !disabled {
		stops = reaction.Snapshot{}
	}
	c.stops = stops
}

// blockIfCovered takes the pause and stop states and the clock again right
// before an irreversible step, a resume consuming its approval or an
// execution handed out, since a store or a sink that syncs can outlast a
// snapshot, and a halt can be raised meanwhile. A state that covers the call
// or cannot be read, or a halt that covers a material one, blocks it there,
// listing every cause the plane names now, and reports so.
func (c *call) blockIfCovered() bool {
	c.takeStates()
	state := c.planeState()
	halted := state.material && (state.sinkHalt || state.mismatchHalt || state.runHalt)
	if !halted && !state.paused && !state.pauseUnknown && state.stops == 0 && !state.stopUnknown {
		return false
	}
	c.causes = planeCauses(state)
	c.blockOnCauses()
	return true
}

// planeState is this call's state as the plane sees it now: the halts as
// they stand, the pause and stop states the call took last and the run it
// took when it started. A pause matches the opened run, which a run entry
// covers when absent; stops match as stopSubject says.
func (c *call) planeState() planeState {
	sink, mismatch, runHalt := c.p.counts.halts(c.flow.openedID())
	action := c.in.Envelope.GetAction()
	state := c.pause.State()
	stops, _, matched := c.stops.ForSubject(c.stopSubject(), c.now, c.floor)
	return planeState{
		mode:         c.p.cfg.Mode,
		material:     contract.IsMaterial(action.GetEffect()),
		unclassified: translationOf(c.in) == translationUnclassified,
		paused:       state == pause.Paused && c.pause.Covers(action.GetKind(), action.GetProvider(), action.GetName(), c.vouched()),
		pauseUnknown: state == pause.Unknown,
		stops:        matched,
		stopUnknown:  stops == reaction.Unknown,
		sinkHalt:     sink,
		mismatchHalt: mismatch,
		runHalt:      runHalt,
		runRefused:   c.flow.kind == flowUnnamed || c.flow.kind == flowUnavailable,
	}
}

// stopSubject is what the call is matched against the stop list by: the
// tenant and agent the plane's configuration names and the principal
// principal names, whatever the envelope or a run record says, and the
// opened run as the listener resolved
// it and the plane checked it against the envelope, never a run id the agent
// sent or a local run the plane minted. A call with no opened run names no
// run, which no stop of a run matches; a stop of the agent or principal
// matches it all the same. Run ids are a tenant's own, so an opened run of
// another tenant names no run either: a stop of the listener's tenant never
// names it.
func (c *call) stopSubject() reaction.Subject {
	l := c.p.cfg.Listener
	who := reaction.Subject{Tenant: l.TenantID, Agent: l.AgentID, Principal: c.principal()}
	if run := c.flow.opened; run != nil && run.Who.TenantID == l.TenantID {
		who.Run = run.ID
	}
	return who
}

// principal is who a principal stop matches the call by: the principal the
// configuration names, or under SourceAuthenticated the one the listener
// authenticated for the call. A call nobody authenticated, and every call
// under SourceUnauthenticated, names none, so an active principal stop reads
// as unknown for it, never as clear.
func (c *call) principal() string {
	switch c.p.cfg.ListenerPrincipal {
	case SourceConfigured:
		return c.p.cfg.Listener.PrincipalID
	case SourceAuthenticated:
		return c.in.Authenticated
	}
	return ""
}

// vouched is the identity the plane vouches for the call: the opened run the
// listener resolved and the plane held to the envelope's identity, the agent
// the adapter set from the listener's configuration, and the principal it
// set from there, or under SourceAuthenticated the principal the listener
// authenticated. A call nobody authenticated, and every call under
// SourceUnauthenticated, vouches for no principal, which every principal
// pause covers. Neither the run context nor anything else the client sent
// reaches it.
func (c *call) vouched() pause.Vouched {
	who := pause.Vouched{Agent: c.in.Envelope.GetAgent().GetId()}
	switch c.p.cfg.ListenerPrincipal {
	case SourceConfigured:
		who.Principal = c.in.Envelope.GetPrincipal().GetId()
	case SourceAuthenticated:
		who.Principal = c.in.Authenticated
	}
	if run := c.flow.opened; run != nil {
		who.Run, who.Root = run.ID, run.Root
	}
	return who
}
