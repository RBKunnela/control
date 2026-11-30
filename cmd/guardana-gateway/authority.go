package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path/filepath"
	"strings"
	"time"

	"github.com/guardana/control/internal/approvals"
	"github.com/guardana/control/internal/approvals/inbox"
	ondisk "github.com/guardana/control/internal/files"
	"github.com/guardana/control/internal/gateway"
	"github.com/guardana/control/internal/gatewayconfig"
	"github.com/guardana/control/internal/operators"
	"github.com/guardana/control/internal/policykey"
	"github.com/guardana/control/internal/reaction/stoplist"
	"github.com/guardana/control/internal/runs"
	"github.com/guardana/control/internal/trust"
)

// trustOpenTimeout bounds the roster's first read at start: trust.Open runs
// one lookup on the context it is given and keeps nothing it answered, so a
// floor directory that never answers would otherwise hold the start forever.
var trustOpenTimeout = 5 * time.Second

// claimAuthority is the approvals directory as the directory kind's
// authority: the record filed under an approval id, whose approver id is a
// claim the plane judges, with the authority, tenant and project the record
// names as written: a 2.0 record names none.
type claimAuthority struct{ plane *approvals.Plane }

var _ gateway.ApprovalAuthority = (*claimAuthority)(nil)

func (a *claimAuthority) Answers(ctx context.Context, approvalID string) gateway.AnswerBatch {
	rec, err := a.plane.Claim(ctx, approvalID)
	switch {
	case errors.Is(err, approvals.ErrNoApproval):
		return gateway.AnswerBatch{State: gateway.BatchComplete}
	case err != nil:
		return gateway.AnswerBatch{}
	}
	return gateway.AnswerBatch{State: gateway.BatchComplete, Claimed: []gateway.Claim{{
		Approval: rec.Approval, Authority: gateway.AuthorityKind(rec.Authority), Tenant: rec.Tenant, Project: rec.Project,
	}}}
}

func (a *claimAuthority) Status(context.Context) gateway.AuthorityStatus {
	s := gateway.AuthorityStatus{Kind: gateway.AuthorityDirectory}
	if a.plane.Usable() {
		s.Health = gateway.AuthorityUsable
	}
	return s
}

// inboxAuthority is the signed kind's inbox as its authority: the signed
// answers filed for an approval, none of which it vouches for.
type inboxAuthority struct{ inbox *inbox.Inbox }

var _ gateway.ApprovalAuthority = (*inboxAuthority)(nil)

func (a *inboxAuthority) Answers(ctx context.Context, approvalID string) gateway.AnswerBatch {
	batch, err := a.inbox.Read(ctx, approvalID)
	switch {
	case err != nil:
		return gateway.AnswerBatch{}
	case batch.Truncated:
		return gateway.AnswerBatch{State: gateway.BatchTruncated}
	}
	return gateway.AnswerBatch{State: gateway.BatchComplete, Signed: batch.Envelopes, Unjudged: batch.Unjudged}
}

func (a *inboxAuthority) Status(context.Context) gateway.AuthorityStatus {
	s := gateway.AuthorityStatus{Kind: gateway.AuthoritySigned, Counts: a.inbox.Counts()}
	if a.inbox.Usable() {
		s.Health = gateway.AuthorityUsable
	}
	return s
}

// signedPorts is what the signed kind judges an answer with: the trust
// roster, and the authenticator and the authorizer that read it.
type signedPorts struct {
	roster trust.Roster
	authn  operators.Authenticator
	authz  operators.Authorizer
}

// The start checks of the signed kind, each a variable so a test reaches the
// plane that passes them on a machine whose files its own account owns.
var (
	notPlaneWritable     = gatewayconfig.JudgeNotPlaneWritable
	environmentOverrides = gatewayconfig.EnvironmentOverrides
)

// checkSignedStart refuses a start under the signed kind that the plane's own
// account could turn: a configuration file, a trust root key file, a roster
// file, a pause file, a route file, a stops directory, the stop list in it or
// the runs directory's records/ it may write, or a directory on their path it
// may write, and any key the environment set, since that account sets its own
// environment when it restarts (ADR-0073).
func checkSignedStart(cfg *gatewayconfig.Config) error {
	_, err := judgeSignedStart(cfg)
	return err
}

// judgeSignedStart is checkSignedStart that also returns the trust root key
// file as the check judged it, the one file the plane takes the root from.
func judgeSignedStart(cfg *gatewayconfig.Config) (fs.FileInfo, error) {
	if keys := environmentOverrides(cfg); len(keys) > 0 {
		return nil, fmt.Errorf("approvals.authority: signed, and the environment sets %s; the plane's own account sets its environment, so under signed every key is read from the configuration file alone (ADR-0073)",
			strings.Join(keys, ", "))
	}
	var root fs.FileInfo
	for _, f := range signedStartFiles(cfg) {
		end, err := notPlaneWritable(f.path)
		if err != nil {
			return nil, fmt.Errorf("%s: under the signed authority the plane's own account may not be able to change it: %w (ADR-0073)", f.key, err)
		}
		if f.read && !cfg.IsFileRead(end) {
			return nil, fmt.Errorf("%s: %s is not the file the plane read, so judging it says nothing of the configuration the plane runs (ADR-0073)", f.key, f.path)
		}
		if f.root {
			root = end
		}
	}
	return root, nil
}

// signedFile is one path a signed start checks, under the key that names it.
// read marks the configuration file, which has to be judged as the very file
// Load read: one renamed over its path since says nothing of what the plane
// runs. root marks the trust root key file, which the plane reads after the
// check and only as the file the check judged.
type signedFile struct {
	key, path  string
	read, root bool
}

// signedStartFiles is every path checkSignedStart holds out of the plane's
// account; a key the configuration leaves unset names none.
func signedStartFiles(cfg *gatewayconfig.Config) []signedFile {
	checked := []signedFile{
		{key: "the configuration file", path: cfg.File(), read: true},
		{key: "trust.root_public_key", path: cfg.Resolve(cfg.Trust.RootPublicKey), root: true},
		{key: "trust.roster", path: cfg.Resolve(cfg.Trust.Roster)},
	}
	if cfg.Pause.File != "" {
		checked = append(checked, signedFile{key: "pause.file", path: cfg.Resolve(cfg.Pause.File)})
	}
	if cfg.Reaction.Configured() {
		stops := cfg.Resolve(cfg.Reaction.Stops)
		checked = append(checked,
			signedFile{key: "reaction.route", path: cfg.Resolve(cfg.Reaction.Route)},
			signedFile{key: "reaction.stops", path: stops},
			signedFile{key: "reaction.stops", path: filepath.Join(stops, stoplist.FileName)})
	}
	if cfg.Runs.Dir != "" {
		checked = append(checked, signedFile{key: "runs.dir", path: filepath.Join(cfg.Resolve(cfg.Runs.Dir), runs.RecordsDir)})
	}
	return checked
}

// pinnedKey is one key the plane pins for an authority other than the trust
// roster, read from the configuration.
type pinnedKey struct {
	name string
	read func(*gatewayconfig.Config) (ed25519.PublicKey, bool, error)
}

// pinnedKeys is every key the plane pins besides the trust root. Each one is
// handed to the roster as a key no roster may name, so no operator key can
// also sign a policy, a freshness statement, a route or a lift. A key the
// configuration gains is added here, or the registry test fails.
var pinnedKeys = []pinnedKey{
	{"policy.public_key", func(c *gatewayconfig.Config) (ed25519.PublicKey, bool, error) {
		k, err := policykey.ParsePublic(c.Policy.PublicKey)
		return k, true, err
	}},
	{"policy.freshness_public_key", func(c *gatewayconfig.Config) (ed25519.PublicKey, bool, error) {
		k, err := policykey.ParsePublic(c.Policy.FreshnessPublicKey)
		return k, true, err
	}},
	{"reaction.public_key", func(c *gatewayconfig.Config) (ed25519.PublicKey, bool, error) {
		if c.Reaction.PublicKey == "" {
			return nil, false, nil
		}
		k, err := readRouteKey(c.Resolve(c.Reaction.PublicKey))
		return k, true, err
	}},
	{"the route's lift_public_key", func(c *gatewayconfig.Config) (ed25519.PublicKey, bool, error) {
		// A route the signed authority reads names no lift key: its lifts
		// are operators'.
		if c.Reaction.Route == "" || c.Approvals.Authority == gatewayconfig.AuthoritySigned {
			return nil, false, nil
		}
		route, err := readRoute(c)
		return route.LiftKey(), err == nil, err
	}},
}

// otherKeys reads every pinned key the configuration sets.
func otherKeys(cfg *gatewayconfig.Config) ([]ed25519.PublicKey, error) {
	var out []ed25519.PublicKey
	for _, k := range pinnedKeys {
		key, set, err := k.read(cfg)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", k.name, err)
		}
		if set {
			out = append(out, key)
		}
	}
	return out, nil
}

// openSigned makes the start checks, checkSignedStart's where startCheck is
// nil, and opens the roster, the authenticator
// and the authorizer. The roster id is the configuration file's alone, so a
// floor directory that lists several ids never lets a roster of another one
// in, and the roster's first read is held to a timeout.
func openSigned(ctx context.Context, cfg *gatewayconfig.Config, startCheck func(*gatewayconfig.Config) error) (*signedPorts, error) {
	root, err := startRoot(cfg, startCheck)
	if err != nil {
		return nil, err
	}
	others, err := otherKeys(cfg)
	if err != nil {
		return nil, err
	}
	authnKind, err := operators.ParseAuthenticatorKind(cfg.Operators.AuthenticatorKind)
	if err != nil {
		return nil, fmt.Errorf("operators.authenticator.kind: %w", err)
	}
	authzKind, err := operators.ParseAuthorizerKind(cfg.Operators.AuthorizerKind)
	if err != nil {
		return nil, fmt.Errorf("operators.authorizer.kind: %w", err)
	}
	opening, cancel := context.WithTimeout(ctx, trustOpenTimeout)
	defer cancel()
	roster, err := trust.Open(opening, trust.Config{
		Kind: trust.KindFile, Root: root, RosterID: cfg.Trust.RosterID,
		Path: cfg.Resolve(cfg.Trust.Roster), FloorDir: cfg.Resolve(cfg.Trust.FloorDir),
		Others: others, Clock: time.Now,
	})
	if err != nil {
		return nil, fmt.Errorf("trust: %w", err)
	}
	authn, err := operators.NewAuthenticator(authnKind, roster, operators.Bounds{})
	if err != nil {
		return nil, fmt.Errorf("operators.authenticator: %w", err)
	}
	authz, err := operators.NewAuthorizer(authzKind, roster, operators.Bounds{})
	if err != nil {
		return nil, fmt.Errorf("operators.authorizer: %w", err)
	}
	return &signedPorts{roster: roster, authn: authn, authz: authz}, nil
}

// startRoot makes the start checks and reads the trust root key. Under
// checkSignedStart the key is read only from the file the check judged, so a
// file renamed over its path after the check refuses the start; another start
// check reads it by name.
func startRoot(cfg *gatewayconfig.Config, startCheck func(*gatewayconfig.Config) error) (ed25519.PublicKey, error) {
	path := cfg.Resolve(cfg.Trust.RootPublicKey)
	read := readRouteKey
	if startCheck == nil {
		judged, err := judgeSignedStart(cfg)
		if err != nil {
			return nil, err
		}
		read = func(name string) (ed25519.PublicKey, error) {
			line, err := ondisk.ReadRegularOf(name, maxRouteKeyFileBytes, judged)
			defer clear(line)
			if err != nil {
				return nil, err
			}
			return keyOfLine(line)
		}
	} else if err := startCheck(cfg); err != nil {
		return nil, err
	}
	root, err := read(path)
	if err != nil {
		return nil, fmt.Errorf("trust.root_public_key: %w", err)
	}
	return root, nil
}

// openAuthority opens what the configured authority answers from, after the
// approvals directory a non-memory authority holds its records in is open.
func (p *plane) openAuthority(ctx context.Context) error {
	switch p.cfg.Approvals.Authority {
	case gatewayconfig.AuthorityDirectory:
		p.authority, p.authorityKind = &claimAuthority{plane: p.records}, gateway.AuthorityDirectory
		return nil
	case gatewayconfig.AuthoritySigned:
		ports, err := openSigned(ctx, p.cfg, p.signedStart)
		if err != nil {
			return err
		}
		in, err := inbox.OpenPlaneInbox(p.cfg.Resolve(p.cfg.Approvals.InboxDir))
		if err != nil {
			return fmt.Errorf("approvals.inbox_dir: %w", err)
		}
		p.signed, p.inbox = ports, in
		p.authority, p.authorityKind = &inboxAuthority{inbox: in}, gateway.AuthoritySigned
		return nil
	}
	memory, ok := p.store.(*gateway.MemoryApprovals)
	if !ok {
		return fmt.Errorf("approvals.authority: %s holds no store in this process", p.cfg.Approvals.Authority)
	}
	p.authority, p.authorityKind = memory, gateway.AuthorityDirectory
	return nil
}

// authorityHealth is the approval authority on the health page: the
// configured kind, whether it can be read, and the causes the authority and
// the plane counted. Under memory and directory it says the approver is a
// claim.
func (p *plane) authorityHealth(ctx context.Context, answers map[string]uint64) map[string]any {
	out := map[string]any{"kind": p.cfg.Approvals.Authority, "state": "unavailable", "refused": orEmpty(answers)}
	if p.authority != nil {
		s := p.authority.Status(ctx)
		if s.Health == gateway.AuthorityUsable {
			out["state"] = "usable"
		}
		out["counts"] = orEmpty(s.Counts)
	}
	if p.cfg.Approvals.Authority != gatewayconfig.AuthoritySigned {
		out["limits"] = []string{"the approver is an unauthenticated claim: anyone who may write where answers are read approves"}
	}
	if p.inbox != nil {
		n, more, err := p.inbox.Entries()
		out["inbox_entries"], out["inbox_full"] = n, more
		if err != nil {
			out["state"] = "unavailable"
		}
	}
	return out
}

// pruneInbox removes the answer files of approvals no longer held, older than
// one approval lifetime. A hold whose record cannot be read counts as held, so
// nothing an approver filed for it is removed.
func (p *plane) pruneInbox(ctx context.Context, now time.Time) (inbox.Pruned, error) {
	if p.inbox == nil {
		return inbox.Pruned{}, nil
	}
	return p.inbox.Prune(ctx, now, p.cfg.Approvals.TTL, func(approvalID string) bool {
		_, err := p.records.Claim(ctx, approvalID)
		return !errors.Is(err, approvals.ErrNoApproval)
	})
}

// trustHealth and operatorsHealth are the trust roster, beside the plane's
// id, and the operator ports on the health page, each "not_configured"
// outside the signed kind.
func (p *plane) trustHealth(ctx context.Context) map[string]any {
	if p.signed == nil {
		return map[string]any{"state": "not_configured"}
	}
	s := p.signed.roster.Status(ctx)
	state := "unavailable"
	if s.Health == trust.HealthUsable {
		state = "usable"
	}
	counts := map[string]uint64{}
	for c, n := range s.Counts {
		counts[string(c)] = n
	}
	return map[string]any{
		"kind": string(s.Kind), "state": state, "plane_id": p.cfg.PlaneID, "roster_id": s.RosterID, "serial": s.Serial,
		"last": string(s.Last), "counts": counts,
	}
}

// operatorsHealth is the authenticator and the authorizer, each usable only
// while the roster they read is.
func (p *plane) operatorsHealth(ctx context.Context) map[string]any {
	if p.signed == nil {
		return map[string]any{"authenticator": map[string]any{"state": "not_configured"}, "authorizer": map[string]any{"state": "not_configured"}}
	}
	usable := p.signed.roster.Status(ctx).Health == trust.HealthUsable
	return map[string]any{"authenticator": portHealth(p.signed.authn.Status(), usable), "authorizer": portHealth(p.signed.authz.Status(), usable)}
}

func portHealth(s operators.Status, usable bool) map[string]any {
	counts := map[string]uint64{}
	for c, n := range s.Counts {
		counts[string(c)] = n
	}
	state := "unavailable"
	if usable {
		state = "usable"
	}
	return map[string]any{"kind": s.Kind, "state": state, "counts": counts}
}

func orEmpty(m map[string]uint64) map[string]uint64 {
	if m == nil {
		return map[string]uint64{}
	}
	return maps.Clone(m)
}
