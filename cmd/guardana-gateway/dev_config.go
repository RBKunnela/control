package main

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/guardana/control/internal/brand"
	"github.com/guardana/control/internal/gatewayconfig"
	"github.com/guardana/control/internal/loopback"
	"github.com/guardana/control/internal/policykey"
)

// devSet is every key dev gives a value of its own, and silentSet the keys it
// adds for a silent decision point. Every key under approvals, trust and
// operators is dev's too, set or left at its default, so a demo that tunes
// the store or the signed authority is refused rather than half obeyed; so is
// every key under pdp with a silent decision point.
var devSet = []string{
	"listener.address",
	"health.address",
	"policy.bundle_file",
	"policy.key_id",
	"policy.public_key",
	"policy.statement_file",
	"policy.state_dir",
	"policy.freshness_key_id",
	"policy.freshness_public_key",
	"plane_id",
	"approvals.authority",
	"approvals.dir",
	"approvals.hold_journal_dir",
	"approvals.inbox_dir",
	"trust.root_public_key",
	"trust.roster",
	"trust.roster_id",
	"trust.floor_dir",
	"operators.authenticator.kind",
	"operators.authorizer.kind",
	"pause.file",
	"pause.floor_dir",
	"evidence.dir",
	"export.endpoint",
	"export.collector_uid",
	devAuthorizationKey,
}

// devAuthorizationKey is the header that carries the credential a dev plane's
// collector requires.
const devAuthorizationKey = "export.headers.Authorization"

var silentSet = []string{
	"pdp.identifier",
	"pdp.allow_plaintext",
}

// overrideSet is the keys an attempt run sets over the value the demo's file
// gives them, which dev otherwise leaves to the file.
var overrideSet = []string{"mode"}

// over sets the plane's mode over the demo's file, unless mode is empty.
func (l devLayer) over(mode string) devLayer {
	if mode != "" {
		l["mode"] = mode
	}
	return l
}

// ownedPrefixes is what dev owns beyond the keys the layer sets.
func (l devLayer) ownedPrefixes() []string {
	if _, silent := l["pdp.identifier"]; silent {
		return []string{"approvals.", "runs.", "trust.", "operators.", "pdp.", gatewayconfig.AuthorizationFileKey}
	}
	return []string{"approvals.", "runs.", "trust.", "operators.", gatewayconfig.AuthorizationFileKey}
}

// refuseEnvironment names the first variable under the product's prefix. Dev
// reads none of them, since the loader gets dev's own values alone; one left
// set is refused so that nobody believes it applies.
func refuseEnvironment(environ []string) error {
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(name, brand.EnvPrefix) {
			return fmt.Errorf("%s is set; dev sets the plane's configuration itself and reads no %s variable, so unset it", name, brand.EnvPrefix+"*")
		}
	}
	return nil
}

// devLayer is dev's own values, bound over the demo's file through the
// loader's environment, the one binder a variable goes through.
type devLayer map[string]string

// devKeys are the public halves of the two keys a dev plane pins: the one
// that signed its bundle and the freshness key that signs its statements.
type devKeys struct {
	bundle, freshness ed25519.PublicKey
}

// newLayer is dev's values for a plane whose state is under st, which pins
// keys, listens at listen and health, exports to the collector socket at
// collector with the credential token and, when silent is not empty, asks
// the decision point there, each a host:port. The collector runs in dev's
// own process, so its account is dev's.
func newLayer(st devState, keys devKeys, listen, health, collector, token, silent string) devLayer {
	l := devLayer{
		"listener.address":             listen,
		"health.address":               health,
		"policy.bundle_file":           st.path(stateBundle),
		"policy.key_id":                policykey.KeyID(keys.bundle),
		"policy.public_key":            policykey.FormatPublic(keys.bundle),
		"policy.statement_file":        st.path(stateStatement),
		"policy.state_dir":             st.path(stateFloors),
		"policy.freshness_key_id":      policykey.KeyID(keys.freshness),
		"policy.freshness_public_key":  policykey.FormatPublic(keys.freshness),
		"plane_id":                     devPlaneID,
		"approvals.authority":          gatewayconfig.AuthoritySigned,
		"approvals.dir":                st.path(stateApprovals),
		"approvals.hold_journal_dir":   st.path(stateHolds),
		"approvals.inbox_dir":          st.path(stateInbox),
		"trust.root_public_key":        st.path(stateRootKey),
		"trust.roster":                 st.path(stateRoster),
		"trust.roster_id":              devRosterID,
		"trust.floor_dir":              st.path(stateTrustFlr),
		"operators.authenticator.kind": "roster",
		"operators.authorizer.kind":    "roster",
		"pause.file":                   st.path(statePause),
		"pause.floor_dir":              st.path(statePauseFlr),
		"evidence.dir":                 st.path(stateSpool),
		"export.endpoint":              "unix://" + collector,
		"export.collector_uid":         strconv.Itoa(os.Geteuid()),
		devAuthorizationKey:            "Bearer " + token,
	}
	if silent != "" {
		l["pdp.identifier"] = "http://" + silent
		l["pdp.allow_plaintext"] = "true"
	}
	return l
}

// keys is every key the layer sets, in a fixed order.
func (l devLayer) keys() []string {
	var out []string
	for _, key := range slices.Concat(devSet, silentSet, overrideSet) {
		if _, ok := l[key]; ok {
			out = append(out, key)
		}
	}
	return out
}

// environ is the layer as variables, without the keys in except.
func (l devLayer) environ(except ...string) []string {
	out := make([]string, 0, len(l))
	for _, key := range l.keys() {
		if !slices.Contains(except, key) {
			out = append(out, brand.Env(gatewayconfig.EnvName(key))+"="+l[key])
		}
	}
	return out
}

// resolveDemo loads the demo's configuration under the layer and refuses one
// that sets a key dev owns, a stdio listener, and any address dev reaches
// that is not a loopback IP literal. It reads the file and creates nothing.
func resolveDemo(path string, l devLayer) (*gatewayconfig.Config, error) {
	if probe, err := gatewayconfig.Load(path, l.environ("listener.address")); err == nil && probe.Listener.Kind == gatewayconfig.ListenerStdio {
		return nil, errors.New("listener.kind is stdio; a dev plane serves its agents over HTTP on the loopback")
	}
	cfg, err := gatewayconfig.Load(path, l.environ())
	if err != nil {
		if strings.HasPrefix(err.Error(), "export.endpoint: ") {
			return nil, fmt.Errorf("%w; dev puts that socket under the system's temporary directory, so set TMPDIR to a shorter path", err)
		}
		return nil, err
	}
	owned := slices.Collect(maps.Keys(cfg.Sources()))
	slices.Sort(owned)
	owned = slices.DeleteFunc(owned, func(key string) bool {
		_, layered := l[key]
		return layered || !slices.ContainsFunc(l.ownedPrefixes(), func(p string) bool { return strings.HasPrefix(key, p) })
	})
	for _, key := range slices.Concat(l.keys(), owned) {
		if slices.Contains(overrideSet, key) {
			continue
		}
		set := true
		if _, layered := l[key]; layered {
			set = fileSets(path, l, key)
		}
		if set {
			return nil, fmt.Errorf("%s: %s sets it, and dev owns it; remove it from the demo's configuration", key, path)
		}
	}
	if err := devAddresses(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// fileSets reports whether the file at path sets key, which the layer sets
// too and so hides from the loaded configuration's sources. The file is
// loaded without the layer's key, and then without every key the layer sets
// in the key's group, which another key of it may need: a load that stands
// names the key's source if the file set it. When both fail, the file is
// loaded once more with the key's default set through the layer, and a file
// that did not set the key fails that load and the first with the same
// refusal, since both then hold the same values.
func fileSets(path string, l devLayer, key string) bool {
	group, _, _ := strings.Cut(key, ".")
	var sameGroup []string
	for _, k := range l.keys() {
		if k == key || strings.HasPrefix(k, group+".") {
			sameGroup = append(sameGroup, k)
		}
	}
	var first error
	for _, except := range [][]string{{key}, sameGroup} {
		without, err := gatewayconfig.Load(path, l.environ(except...))
		if err == nil {
			_, set := without.Sources()[key]
			return set
		}
		if first == nil {
			first = err
		}
	}
	if defaultOf(key) == "" && (strings.HasPrefix(first.Error(), key+": no value") ||
		strings.HasPrefix(first.Error(), key+": the "+gatewayconfig.AuthoritySigned+" authority needs it") ||
		strings.HasPrefix(first.Error(), key+": a unix endpoint needs")) {
		// A key with no default that the file left out refuses the load
		// without the layer's value by its own name.
		return false
	}
	pinned := append(l.environ(key), brand.Env(gatewayconfig.EnvName(key))+"="+defaultOf(key))
	_, again := gatewayconfig.Load(path, pinned)
	return again == nil || again.Error() != first.Error()
}

func defaultOf(key string) string {
	for _, f := range gatewayconfig.Fields() {
		if f.Path == key {
			return f.Default
		}
	}
	return ""
}

// devAddresses refuses a listener, a health address, an upstream's endpoint
// or a decision point's URL that is not a loopback IP literal. An upstream
// run as a command, and a decision point key left empty, name no address;
// the collector is dev's own socket.
func devAddresses(cfg *gatewayconfig.Config) error {
	if cfg.Health.Socket != "" {
		return errors.New("health.socket: a dev plane answers its health on the loopback address it binds, and on no socket")
	}
	for _, a := range [][2]string{
		{"listener.address", cfg.Listener.Address},
		{"health.address", cfg.Health.Address},
	} {
		if err := loopback.Check(a[1]); err != nil {
			return fmt.Errorf("%s: %w", a[0], err)
		}
	}
	optional := [][2]string{
		{"pdp.identifier", cfg.PDP.Identifier},
		{"pdp.evaluation_endpoint", cfg.PDP.EvaluationEndpoint},
		{"pdp.proxy", cfg.PDP.Proxy},
	}
	for i, up := range cfg.Upstreams {
		optional = append(optional, [2]string{fmt.Sprintf("upstreams.%d.endpoint", i), up.Endpoint})
	}
	for _, a := range optional {
		if a[1] == "" {
			continue
		}
		if err := loopback.CheckURL(a[1]); err != nil {
			return fmt.Errorf("%s: %w", a[0], err)
		}
	}
	return nil
}

// writeSettings writes every scalar key the plane resolved, one `key: value`
// line each, credentials withheld as the loader withholds them.
func writeSettings(path string, cfg *gatewayconfig.Config) error {
	var b strings.Builder
	for _, s := range cfg.Settings() {
		b.WriteString(s.Path + ": " + oneLine(s.Value) + "\n")
	}
	return os.WriteFile(path, []byte(b.String()), 0o600)
}
