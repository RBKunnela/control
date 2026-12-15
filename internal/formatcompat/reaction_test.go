package formatcompat

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/guardana/control/internal/policy/bundle"
	"github.com/guardana/control/internal/policykey"
	"github.com/guardana/control/internal/reaction"
)

func reactionFormats() map[string]format {
	return map[string]format{
		"Reaction route": {
			read:   bytesOf(readRoute),
			names:  map[string]error{"kind": reaction.ErrRouteKind, "retired": reaction.ErrRouteRetired},
			noTwin: map[string]string{"retired": "a retired route has members no route this build reads has"},
		},
		"Stop list": {
			read:  bytesOf(func(b []byte) error { _, err := stopLines(b); return err }),
			names: map[string]error{"major": reaction.ErrLineVersion, "retired": reaction.ErrListRetired},
		},
		"Lift":          {read: readLift, names: map[string]error{"kind": reaction.ErrLiftKind}},
		"Health answer": {writeOnly: "the gateway's health socket answers it and nothing in the tree reads it back"},
	}
}

// readRoute reads a route file's envelope and the route it signs, as every
// reader of a route does before it verifies the signature.
func readRoute(raw []byte) error {
	_, err := routeOf(raw)
	return err
}

func routeOf(raw []byte) (reaction.Route, error) {
	env, err := reaction.ParseRouteFile(raw)
	if err != nil {
		return reaction.Route{}, err
	}
	return reaction.ParseRoute(env.Payload)
}

// stopLines reads each line of a stop list as the list's judge does before
// it judges the line's place.
func stopLines(b []byte) ([]reaction.Line, error) {
	var out []reaction.Line
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, reaction.MaxLineBytes+1), reaction.MaxLineBytes+1)
	for sc.Scan() {
		l, err := reaction.ParseLine(sc.Bytes())
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, sc.Err()
}

// readLift reads the lifts of a list.jsonl under the route.json beside it:
// a 4.0 list's lifts as the lift key signed them, a 2.0 or 3.0 list's as an
// operator did, under a route the plane of plane.json takes from the
// operators whose key seeds it lists.
func readLift(dir string) error {
	route, err := liftRoute(dir)
	if err != nil {
		return err
	}
	list, err := os.ReadFile(filepath.Join(dir, "list.jsonl")) //nolint:gosec // G304: a fixture of this repository
	if err != nil {
		return err
	}
	lines, err := stopLines(list)
	if err != nil {
		return err
	}
	if len(lines) == 0 || lines[0].Kind != reaction.KindHeader {
		return errors.New("the list opens with no header")
	}
	h, lifts := lines[0], 0
	for _, l := range lines[1:] {
		if l.Kind != reaction.KindLift {
			continue
		}
		lifts++
		if h.Version == reaction.ListVersion {
			_, err = reaction.VerifyLiftLine(l.Lift, h.Header, route)
		} else {
			_, err = reaction.VerifySignedLiftLine(l.Lift, h.Header, route)
		}
		if err != nil {
			return err
		}
	}
	if lifts == 0 {
		return errors.New("the list holds no lift")
	}
	return nil
}

// liftRoute is the route.json of a lift fixture, a signed one as the plane
// of plane.json takes it.
func liftRoute(dir string) (reaction.Route, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "route.json")) //nolint:gosec // G304: a fixture of this repository
	if err != nil {
		return reaction.Route{}, err
	}
	route, err := routeOf(raw)
	if err != nil || route.Format() == reaction.FormatV1Alpha4 {
		return route, err
	}
	v, err := voucherOf(filepath.Join(dir, "plane.json"))
	if err != nil {
		return reaction.Route{}, err
	}
	env, err := reaction.ParseRouteFile(raw)
	if err != nil {
		return reaction.Route{}, err
	}
	return reaction.VerifySignedCarrySource(env, v)
}

// fixtureVoucher takes a signature of any operator whose key it holds, for
// the plane it names.
type fixtureVoucher struct {
	plane reaction.Plane
	keys  bundle.Keyring
}

func (v fixtureVoucher) Plane() reaction.Plane { return v.plane }

func (v fixtureVoucher) Vouch(_ reaction.SignedKind, env reaction.Envelope) (reaction.Signer, error) {
	if len(env.Signatures) != 1 {
		return reaction.Signer{}, fmt.Errorf("%d signatures", len(env.Signatures))
	}
	sig := env.Signatures[0]
	if err := bundle.VerifyBytesAs(env.PayloadType, env.Payload, sig.Signature, sig.KeyID, v.keys); err != nil {
		return reaction.Signer{}, err
	}
	return reaction.Signer{Subject: sig.KeyID, KeyID: sig.KeyID}, nil
}

// voucherOf reads a plane.json: the plane's identity and files, and the
// one-byte seeds, in hex, of the operator keys it takes.
func voucherOf(path string) (fixtureVoucher, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: a fixture of this repository
	if err != nil {
		return fixtureVoucher{}, err
	}
	var p struct {
		PlaneID   string   `json:"plane_id"`
		Tenant    string   `json:"tenant_id"`
		Project   string   `json:"project_id"`
		RouteFile string   `json:"route_file"`
		ListFile  string   `json:"list_file"`
		Seeds     []string `json:"seeds"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return fixtureVoucher{}, fmt.Errorf("%s: %w", path, err)
	}
	v := fixtureVoucher{plane: reaction.Plane{ID: p.PlaneID, Tenant: p.Tenant, Project: p.Project, RouteFile: p.RouteFile, ListFile: p.ListFile},
		keys: bundle.Keyring{}}
	for _, s := range p.Seeds {
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 1 {
			return fixtureVoucher{}, fmt.Errorf("%s: seed %q is not one byte in hex", path, s)
		}
		pub := ed25519.NewKeyFromSeed(bytes.Repeat(b, ed25519.SeedSize)).Public().(ed25519.PublicKey)
		v.keys[policykey.KeyID(pub)] = pub
	}
	return v, nil
}
