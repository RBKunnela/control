package reaction

import (
	"fmt"

	"github.com/guardana/control/internal/policy/bundle"
)

// RetiredRouteKind is the kind of a route signed with the route key that
// names no project and stops runs alone. No reader takes one, and nothing is
// carried from its list.
const RetiredRouteKind = "reaction-route/v1alpha1"

// RetiredListVersion is the version of the list of a RetiredRouteKind
// route. No judge takes a line of it.
const RetiredListVersion = "1.0"

// The refusals of a RetiredRouteKind route and a RetiredListVersion list,
// each naming the commands that replace them.
const (
	ErrRouteRetired Error = "reaction: a " + RetiredRouteKind + " route is not served; write a " + RouteKind +
		" route naming project_id and a scope per rule, sign it with route sign, and start its list with stops init"
	ErrListRetired Error = "reaction: a " + RetiredListVersion + " stop list is not served and nothing is carried from it; " +
		"start a " + ListVersion + " list with stops init under a " + RouteKind + " route signed with route sign"
)

// routeMembers is every member of a v1alpha4 route, each required.
var routeMembers = []string{memberKind, memberRouteID, memberSerial, memberTenantID, memberProjectID, memberLiftKey, memberRules}

// parseRouteV4 reads raw as a v1alpha4 route: one strict JSON object
// holding kind RouteKind, route_id, serial, tenant_id, project_id,
// lift_public_key in the one spelling policy.public_key takes and not of
// small order, and from one to MaxRules rules, each naming its scope, no
// two alike.
func parseRouteV4(raw []byte) (Route, error) {
	o, err := readDoc(raw, RouteKind, routeRefusals(), routeMembers, routeMembers)
	if err != nil {
		return Route{}, err
	}
	r, err := routeValues(o)
	if err != nil {
		return Route{}, err
	}
	var ok bool
	if r.projectID, ok = identifier(o[memberProjectID], MaxProjectIDBytes); !ok {
		return Route{}, fmt.Errorf("%w: %s", ErrRouteValue, memberProjectID)
	}
	if r.rules, err = readRules(o[memberRules], FormatV1Alpha4); err != nil {
		return Route{}, err
	}
	if r.canonical, err = canonicalOf(raw, ErrRouteJSON); err != nil {
		return Route{}, err
	}
	r.digest = bundle.Digest(r.canonical)
	return r, nil
}

// scoped reports whether the stop and covered lines of version v name a
// subject beside their scope and project, and its lift lines a scope and
// subject in place of a run.
func scoped(v string) bool { return v == SignedListVersionV3 || v == ListVersion }
