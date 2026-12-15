package formatcompat

import (
	"context"
	"errors"

	"github.com/guardana/control/internal/approvals"
	"github.com/guardana/control/internal/policy"
	"github.com/guardana/control/internal/policy/rules"
	"github.com/guardana/control/internal/policycompare"
	"github.com/guardana/control/internal/policykey"
	"github.com/guardana/control/internal/policystate"
	"github.com/guardana/control/internal/trust"
)

func policyFormats() map[string]format {
	return map[string]format{
		"Policy document": {
			read:  bytesOf(func(b []byte) error { _, _, err := rules.Parse(b); return err }),
			names: map[string]error{"kind": rules.ErrAPIVersion},
		},
		"Freshness statement": {
			read: bytesOf(func(b []byte) error {
				env, err := policykey.ParseStatement(b)
				if err != nil {
					return err
				}
				_, err = policy.VerifyStatement(env, fixtureKeyring("signer"))
				return err
			}),
			names: map[string]error{"kind": policy.ErrStatementKind},
		},
		"Trust roster": {
			read: bytesOf(func(b []byte) error {
				env, err := trust.ParseFile(b)
				if err != nil {
					return err
				}
				_, err = trust.VerifyDocument(env, fixturePublic("root"))
				return err
			}),
			names: map[string]error{"kind": trust.ErrKind},
		},
		"Approval answer": {
			read:  bytesOf(func(b []byte) error { _, err := approvals.ReadAnswer(b); return err }),
			names: map[string]error{"kind": approvals.ErrAnswerKind},
		},
		"Policy case labels": {
			read:  bytesOf(func(b []byte) error { _, err := policycompare.ReadLabels(b); return err }),
			names: map[string]error{"kind": policycompare.ErrLabelsKind},
		},
		"Floor directories": {read: readFloors},
	}
}

// fixtureBundle is the bundle id every floor and statement fixture names.
const fixtureBundle = "fc-bundle"

func readFloors(dir string) (err error) {
	s, err := policystate.Open(dir, policystate.KindPlane)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	_, err = s.Record(context.Background(), fixtureBundle)
	return err
}
