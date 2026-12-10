package main

import (
	"context"
	"fmt"
	"time"

	"github.com/guardana/control/internal/detector"
	"github.com/guardana/control/internal/operators"
	"github.com/guardana/control/internal/policykey"
	"github.com/guardana/control/internal/trust"
)

// admitRetries bounds how often an import asks the roster again when its
// answers came from two roster documents, a roster replaced between them.
const admitRetries = 3

// openRoster starts the one roster port an import asks; a test counts the
// ports it starts.
var openRoster = trust.Open

// betweenAnswers runs on each attempt between the authentication and the
// roster's other answers. A test replaces the roster there.
var betweenAnswers = func(int) {}

// admit verifies the descriptor at now against the trust the flags name and
// the floor, and refuses it unless admitted, or admitted for another
// detector than the floor's.
func (imp *importer) admit(ctx context.Context, raw []byte, now time.Time) (detector.Admission, error) {
	r := detector.Reader{Tenant: imp.floor.Tenant, Project: imp.floor.Project, Now: now,
		Floor: detector.Floor{Serial: imp.floor.Serial, Digest: imp.floor.Digest}}
	var a detector.Admission
	if imp.a.publicKey != "" {
		pub, err := readPublicKey("--public-key", imp.a.publicKey)
		if err != nil {
			return detector.Admission{}, err
		}
		a = detector.Verify(raw, detector.Trust{RouteKey: pub}, r)
	} else {
		var err error
		if a, err = imp.admitSigned(ctx, raw, r); err != nil {
			return detector.Admission{}, err
		}
	}
	switch {
	case a.State() != detector.StateAdmitted:
		return detector.Admission{}, refuse("descriptor", a.State().String(), "")
	case a.Descriptor().DetectorID() != imp.floor.Detector:
		return detector.Admission{}, refuse("descriptor", "other_detector",
			fmt.Sprintf("it admits %s and --state counts %s", a.Descriptor().DetectorID(), imp.floor.Detector))
	}
	return a, nil
}

// admitSigned verifies the descriptor an operator signed through one roster
// port, which the authenticator, the authorizer and the key lookup all ask,
// so their answers are of one roster document once the file stops moving.
// An unknown answer is asked again, up to admitRetries times.
func (imp *importer) admitSigned(ctx context.Context, raw []byte, r detector.Reader) (detector.Admission, error) {
	env, err := policykey.ParseEnvelope(raw, detector.MaxDescriptorFileBytes)
	if err != nil {
		return detector.Admission{}, refuse("descriptor", detector.StateMalformed.String(), "")
	}
	claimed, err := detector.ReadDescriptor(env.Payload)
	if err != nil {
		return detector.Admission{}, refuse("descriptor", detector.StateMalformed.String(), "")
	}
	roster, err := imp.openRoster(ctx)
	if err != nil {
		return detector.Admission{}, err
	}
	authn, err := operators.NewAuthenticator("", roster, operators.Bounds{})
	if err != nil {
		return detector.Admission{}, err
	}
	authz, err := operators.NewAuthorizer("", roster, operators.Bounds{})
	if err != nil {
		return detector.Admission{}, err
	}
	lookup, err := operators.NewLookup(roster, operators.Bounds{})
	if err != nil {
		return detector.Admission{}, err
	}
	var a detector.Admission
	for attempt := range admitRetries {
		who := authn.Authenticate(ctx, operators.ActDetector, env)
		betweenAnswers(attempt)
		t := detector.Trust{Operator: who,
			Permission:  authz.Authorize(ctx, who, operators.Request{Act: operators.ActDetector, Tenant: claimed.Tenant(), Project: claimed.Project()}),
			DetectorKey: lookup.LookupKey(ctx, claimed.PublicKey())}
		if a = detector.Verify(raw, t, r); a.State() != detector.StateUnknown {
			break
		}
	}
	return a, nil
}

// openRoster opens the roster port over the roster file the flags name, of
// the id the file itself names, verified under the trust root, with the
// import's own authority floor.
func (imp *importer) openRoster(ctx context.Context) (trust.Roster, error) {
	root, err := readPublicKey("--root-key", imp.a.rootKey)
	if err != nil {
		return nil, err
	}
	doc, err := readRosterAt(imp.a.roster, imp.a.rootKey, &rosterNote{w: imp.stderr, command: findingsImportName}, imp.clock())
	if err != nil {
		return nil, err
	}
	roster, err := openRoster(ctx, trust.Config{Kind: trust.KindFile, Root: root, RosterID: doc.ID(), Path: imp.a.roster,
		FloorDir: imp.a.floor, Clock: imp.clock})
	if err != nil {
		return nil, fmt.Errorf("--roster %s: %w", imp.a.roster, err)
	}
	return roster, nil
}
