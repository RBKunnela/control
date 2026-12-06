package observe_test

import (
	"testing"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	"github.com/guardana/control/internal/observe"
)

// TestAnEgressSourceIsAdmittedOnlyWithBasisTrustAndStatus: a source is
// admitted only when it declares CALLER_BASIS_AUTHENTICATED and
// TRUST_INDEPENDENT and maps a status; each one missing is named, an
// undeclared or unspecified value is none, and the zero value admits nothing.
func TestAnEgressSourceIsAdmittedOnlyWithBasisTrustAndStatus(t *testing.T) {
	const (
		auth = observev1.CallerBasis_CALLER_BASIS_AUTHENTICATED
		addr = observev1.CallerBasis_CALLER_BASIS_ADDRESS
		ind  = observev1.Trust_TRUST_INDEPENDENT
		self = observev1.Trust_TRUST_SELF_REPORTED
	)
	for _, c := range []struct {
		basis  observev1.CallerBasis
		trust  observev1.Trust
		status bool
		want   observe.EgressAdmission
	}{
		{auth, ind, true, observe.EgressAdmitted},
		{auth, ind, false, observe.EgressMapsNoStatus},
		{addr, ind, true, observe.EgressLacksBasis},
		{observev1.CallerBasis_CALLER_BASIS_UNSPECIFIED, ind, true, observe.EgressLacksBasis},
		{observev1.CallerBasis(99), ind, true, observe.EgressLacksBasis},
		{auth, self, true, observe.EgressLacksTrust},
		{auth, observev1.Trust_TRUST_UNSPECIFIED, true, observe.EgressLacksTrust},
		{auth, observev1.Trust(99), true, observe.EgressLacksTrust},
		{addr, self, true, observe.EgressLacksBoth},
		{addr, self, false, observe.EgressLacksBoth},
	} {
		if got := observe.AdmitEgress(c.basis, c.trust, c.status); got != c.want {
			t.Errorf("AdmitEgress(%v, %v, %t) = %q, want %q", c.basis, c.trust, c.status, got, c.want)
		}
	}
	var zero observe.EgressAdmission
	if zero == observe.EgressAdmitted || zero.String() != "declares neither CALLER_BASIS_AUTHENTICATED nor TRUST_INDEPENDENT" {
		t.Errorf("the zero value is %q, want one that admits nothing", zero)
	}
	if got := observe.EgressAdmission(200).String(); got != zero.String() {
		t.Errorf("an admission past the table reads %q, want %q", got, zero.String())
	}
}

// TestAnEgressDescriptorIsAdmittedByWhatItDeclares: the descriptor's own
// basis, trust and status field decide; a status field left empty maps none.
func TestAnEgressDescriptorIsAdmittedByWhatItDeclares(t *testing.T) {
	desc := func(status string) *observev1.SourceDescriptor {
		return &observev1.SourceDescriptor{Trust: observev1.Trust_TRUST_INDEPENDENT, EgressAccessLog: &observev1.EgressAccessLog{
			CallerBasis: observev1.CallerBasis_CALLER_BASIS_AUTHENTICATED, Fields: &observev1.EgressFields{Status: status}}}
	}
	if got := observe.AdmitEgressDescriptor(desc("response_code")); got != observe.EgressAdmitted {
		t.Errorf("a descriptor mapping its status: %q, want admitted", got)
	}
	if got := observe.AdmitEgressDescriptor(desc("")); got != observe.EgressMapsNoStatus || observe.MapsStatus(desc("")) {
		t.Errorf("a descriptor mapping no status: %q, want %q", got, observe.EgressMapsNoStatus)
	}
	if got := observe.AdmitEgressDescriptor(nil); got != observe.EgressLacksBoth {
		t.Errorf("no descriptor: %q, want %q", got, observe.EgressLacksBoth)
	}
}
