package observe

import (
	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
)

// EgressAdmission says whether an egress source's connections can be joined
// to the runs their callers name, as ADR-0094 items 3 and 6 say, and what the
// source lacks when they cannot. The zero value joins nothing.
type EgressAdmission uint8

const (
	// EgressLacksBoth is a source that declares neither
	// CALLER_BASIS_AUTHENTICATED nor TRUST_INDEPENDENT.
	EgressLacksBoth EgressAdmission = iota
	// EgressLacksBasis is a source that does not declare
	// CALLER_BASIS_AUTHENTICATED.
	EgressLacksBasis
	// EgressLacksTrust is a source that does not declare TRUST_INDEPENDENT.
	EgressLacksTrust
	// EgressMapsNoStatus is a source that declares both and maps no status,
	// so a refused authentication cannot be told from an admitted one.
	EgressMapsNoStatus
	// EgressAdmitted is a source whose connections are joined.
	EgressAdmitted
)

var egressAdmissionText = [...]string{
	EgressLacksBoth:    "declares neither CALLER_BASIS_AUTHENTICATED nor TRUST_INDEPENDENT",
	EgressLacksBasis:   "does not declare CALLER_BASIS_AUTHENTICATED",
	EgressLacksTrust:   "does not declare TRUST_INDEPENDENT",
	EgressMapsNoStatus: "maps no status, so a refused authentication cannot be told from an admitted one",
	EgressAdmitted:     "admitted",
}

// String says what the source lacks, or "admitted".
func (a EgressAdmission) String() string {
	if int(a) < len(egressAdmissionText) {
		return egressAdmissionText[a]
	}
	return egressAdmissionText[EgressLacksBoth]
}

// AdmitEgress judges an egress source by the caller basis and trust its
// descriptor declares and whether it maps the proxy's status.
func AdmitEgress(basis observev1.CallerBasis, trust observev1.Trust, mapsStatus bool) EgressAdmission {
	authenticated := CallerBasisOf(basis) == observev1.CallerBasis_CALLER_BASIS_AUTHENTICATED
	independent := TrustOf(trust) == observev1.Trust_TRUST_INDEPENDENT
	switch {
	case !authenticated && !independent:
		return EgressLacksBoth
	case !authenticated:
		return EgressLacksBasis
	case !independent:
		return EgressLacksTrust
	case !mapsStatus:
		return EgressMapsNoStatus
	}
	return EgressAdmitted
}

// AdmitEgressDescriptor is AdmitEgress for the source desc describes.
func AdmitEgressDescriptor(desc *observev1.SourceDescriptor) EgressAdmission {
	return AdmitEgress(desc.GetEgressAccessLog().GetCallerBasis(), desc.GetTrust(), MapsStatus(desc))
}

// MapsStatus reports an egress access log's descriptor that names the field
// the proxy's status is read from.
func MapsStatus(desc *observev1.SourceDescriptor) bool {
	return desc.GetEgressAccessLog().GetFields().GetStatus() != ""
}
