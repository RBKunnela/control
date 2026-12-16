package findinglog

import (
	"cmp"
	"strconv"
	"strings"

	findingv1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1"
	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/pkg/contract"
)

// The 0.x record schemas this build reads with their exactness gate. A 0.x
// record is of the latest schema that added a member it carries, or
// SchemaVersion01; a log header always is SchemaVersion02. Only a report
// carries a member of SchemaVersion03, and only a finding one of
// SchemaVersion04.
const (
	SchemaVersion01 = "0.1"
	SchemaVersion02 = "0.2"
	SchemaVersion03 = "0.3"
	SchemaVersion04 = "0.4"
)

// MaxEgressSources and MaxListedConnections bound a report's egress entries
// and the connections each lists, as supervise bounds what it writes.
const (
	MaxEgressSources     = 4
	MaxListedConnections = 6
)

// The bounds of a source id and a host the observation log holds them to:
// this package reaches no observation code, so its tests pin them equal.
const (
	maxSourceIDBytes = 128
	maxHostBytes     = 253
	maxPort          = 65535
)

// fieldError is a refusal by checkRecord. It names a field and is never
// built from a record's bytes, so a reader may repeat it.
type fieldError string

func (e fieldError) Error() string { return string(e) }

// checkRecord is checkRecordIn for the log supervision writes.
func checkRecord(r *findingv1.Record) error { return checkRecordIn(kindFindings, r) }

// checkRecordIn holds a record to ADR-0045 and ADR-0047 and to a log of kind
// k: exactly one member, one that kind of log holds, of the schema its
// members call for, whose and which run it is.
func checkRecordIn(k logKind, r *findingv1.Record) error {
	if err := k.admits(r); err != nil {
		return err
	}
	switch {
	case r.GetLogHeader() != nil:
		return checkHeader(r.GetLogHeader())
	case r.GetFindingRecord() != nil:
		return checkFinding(r.GetFindingRecord())
	case r.GetSuperviseReport() != nil:
		return checkReport(r.GetSuperviseReport())
	case r.GetImportReport() != nil:
		return checkImportReport(r.GetImportReport())
	}
	return fieldError("no record set")
}

// checkHeader holds a single-file log's header. Its version is the header's
// own and stays SchemaVersion02 whatever version the records carry.
func checkHeader(h *findingv1.LogHeader) error {
	switch {
	case h.GetSchemaVersion() != SchemaVersion02:
		return fieldError(`log_header.schema_version: not "0.2"`)
	case !prefixedHex(h.GetLogId(), "log-"):
		return fieldError(`log_header.log_id: not "log-" and 32 lowercase hex digits`)
	}
	return nil
}

// schemaRanks orders the record schemas; a version it does not hold is not
// one this build reads.
var schemaRanks = map[string]int{SchemaVersion01: 1, SchemaVersion02: 2, SchemaVersion03: 3, SchemaVersion04: 4}

// added is the first member a record carries of the latest schema that added
// one, or the zero added for a record of SchemaVersion01.
type added struct{ schema, member string }

// checkOrigin holds a 0.x record to the schema its members call for, a 1.0
// record to none, since 1.0 holds every member, and either to a tenant and a
// project.
func checkOrigin(version string, a added, tenant, project string) error {
	rank, known := schemaRanks[version]
	want := max(schemaRanks[a.schema], 1)
	switch {
	case version == SchemaVersion10:
	case NewerMinor(version), otherMajor(version):
		return fieldError("schema_version: " + unreadVersion{version: version}.Error())
	case !known:
		return fieldError(`schema_version: neither "0.1", "0.2", "0.3", "0.4" nor "1.0"`)
	case rank < want:
		return fieldError(a.member + `: not a member of schema ` + quotedSchema[version])
	case rank > want:
		return fieldError(`schema_version: ` + quotedSchema[version] + ` on a record with no member of ` + quotedSchema[version])
	}
	switch {
	case tenant == "":
		return fieldError("tenant_id: required")
	case project == "":
		return fieldError("project_id: required")
	}
	return nil
}

// quotedSchema spells each schema in a refusal from this build's constants,
// never from a record's bytes.
var quotedSchema = map[string]string{SchemaVersion01: `"0.1"`, SchemaVersion02: `"0.2"`, SchemaVersion03: `"0.3"`, SchemaVersion04: `"0.4"`}

func checkReport(r *findingv1.SuperviseReport) error {
	if err := checkOrigin(r.GetSchemaVersion(), reportAdded(r), r.GetTenantId(), r.GetProjectId()); err != nil {
		return err
	}
	if !prefixedHex(r.GetRunId(), "run-") {
		return fieldError(`run_id: not "run-" and 32 lowercase hex digits`)
	}
	for _, s := range r.GetSourcesInDoubt() {
		if err := checkSourceInDoubt(s); err != nil {
			return err
		}
	}
	if err := checkEgressList(r.GetEgress()); err != nil {
		return err
	}
	if r.GetChildren() == findingv1.ChildrenMode_CHILDREN_MODE_UNSPECIFIED && len(r.GetRunTree()) == 0 {
		return nil
	}
	return checkTree(r)
}

// reportAdded is the first member of the latest schema a report carries.
func reportAdded(r *findingv1.SuperviseReport) added {
	switch {
	case len(r.GetEgress()) != 0:
		return added{SchemaVersion03, "egress"}
	case r.GetChildren() != findingv1.ChildrenMode_CHILDREN_MODE_UNSPECIFIED:
		return added{SchemaVersion02, "children"}
	case len(r.GetRunTree()) != 0:
		return added{SchemaVersion02, "run_tree"}
	case len(r.GetSourcesInDoubt()) != 0:
		return added{SchemaVersion02, "sources_in_doubt"}
	}
	return added{}
}

// checkEgressList holds a report's egress entries to their bound, each
// source named once.
func checkEgressList(es []*findingv1.EgressOfRun) error {
	if len(es) > MaxEgressSources {
		return fieldError("egress: more than " + strconv.Itoa(MaxEgressSources) + " entries")
	}
	seen := map[string]bool{}
	for _, e := range es {
		if err := checkEgress(e); err != nil {
			return err
		}
		if seen[e.GetSourceId()] {
			return fieldError("egress.source_id: named twice")
		}
		seen[e.GetSourceId()] = true
	}
	return nil
}

// checkEgress holds what a report says one egress source saw of its run as
// supervise writes it: a source id the observation log takes, at most
// MaxListedConnections connections, exactly as many as were attributed up to
// that bound, each by its id, a host and port the observation log takes and
// its time, in order of time, then id.
func checkEgress(e *findingv1.EgressOfRun) error {
	switch {
	case e.GetSourceId() == "":
		return fieldError("egress.source_id: required")
	case !sourceID(e.GetSourceId()):
		return fieldError("egress.source_id: not 1 to " + strconv.Itoa(maxSourceIDBytes) + " bytes of [A-Za-z0-9._:-]")
	case len(e.GetConnections()) > MaxListedConnections:
		return fieldError("egress.connections: more than " + strconv.Itoa(MaxListedConnections) + " listed")
	case uint64(len(e.GetConnections())) != min(e.GetAttributed(), MaxListedConnections):
		return fieldError("egress.connections: not as many listed as were attributed, up to " + strconv.Itoa(MaxListedConnections))
	}
	for i, c := range e.GetConnections() {
		if err := checkConnection(c); err != nil {
			return err
		}
		if i > 0 && connectionOrder(e.GetConnections()[i-1], c) >= 0 {
			return fieldError("egress.connections: not in order of event time, then observation id, each once")
		}
	}
	return nil
}

// checkConnection holds one listed connection: its id, a host and port the
// observation log takes, and its time.
func checkConnection(c *findingv1.AttributedConnection) error {
	switch {
	case !prefixedHex(c.GetObservationId(), "obs-"):
		return fieldError(`egress.connections.observation_id: not "obs-" and 32 lowercase hex digits`)
	case c.GetHost() == "":
		return fieldError("egress.connections.host: required")
	case len(c.GetHost()) > maxHostBytes || contract.CheckHost(c.GetHost()) != nil:
		return fieldError("egress.connections.host: not a host of up to " + strconv.Itoa(maxHostBytes) + " bytes in its one spelling")
	case c.GetPort() > maxPort:
		return fieldError("egress.connections.port: past " + strconv.Itoa(maxPort))
	case !c.GetEventTime().IsValid():
		return fieldError("egress.connections.event_time: required")
	}
	return nil
}

// sourceID reports an id the observation log takes as a source's.
func sourceID(s string) bool {
	if len(s) > maxSourceIDBytes {
		return false
	}
	for i := range len(s) {
		switch c := s[i]; {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '_', c == ':', c == '-':
		default:
			return false
		}
	}
	return true
}

func connectionOrder(a, b *findingv1.AttributedConnection) int {
	return cmp.Or(a.GetEventTime().AsTime().Compare(b.GetEventTime().AsTime()), cmp.Compare(a.GetObservationId(), b.GetObservationId()))
}

// checkSourceInDoubt holds a source a report names: of a known state, and
// named by its id exactly when it was read.
func checkSourceInDoubt(s *findingv1.SourceInDoubt) error {
	notRead := s.GetState() == findingv1.SourceState_SOURCE_STATE_NOT_READ
	switch {
	case !known(int32(s.GetState()), findingv1.SourceState_name):
		return fieldError("sources_in_doubt.state: neither not read, never heard nor silent")
	case notRead && s.GetSourceId() != "":
		return fieldError("sources_in_doubt.source_id: set on a source not read")
	case !notRead && s.GetSourceId() == "":
		return fieldError("sources_in_doubt.source_id: required")
	}
	return nil
}

// checkTree holds a "0.2" report's tree to its children mode: the
// supervised run first, every other member after its parent, and under
// separate each of them a child of the supervised run.
func checkTree(r *findingv1.SuperviseReport) error {
	mode, tree := r.GetChildren(), r.GetRunTree()
	switch {
	case mode != findingv1.ChildrenMode_CHILDREN_MODE_INHERIT && mode != findingv1.ChildrenMode_CHILDREN_MODE_SEPARATE:
		return fieldError("children: neither inherit nor separate")
	case len(tree) == 0:
		return fieldError("run_tree: empty")
	case tree[0].GetRunId() != r.GetRunId():
		return fieldError("run_tree: the first member is not the supervised run")
	}
	listed := make(map[string]bool, len(tree))
	for i, m := range tree {
		if err := checkMember(mode, i, m, tree[0].GetRunId(), listed); err != nil {
			return err
		}
		listed[m.GetRunId()] = true
	}
	return nil
}

func checkMember(mode findingv1.ChildrenMode, i int, m *findingv1.RunTreeMember, first string, listed map[string]bool) error {
	switch {
	case !prefixedHex(m.GetRunId(), "run-"):
		return fieldError(`run_tree.run_id: not "run-" and 32 lowercase hex digits`)
	case listed[m.GetRunId()]:
		return fieldError("run_tree.run_id: a run listed twice")
	case i == 0:
		return checkFirstParent(mode, m.GetParentRunId())
	case mode == findingv1.ChildrenMode_CHILDREN_MODE_SEPARATE && m.GetParentRunId() != first:
		return fieldError("run_tree.parent_run_id: under separate, not the supervised run")
	case !listed[m.GetParentRunId()]:
		return fieldError("run_tree.parent_run_id: not a run listed before it")
	}
	return nil
}

// checkFirstParent holds the supervised run's parent: none under inherit,
// whose first member is the root, and under separate none or a run id.
func checkFirstParent(mode findingv1.ChildrenMode, parent string) error {
	switch {
	case parent == "":
		return nil
	case mode == findingv1.ChildrenMode_CHILDREN_MODE_INHERIT:
		return fieldError("run_tree.parent_run_id: set on the root of an inherited tree")
	case !prefixedHex(parent, "run-"):
		return fieldError(`run_tree.parent_run_id: not "run-" and 32 lowercase hex digits`)
	}
	return nil
}

// checkFinding holds the finding to what its detector produces: a finding
// whose typed references say what it rests on once, so the fields that would
// say it again stay empty; of the built-in detector, and before "0.4", a
// deterministic one; and of "0.4", one whose id is its members'.
func checkFinding(r *findingv1.FindingRecord) error {
	named, unnamed := eventRuns(r.GetRefs())
	a := findingAdded(r, named)
	if err := checkOrigin(r.GetSchemaVersion(), a, r.GetTenantId(), r.GetProjectId()); err != nil {
		return err
	}
	if err := checkEventRuns(r.GetRefs(), unnamed); err != nil {
		return err
	}
	if r.GetRefsLeftOut() != 0 && unnamed > 0 {
		return fieldError(`refs.event.run_id: absent from an event of a "0.2" record`)
	}
	if !known(int32(r.GetEscalation()), findingv1.Escalation_name) {
		return fieldError("escalation: neither inform nor alert")
	}
	if err := checkFindingValues(r); err != nil {
		return err
	}
	if a.schema != SchemaVersion04 {
		return nil
	}
	return checkDetector(r)
}

func checkFindingValues(r *findingv1.FindingRecord) error {
	f := r.GetFinding()
	switch {
	case f == nil:
		return fieldError("finding: required")
	case !prefixedHex(f.GetFindingId(), "fnd-"):
		return fieldError(`finding.finding_id: not "fnd-" and 32 lowercase hex digits`)
	case !sourceOf(r):
		return fieldError("finding.source: not deterministic, or of a detector outside the product not a named source")
	case !known(int32(f.GetVerdict()), controlv1.FindingVerdict_name):
		return fieldError("finding.verdict: not set")
	case !known(int32(f.GetSeverity()), controlv1.FindingSeverity_name):
		return fieldError("finding.severity: not set")
	}
	if err := checkSaidOnce(f); err != nil {
		return err
	}
	return checkVerdictBasis(f, r.GetRefs())
}

// CheckFinding holds one finding record to what a findings log takes of
// it, the built-in detector's and any other's alike; the log supervision
// writes refuses, besides, a finding of a detector outside the product.
func CheckFinding(r *findingv1.FindingRecord) error {
	if r == nil {
		return fieldError("finding_record: required")
	}
	return checkFinding(r)
}

// checkVerdictBasis refuses a confirmed finding that cites an observation,
// which suggests at most.
func checkVerdictBasis(f *controlv1.Finding, refs []*findingv1.Reference) error {
	if f.GetVerdict() == controlv1.FindingVerdict_FINDING_VERDICT_CONFIRMED && citesObservation(refs) {
		return fieldError("finding.verdict: confirmed on an observation, which suggests at most")
	}
	return nil
}

// findingAdded is the first member of a finding record that "0.1" does
// not have, given how many of its events name their run.
func findingAdded(r *findingv1.FindingRecord, named int) added {
	switch {
	case r.GetDetector() != nil:
		return added{SchemaVersion04, "detector"}
	case len(r.GetAnchor()) != 0:
		return added{SchemaVersion04, "anchor"}
	case r.GetSupervisedRunId() != "":
		return added{SchemaVersion04, "supervised_run_id"}
	case r.GetRefsLeftOut() != 0:
		return added{SchemaVersion02, "refs_left_out"}
	case named > 0:
		return added{SchemaVersion02, "refs.event.run_id"}
	}
	return added{}
}

func checkSaidOnce(f *controlv1.Finding) error {
	switch {
	case len(f.GetEvidenceRefs()) != 0:
		return fieldError("finding.evidence_refs: set beside the typed references")
	case f.GetRequestId() != "":
		return fieldError("finding.request_id: set beside the typed references")
	case f.GetRecommendedAction() != "":
		return fieldError("finding.recommended_action: set")
	case len(f.GetFrameworkMappings()) != 0:
		return fieldError("finding.framework_mappings: set")
	}
	return nil
}

// citesObservation reports whether any of refs is an observation's.
func citesObservation(refs []*findingv1.Reference) bool {
	for _, ref := range refs {
		if ref.GetObservation() != nil {
			return true
		}
	}
	return false
}

// eventRuns counts the record's event references that name their run and
// those that do not.
func eventRuns(refs []*findingv1.Reference) (named, unnamed int) {
	for _, ref := range refs {
		switch e := ref.GetEvent(); {
		case e == nil:
		case e.GetRunId() == "":
			unnamed++
		default:
			named++
		}
	}
	return named, unnamed
}

// checkEventRuns holds the run ids of a record's events: on none of them,
// or on every one in the form of a run id.
func checkEventRuns(refs []*findingv1.Reference, unnamed int) error {
	for _, ref := range refs {
		id := ref.GetEvent().GetRunId()
		switch {
		case id == "":
		case unnamed > 0:
			return fieldError("refs.event.run_id: absent from an event beside one that has it")
		case !prefixedHex(id, "run-"):
			return fieldError(`refs.event.run_id: not "run-" and 32 lowercase hex digits`)
		}
	}
	return nil
}

// known reports whether n is a value of its enum other than the unspecified
// zero.
func known(n int32, names map[int32]string) bool {
	_, ok := names[n]
	return ok && n != 0
}

// prefixedHex reports whether s is prefix and 32 lowercase hex digits.
func prefixedHex(s, prefix string) bool {
	hex, ok := strings.CutPrefix(s, prefix)
	if !ok || len(hex) != 32 {
		return false
	}
	for _, c := range []byte(hex) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
