// The members of each document and line a stop-list judge reads, under the
// names the reaction suite's about gives them; optional lists the members a
// document may leave out. A member is known by its exact name.

export interface DocMembers {
  readonly members: readonly string[];
  readonly optional: readonly string[];
}

const doc = (members: string, optional = ""): DocMembers =>
  Object.freeze({ members: Object.freeze(members.split(" ")), optional: Object.freeze(optional === "" ? [] : optional.split(" ")) });

const STOP = "kind version entry_id tenant_id project_id run_id finding_id scope subject procedure_id procedure_version " +
  "procedure_digest rule_id rule_version created_at expires_at";
const COVERED = "kind version finding_id tenant_id project_id run_id scope subject created_at";
const LIFT_LINE = "kind version scope subject through_line envelope";

export const DOCUMENTS: Readonly<Record<string, DocMembers>> = Object.freeze({
  "route v1alpha4": doc("kind route_id serial tenant_id project_id lift_public_key rules"),
  "route v1alpha3": doc("kind alg keyId plane_id route_id serial tenant_id project_id file rules"),
  rule: doc("procedure_id version digest rule_id rule_version scope expires_seconds", "expires_seconds"),
  "header 3.0": doc("kind alg keyId plane_id list_id serial tenant_id project_id file route_id route_serial route_digest previous", "previous"),
  "lift v1alpha4": doc("kind list_id route_digest scope subject through_line"),
  "lift v1alpha3": doc("kind alg keyId plane_id list_head scope subject through_line tenant_id project_id file"),
  "line header 4.0": doc("kind version list_id route_id route_serial route_digest"),
  "line header 3.0": doc("kind version envelope"),
  "line stop 4.0": doc(STOP),
  "line stop 3.0": doc(STOP),
  "line covered 4.0": doc(COVERED),
  "line covered 3.0": doc(COVERED),
  "line lift 4.0": doc(LIFT_LINE),
  "line lift 3.0": doc(LIFT_LINE),
});

// membersOf is the members of the document named, and required those of
// them it may not leave out.
export function membersOf(name: string): { names: string[]; required: string[] } {
  const d = DOCUMENTS[name];
  if (d === undefined) throw new Error(`no document ${name}`);
  return { names: [...d.members], required: d.members.filter((m) => !d.optional.includes(m)) };
}

// without is names less the members dropped: a 2.0 document is its 3.0
// form without the members 3.0 added.
export const without = (names: readonly string[], ...dropped: string[]): string[] => names.filter((n) => !dropped.includes(n));
