// A reader of incident-package/v1alpha1: one record per line, each a strict
// JSON object of the members its type has, the types in their order, a
// trailer last that counts them. It states each input's state and what the
// package says is missing from it; it verifies no checkpoint and grants
// nothing.

import { type JsonValue, JsonError, decodeUtf8, parseJson } from "./json.ts";

export const INCIDENT_KIND = "incident-package/v1alpha1";
export const MAX_PACKAGE_BYTES = 16 << 20;
export const MAX_PACKAGE_RECORDS = 10_000;
export const NOT_VERIFIED = "not verified";

export const STATE_COMPLETE = "complete";
export const STATE_GAPPED = "gapped";
export const STATE_MISSING = "missing";

// The inputs no file holds, which every package states missing.
export const NEVER_STORED: readonly string[] = ["reaction_attempts", "notification_delivery"];

// version is a header of another kind or version, refused rather than read
// as this one; package is every other refusal.
export class IncidentRefusal extends Error {
  readonly refused: "version" | "package";
  readonly line: number;

  constructor(refused: "version" | "package", line: number, why: string) {
    super(`incident package refused (${refused})${line > 0 ? ` at line ${line}` : ""}: ${why}`);
    this.refused = refused;
    this.line = line;
  }
}

export type Spec = "s" | "i64" | "u64" | "u32" | "ss" | { obj: Shape } | { arr: Shape };
export type Shape = Readonly<Record<string, Spec>>;

const INT64_MAX = 9223372036854775807n;
const UINT64_MAX = 18446744073709551615n;

const SCOPE: Shape = { finding_id: "s", group_id: "s", run_id: "s" };
const MEMBER: Shape = { finding_id: "s", verdict: "s" };
const TRIPLE = (id: string): Shape => ({ [id]: "s", version: "s", digest: "s" });
export const SHAPES: Readonly<Record<string, Shape>> = {
  header: { type: "s", kind: "s", tenant_id: "s", project_id: "s", scope: { obj: SCOPE }, preset_id: "s" },
  input: { type: "s", id: "s", input: "s", file: "s", state: "s", gaps: "ss", why: "s" },
  group: { type: "s", group_id: "s", by: "s", members: { arr: MEMBER }, members_digest: "s" },
  finding: {
    type: "s", from: "s", finding_id: "s", rule_id: "s", rule_version: "s", verdict: "s", severity: "s", source: "s",
    confidence_permille: "u32", escalation: "s", run_id: "s", request_id: "s", supervised_run_id: "s",
    procedure: { obj: TRIPLE("procedure_id") },
    detector: { obj: { detector_id: "s", version: "s", descriptor_digest: "s", rule_pack: { obj: TRIPLE("pack_id") } } },
    refs: { arr: { event_id: "s", request_id: "s", run_id: "s", source_id: "s", observation_id: "s" } },
    refs_left_out: "u64",
  },
  review: {
    type: "s", from: "s", state: "s", disposition: "s", revision: "i64", reviewed_at: "s", author: "s", authority: "s",
    note: "s", log_id: "s", line_digest: "s",
    target: { obj: { finding_id: "s", verdict: "s", group_id: "s", by: "s", members: { arr: MEMBER }, members_digest: "s" } },
    roster: { obj: { issuer: "s", subject: "s", key_id: "s", roster_serial: "i64", roster_digest: "s" } },
  },
  event: {
    type: "s", from: "s", event_id: "s", kind: "s", request_id: "s", run_id: "s", occurred_at: "s",
    decision: {
      obj: {
        decision_id: "s", action_digest: "s", policy_bundle_digest: "s", policy_rule_ids: "ss", verdict: "s",
        reason_codes: "ss", enforcement_mode: "s",
      },
    },
    approval: { obj: { approval_id: "s", action_digest: "s", policy_bundle_digest: "s", state: "s", expires_at: "s" } },
    result: { obj: { execution_id: "s", status: "s", executed_action_digest: "s" } },
    finding: { obj: { finding_id: "s", rule_id: "s", rule_version: "s", verdict: "s" } },
    policy: { obj: TRIPLE("bundle_id") },
  },
  coverage_gap: { type: "s", from: "s", row: "s", item: "s", state: "s", reason: "s" },
  stop: {
    type: "s", from: "s", line: "i64", entry_id: "s", finding_id: "s", run_id: "s", scope: "s", subject: "s",
    procedure_id: "s", procedure_version: "s", procedure_digest: "s", rule_id: "s", rule_version: "s",
    created_at: "s", expires_at: "s",
  },
  covered: { type: "s", from: "s", line: "i64", finding_id: "s", run_id: "s", scope: "s", subject: "s", created_at: "s" },
  lift: { type: "s", from: "s", line: "i64", scope: "s", subject: "s", through_line: "i64" },
  checkpoint: { type: "s", from: "s", plane_id: "s", sequence: "u64", digest: "s", verification: "s" },
  requirement: {
    type: "s", requirement_id: "s", title: "s", record_kinds: "ss", records: { arr: { type: "s", id: "s", from: "s" } },
    inputs_missing: "ss", inputs_gapped: "ss", scope: { obj: SCOPE },
  },
  trailer: {
    type: "s",
    counts: {
      obj: {
        inputs: "i64", groups: "i64", findings: "i64", reviews: "i64", events: "i64", coverage_gaps: "i64", stops: "i64",
        covered: "i64", lifts: "i64", checkpoints: "i64", requirements: "i64",
      },
    },
  },
};

// The record types in the order a package holds them, each with the member
// of the trailer's counts that counts it.
export const ORDER = ["header", "input", "group", "finding", "review", "event", "coverage_gap", "stop", "covered", "lift",
  "checkpoint", "requirement", "trailer"] as const;
export const COUNTED: Readonly<Record<string, string>> = {
  input: "inputs", group: "groups", finding: "findings", review: "reviews", event: "events", coverage_gap: "coverage_gaps",
  stop: "stops", covered: "covered", lift: "lifts", checkpoint: "checkpoints", requirement: "requirements",
};

export type IncidentValue = string | number | bigint | IncidentValue[] | { readonly [member: string]: IncidentValue };
export type IncidentRecord = { readonly [member: string]: IncidentValue };

export interface InputState {
  readonly id: string;
  readonly input: string;
  readonly file?: string;
  readonly state: "complete" | "gapped" | "missing";
  // The gaps of a gapped input, and empty otherwise.
  readonly gaps: readonly string[];
  // Why a missing input is missing, and absent otherwise.
  readonly why?: string;
}

export interface IncidentPackage {
  readonly header: IncidentRecord;
  readonly inputs: readonly InputState[];
  // The records of each type after the inputs, in package order.
  readonly records: { readonly [type: string]: readonly IncidentRecord[] };
}

class Refused extends Error {}

// integer reads an integer literal from min to max. An unsigned member takes
// no minus sign, -0 included, as Go's unsigned reads refuse one.
function integer(node: JsonValue, min: bigint, max: bigint): number | bigint {
  if (node.kind !== "number" || !/^-?(?:0|[1-9][0-9]*)$/.test(node.literal)) throw new Refused("not an integer");
  if (min >= 0n && node.literal.startsWith("-")) throw new Refused("a minus sign on an unsigned integer");
  const n = BigInt(node.literal);
  if (n < min || n > max) throw new Refused("an integer out of range");
  return n <= BigInt(Number.MAX_SAFE_INTEGER) && n >= -BigInt(Number.MAX_SAFE_INTEGER) ? Number(n) : n;
}

function value(node: JsonValue, spec: Spec, at: string): IncidentValue {
  switch (spec) {
    case "s":
      if (node.kind !== "string") throw new Refused(`${at}: not a string`);
      return node.value;
    case "i64":
      return integer(node, -INT64_MAX - 1n, INT64_MAX);
    case "u64":
      return integer(node, 0n, UINT64_MAX);
    case "u32":
      return integer(node, 0n, 4294967295n);
    case "ss":
      if (node.kind !== "array") throw new Refused(`${at}: not an array`);
      return node.items.map((item) => value(item, "s", at));
  }
  if ("arr" in spec) {
    if (node.kind !== "array") throw new Refused(`${at}: not an array`);
    return node.items.map((item) => record(item, spec.arr, at));
  }
  return record(node, spec.obj, at);
}

// record reads an object of shape, refusing a member the shape does not
// have; a member the shape has may be absent, as the format writes it.
function record(node: JsonValue, shape: Shape, at: string): IncidentRecord {
  if (node.kind !== "object") throw new Refused(`${at}: not an object`);
  const out: Record<string, IncidentValue> = {};
  for (const m of node.members) {
    const spec = Object.hasOwn(shape, m.key) ? shape[m.key] : undefined;
    if (spec === undefined) throw new Refused(`${at}: member ${JSON.stringify(m.key)} is not one this record has`);
    out[m.key] = value(m.value, spec, `${at}.${m.key}`);
  }
  return out;
}

function refuseNull(node: JsonValue): void {
  if (node.kind === "null") throw new Refused("a null");
  if (node.kind === "array") node.items.forEach(refuseNull);
  if (node.kind === "object") for (const m of node.members) refuseNull(m.value);
}

const text = (r: IncidentRecord, key: string): string => (typeof r[key] === "string" ? (r[key] as string) : "");

// inputState holds an input to one state and what that state needs: gaps for
// gapped, why for missing, neither for complete.
function inputState(r: IncidentRecord): InputState | undefined {
  const gaps = (r.gaps ?? []) as string[];
  const why = text(r, "why");
  const state = text(r, "state");
  const holds = state === STATE_COMPLETE ? gaps.length === 0 && why === ""
    : state === STATE_GAPPED ? gaps.length > 0 && why === ""
    : state === STATE_MISSING ? gaps.length === 0 && why !== "" : false;
  if (!holds || text(r, "id") === "") return undefined;
  const out: { -readonly [K in keyof InputState]: InputState[K] } = {
    id: text(r, "id"), input: text(r, "input"), state: state as InputState["state"], gaps: Object.freeze([...gaps]),
  };
  if (r.file !== undefined && r.file !== "") out.file = r.file as string;
  if (why !== "") out.why = why;
  return Object.freeze(out);
}

function deepFreeze<T>(v: T): T {
  if (typeof v === "object" && v !== null) {
    for (const x of Object.values(v)) deepFreeze(x);
    Object.freeze(v);
  }
  return v;
}

// readIncidentPackage reads a package as the plane writes it, or throws an
// IncidentRefusal naming version for a header of another kind or version and
// package for anything else it does not read.
export function readIncidentPackage(raw: Uint8Array): IncidentPackage {
  if (raw.length === 0 || raw.length > MAX_PACKAGE_BYTES || raw[raw.length - 1] !== 0x0a) {
    throw new IncidentRefusal("package", 0, `empty, past ${MAX_PACKAGE_BYTES} bytes, or not ending in a newline`);
  }
  let all: string;
  try {
    all = decodeUtf8(raw);
  } catch {
    throw new IncidentRefusal("package", 0, "not UTF-8");
  }
  const lines = all.slice(0, -1).split("\n");
  if (lines.length > MAX_PACKAGE_RECORDS) {
    throw new IncidentRefusal("package", 0, `${lines.length} lines, bound ${MAX_PACKAGE_RECORDS}`);
  }
  const typed: { type: string; rec: IncidentRecord }[] = [];
  let at = 0;
  for (const [i, line] of lines.entries()) {
    const type = lineType(i, line);
    const next = ORDER.indexOf(type as (typeof ORDER)[number]);
    if (next < at || typed.some((t) => t.type === "trailer") || (i === 0) !== (type === "header")) {
      throw new IncidentRefusal("package", i + 1, `a ${JSON.stringify(type)} record out of order`);
    }
    at = next;
    try {
      typed.push({ type, rec: record(parseJson(line, 64), SHAPES[type], type) });
    } catch (e) {
      throw new IncidentRefusal("package", i + 1, e instanceof Error ? e.message : String(e));
    }
  }
  const trailer = typed.find((t) => t.type === "trailer")?.rec;
  const counts = (trailer?.counts ?? {}) as Record<string, number | bigint>;
  const counted = trailer !== undefined && Object.entries(COUNTED).every(
    ([type, key]) => BigInt(counts[key] ?? 0) === BigInt(typed.filter((t) => t.type === type).length),
  );
  if (!counted) {
    throw new IncidentRefusal("package", 0, "no trailer, or one that does not count the records: the package was cut or altered");
  }
  try {
    return deepFreeze(check(typed));
  } catch (e) {
    if (e instanceof Refused) throw new IncidentRefusal("package", 0, e.message);
    throw e;
  }
}

// lineType is the type of a strict object line; the first line's kind must
// be this format's.
function lineType(i: number, line: string): string {
  let node: JsonValue;
  try {
    node = parseJson(line, 64);
    if (node.kind !== "object") throw new Refused("not an object");
    refuseNull(node);
  } catch (e) {
    if (e instanceof Refused || e instanceof JsonError) throw new IncidentRefusal("package", i + 1, e.message);
    throw e;
  }
  const member = (key: string) => node.kind === "object" ? node.members.find((m) => m.key === key)?.value : undefined;
  const t = member("type");
  const k = member("kind");
  if ((t !== undefined && t.kind !== "string") || (k !== undefined && k.kind !== "string")) {
    throw new IncidentRefusal("package", i + 1, "not a record");
  }
  const type = t?.value ?? "";
  const kind = k?.value ?? "";
  if (i === 0 && type === "header" && kind !== INCIDENT_KIND) {
    throw new IncidentRefusal("version", 1, `kind ${JSON.stringify(kind)}, want ${INCIDENT_KIND}`);
  }
  if (!ORDER.includes(type as (typeof ORDER)[number])) {
    throw new IncidentRefusal("package", i + 1, `record type ${JSON.stringify(type)} is not one this reader reads`);
  }
  return type;
}

// check holds the records to each other: a header of a tenant, a project and
// exactly one scope; each input named once with what its state needs; the
// inputs no file holds stated missing; every record, and every record a
// requirement names, from an input the package names and does not state
// missing; and every checkpoint stated not verified.
function check(typed: { type: string; rec: IncidentRecord }[]): IncidentPackage {
  const header = typed[0].rec;
  const scope = (header.scope ?? {}) as IncidentRecord;
  if (text(header, "tenant_id") === "" || text(header, "project_id") === "") {
    throw new Refused("the header names no tenant or project");
  }
  if (["finding_id", "group_id", "run_id"].filter((k) => text(scope, k) !== "").length !== 1) {
    throw new Refused("the scope names other than exactly one of a finding, a group and a run");
  }
  const inputs: InputState[] = [];
  for (const { type, rec } of typed) {
    if (type !== "input") continue;
    const s = inputState(rec);
    if (s === undefined || inputs.some((x) => x.id === s.id)) {
      throw new Refused(`input ${JSON.stringify(text(rec, "id"))} is named twice or does not carry one state with what it needs`);
    }
    inputs.push(s);
  }
  for (const never of NEVER_STORED) {
    if (inputs.find((x) => x.id === never)?.state !== STATE_MISSING) {
      throw new Refused(`input ${never} is not stated missing, and no file holds it`);
    }
  }
  const usable = new Set(inputs.filter((x) => x.state !== STATE_MISSING).map((x) => x.id));
  const records: Record<string, IncidentRecord[]> = {};
  for (const { type, rec } of typed) {
    if (type === "header" || type === "input" || type === "trailer") continue;
    (records[type] ??= []).push(rec);
    const froms = type === "requirement" ? ((rec.records ?? []) as IncidentRecord[]).map((r) => text(r, "from"))
      : type === "group" ? [] : [text(rec, "from")];
    for (const from of froms) {
      if (!usable.has(from)) {
        throw new Refused(`a record is from input ${JSON.stringify(from)}, which the package does not name or names missing`);
      }
    }
    if (type === "checkpoint" && rec.verification !== NOT_VERIFIED) {
      throw new Refused(`a checkpoint is not stated ${NOT_VERIFIED}`);
    }
  }
  return { header, inputs, records };
}
