// The documents a stop-list judge reads, as the plane reads them: strict
// objects whose members are known by their exact names, the refusal each
// way they fail, and the reaction route in its formats with the rule tables
// a route is held to and the permit of a stop's claim.

import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import { canonicalJson } from "./canonical.ts";
import { base64Exact } from "./dsse.ts";
import { type JsonValue, JsonError, decodeUtf8, parseJson } from "./json.ts";
import { identifierProblem } from "./notice.ts";
import { membersOf, without } from "./stopdocs.ts";

// A refusal holds the names of every refusal its cause implies, the
// outermost first, the line it names (0 for none) and, where one is named,
// the member.
export class StopRefusal extends Error {
  readonly holds: readonly string[];
  readonly line: number;
  readonly member?: string;

  constructor(holds: readonly string[], line = 0, member?: string, why = "") {
    super(`${line > 0 ? `line ${line}: ` : ""}refused ${holds.join(": ")}${member === undefined ? "" : ` (${member})`}${why === "" ? "" : `: ${why}`}`);
    this.holds = holds;
    this.line = line;
    if (member !== undefined) this.member = member;
  }

  get refusal(): string {
    return this.holds[0];
  }
}

export const refuse = (name: string, member?: string, why = ""): StopRefusal => new StopRefusal([name], 0, member, why);

// wrap is inner held under outer, as a refusal that names its cause.
export function wrap(outer: string, inner: unknown): StopRefusal {
  if (!(inner instanceof StopRefusal)) throw inner;
  return new StopRefusal([outer, ...inner.holds], inner.line, inner.member);
}

export function atLine(line: number, e: unknown): StopRefusal {
  if (!(e instanceof StopRefusal)) throw e;
  return new StopRefusal(e.holds, line, e.member);
}

export const MAX_SERIAL = Number.MAX_SAFE_INTEGER;
export const MAX_STRING_BYTES = 1024;
export const MAX_TENANT_ID_BYTES = 256;
export const MAX_PROJECT_ID_BYTES = 256;
export const MAX_SUBJECT_BYTES = 256;
export const MAX_RUN_ID_BYTES = 64;
export const MAX_LIST_ID_BYTES = 128;
export const MAX_FILE_BYTES = 1024;
export const MAX_ROUTE_BYTES = 65536;
export const MAX_SIGNED_BYTES = 20480;
export const MAX_UPGRADE_BODY_BYTES = 16384;
export const MAX_RULES = 256;
export const MIN_LIFETIME_SECONDS = 60;
export const MAX_LIFETIME_SECONDS = 720 * 3600;
const LAST_SECOND = 253402300799;

export const ROUTE_KIND = "reaction-route/v1alpha4";
export const SIGNED_ROUTE_KIND_V3 = "reaction-route/v1alpha3";
export const SIGNED_ROUTE_KIND_V2 = "reaction-route/v1alpha2";
export const RETIRED_ROUTE_KIND = "reaction-route/v1alpha1";
export const SIGNED_ALG = "ed25519";

export type Scope = "run" | "agent" | "principal";
export type Format = "v1alpha4" | "v1alpha3" | "v1alpha2";

export const wider = (scope: string): boolean => scope === "agent" || scope === "principal";
export const subjectBound = (scope: string): number => (wider(scope) ? MAX_SUBJECT_BYTES : MAX_RUN_ID_BYTES);

export type Members = Map<string, JsonValue>;
export interface Doc {
  readonly text: string;
  readonly members: Members;
}

// Where an object's member names a refusal: its text not one strict JSON
// object, a top-level member twice, its kind, a member it does not have.
export interface DocRefusals {
  readonly json: string;
  readonly repeated: string;
  readonly kind: string;
  readonly member: string;
  // nested is the refusal of a member twice in an object below the top, by
  // the top-level member holding it, when the reader of that member refuses
  // it under its own name.
  readonly nested?: (top: string) => StopRefusal | undefined;
}

// locate is how many containers are open at offset in text, and the name of
// the top-level member whose value holds offset.
function locate(text: string, offset: number): { depth: number; top?: string } {
  let depth = 0;
  let top: string | undefined;
  let keyAt = -1;
  let wantKey = false;
  for (let i = 0; i < offset && i < text.length; i++) {
    const c = text[i];
    if (keyAt >= 0 || (c === '"' && depth === 1 && wantKey)) {
      if (keyAt < 0) keyAt = i;
      else if (c === "\\") i++;
      else if (c === '"') {
        top = JSON.parse(text.slice(keyAt, i + 1)) as string;
        keyAt = -1;
        wantKey = false;
      }
      continue;
    }
    if (c === '"') {
      for (i++; i < text.length && text[i] !== '"'; i++) if (text[i] === "\\") i++;
    } else if (c === "{" || c === "[") {
      depth++;
      wantKey = depth === 1;
    } else if (c === "}" || c === "]") depth--;
    else if (c === "," && depth === 1) wantKey = true;
  }
  return { depth, top };
}

// readObject reads text as one JSON object, its members by their exact
// names. A member named twice at the top is r.repeated, one below it what
// r.nested names; any other way the text fails is r.json.
export function readObject(text: string, r: DocRefusals): Doc {
  let node: JsonValue;
  try {
    node = parseJson(text, 512);
  } catch (e) {
    if (!(e instanceof JsonError)) throw e;
    const m = /repeats an earlier name at offset (\d+)$/.exec(e.message);
    if (m === null) throw refuse(r.json);
    const at = locate(text, Number(m[1]));
    if (at.depth === 1) throw refuse(r.repeated);
    throw (at.top === undefined ? undefined : r.nested?.(at.top)) ?? refuse(r.json);
  }
  if (node.kind !== "object") throw refuse(r.json);
  return { text, members: new Map(node.members.map((m) => [m.key, m.value])) };
}

export function readBytes(raw: Uint8Array, r: DocRefusals): Doc {
  let text: string;
  try {
    text = decodeUtf8(raw);
  } catch {
    throw refuse(r.json);
  }
  return readObject(text, r);
}

export function only(d: Doc, r: DocRefusals, names: readonly string[], required: readonly string[]): void {
  for (const k of d.members.keys()) if (!names.includes(k)) throw refuse(r.member, undefined, k);
  for (const k of required) if (!d.members.has(k)) throw refuse(r.member, undefined, k);
}

// readDoc is readObject whose kind, when present, must be kind, holding
// only names and every one of required.
export function readDoc(text: string, kind: string, r: DocRefusals, names: readonly string[], required: readonly string[]): Doc {
  const d = readObject(text, r);
  const k = d.members.get("kind");
  if (k !== undefined && (k.kind !== "string" || k.value !== kind)) throw refuse(r.kind);
  only(d, r, names, required);
  return d;
}

export const str = (n: JsonValue | undefined): string | undefined => (n?.kind === "string" ? n.value : undefined);

// identifier is a string of 1 to limit bytes the contract's identifier rule
// takes.
export function identifier(n: JsonValue | undefined, limit: number): string | undefined {
  const s = str(n);
  return s !== undefined && s !== "" && Buffer.byteLength(s) <= limit && identifierProblem(s) === undefined ? s : undefined;
}

// validId is the rule a policy document holds its own id to.
export const validId = (n: JsonValue | undefined): string | undefined => identifier(n, MAX_STRING_BYTES);

// integer is an integer literal from lo to hi; a fraction or an exponent is
// refused whatever its value.
export function integer(n: JsonValue | undefined, lo: number, hi: number): number | undefined {
  if (n?.kind !== "number" || !/^-?(?:0|[1-9][0-9]*)$/.test(n.literal)) return undefined;
  const v = BigInt(n.literal);
  return v >= BigInt(lo) && v <= BigInt(hi) ? Number(v) : undefined;
}

export const validDigest = (s: string | undefined): s is string => s !== undefined && /^sha256:[0-9a-f]{64}$/.test(s);
export const procedureDigest = (s: string | undefined): s is string => s !== undefined && /^[0-9a-f]{64}$/.test(s);
export const sha256Digest = (b: Uint8Array | string): string => `sha256:${createHash("sha256").update(b).digest("hex")}`;

// canonical is text's canonical form, or a refusal named json.
export function canonical(text: string, json: string): string {
  try {
    return canonicalJson(Buffer.from(text, "utf8"));
  } catch {
    throw refuse(json);
  }
}

// instant reads a time spelled YYYY-MM-DDTHH:MM:SSZ within the usable
// range, as epoch milliseconds.
export function instant(s: string | undefined): number | undefined {
  if (s === undefined || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(s)) return undefined;
  const ms = Date.parse(s);
  if (Number.isNaN(ms) || new Date(ms).toISOString() !== s.replace("Z", ".000Z")) return undefined;
  return ms >= 0 && ms <= LAST_SECOND * 1000 ? ms : undefined;
}

export const usableTime = (ms: number): boolean => Number.isFinite(ms) && ms >= 0 && ms <= LAST_SECOND * 1000 + 999;

// boundFile is an absolute, clean path of at most 1024 bytes with no
// control character.
export function boundFile(n: JsonValue | undefined): string | undefined {
  const s = str(n);
  if (s === undefined || s === "" || Buffer.byteLength(s) > MAX_FILE_BYTES || s[0] !== "/" || /[\u0000-\u001f\u007f]/.test(s)) return undefined;
  const clean = s.split("/").filter((p) => p !== "" && p !== ".");
  if (clean.includes("..") || `/${clean.join("/")}` !== s) return undefined;
  return s;
}

export function readScope(n: JsonValue | undefined): Scope | undefined {
  const s = str(n);
  return s === "run" || s === "agent" || s === "principal" ? s : undefined;
}

// publicKeyLine is the base64 of a 32-byte public key in its one spelling.
export function publicKeyLine(n: JsonValue | undefined): Uint8Array | undefined {
  const k = base64Exact(str(n) ?? "!");
  return k?.length === 32 ? k : undefined;
}

// sameKey reports whether two keys are one but for bit 255, the sign of x.
export function sameKey(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== 32 || b.length !== 32) return Buffer.compare(a, b) === 0;
  return Buffer.compare(a.subarray(0, 31), b.subarray(0, 31)) === 0 && (a[31] & 0x7f) === (b[31] & 0x7f);
}

// The keys whose signature verifies under the library for any message; a
// key compared with its sign bit cleared is weak when it is one of these.
const SMALL_ORDER = new Set([
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0100000000000000000000000000000000000000000000000000000000000000",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
]);

export function weakKey(pub: Uint8Array): boolean {
  if (pub.length !== 32) return false;
  const y = Buffer.from(pub);
  y[31] &= 0x7f;
  return SMALL_ORDER.has(y.toString("hex"));
}

export interface TableRule {
  readonly ruleId: string;
  readonly ruleVersion: string;
}

const rule = (ruleId: string, ruleVersion: string): TableRule => Object.freeze({ ruleId, ruleVersion });

// The rules a route may name, those of them that may stop an agent or a
// principal, the versions a later one superseded with the version each is
// judged as, and the versions retired, each with whether a route could let
// it stop an agent or a principal.
export const RULE_TABLES = Object.freeze({
  stopping: Object.freeze([rule("REPEATED_DENIAL", "2"), rule("STEP_OUTSIDE_PROCEDURE", "1"), rule("RESOURCE_OUTSIDE_RUN", "1")]),
  wider: Object.freeze([rule("REPEATED_DENIAL", "2")]),
  superseded: Object.freeze([{ ...rule("REPEATED_DENIAL", "1"), replacedBy: "2" }]),
  retired: Object.freeze([{ ...rule("DEADLINE_EXCEEDED", "1"), wider: false }, { ...rule("DENIED_ACTION_RETRIED_ARGUMENTS", "1"), wider: true },
    { ...rule("DENIED_ACTION_RETRIED_RESOURCE", "1"), wider: true }]),
});
const find = <T extends TableRule>(table: readonly T[], id: string, v: string): T | undefined =>
  table.find((r) => r.ruleId === id && r.ruleVersion === v);
export const mayStop = (id: string, v: string): boolean => find(RULE_TABLES.stopping, id, v) !== undefined;
export const mayStopWider = (id: string, v: string): boolean => find(RULE_TABLES.wider, id, v) !== undefined;
export const replacement = (id: string, v: string): string | undefined => find(RULE_TABLES.superseded, id, v)?.replacedBy;
export const retired = (id: string, v: string): boolean | undefined => find(RULE_TABLES.retired, id, v)?.wider;

export interface Rule {
  readonly procedureId: string;
  readonly procedureVersion: string;
  readonly procedureDigest: string;
  readonly ruleId: string;
  readonly ruleVersion: string;
  readonly scope: Scope;
  // Seconds; 0 sets no bound of its own.
  readonly lifetime: number;
}

export interface Route {
  readonly format: Format;
  readonly id: string;
  readonly serial: number;
  readonly tenantId: string;
  readonly projectId: string;
  readonly rules: readonly Rule[];
  readonly digest: string;
  readonly canonical: string;
  // The lift key of a v1alpha4 route; empty in a route an operator signed.
  readonly liftKey: Uint8Array;
  // What a route an operator signed names besides: its plane (none in
  // v1alpha2), its bound file and the key id of its signer.
  readonly planeId: string;
  readonly file: string;
  readonly keyId: string;
}

// A rule is read as an object of its own, so a member twice in one is the
// route's repeat.
const ROUTE: DocRefusals = {
  json: "route_json", repeated: "route_repeated", kind: "route_kind", member: "route_member",
  nested: (top) => (top === "rules" ? refuse("route_repeated") : undefined),
};

function checkRuleScope(r: Rule): void {
  if (!wider(r.scope)) return;
  if (!mayStopWider(r.ruleId, r.ruleVersion) && retired(r.ruleId, r.ruleVersion) !== true) throw refuse("route_scope");
  if (r.lifetime === 0) throw refuse("route_lifetime");
}

function readRule(n: JsonValue, f: Format, text: string): Rule {
  const { names, required } = membersOf("rule");
  const d = readObject(text.slice(n.start, n.end), ROUTE);
  only(d, ROUTE, names, required);
  const m = d.members;
  const scope = readScope(m.get("scope"));
  if (scope === undefined || (f === "v1alpha2" && scope !== "run")) throw refuse("route_scope");
  const ids: Record<string, string> = {};
  for (const name of ["procedure_id", "version", "rule_id", "rule_version"]) {
    const v = identifier(m.get(name), MAX_STRING_BYTES);
    if (v === undefined) throw refuse("route_value", name);
    ids[name] = v;
  }
  const digest = str(m.get("digest"));
  if (!procedureDigest(digest)) throw refuse("route_value", "digest");
  let lifetime = 0;
  if (m.has("expires_seconds")) {
    const s = integer(m.get("expires_seconds"), MIN_LIFETIME_SECONDS, MAX_LIFETIME_SECONDS);
    if (s === undefined) throw refuse("route_lifetime");
    lifetime = s;
  }
  const rule: Rule = {
    procedureId: ids.procedure_id, procedureVersion: ids.version, procedureDigest: digest, ruleId: ids.rule_id,
    ruleVersion: ids.rule_version, scope, lifetime,
  };
  checkRuleScope(rule);
  return Object.freeze(rule);
}

const ruleKey = (r: { procedureId: string; procedureVersion: string; procedureDigest: string; ruleId: string; ruleVersion: string }) =>
  JSON.stringify([r.procedureId, r.procedureVersion, r.procedureDigest, r.ruleId, r.ruleVersion]);

function readRules(n: JsonValue | undefined, f: Format, text: string): Rule[] {
  if (n?.kind !== "array") throw refuse("route_value", "rules");
  if (n.items.length === 0 || n.items.length > MAX_RULES) throw refuse("route_rules");
  const seen = new Set<string>();
  return n.items.map((item) => {
    const rule = readRule(item, f, text);
    if (seen.has(ruleKey(rule))) throw refuse("route_rule_repeated");
    seen.add(ruleKey(rule));
    return rule;
  });
}

function routeIdSerialTenant(m: Members): { id: string; serial: number; tenantId: string } {
  const id = validId(m.get("route_id"));
  if (id === undefined) throw refuse("route_value", "route_id");
  const serial = integer(m.get("serial"), 1, MAX_SERIAL);
  if (serial === undefined) throw refuse("route_serial");
  const tenantId = identifier(m.get("tenant_id"), MAX_TENANT_ID_BYTES);
  if (tenantId === undefined) throw refuse("route_value", "tenant_id");
  return { id, serial, tenantId };
}

function finish(text: string, base: Omit<Route, "digest" | "canonical">): Route {
  const c = canonical(text, "route_json");
  return Object.freeze({ ...base, canonical: c, digest: sha256Digest(c) });
}

function parseRouteV4(text: string): Route {
  const { names } = membersOf("route v1alpha4");
  const m = readDoc(text, ROUTE_KIND, ROUTE, names, names).members;
  const { id, serial, tenantId } = routeIdSerialTenant(m);
  const liftKey = publicKeyLine(m.get("lift_public_key"));
  if (liftKey === undefined || weakKey(liftKey)) throw refuse("route_value", "lift_public_key");
  const projectId = identifier(m.get("project_id"), MAX_PROJECT_ID_BYTES);
  if (projectId === undefined) throw refuse("route_value", "project_id");
  const rules = readRules(m.get("rules"), "v1alpha4", text);
  return finish(text, { format: "v1alpha4", id, serial, tenantId, projectId, rules, liftKey, planeId: "", file: "", keyId: "" });
}

function parseSignedRoute(text: string, f: "v1alpha3" | "v1alpha2"): Route {
  const v3 = membersOf("route v1alpha3").names;
  const names = f === "v1alpha3" ? v3 : without(v3, "plane_id");
  if (Buffer.byteLength(text) > (f === "v1alpha3" ? MAX_SIGNED_BYTES : MAX_UPGRADE_BODY_BYTES)) throw refuse("route_too_large");
  const m = readDoc(text, f === "v1alpha3" ? SIGNED_ROUTE_KIND_V3 : SIGNED_ROUTE_KIND_V2, ROUTE, names, names).members;
  let planeId = "";
  if (f === "v1alpha3") {
    const p = validId(m.get("plane_id"));
    if (p === undefined) throw refuse("route_value", "plane_id");
    planeId = p;
  }
  const { id, serial, tenantId } = routeIdSerialTenant(m);
  const projectId = identifier(m.get("project_id"), MAX_PROJECT_ID_BYTES);
  if (projectId === undefined) throw refuse("route_value", "project_id");
  const file = boundFile(m.get("file"));
  if (file === undefined) throw refuse("route_value", "file");
  const keyId = identifier(m.get("keyId"), MAX_LIST_ID_BYTES);
  if (keyId === undefined) throw refuse("route_value", "keyId");
  if (str(m.get("alg")) !== SIGNED_ALG) throw refuse("route_value", "alg");
  const rules = readRules(m.get("rules"), f, text);
  return finish(text, { format: f, id, serial, tenantId, projectId, rules, liftKey: new Uint8Array(), planeId, file, keyId });
}

// parseRoute reads a route body of at most 65536 bytes in whichever format
// its kind names; a v1alpha1 route is route_retired. It reads no signature.
export function parseRoute(body: Uint8Array): Route {
  if (body.length > MAX_ROUTE_BYTES) throw refuse("route_too_large");
  let text: string;
  try {
    text = decodeUtf8(body);
  } catch {
    throw refuse("route_json");
  }
  let kind: string | undefined;
  try {
    kind = str(readObject(text, ROUTE).members.get("kind"));
  } catch {
    kind = undefined;
  }
  if (kind === SIGNED_ROUTE_KIND_V2) return parseSignedRoute(text, "v1alpha2");
  if (kind === SIGNED_ROUTE_KIND_V3) return parseSignedRoute(text, "v1alpha3");
  if (kind === RETIRED_ROUTE_KIND) throw refuse("route_retired");
  return parseRouteV4(text);
}

// checkRules holds every rule of r to the table the reader takes: for a
// plane, the rules that may stop a run; for a lift's writer or a carry,
// those, the superseded versions and the retired ones.
export function checkRules(r: Route, carrySource: boolean): void {
  for (const rule of r.rules) {
    const ok = mayStop(rule.ruleId, rule.ruleVersion) ||
      (carrySource && (replacement(rule.ruleId, rule.ruleVersion) !== undefined || retired(rule.ruleId, rule.ruleVersion) !== undefined));
    if (!ok) throw refuse("route_rule_stops");
    checkRuleScope(rule);
  }
}

export interface StopClaim {
  readonly tenantId: string;
  readonly projectId: string;
  readonly scope: string;
  readonly procedureId: string;
  readonly procedureVersion: string;
  readonly procedureDigest: string;
  readonly ruleId: string;
  readonly ruleVersion: string;
  // Epoch milliseconds.
  readonly createdAt: number;
  readonly expiresAt: number;
}

function permitsTimes(rule: Rule, created: number, expires: number): void {
  if (!usableTime(created) || !usableTime(expires) || !(expires > created)) throw refuse("claim_times");
  const limit = (rule.lifetime === 0 ? MAX_LIFETIME_SECONDS : rule.lifetime) * 1000;
  if (expires - created > limit) throw refuse("claim_lifetime");
}

// permits holds a stop's claim to the route: its tenant and project the
// route's, its procedure and rule one rule of the route compared exactly,
// its scope that rule's, and its times in order within the rule's lifetime,
// or 720 hours for a rule with none.
export function permits(r: Route, c: StopClaim): void {
  if (c.tenantId === "" || c.tenantId !== r.tenantId) throw refuse("claim_tenant");
  if (c.projectId !== r.projectId) throw refuse("claim_project");
  const rule = r.rules.find((x) => ruleKey(x) === ruleKey(c));
  if (rule === undefined) throw refuse("claim_rule");
  if (c.scope !== rule.scope) throw refuse("claim_scope");
  permitsTimes(rule, c.createdAt, c.expiresAt);
}

// permitsListed is permits for a stop line: a superseded rule version is
// judged as the version that replaced it, and a retired one within what a
// rule of the route naming its procedure grants now. Under a v1alpha4 route
// only a stop of a run is judged so.
export function permitsListed(r: Route, c: StopClaim): void {
  try {
    permits(r, c);
    return;
  } catch (e) {
    if (!(e instanceof StopRefusal) || e.refusal !== "claim_rule" || (r.format === "v1alpha4" && c.scope !== "run")) throw e;
  }
  const current = replacement(c.ruleId, c.ruleVersion);
  if (current !== undefined) return permits(r, { ...c, ruleVersion: current });
  const mayWiden = retired(c.ruleId, c.ruleVersion);
  if (mayWiden === undefined) throw refuse("claim_rule");
  if (c.scope !== "run" && (!mayWiden || !wider(c.scope))) throw refuse("claim_scope");
  let err = refuse("claim_rule");
  for (const rule of r.rules) {
    if (rule.procedureId !== c.procedureId || rule.procedureVersion !== c.procedureVersion || rule.procedureDigest !== c.procedureDigest) continue;
    if (rule.scope !== c.scope) {
      if (err.refusal === "claim_rule") err = refuse("claim_scope");
      continue;
    }
    try {
      permitsTimes(rule, c.createdAt, c.expiresAt);
      return;
    } catch (e) {
      err = e as StopRefusal;
    }
  }
  throw err;
}
