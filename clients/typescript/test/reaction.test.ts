// Runs every case of the reaction suite: the case's route read as its layout
// and judge read it, then its claim or its stop list judged, held to the
// refusal its want names, those it may hold besides and the line and member
// it names, or to the stops still active at the case's clock. It fails on a
// rule or a refusal it does not know and on a case it did not run.

import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { parseEnvelope, privateKeyFromSeed, publicKeyBytes, signPae } from "../src/dsse.ts";
import { encodeUtf8 } from "../src/json.ts";
import { canonicalJson } from "../src/canonical.ts";
import { DOCUMENTS } from "../src/stopdocs.ts";
import { LIST_VERSION, SIGNED_LIST_VERSION_V3, entryId, parseLine } from "../src/stopline.ts";
import { type Judge, type List, active, checkListFloor, checkRouteFloor, judge, judgeFrom } from "../src/stoplist.ts";
import {
  MAX_LIFETIME_SECONDS, MIN_LIFETIME_SECONDS, ROUTE_KIND, RULE_TABLES, type Route, SIGNED_ROUTE_KIND_V3, StopRefusal, parseRoute,
  permits,
} from "../src/stoproute.ts";
import {
  LIFT_KIND, LIFT_PAYLOAD_TYPE, type Level, MAX_ROUTE_FILE_BYTES, ROUTE_PAYLOAD_TYPE, SIGNED_HEADER_KIND_V3, SIGNED_HEADER_PAYLOAD_TYPE,
  SIGNED_LIFT_KIND_V3, SIGNED_LIFT_PAYLOAD_TYPE, SIGNED_ROUTE_PAYLOAD_TYPE, type Voucher, verifyRoute, verifySignedRoute,
} from "../src/stopsign.ts";
import { type PortCase, REACTION_FREE, REACTION_KEYS, portCases, readSuite } from "./fixtures.ts";

const SUITE = "testdata/ports/reaction/cases.json";

const RULES = [
  "route-key", "route-floor", "route-kind", "route-rules", "route-form", "plane-id", "route-operator", "header-operator",
  "header-binding", "list-header", "accepted-prefix", "stop-permitted", "superseded-rule", "retired-rule", "permits", "expiry",
  "tolerance", "lift-key", "lift-operator", "lift-scope", "lift-through", "line-order", "covered", "version", "line-form",
  "torn-line", "carried-list",
];

const REFUSALS = new Set([
  "route_key", "route_signature", "route_payload_type", "route_signatures", "keys_equal", "route_kind", "route_retired",
  "route_upgrade", "route_scope", "route_lifetime", "route_rule_stops", "route_not_canonical", "route_repeated", "route_member",
  "route_value", "route_below_floor", "route_forked", "signer_key", "unvouched", "other_plane", "other_file", "header_unsigned",
  "header_other", "list_route", "list_header", "list_shrunk", "list_rewritten", "stop_refused", "claim_rule", "claim_scope",
  "claim_lifetime", "claim_times", "claim_tenant", "claim_project", "dated_ahead", "lift_unsigned", "lift_mismatch",
  "signed_lift_unvouched", "signed_lift_mismatch", "lift_order", "lift_again", "header_place", "finding_again", "covered_run",
  "line_version", "list_version", "list_retired", "list_upgrade", "entry_id", "line_time", "line_canonical", "line_member",
  "line_value", "line_json", "list_below_floor", "list_forked", "list_chain",
]);

interface SuiteKey { seed: string; public_key: string; key_id: string }
interface Floor { serial: number; digest: string }
interface WantStop { line: number; finding_id: string; scope: string; subject: string; expires_at: string }
interface Want {
  refusal?: string;
  may_also?: string[];
  line?: number;
  member?: string;
  stops?: WantStop[];
  permitted?: boolean;
}
interface Claim {
  tenant_id: string; project_id: string; scope: string; procedure_id: string; procedure_version: string;
  procedure_digest: string; rule_id: string; rule_version: string; created_at: string; expires_at: string;
}
interface Case extends PortCase {
  layout: string; judge: string; route: string; now: string; tolerance_seconds: number; want: Want; lines?: string[];
  tail?: string; before?: string[]; before_now?: string; claim?: Claim; route_floor?: Floor; list_floor?: Floor;
}
interface AboutDoc { payload_type?: string; kind?: string; version?: string; members: string[]; optional?: string[] }
interface AboutRule { rule_id: string; rule_version: string; replaced_by?: string; wider?: boolean }
interface About {
  text: string; documents: Record<string, AboutDoc>; canonical: string[];
  rules: { stopping: AboutRule[]; wider: AboutRule[]; superseded: AboutRule[]; retired: AboutRule[] };
  lifetime_seconds: { min: number; max: number; default: number };
  entry_id: { prefix: string; domain: string; hex_digits: number };
  order: { step: string; refusals: string[] }[]; names_member: string[];
}
interface Suite {
  about: About;
  keys: Record<string, SuiteKey>; route_key: string; refusals: Record<string, string>; routes: Record<string, string>;
  plane: { plane_id: string; tenant_id: string; project_id: string; route_file: string; list_file: string };
  operators: { subject: string; key: string; level: string }[];
}

const suite = readSuite(SUITE, REACTION_KEYS, REACTION_FREE) as unknown as Suite;
const cases = portCases(SUITE, "reaction", REACTION_KEYS, REACTION_FREE) as Case[];

// keyOf is the public key the suite names, held to its seed.
function keyOf(name: string): Uint8Array {
  const k = suite.keys[name];
  assert.ok(k !== undefined, `the suite names no key ${name}`);
  assert.match(k.seed, /^[0-9a-f]{2}$/, `key ${name}: seed is not one byte in hex`);
  const pub = publicKeyBytes(privateKeyFromSeed(Buffer.alloc(32, Number.parseInt(k.seed, 16))));
  assert.equal(Buffer.from(pub).toString("base64"), k.public_key, `key ${name}: public key is not its seed's`);
  const id = `ed25519-${createHash("sha256").update(pub).digest("hex").slice(0, 16)}`;
  assert.equal(id, k.key_id, `key ${name}: key id is not its seed's`);
  return pub;
}

function voucher(): Voucher {
  const p = suite.plane;
  const operators = suite.operators.map((o) => {
    assert.ok(["read", "operate", "admin"].includes(o.level), `operator ${o.subject}: level ${o.level}`);
    return { subject: o.subject, keyId: suite.keys[o.key].key_id, publicKey: keyOf(o.key), level: o.level as Level };
  });
  assert.ok(operators.length > 0, "the suite names no operator");
  return {
    plane: { planeId: p.plane_id, tenantId: p.tenant_id, projectId: p.project_id, routeFile: p.route_file, listFile: p.list_file },
    operators,
  };
}

const time = (s: string): number => {
  const ms = Date.parse(s);
  assert.ok(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(s) && !Number.isNaN(ms), `time ${s}`);
  return ms;
};
const content = (lines: readonly string[], tail = ""): Uint8Array => encodeUtf8(lines.map((l) => `${l}\n`).join("") + tail);
const spell = (ms: number): string => new Date(ms).toISOString().replace(".000Z", "Z");

function checkWant(c: Case): void {
  const w = c.want;
  const verdicts = [w.refusal !== undefined, w.stops !== undefined, w.permitted === true].filter(Boolean).length;
  assert.equal(verdicts, 1, "the case states no want, or more than one");
  assert.equal(w.refusal !== undefined, w.line !== undefined, "a refusal names its line, and only a refusal names a line");
  if (w.refusal === undefined) assert.ok(w.may_also === undefined && w.member === undefined, "only a refusal names others or a member");
  if (w.refusal === undefined) assert.equal(c.claim !== undefined, w.permitted === true, "only a claim is permitted");
}

function refused(w: Want, e: unknown): void {
  if (!(e instanceof StopRefusal)) throw e;
  assert.ok(w.refusal !== undefined, `refused with ${e.message}, want it taken`);
  const allowed = [w.refusal, ...(w.may_also ?? [])];
  for (const [i, name] of allowed.entries()) {
    assert.ok(REFUSALS.has(name), `refusal ${name} is not one this runner knows`);
    assert.ok(!allowed.slice(0, i).includes(name), `refusal ${name} is listed twice`);
  }
  assert.ok(e.holds.includes(w.refusal), `the verdict does not hold ${w.refusal}: ${e.message}`);
  for (const name of e.holds) {
    assert.ok(!REFUSALS.has(name) || allowed.includes(name), `the verdict holds ${name}, which the case does not list: ${e.message}`);
  }
  assert.equal(e.line, w.line, `refused at line ${e.line}, want ${w.line}: ${e.message}`);
  if (w.member !== undefined) assert.equal(e.member, w.member, `the refusal names member ${String(e.member)}: ${e.message}`);
}

function readRoute(c: Case, v: Voucher): Route {
  const raw = suite.routes[c.route];
  assert.ok(raw !== undefined, `the suite names no route ${c.route}`);
  const env = parseEnvelope(encodeUtf8(raw), MAX_ROUTE_FILE_BYTES);
  const forLift = c.judge === "lift";
  if (c.layout === "route-key") return verifyRoute(env, keyOf(suite.route_key), forLift);
  assert.equal(c.layout, "signed", `layout ${c.layout} is not one this runner knows`);
  return verifySignedRoute(env, v, forLift);
}

function judged(c: Case, j: Judge, now: number): List {
  const tolerance = c.tolerance_seconds * 1000;
  const list = content(c.lines ?? [], c.tail);
  if (j.forLift) {
    assert.ok(c.tolerance_seconds === 0 && c.before === undefined, "a lift's judge takes no tolerance and no list accepted before");
    return judge(j, list, now, 0);
  }
  if (c.before === undefined) return judge(j, list, now, tolerance);
  const from = judge(j, content(c.before), c.before_now === undefined ? now : time(c.before_now), tolerance);
  return judgeFrom(j, from, list, now, tolerance);
}

function runCase(c: Case, v: Voucher): void {
  checkWant(c);
  assert.ok(c.judge === "plane" || c.judge === "lift", `judge ${c.judge} is not one this runner knows`);
  const w = c.want;
  const now = time(c.now);
  let l: List;
  try {
    const route = readRoute(c, v);
    if (c.route_floor !== undefined) checkRouteFloor(route, c.route_floor);
    if (c.claim !== undefined) {
      const k = c.claim;
      permits(route, {
        tenantId: k.tenant_id, projectId: k.project_id, scope: k.scope, procedureId: k.procedure_id,
        procedureVersion: k.procedure_version, procedureDigest: k.procedure_digest, ruleId: k.rule_id,
        ruleVersion: k.rule_version, createdAt: time(k.created_at), expiresAt: time(k.expires_at),
      });
      assert.ok(w.permitted === true, `permitted, want ${String(w.refusal)}`);
      return;
    }
    l = judged(c, { route, forLift: c.judge === "lift", voucher: v }, now);
    if (c.list_floor !== undefined) checkListFloor(l, c.list_floor);
  } catch (e) {
    if (e instanceof assert.AssertionError) throw e;
    refused(w, e);
    return;
  }
  assert.ok(w.stops !== undefined, `the list is accepted, want ${String(w.refusal)}`);
  const got = active(l, now).map((e) => ({ line: e.line, finding_id: e.findingId, scope: e.scope, subject: e.subject, expires_at: spell(e.expiresAt) }));
  assert.deepEqual(got, w.stops.map((s) => ({ ...s })));
}

test("reaction: the suite's keys are their seeds' and its refusals the ones this runner knows", () => {
  assert.ok(Object.keys(suite.keys).length > 0, "the suite names no key");
  for (const name of Object.keys(suite.keys)) keyOf(name);
  for (const name of REFUSALS) assert.ok((suite.refusals[name] ?? "") !== "", `the suite does not say what ${name} refuses`);
  for (const name of Object.keys(suite.refusals)) assert.ok(REFUSALS.has(name), `refusal ${name} is not one this runner knows`);
});

const ran = new Set<string>();
const registered = new Set<string>();
let checked = 0;
for (const c of cases) {
  const id = `${c.rule}/${c.case}`;
  registered.add(id);
  test(`reaction ${id}`, () => {
    assert.ok(RULES.includes(c.rule), `rule ${c.rule} is not one this runner knows`);
    runCase(c, voucher());
    checked++;
    ran.add(id);
  });
}

test("reaction: every case of the suite ran", () => {
  // A case counts once its check returns; an id put in ran any other way
  // leaves checked short of the cases registered with test().
  assert.equal(registered.size, cases.length, "the cases registered with test()");
  assert.equal(checked, registered.size, "the cases whose check returned");
  assert.equal(ran.size, cases.length);
  for (const c of cases) assert.ok(ran.has(`${c.rule}/${c.case}`), `${c.rule}/${c.case} not run`);
});

// The suite's case of a stop created at the clock plus the tolerance, judged
// here at clocks a millisecond either side of each edge.
function toleranceCase(): { j: Judge; list: Uint8Array; created: number; expires: number } {
  const c = cases.find((x) => x.rule === "tolerance" && x.case === "created at the clock plus the tolerance");
  assert.ok(c?.lines !== undefined, "the suite holds no stop created at the clock plus the tolerance");
  const stop = JSON.parse(c.lines[1]) as { created_at: string; expires_at: string };
  return { j: { route: readRoute(c, voucher()), forLift: false }, list: content(c.lines), created: time(stop.created_at), expires: time(stop.expires_at) };
}

test("reaction: a line created at the clock plus the tolerance is taken, a millisecond later is dated ahead", () => {
  const { j, list, created } = toleranceCase();
  assert.equal(judge(j, list, created - 30_000, 30_000).entries.length, 1);
  assert.equal(judge(j, list, created, 0).entries.length, 1);
  for (const [now, tolerance] of [[created - 30_001, 30_000], [created - 1, 0], [created - 30_000, 29_999]]) {
    assert.throws(() => judge(j, list, now, tolerance), (e: unknown) => e instanceof StopRefusal && e.refusal === "dated_ahead" && e.line === 2);
  }
  assert.throws(() => judge(j, list, created, -1), (e: unknown) => e instanceof StopRefusal && e.refusal === "judge_clock");
});

test("reaction: a stop is active until its expiry and not at it", () => {
  const { j, list, created, expires } = toleranceCase();
  const l = judge(j, list, created, 0);
  assert.equal(active(l, expires - 1).length, 1);
  assert.equal(active(l, expires).length, 0);
});

// liftLine is a 4.0 lift line naming scope and subject through line 2, its
// envelope signed with the suite's lift key over a lift of signedScope and
// subject on the list and route header names; each spelled canonically here.
function liftLine(header: string, scope: string, subject: string, signedScope: string): string {
  const h = JSON.parse(header) as { list_id: string; route_digest: string };
  const lift = suite.about.documents["lift v1alpha4"];
  const payload = encodeUtf8(`{"kind":${JSON.stringify(lift.kind)},"list_id":${JSON.stringify(h.list_id)},` +
    `"route_digest":${JSON.stringify(h.route_digest)},"scope":${JSON.stringify(signedScope)},"subject":${JSON.stringify(subject)},"through_line":2}`);
  const type = String(lift.payload_type);
  const sig = signPae(type, payload, privateKeyFromSeed(Buffer.alloc(32, Number.parseInt(suite.keys.lift.seed, 16))));
  const envelope = `{"payload":"${Buffer.from(payload).toString("base64")}","payloadType":"${type}",` +
    `"signatures":[{"keyid":"${suite.keys.lift.key_id}","sig":"${Buffer.from(sig).toString("base64")}"}]}`;
  return `{"envelope":${envelope},"kind":"lift","scope":${JSON.stringify(scope)},"subject":${JSON.stringify(subject)},"through_line":2,"version":"4.0"}`;
}

function agentStopCase(): { j: Judge; header: string; stop: string; now: number } {
  const c = cases.find((x) => x.rule === "lift-scope" && x.case === "a lift of the agent an agent stop holds");
  assert.ok(c?.lines !== undefined && c.layout === "route-key", "the suite holds no agent stop lifted under the route key");
  return { j: { route: readRoute(c, voucher()), forLift: false }, header: c.lines[0], stop: c.lines[1], now: time(c.now) };
}

test("reaction: a lift of a run ends no agent stop whose subject spells the same", () => {
  const { j, header, stop, now } = agentStopCase();
  const subject = (JSON.parse(stop) as { subject: string }).subject;
  assert.equal(judge(j, content([header, stop, liftLine(header, "agent", subject, "agent")]), now, 30_000).entries.length, 0);
  const l = judge(j, content([header, stop, liftLine(header, "run", subject, "run")]), now, 30_000);
  assert.deepEqual(l.entries.map((e) => [e.line, e.scope, e.subject]), [[2, "agent", subject]]);
});

test("reaction: a lift line whose envelope signs another scope is refused", () => {
  const { j, header, stop, now } = agentStopCase();
  const subject = (JSON.parse(stop) as { subject: string }).subject;
  assert.throws(() => judge(j, content([header, stop, liftLine(header, "agent", subject, "run")]), now, 30_000),
    (e: unknown) => e instanceof StopRefusal && e.refusal === "lift_mismatch" && e.line === 3);
});

// The payload type and kind of each document about names that has them, as
// this judge spells them.
const KINDS: Record<string, [string, string]> = {
  "route v1alpha4": [ROUTE_PAYLOAD_TYPE, ROUTE_KIND], "route v1alpha3": [SIGNED_ROUTE_PAYLOAD_TYPE, SIGNED_ROUTE_KIND_V3],
  "header 3.0": [SIGNED_HEADER_PAYLOAD_TYPE, SIGNED_HEADER_KIND_V3], "lift v1alpha4": [LIFT_PAYLOAD_TYPE, LIFT_KIND],
  "lift v1alpha3": [SIGNED_LIFT_PAYLOAD_TYPE, SIGNED_LIFT_KIND_V3],
};
const sorted = (xs: readonly string[] | undefined): string => JSON.stringify([...(xs ?? [])].sort());
const sha = (b: Uint8Array | string): string => `sha256:${createHash("sha256").update(b).digest("hex")}`;

function routeBody(kind: string): Uint8Array {
  for (const raw of Object.values(suite.routes)) {
    const body = parseEnvelope(encodeUtf8(raw), MAX_ROUTE_FILE_BYTES).payload;
    try {
      if (parseRoute(body).canonical !== "" && (JSON.parse(Buffer.from(body).toString("utf8")) as { kind: string }).kind === kind) return body;
    } catch (e) {
      if (!(e instanceof StopRefusal)) throw e;
    }
  }
  throw new Error(`the suite holds no route of kind ${kind} this judge reads`);
}

test("reaction: the suite's about states the documents this judge reads", () => {
  const a = suite.about;
  assert.ok(a.text !== "", "the about text is empty");
  assert.equal(sorted(Object.keys(a.documents)), sorted(Object.keys(DOCUMENTS)), "about's documents and this judge's");
  for (const [name, d] of Object.entries(a.documents)) {
    assert.equal(sorted(d.members), sorted(DOCUMENTS[name].members), `${name}: members`);
    assert.equal(sorted(d.optional), sorted(DOCUMENTS[name].optional), `${name}: optional`);
    const kinds = KINDS[name];
    if (kinds !== undefined) assert.deepEqual([d.payload_type, d.kind, d.version], [...kinds, undefined], `${name}: payload type and kind`);
    else if (name !== "rule") {
      assert.ok(d.version === LIST_VERSION || d.version === SIGNED_LIST_VERSION_V3, `${name}: version ${String(d.version)}`);
      assert.equal(name, `line ${String(d.kind)} ${d.version}`, `${name}: kind and version`);
    }
  }
  for (const name of Object.keys(KINDS)) assert.ok(name in a.documents, `about names no ${name}`);
  for (const name of a.canonical) assert.ok(name in a.documents, `canonical names ${name}, which documents does not`);
});

test("reaction: the suite's about states the rules, lifetimes, entry id and digests this judge holds", () => {
  const a = suite.about;
  const table = (rs: AboutRule[]) => JSON.stringify(rs.map((r) => ({
    ruleId: r.rule_id, ruleVersion: r.rule_version, ...(r.replaced_by === undefined ? {} : { replacedBy: r.replaced_by }),
    ...(r.wider === undefined ? {} : { wider: r.wider }),
  })));
  for (const k of ["stopping", "wider", "superseded", "retired"] as const) {
    assert.equal(table(a.rules[k]), JSON.stringify(RULE_TABLES[k]), `rules.${k}`);
  }
  assert.deepEqual([a.lifetime_seconds.min, a.lifetime_seconds.max], [MIN_LIFETIME_SECONDS, MAX_LIFETIME_SECONDS], "lifetime_seconds");
  const route = parseRoute(routeBody(ROUTE_KIND));
  const rule = route.rules.find((r) => r.lifetime === 0);
  assert.ok(rule !== undefined, "the v1alpha4 route names no rule without a lifetime");
  const created = time(cases[0].now);
  const claim = (seconds: number) => permits(route, { ...rule, tenantId: route.tenantId, projectId: route.projectId, createdAt: created,
    expiresAt: created + seconds * 1000 });
  claim(a.lifetime_seconds.default);
  assert.throws(() => claim(a.lifetime_seconds.default + 1), (e: unknown) => e instanceof StopRefusal && e.refusal === "claim_lifetime");
  const e = a.entry_id;
  for (const id of ["f-1", "a finding"]) {
    assert.equal(e.prefix + createHash("sha256").update(e.domain + id).digest("hex").slice(0, e.hex_digits), entryId(id), `entry_id of ${id}`);
  }
  for (const kind of [ROUTE_KIND, SIGNED_ROUTE_KIND_V3]) {
    const body = routeBody(kind);
    assert.equal(parseRoute(body).digest, sha(canonicalJson(body)), `${kind}: route digest`);
  }
  const signed = cases.find((c) => c.layout === "signed" && c.lines !== undefined && c.control === true);
  assert.ok(signed?.lines !== undefined, "no control holds a signed list");
  const header = parseLine(signed.lines[0]);
  assert.ok(header.kind === "header" && header.envelope !== undefined && header.header.signed !== undefined, "the list's first line is no signed header");
  assert.equal(header.header.signed.digest, sha(header.envelope.payload), "head digest");
});

test("reaction: the suite's order and names_member speak of its refusals", () => {
  const judged = new Set<string>();
  for (const s of suite.about.order) {
    assert.ok(s.step !== "" && s.refusals.length > 0, "an order step states no check or no refusal");
    for (const name of s.refusals) {
      assert.ok(name in suite.refusals, `order step "${s.step}" names ${name}, which refusals does not`);
      judged.add(name);
    }
  }
  for (const name of Object.keys(suite.refusals)) assert.ok(judged.has(name), `no order step judges ${name}`);
  for (const name of suite.about.names_member) assert.ok(name in suite.refusals, `names_member lists ${name}`);
  for (const c of cases) {
    if (c.want.member !== undefined) assert.ok(suite.about.names_member.includes(String(c.want.refusal)), `${c.rule}/${c.case} names a member`);
  }
});
