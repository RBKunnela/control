// The signatures a stop-list judge takes: a route under the route key, and
// the route, header and lifts an operator signs for one plane, vouched for
// by an operators table; and the signed bodies of headers and lifts.

import { Buffer } from "node:buffer";
import { type Envelope, keyId, verifyPae } from "./dsse.ts";
import {
  type DocRefusals, type Format, type Route, MAX_LIST_ID_BYTES, MAX_PROJECT_ID_BYTES, MAX_ROUTE_BYTES, MAX_RUN_ID_BYTES, MAX_SERIAL,
  MAX_SIGNED_BYTES, MAX_TENANT_ID_BYTES, MAX_UPGRADE_BODY_BYTES, SIGNED_ALG, StopRefusal, boundFile, canonical, checkRules, identifier,
  integer, parseRoute, readDoc, readObject, readScope, refuse, sameKey, sha256Digest, str, subjectBound, validDigest,
  validId, weakKey, wrap,
} from "./stoproute.ts";
import { decodeUtf8 } from "./json.ts";
import { membersOf, without } from "./stopdocs.ts";

export const ROUTE_PAYLOAD_TYPE = "application/vnd.agent-reaction-route+json";
export const LIFT_PAYLOAD_TYPE = "application/vnd.agent-reaction-lift+json";
export const SIGNED_ROUTE_PAYLOAD_TYPE = "application/vnd.agent-reaction-route.v1alpha2+json";
export const SIGNED_HEADER_PAYLOAD_TYPE = "application/vnd.agent-stop-list-header+json";
export const SIGNED_LIFT_PAYLOAD_TYPE = "application/vnd.agent-reaction-lift.v1alpha2+json";
export const MAX_ROUTE_FILE_BYTES = 131072;
export const MAX_LIFT_BYTES = 4096;
export const LIFT_KIND = "reaction-lift/v1alpha4";
export const SIGNED_LIFT_KIND_V3 = "reaction-lift/v1alpha3";
export const SIGNED_LIFT_KIND_V2 = "reaction-lift/v1alpha2";
export const SIGNED_HEADER_KIND_V3 = "reaction-list-header/3.0";
export const SIGNED_HEADER_KIND_V2 = "reaction-list-header/2.0";

export type Level = "read" | "operate" | "admin";
export type Act = "route" | "header" | "lift";

export interface Operator {
  readonly subject: string;
  readonly keyId: string;
  readonly publicKey: Uint8Array;
  readonly level: Level;
}

export interface Plane {
  readonly planeId: string;
  readonly tenantId: string;
  readonly projectId: string;
  readonly routeFile: string;
  readonly listFile: string;
}

// A voucher takes an operator's signature for one plane when its operators
// table names the key at the level the act needs; every grant it holds is
// over the plane's tenant and project.
export interface Voucher {
  readonly plane: Plane;
  readonly operators: readonly Operator[];
}

export interface Signer {
  readonly subject: string;
  readonly keyId: string;
}

const RANK: Readonly<Record<Level, number>> = { read: 1, operate: 2, admin: 3 };
const ACTS: Readonly<Record<Act, { payloadType: string; level: Level }>> = {
  route: { payloadType: SIGNED_ROUTE_PAYLOAD_TYPE, level: "admin" },
  header: { payloadType: SIGNED_HEADER_PAYLOAD_TYPE, level: "operate" },
  lift: { payloadType: SIGNED_LIFT_PAYLOAD_TYPE, level: "operate" },
};

function vouch(v: Voucher, act: Act, env: Envelope): Signer {
  const rule = ACTS[act];
  if (env.signatures.length !== 1 || env.payloadType !== rule.payloadType) throw refuse("unvouched", undefined, "not one signature of the act's payload type");
  const sig = env.signatures[0];
  const op = v.operators.find((o) => o.keyId === sig.keyId);
  if (op === undefined || weakKey(op.publicKey) || !verifyPae(rule.payloadType, env.payload, sig.sig, op.publicKey)) {
    throw refuse("unvouched", undefined, "no operator key signed the document for its act");
  }
  if (RANK[op.level] < RANK[rule.level]) throw refuse("unvouched", undefined, `${op.subject} holds no grant at the act's level`);
  return Object.freeze({ subject: op.subject, keyId: op.keyId });
}

export interface Binding {
  readonly format: Format;
  readonly plane: string;
  readonly tenant: string;
  readonly project: string;
  readonly file: string;
}

function within(b: Binding, p: Plane, act: Act): void {
  if (b.tenant !== p.tenantId || b.project !== p.projectId) throw refuse("other_plane");
  const same = b.format === "v1alpha3" ? b.plane === p.planeId : b.format === "v1alpha2" && b.plane === "";
  if (p.planeId === "" || !same) throw refuse("other_plane");
  const want = act === "route" ? p.routeFile : p.listFile;
  if (want === "" || b.file !== want) throw refuse("other_file");
}

// vouched holds a signed document to the plane before the voucher is asked:
// another tenant, project or plane id, then another file, refuses it as such.
export function vouched(v: Voucher, act: Act, env: Envelope, b: Binding): Signer {
  within(b, v.plane, act);
  try {
    return vouch(v, act, env);
  } catch (e) {
    throw wrap("unvouched", e);
  }
}

// signedBody is the body of an operator's envelope of payloadType: one
// signature, within its bound, its own canonical form, naming the signature's
// key and ed25519 before anything else it holds is read.
export function signedBody(env: Envelope, payloadType: string): string {
  if (env.payloadType !== payloadType || env.signatures.length !== 1 || env.payload.length > MAX_SIGNED_BYTES) throw refuse("signed_shape");
  let text: string;
  try {
    text = decodeUtf8(env.payload);
  } catch {
    throw refuse("signed_shape");
  }
  if (canonical(text, "signed_shape") !== text) throw refuse("signed_shape");
  const m = readObject(text, { json: "signed_shape", repeated: "signed_shape", kind: "signed_shape", member: "signed_shape" }).members;
  const alg = str(m.get("alg"));
  const id = str(m.get("keyId"));
  if (alg !== SIGNED_ALG || id === undefined || id === "" || id !== env.signatures[0].keyId) throw refuse("signer_key");
  return text;
}

export const routeBinding = (r: Route): Binding =>
  ({ format: r.format, plane: r.planeId, tenant: r.tenantId, project: r.projectId, file: r.file });

// verifyRoute reads a route envelope under the route key: one signature of
// the route's payload type within its bound, made by that key, over a
// v1alpha4 route in its canonical form whose lift key is not the route key,
// its rules those the reader takes.
export function verifyRoute(env: Envelope, routeKey: Uint8Array, carrySource: boolean): Route {
  if (env.payloadType !== ROUTE_PAYLOAD_TYPE) throw refuse("route_payload_type");
  if (env.signatures.length !== 1) throw refuse("route_signatures");
  if (env.payload.length > MAX_ROUTE_BYTES) throw refuse("route_too_large");
  const sig = env.signatures[0];
  if (routeKey.length !== 32 || weakKey(routeKey) || sig.keyId !== keyId(routeKey)) throw refuse("route_key");
  if (!verifyPae(ROUTE_PAYLOAD_TYPE, env.payload, sig.sig, routeKey)) throw refuse("route_signature");
  const r = parseRoute(env.payload);
  if (r.format !== "v1alpha4") throw refuse("route_kind");
  if (r.canonical !== decodeUtf8(env.payload)) throw refuse("route_not_canonical");
  if (sameKey(routeKey, r.liftKey)) throw refuse("keys_equal");
  checkRules(r, carrySource);
  return r;
}

// verifySignedRoute reads a route an operator signed for the voucher's
// plane: a v1alpha3 route, or a v1alpha2 one only as the source of a carry.
export function verifySignedRoute(env: Envelope, v: Voucher, carrySource: boolean): Route {
  const body = signedBody(env, SIGNED_ROUTE_PAYLOAD_TYPE);
  let r: Route;
  try {
    r = parseRoute(Buffer.from(body, "utf8"));
  } catch (e) {
    if (e instanceof StopRefusal && e.refusal === "route_retired") throw refuse("route_kind");
    throw e;
  }
  if (r.format === "v1alpha2" && !carrySource) throw refuse("route_upgrade");
  if (r.format === "v1alpha4") throw refuse("route_kind");
  if (r.canonical !== body) throw refuse("route_not_canonical");
  vouched(v, "route", env, routeBinding(r));
  checkRules(r, carrySource);
  return r;
}

const LIFT: DocRefusals = { json: "lift_json", repeated: "lift_repeated", kind: "lift_kind", member: "lift_member" };

function liftTarget(m: ReturnType<typeof readObject>["members"]): { scope: string; subject: string } {
  const scope = readScope(m.get("scope"));
  if (scope === undefined) throw refuse("lift_value", "scope");
  const subject = identifier(m.get("subject"), subjectBound(scope));
  if (subject === undefined) throw refuse("lift_value", "subject");
  return { scope, subject };
}

function throughLine(m: ReturnType<typeof readObject>["members"]): number {
  const n = integer(m.get("through_line"), 1, MAX_SERIAL);
  if (n === undefined) throw refuse("lift_line");
  return n;
}

export interface Lift {
  readonly listId: string;
  readonly routeDigest: string;
  readonly scope: string;
  readonly subject: string;
  readonly throughLine: number;
}

function readLift(body: Uint8Array): Lift {
  if (body.length > MAX_LIFT_BYTES) throw refuse("lift_too_large");
  const { names } = membersOf("lift v1alpha4");
  let text: string;
  try {
    text = decodeUtf8(body);
  } catch {
    throw refuse("lift_json");
  }
  const m = readDoc(text, LIFT_KIND, LIFT, names, names).members;
  const listId = identifier(m.get("list_id"), MAX_LIST_ID_BYTES);
  if (listId === undefined) throw refuse("lift_value", "list_id");
  const routeDigest = str(m.get("route_digest"));
  if (!validDigest(routeDigest)) throw refuse("lift_value", "route_digest");
  const { scope, subject } = liftTarget(m);
  const through = throughLine(m);
  if (canonical(text, "lift_json") !== text) throw refuse("lift_not_canonical");
  return { listId, routeDigest, scope, subject, throughLine: through };
}

// verifyLift reads a v1alpha4 lift under a route's lift key.
export function verifyLift(env: Envelope, liftKey: Uint8Array): Lift {
  if (env.payloadType !== LIFT_PAYLOAD_TYPE) throw refuse("lift_payload_type");
  if (env.signatures.length !== 1) throw refuse("lift_signatures");
  if (env.payload.length > MAX_LIFT_BYTES) throw refuse("lift_too_large");
  const sig = env.signatures[0];
  if (liftKey.length !== 32 || weakKey(liftKey) || sig.keyId !== keyId(liftKey)) throw refuse("lift_key");
  if (!verifyPae(LIFT_PAYLOAD_TYPE, env.payload, sig.sig, liftKey)) throw refuse("lift_signature");
  return readLift(env.payload);
}

export interface SignedLift {
  readonly keyId: string;
  readonly planeId: string;
  readonly listHead: string;
  readonly scope: string;
  readonly subject: string;
  readonly runId: string;
  readonly throughLine: number;
  readonly tenantId: string;
  readonly projectId: string;
  readonly file: string;
}

function signedLiftIds(m: ReturnType<typeof readObject>["members"], names: [string, number][]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [name, limit] of names) {
    const v = identifier(m.get(name), limit);
    if (v === undefined) throw refuse("lift_value", name);
    out[name] = v;
  }
  return out;
}

function signedLiftRest(m: ReturnType<typeof readObject>["members"]): { listHead: string; file: string } {
  const listHead = str(m.get("list_head"));
  if (!validDigest(listHead)) throw refuse("lift_value", "list_head");
  const file = boundFile(m.get("file"));
  if (file === undefined) throw refuse("lift_value", "file");
  return { listHead, file };
}

// readSignedLift reads a v1alpha3 lift's body, or a v1alpha2 one's when v2.
export function readSignedLift(text: string, v2: boolean): SignedLift {
  if (v2 && Buffer.byteLength(text) > MAX_LIFT_BYTES) throw refuse("lift_too_large");
  const v3 = membersOf("lift v1alpha3").names;
  const names = v2 ? [...without(v3, "plane_id", "scope", "subject"), "run_id"] : v3;
  const m = readDoc(text, v2 ? SIGNED_LIFT_KIND_V2 : SIGNED_LIFT_KIND_V3, LIFT, names, names).members;
  const ids = signedLiftIds(m, v2
    ? [["keyId", MAX_LIST_ID_BYTES], ["run_id", MAX_RUN_ID_BYTES], ["tenant_id", MAX_TENANT_ID_BYTES], ["project_id", MAX_PROJECT_ID_BYTES]]
    : [["keyId", MAX_LIST_ID_BYTES], ["tenant_id", MAX_TENANT_ID_BYTES], ["project_id", MAX_PROJECT_ID_BYTES]]);
  let planeId = "";
  let target = { scope: "", subject: "" };
  if (!v2) {
    const p = validId(m.get("plane_id"));
    if (p === undefined) throw refuse("lift_value", "plane_id");
    planeId = p;
    target = liftTarget(m);
  }
  const { listHead, file } = signedLiftRest(m);
  const through = throughLine(m);
  if (str(m.get("alg")) !== SIGNED_ALG) throw refuse("lift_value", "alg");
  return {
    keyId: ids.keyId, planeId, listHead, ...target, runId: ids.run_id ?? "", throughLine: through, tenantId: ids.tenant_id,
    projectId: ids.project_id, file,
  };
}

export interface SignedHeader {
  readonly listId: string;
  readonly routeId: string;
  readonly routeSerial: number;
  readonly routeDigest: string;
  readonly keyId: string;
  readonly planeId: string;
  readonly tenantId: string;
  readonly projectId: string;
  readonly file: string;
  readonly serial: number;
  readonly previous: string;
  // The head digest: SHA-256 over the body as signed.
  readonly digest: string;
}

const LINE: DocRefusals = { json: "line_json", repeated: "line_repeat", kind: "line_kind", member: "line_member" };

// readHeaderBody reads a 3.0 header's signed body, or a 2.0 one's, held to
// the bound it was signed under, when not v3.
export function readHeaderBody(text: string, v3: boolean): SignedHeader {
  const header = membersOf("header 3.0");
  const names = v3 ? header.names : without(header.names, "plane_id");
  const required = v3 ? header.required : without(header.required, "plane_id");
  if (!v3 && Buffer.byteLength(text) > MAX_UPGRADE_BODY_BYTES) throw refuse("line_value");
  const m = readDoc(text, v3 ? SIGNED_HEADER_KIND_V3 : SIGNED_HEADER_KIND_V2, LINE, names, required).members;
  const listId = identifier(m.get("list_id"), MAX_LIST_ID_BYTES);
  if (listId === undefined) throw refuse("line_value", "list_id");
  const routeId = validId(m.get("route_id"));
  if (routeId === undefined) throw refuse("line_value", "route_id");
  const routeSerial = integer(m.get("route_serial"), 1, MAX_SERIAL);
  if (routeSerial === undefined) throw refuse("line_value", "route_serial");
  const routeDigest = str(m.get("route_digest"));
  if (!validDigest(routeDigest)) throw refuse("line_value", "route_digest");
  const serial = integer(m.get("serial"), 1, MAX_SERIAL);
  if (serial === undefined) throw refuse("line_value", "serial");
  const ids: Record<string, string> = {};
  for (const [name, limit] of [["tenant_id", MAX_TENANT_ID_BYTES], ["project_id", MAX_PROJECT_ID_BYTES], ["keyId", MAX_LIST_ID_BYTES]] as const) {
    const v = identifier(m.get(name), limit);
    if (v === undefined) throw refuse("line_value", name);
    ids[name] = v;
  }
  const file = boundFile(m.get("file"));
  if (file === undefined) throw refuse("line_value", "file");
  let previous = "";
  if (m.has("previous")) {
    const p = str(m.get("previous"));
    if (!validDigest(p)) throw refuse("line_value", "previous");
    previous = p;
  }
  let planeId = "";
  if (v3) {
    const p = validId(m.get("plane_id"));
    if (p === undefined) throw refuse("line_value", "plane_id");
    planeId = p;
  }
  return Object.freeze({
    listId, routeId, routeSerial, routeDigest, keyId: ids.keyId, planeId, tenantId: ids.tenant_id, projectId: ids.project_id,
    file, serial, previous, digest: sha256Digest(text),
  });
}
