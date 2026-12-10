// One line of a stop list: a header, a stop, a covered finding or a lift,
// in version 2.0, 3.0 or 4.0, read strictly and held to its canonical form.

import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import { type Envelope, EnvelopeError, parseEnvelope } from "./dsse.ts";
import {
  type Doc, type DocRefusals, MAX_LIST_ID_BYTES, MAX_PROJECT_ID_BYTES, MAX_RUN_ID_BYTES, MAX_SERIAL, MAX_STRING_BYTES,
  MAX_TENANT_ID_BYTES, type Members, canonical, identifier, instant, integer, only, procedureDigest,
  readObject, readScope, refuse, str, subjectBound, validDigest, validId, wrap,
} from "./stoproute.ts";
import { type SignedHeader, SIGNED_HEADER_PAYLOAD_TYPE, readHeaderBody, signedBody } from "./stopsign.ts";
import { membersOf, without } from "./stopdocs.ts";

export const LIST_VERSION = "4.0";
export const SIGNED_LIST_VERSION_V3 = "3.0";
export const SIGNED_LIST_VERSION_V2 = "2.0";
export const RETIRED_LIST_VERSION = "1.0";
export const MAX_LINE_BYTES = 64 << 10;
export const MAX_FINDING_ID_BYTES = 128;
export const MAX_LIFT_ENVELOPE_BYTES = 8192;
export const MAX_HEADER_ENVELOPE_BYTES = 32768;
const ENTRY_ID_DOMAIN = "agent-reaction-stop-entry/v1\n";

// entryId is the id a stop's finding id derives: "stp-" and the first 32 hex
// digits of SHA-256 over the domain line and the finding id.
export function entryId(findingId: string): string {
  return `stp-${createHash("sha256").update(ENTRY_ID_DOMAIN + findingId, "utf8").digest("hex").slice(0, 32)}`;
}

export interface Header {
  readonly listId: string;
  readonly routeId: string;
  readonly routeSerial: number;
  readonly routeDigest: string;
  // What an operator signed of a 2.0 or 3.0 header; absent from a 4.0 one.
  readonly signed?: SignedHeader;
}

export interface Stop {
  readonly entryId: string;
  readonly findingId: string;
  readonly tenantId: string;
  readonly runId: string;
  readonly projectId: string;
  readonly scope: string;
  // Empty in a 2.0 line, whose stop is of its run.
  readonly subject: string;
  readonly procedureId: string;
  readonly procedureVersion: string;
  readonly procedureDigest: string;
  readonly ruleId: string;
  readonly ruleVersion: string;
  readonly createdAt: number;
  readonly expiresAt: number;
}

export interface Covered {
  readonly findingId: string;
  readonly tenantId: string;
  readonly runId: string;
  readonly projectId: string;
  readonly createdAt: number;
}

export interface LiftLine {
  readonly runId: string;
  readonly scope: string;
  readonly subject: string;
  readonly throughLine: number;
  readonly envelope: Envelope;
}

export type Line =
  | { readonly kind: "header"; readonly version: string; readonly header: Header; readonly envelope?: Envelope }
  | { readonly kind: "stop"; readonly version: string; readonly stop: Stop }
  | { readonly kind: "covered"; readonly version: string; readonly covered: Covered }
  | { readonly kind: "lift"; readonly version: string; readonly lift: LiftLine };

// The envelope is read as a DSSE file of its own, so a member twice in it is
// a value of the line the envelope reader refuses.
const LINE: DocRefusals = {
  json: "line_json", repeated: "line_repeat", kind: "line_kind", member: "line_member",
  nested: (top) => (top === "envelope" ? refuse("line_value", "envelope", "the envelope names a member twice") : undefined),
};
const scoped = (v: string): boolean => v === SIGNED_LIST_VERSION_V3 || v === LIST_VERSION;

// lineMembers holds a line to every member of names, its kind and version
// among them, and no other.
function lineMembers(d: Doc, names: string[]): void {
  only(d, LINE, names, names);
  if (str(d.members.get("version")) === undefined) throw refuse("line_version");
}

function idOf(m: Members, name: string, limit: number): string {
  const v = identifier(m.get(name), limit);
  if (v === undefined) throw refuse("line_value", name);
  return v;
}

function timeOf(m: Members, name: string): number {
  const t = instant(str(m.get(name)));
  if (t === undefined) throw refuse("line_time", name);
  return t;
}

function digestOf(m: Members, name: string): string {
  const v = str(m.get(name));
  if (!validDigest(v)) throw refuse("line_value", name);
  return v;
}

function envelopeOf(d: Doc, bound: number): Envelope {
  const n = d.members.get("envelope");
  if (n?.kind !== "object") throw refuse("line_value", "envelope");
  try {
    return parseEnvelope(Buffer.from(d.text.slice(n.start, n.end), "utf8"), bound);
  } catch (e) {
    if (e instanceof EnvelopeError) throw refuse("line_value", "envelope", e.message);
    throw e;
  }
}

function readHeader(d: Doc, v: string): Line {
  const m = d.members;
  if (v === SIGNED_LIST_VERSION_V2 || v === SIGNED_LIST_VERSION_V3) {
    lineMembers(d, membersOf("line header 3.0").names);
    const envelope = envelopeOf(d, MAX_HEADER_ENVELOPE_BYTES);
    let body: string;
    try {
      body = signedBody(envelope, SIGNED_HEADER_PAYLOAD_TYPE);
    } catch (e) {
      throw wrap("line_value", e);
    }
    const s = readHeaderBody(body, v === SIGNED_LIST_VERSION_V3);
    const header = { listId: s.listId, routeId: s.routeId, routeSerial: s.routeSerial, routeDigest: s.routeDigest, signed: s };
    return { kind: "header", version: v, header, envelope };
  }
  lineMembers(d, membersOf("line header 4.0").names);
  const listId = idOf(m, "list_id", MAX_LIST_ID_BYTES);
  const routeId = validId(m.get("route_id"));
  if (routeId === undefined) throw refuse("line_value", "route_id");
  const routeSerial = integer(m.get("route_serial"), 1, MAX_SERIAL);
  if (routeSerial === undefined) throw refuse("line_value", "route_serial");
  return { kind: "header", version: v, header: { listId, routeId, routeSerial, routeDigest: digestOf(m, "route_digest") } };
}

function runFields(m: Members): { findingId: string; tenantId: string; runId: string } {
  return {
    findingId: idOf(m, "finding_id", MAX_FINDING_ID_BYTES), tenantId: idOf(m, "tenant_id", MAX_TENANT_ID_BYTES),
    runId: idOf(m, "run_id", MAX_RUN_ID_BYTES),
  };
}

function lineScope(m: Members, v: string, runId: string): { scope: string; subject: string } {
  const scope = readScope(m.get("scope"));
  if (scope === undefined || (v === SIGNED_LIST_VERSION_V2 && scope !== "run")) throw refuse("line_value", "scope");
  if (!scoped(v)) return { scope, subject: "" };
  const subject = idOf(m, "subject", subjectBound(scope));
  if (scope === "run" && subject !== runId) throw refuse("line_value", "subject", "not the line's run_id");
  return { scope, subject };
}

function readStop(d: Doc, v: string): Line {
  const m = d.members;
  const names = membersOf(`line stop ${v === LIST_VERSION ? v : SIGNED_LIST_VERSION_V3}`).names;
  lineMembers(d, scoped(v) ? names : without(names, "subject"));
  const run = runFields(m);
  const projectId = idOf(m, "project_id", MAX_PROJECT_ID_BYTES);
  const { scope, subject } = lineScope(m, v, run.runId);
  const procedureId = idOf(m, "procedure_id", MAX_STRING_BYTES);
  const procedureVersion = idOf(m, "procedure_version", MAX_STRING_BYTES);
  const ruleId = idOf(m, "rule_id", MAX_STRING_BYTES);
  const ruleVersion = idOf(m, "rule_version", MAX_STRING_BYTES);
  const digest = str(m.get("procedure_digest"));
  if (!procedureDigest(digest)) throw refuse("line_value", "procedure_digest");
  const createdAt = timeOf(m, "created_at");
  const expiresAt = timeOf(m, "expires_at");
  const id = str(m.get("entry_id"));
  if (id === undefined || id !== entryId(run.findingId)) throw refuse("entry_id");
  const stop: Stop = {
    entryId: id, ...run, projectId, scope, subject, procedureId, procedureVersion, procedureDigest: digest, ruleId, ruleVersion,
    createdAt, expiresAt,
  };
  return { kind: "stop", version: v, stop };
}

function readCovered(d: Doc, v: string): Line {
  const m = d.members;
  const names = membersOf(`line covered ${v === LIST_VERSION ? v : SIGNED_LIST_VERSION_V3}`).names;
  lineMembers(d, scoped(v) ? names : without(names, "scope", "subject"));
  const run = runFields(m);
  const projectId = idOf(m, "project_id", MAX_PROJECT_ID_BYTES);
  if (scoped(v)) lineScope(m, v, run.runId);
  return { kind: "covered", version: v, covered: { ...run, projectId, createdAt: timeOf(m, "created_at") } };
}

function readLiftLine(d: Doc, v: string): Line {
  const m = d.members;
  let runId = "";
  let scope = "";
  let subject = "";
  if (scoped(v)) {
    lineMembers(d, membersOf(`line lift ${v}`).names);
    const s = readScope(m.get("scope"));
    if (s === undefined) throw refuse("line_value", "scope");
    scope = s;
    subject = idOf(m, "subject", subjectBound(scope));
  } else {
    lineMembers(d, ["kind", "version", "run_id", "through_line", "envelope"]);
    runId = idOf(m, "run_id", MAX_RUN_ID_BYTES);
  }
  const throughLine = integer(m.get("through_line"), 1, MAX_SERIAL);
  if (throughLine === undefined) throw refuse("line_value", "through_line");
  const envelope = envelopeOf(d, v === SIGNED_LIST_VERSION_V3 ? MAX_HEADER_ENVELOPE_BYTES : MAX_LIFT_ENVELOPE_BYTES);
  return { kind: "lift", version: v, lift: { runId, scope, subject, throughLine, envelope } };
}

// parseLine reads one line, its newline left out: within its bound, one
// strict object, of a version this reader knows (1.0 is retired), of a kind
// it knows, every member as its kind and version require, and spelled in its
// canonical form.
export function parseLine(text: string): Line {
  if (Buffer.byteLength(text) > MAX_LINE_BYTES) throw refuse("line_too_long");
  const d = readObject(text, LINE);
  const kind = str(d.members.get("kind"));
  const version = str(d.members.get("version"));
  if (version === RETIRED_LIST_VERSION) throw refuse("list_retired");
  if (version !== undefined && version !== LIST_VERSION && version !== SIGNED_LIST_VERSION_V3 && version !== SIGNED_LIST_VERSION_V2) {
    throw refuse("line_version");
  }
  const v = version ?? "";
  let line: Line;
  switch (kind) {
    case "header":
      line = readHeader(d, v);
      break;
    case "stop":
      line = readStop(d, v);
      break;
    case "covered":
      line = readCovered(d, v);
      break;
    case "lift":
      line = readLiftLine(d, v);
      break;
    default:
      throw refuse("line_kind");
  }
  if (canonical(text, "line_json") !== text) throw refuse("line_canonical");
  return line;
}
