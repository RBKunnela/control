// A reader of notifier/v1alpha1 notice lines: one canonical JSON object per
// line, the members of its source in their order, every value an identifier
// of the contract, and a notice id that is its delivery key's. Anything it
// does not read exactly is refused, naming the member.

import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import { JsonError, type JsonValue, encodeUtf8, parseJsonBytes } from "./json.ts";

export const NOTICE_KIND = "notifier/v1alpha1";
export const SOURCE_FINDING = "finding";
export const SOURCE_HELD = "held";
export const MAX_VALUE_BYTES = 1024;

const MAX_APPROVAL_ID_BYTES = 128;
// Deeper input is refused as the line rather than naming the member it sits in.
const MAX_DEPTH = 512;
const VERDICTS: readonly string[] = ["FINDING_VERDICT_CONFIRMED", "FINDING_VERDICT_SUSPECTED", "FINDING_VERDICT_INDETERMINATE"];

const COMMON = ["kind", "notice_id", "source", "tenant_id", "project_id"];
const FINDING_MEMBERS: readonly string[] = [
  ...COMMON, "finding_id", "verdict", "rule_id", "rule_version", "run_id", "procedure_id", "procedure_version",
];
const HELD_MEMBERS: readonly string[] = [...COMMON, "approval_id", "action_digest", "tool_name", "principal", "expires_at"];

export interface FindingNotice {
  readonly kind: string;
  readonly noticeId: string;
  readonly source: "finding";
  readonly tenantId: string;
  readonly projectId: string;
  readonly findingId: string;
  readonly verdict: string;
  readonly ruleId: string;
  readonly ruleVersion: string;
  readonly runId: string;
  readonly procedureId: string;
  readonly procedureVersion: string;
}

// A held notice's toolName and principal come from the hold's projection,
// which is not bound to its action digest.
export interface HeldNotice {
  readonly kind: string;
  readonly noticeId: string;
  readonly source: "held";
  readonly tenantId: string;
  readonly projectId: string;
  readonly approvalId: string;
  readonly actionDigest: string;
  readonly toolName: string;
  readonly principal: string;
  readonly expiresAt: string;
}

export type Notice = FindingNotice | HeldNotice;

// NoticeRefusal names the member a notice is refused over, or "line" for
// input that is not one canonical object. Its message never repeats a value.
export class NoticeRefusal extends Error {
  readonly member: string;

  constructor(member: string, why: string) {
    super(`notice refused: ${JSON.stringify(member)}${why === "" ? "" : `: ${why}`}`);
    this.member = member;
  }
}

const refused = (member: string, why = ""): NoticeRefusal => new NoticeRefusal(member, why);

const IDENTIFIER_REFUSED = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}[\p{Zs}--[\x20]]]/v;
const WHITE_SPACE = /^\p{White_Space}$/u;

// identifierProblem says why s cannot be a required identifier of the
// contract, or returns undefined: empty, over 1024 bytes, not UTF-8, white
// space at either end, or a control or format character, a line or paragraph
// separator, a space other than U+0020 or a default-ignorable code point.
export function identifierProblem(s: string): string | undefined {
  if (s === "") return "empty";
  if (!s.isWellFormed()) return "not UTF-8";
  if (Buffer.byteLength(s, "utf8") > MAX_VALUE_BYTES) return `over ${MAX_VALUE_BYTES} bytes`;
  const points = [...s];
  if (WHITE_SPACE.test(points[0])) return "white space at the start";
  if (WHITE_SPACE.test(points[points.length - 1])) return "white space at the end";
  const m = IDENTIFIER_REFUSED.exec(s);
  if (m !== null) return `U+${(m[0].codePointAt(0) as number).toString(16).toUpperCase().padStart(4, "0")} is refused`;
  return undefined;
}

// noticeId is "ntc-" and the first 32 lowercase hex digits of SHA-256 over
// notice-id:1, the tenant, the project, the source and the key, each preceded
// by its length in bytes as eight big-endian bytes.
export function noticeId(tenantId: string, projectId: string, source: string, key: string): string {
  const h = createHash("sha256");
  for (const part of ["notice-id:1", tenantId, projectId, source, key]) {
    const bytes = encodeUtf8(part);
    const n = Buffer.alloc(8);
    n.writeBigUInt64BE(BigInt(bytes.length));
    h.update(n);
    h.update(bytes);
  }
  return `ntc-${h.digest("hex").slice(0, 32)}`;
}

// noticeKey is the delivery key: a finding's id, a colon and its verdict, or
// a held call's approval id and ":held".
export function noticeKey(n: Notice): string {
  return n.source === SOURCE_HELD ? `${n.approvalId}:${SOURCE_HELD}` : `${n.findingId}:${n.verdict}`;
}

const camel = (wire: string): string => wire.replace(/_([a-z])/g, (_, c: string) => c.toUpperCase());

function byUtf8(a: string, b: string): number {
  return Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

function member(members: ReadonlyMap<string, JsonValue>, name: string): string {
  const v = members.get(name);
  if (v === undefined) throw refused(name, "missing");
  if (v.kind !== "string") throw refused(name, "not a string");
  const problem = identifierProblem(v.value);
  if (problem !== undefined) throw refused(name, problem);
  return v.value;
}

const lowerHex = (s: string, prefix: string, digits: number): boolean =>
  s.startsWith(prefix) && s.length === prefix.length + digits && /^[0-9a-f]*$/.test(s.slice(prefix.length));

function validExpiry(s: string): boolean {
  const m = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z$/.exec(s);
  if (m === null) return false;
  const [y, mo, d, h, mi, sec] = m.slice(1).map(Number);
  const leap = (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][mo - 1];
  return mo >= 1 && mo <= 12 && d >= 1 && d <= days && h <= 23 && mi <= 59 && sec <= 59;
}

function checkValues(v: Record<string, string>, source: string): void {
  if (!lowerHex(v.notice_id, "ntc-", 32)) throw refused("notice_id");
  if (source === SOURCE_FINDING) {
    if (!lowerHex(v.finding_id, "fnd-", 32)) throw refused("finding_id");
    if (!VERDICTS.includes(v.verdict)) throw refused("verdict");
  } else {
    if (v.approval_id.length > MAX_APPROVAL_ID_BYTES || !/^[A-Za-z0-9][A-Za-z0-9_-]*$/.test(v.approval_id)) {
      throw refused("approval_id");
    }
    if (!lowerHex(v.action_digest, "sha256:", 64)) throw refused("action_digest");
    if (!validExpiry(v.expires_at)) throw refused("expires_at");
  }
}

// canonicalLine is the one spelling of a notice: its source's members in
// order, no white space, a quote written as \" and a backslash as \\, every
// other character as itself, and a newline.
function canonicalLine(names: readonly string[], v: Record<string, string>): string {
  const esc = (s: string) => s.replace(/["\\]/g, (c) => `\\${c}`);
  return `{${names.map((n) => `"${n}":"${esc(v[n])}"`).join(",")}}\n`;
}

// readNotice reads one notice line, its newline optional, and throws a
// NoticeRefusal for anything it does not read exactly: another kind or
// source, a member the source lacks or does not have, a value out of its
// shape, a notice id that is not its key's, or a spelling that is not the
// canonical one.
export function readNotice(line: Uint8Array | string): Notice {
  if (typeof line === "string" && !line.isWellFormed()) throw refused("line", "not UTF-8 text");
  const bytes = typeof line === "string" ? encodeUtf8(line) : line;
  const body = bytes.length > 0 && bytes[bytes.length - 1] === 0x0a ? bytes.subarray(0, bytes.length - 1) : bytes;
  let top: JsonValue;
  try {
    top = parseJsonBytes(body, MAX_DEPTH).value;
  } catch (e) {
    if (e instanceof JsonError) throw refused("line", e.message);
    throw e;
  }
  if (top.kind !== "object") throw refused("line", "not one JSON object");
  const members = new Map(top.members.map((m) => [m.key, m.value]));
  if (member(members, "kind") !== NOTICE_KIND) throw refused("kind");
  const source = member(members, "source");
  const names = source === SOURCE_FINDING ? FINDING_MEMBERS : source === SOURCE_HELD ? HELD_MEMBERS : undefined;
  if (names === undefined) throw refused("source", "neither finding nor held");
  const unknown = [...members.keys()].filter((k) => !names.includes(k)).sort(byUtf8);
  if (unknown.length > 0) throw refused(unknown[0], `not a member of a ${source} notice`);
  const v: Record<string, string> = Object.create(null);
  for (const name of names) v[name] = member(members, name);
  checkValues(v, source);
  const n: Record<string, string> = Object.create(null);
  for (const name of names) n[camel(name)] = v[name];
  const notice = n as unknown as Notice;
  if (notice.noticeId !== noticeId(notice.tenantId, notice.projectId, source, noticeKey(notice))) throw refused("notice_id");
  if (Buffer.compare(Buffer.from(encodeUtf8(canonicalLine(names, v))), Buffer.concat([body, Buffer.from("\n")])) !== 0) {
    throw refused("line", "not the notice's canonical spelling");
  }
  return Object.freeze(notice);
}
