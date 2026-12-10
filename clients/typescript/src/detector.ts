// What a detector outside the plane needs to send findings: its descriptor
// read from the file the authority signed, each finding's id, and a
// detector-batch/v1alpha1 envelope signed with the detector's Ed25519 key.
// It refuses to build a batch the importer would refuse, naming the stage
// and cause the importer names. It neither signs nor verifies a descriptor:
// whose signature admits one is the importer's trust.

import { Buffer } from "node:buffer";
import { type KeyObject, createHash } from "node:crypto";
import { canonicalJson } from "./canonical.ts";
import { base64Exact, keyId, parseEnvelope, publicKeyBytes, signPae, writeEnvelope } from "./dsse.ts";
import { type JsonValue, decodeUtf8, encodeUtf8, parseJson } from "./json.ts";
import { identifierProblem } from "./notice.ts";

export const DESCRIPTOR_KIND = "detector-descriptor/v1alpha1";
export const DESCRIPTOR_PAYLOAD_TYPE = "application/vnd.agent-detector-descriptor.v1alpha1+json";
export const BATCH_KIND = "detector-batch/v1alpha1";
export const BATCH_PAYLOAD_TYPE = "application/vnd.agent-detector-batch.v1alpha1+json";
export const RECORD_SCHEMA = "0.4";
export const MAX_DESCRIPTOR_FILE_BYTES = 32768;
export const MAX_BATCH_FILE_BYTES = 8 << 20;
export const MAX_BATCH_FINDINGS = 512;
export const MAX_LINE_BYTES = 64 << 10;
export const MAX_STRING_BYTES = 128;
export const MAX_REFS = 32;
export const MAX_ANCHOR_FIELDS = 8;
export const MAX_ANCHOR_FIELD_BYTES = 256;
export const MAX_SERIAL = Number.MAX_SAFE_INTEGER;

const SOURCES = ["FINDING_SOURCE_UNSPECIFIED", "FINDING_SOURCE_DETERMINISTIC", "FINDING_SOURCE_HEURISTIC", "FINDING_SOURCE_MODEL"];
const VERDICTS = ["FINDING_VERDICT_UNSPECIFIED", "FINDING_VERDICT_CONFIRMED", "FINDING_VERDICT_SUSPECTED", "FINDING_VERDICT_INDETERMINATE"];
const SEVERITIES = ["FINDING_SEVERITY_UNSPECIFIED", "FINDING_SEVERITY_INFO", "FINDING_SEVERITY_LOW", "FINDING_SEVERITY_MEDIUM",
  "FINDING_SEVERITY_HIGH", "FINDING_SEVERITY_CRITICAL"];
const ESCALATIONS = ["ESCALATION_UNSPECIFIED", "ESCALATION_INFORM", "ESCALATION_ALERT"];

// A refusal in the importer's words: the stage (descriptor, batch or
// bound) and the cause, and for a finding its index in the batch.
export class DetectorRefusal extends Error {
  readonly stage: string;
  readonly cause: string;
  readonly index?: number;

  constructor(stage: string, cause: string, index?: number) {
    super(`refused ${stage} ${cause}${index === undefined ? "" : `: finding ${index}`}`);
    this.stage = stage;
    this.cause = cause;
    if (index !== undefined) this.index = index;
  }

  get refused(): string {
    return `${this.stage} ${this.cause}`;
  }
}

export interface RulePack {
  readonly packId: string;
  readonly version: string;
  readonly digest: string;
}

export interface DetectorDescriptor {
  readonly detectorId: string;
  readonly publicKey: Uint8Array;
  readonly highestSource: string;
  readonly rulePack: RulePack;
  readonly tenantId: string;
  readonly projectId: string;
  readonly serial: number;
  readonly notBefore: Date;
  readonly expiresAt: Date;
  // "sha256:" and the hex SHA-256 of the descriptor's payload.
  readonly digest: string;
}

export type FindingRef =
  | { readonly event: { readonly eventId?: string; readonly requestId?: string; readonly runId?: string } }
  | { readonly observation: { readonly sourceId?: string; readonly observationId?: string } }
  | Record<string, never>;

// One finding as the detector states it. The tenant, project, detector id,
// descriptor digest and rule pack, when not stated, are the batch's and the
// descriptor's; the id, when not stated, is derived.
export interface DetectorFinding {
  readonly findingId?: string;
  readonly ruleId?: string;
  readonly ruleVersion?: string;
  readonly runId?: string;
  readonly severity: string;
  readonly verdict: string;
  readonly source: string;
  readonly escalation: string;
  readonly confidencePermille?: number;
  readonly refs?: readonly FindingRef[];
  readonly refsLeftOut?: number;
  readonly anchor?: readonly string[];
  readonly detectorVersion: string;
  readonly tenantId?: string;
  readonly projectId?: string;
  readonly detectorId?: string;
  readonly descriptorDigest?: string;
  readonly rulePack?: RulePack;
}

export interface Batch {
  readonly tenantId: string;
  readonly projectId: string;
  readonly descriptorDigest: string;
  readonly sequence: number;
  readonly findings: readonly DetectorFinding[];
}

export interface BuiltBatch {
  // The envelope file, ending in a newline.
  readonly envelope: Uint8Array;
  readonly payload: Uint8Array;
  readonly findingIds: readonly string[];
}

const malformedDescriptor = () => new DetectorRefusal("descriptor", "malformed");

function lengthPrefixed(fields: readonly string[]): string {
  const h = createHash("sha256");
  for (const s of fields) {
    const bytes = encodeUtf8(s);
    const n = Buffer.alloc(8);
    n.writeBigUInt64BE(BigInt(bytes.length));
    h.update(n);
    h.update(bytes);
  }
  return h.digest("hex").slice(0, 32);
}

// findingId is "fnd-" and the first 32 lowercase hex digits of SHA-256 over
// finding-id:detector:1, the detector id, tenant, project, run, rule id and
// rule version and each anchor field, each after its length in bytes as
// eight big-endian bytes.
export function findingId(detectorId: string, tenantId: string, projectId: string, runId: string, ruleId: string,
  ruleVersion: string, anchor: readonly string[]): string {
  return `fnd-${lengthPrefixed(["finding-id:detector:1", detectorId, tenantId, projectId, runId, ruleId, ruleVersion, ...anchor])}`;
}

const byteLength = (s: string) => Buffer.byteLength(s, "utf8");
const validId = (s: unknown): s is string => typeof s === "string" && identifierProblem(s) === undefined;
const boundIdentifier = (s: string, limit: number) => byteLength(s) <= limit && (s === "" || identifierProblem(s) === undefined);
const validDigest = (s: unknown): s is string => typeof s === "string" && /^sha256:[0-9a-f]{64}$/.test(s);

// outsideId is 1 to 64 bytes of [a-z0-9._-], the first a letter or digit,
// and not the built-in detector's id.
export function outsideId(s: string): boolean {
  return s !== "supervise" && /^[a-z0-9][a-z0-9._-]{0,63}$/.test(s);
}

function instant(s: unknown): Date | undefined {
  if (typeof s !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(s)) return undefined;
  const d = new Date(s);
  return Number.isNaN(d.getTime()) || d.toISOString().replace(".000Z", "Z") !== s ? undefined : d;
}

function members(node: JsonValue, names: readonly string[], required: readonly string[]): Map<string, JsonValue> {
  if (node.kind !== "object") throw malformedDescriptor();
  const m = new Map(node.members.map((x) => [x.key, x.value]));
  if ([...m.keys()].some((k) => !names.includes(k)) || required.some((k) => !m.has(k))) throw malformedDescriptor();
  return m;
}

const str = (n: JsonValue | undefined): string | undefined => (n?.kind === "string" ? n.value : undefined);

// readDescriptorFile reads the descriptor envelope the authority signed: one
// DSSE envelope of the descriptor's payload type with one signature, whose
// payload is its own canonical JSON holding exactly a descriptor's members,
// and the alg and keyId of an operator's statement together or not at all.
// Anything else is refused as the importer refuses it, descriptor malformed.
export function readDescriptorFile(raw: Uint8Array): DetectorDescriptor {
  let payload: Uint8Array;
  let node: JsonValue;
  try {
    const env = parseEnvelope(raw, MAX_DESCRIPTOR_FILE_BYTES);
    if (env.payloadType !== DESCRIPTOR_PAYLOAD_TYPE || env.signatures.length !== 1) throw malformedDescriptor();
    payload = env.payload;
    if (canonicalJson(payload) !== decodeUtf8(payload)) throw malformedDescriptor();
    node = parseJson(decodeUtf8(payload), 64);
  } catch {
    throw malformedDescriptor();
  }
  const names = ["kind", "detector_id", "public_key", "highest_source", "rule_pack", "tenant_id", "project_id", "serial",
    "not_before", "expires_at"];
  const m = members(node, [...names, "alg", "keyId"], names);
  if (m.has("alg") !== m.has("keyId") || (m.has("alg") && (!str(m.get("alg")) || !str(m.get("keyId"))))) throw malformedDescriptor();
  const pack = members(m.get("rule_pack") as JsonValue, ["pack_id", "version", "digest"], ["pack_id", "version", "digest"]);
  const key = base64Exact(str(m.get("public_key")) ?? "!");
  const serialNode = m.get("serial") as JsonValue;
  const serial = serialNode.kind === "number" && /^[1-9][0-9]{0,15}$/.test(serialNode.literal) ? Number(serialNode.literal) : 0;
  const notBefore = instant(str(m.get("not_before")));
  const expiresAt = instant(str(m.get("expires_at")));
  const d = {
    detectorId: str(m.get("detector_id")) ?? "", publicKey: key ?? new Uint8Array(), highestSource: str(m.get("highest_source")) ?? "",
    rulePack: { packId: str(pack.get("pack_id")) ?? "", version: str(pack.get("version")) ?? "", digest: str(pack.get("digest")) ?? "" },
    tenantId: str(m.get("tenant_id")) ?? "", projectId: str(m.get("project_id")) ?? "", serial,
    notBefore: notBefore ?? new Date(Number.NaN), expiresAt: expiresAt ?? new Date(Number.NaN),
    digest: `sha256:${createHash("sha256").update(payload).digest("hex")}`,
  };
  const ok = str(m.get("kind")) === DESCRIPTOR_KIND && outsideId(d.detectorId) && key?.length === 32 &&
    SOURCES.indexOf(d.highestSource) > 0 && validId(d.rulePack.packId) && validId(d.rulePack.version) &&
    validDigest(d.rulePack.digest) && validId(d.tenantId) && validId(d.projectId) && serial >= 1 && serial <= MAX_SERIAL &&
    notBefore !== undefined && expiresAt !== undefined && notBefore < expiresAt;
  if (!ok) throw malformedDescriptor();
  return Object.freeze({ ...d, rulePack: Object.freeze(d.rulePack) });
}

// rank orders sources by the authority a finding of each may carry; every
// source but the two named ranks lowest, as the plane reads them.
function rank(source: string): number {
  return source === "FINDING_SOURCE_DETERMINISTIC" ? 3 : source === "FINDING_SOURCE_HEURISTIC" ? 2 : 1;
}

class Malformed extends Error {}

function keysOnly(v: unknown, allowed: readonly string[]): Record<string, unknown> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) throw new Malformed("not an object");
  if (Object.keys(v).some((k) => !allowed.includes(k))) throw new Malformed("a member a finding record does not have");
  return v as Record<string, unknown>;
}

function optString(v: unknown): string {
  if (v === undefined) return "";
  if (typeof v !== "string" || !v.isWellFormed()) throw new Malformed("not a string");
  return v;
}

function reqString(v: unknown): string {
  if (typeof v !== "string" || !v.isWellFormed()) throw new Malformed("not a string");
  return v;
}

function enumName(v: unknown, names: readonly string[]): string {
  if (typeof v !== "string" || !names.includes(v)) throw new Malformed("not a name of its enum");
  return v;
}

function optInteger(v: unknown, max: number): number {
  if (v === undefined) return 0;
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < 0 || v > max) throw new Malformed("not an integer in range");
  return v;
}

interface Ref {
  kind: "event" | "observation" | "none";
  fields: Record<string, string>;
}

interface Stated {
  findingId?: string;
  ruleId: string; ruleVersion: string; runId: string; severity: string; verdict: string; source: string; escalation: string;
  confidencePermille?: number; refs: Ref[]; refsLeftOut: number; anchor: string[]; detectorVersion: string;
  tenantId?: string; projectId?: string; detectorId?: string; descriptorDigest?: string; rulePack?: RulePack;
}

const FINDING_KEYS = ["findingId", "ruleId", "ruleVersion", "runId", "severity", "verdict", "source", "escalation",
  "confidencePermille", "refs", "refsLeftOut", "anchor", "detectorVersion", "tenantId", "projectId", "detectorId",
  "descriptorDigest", "rulePack"];

// stated reads one finding as a finding record can hold it, or throws
// Malformed: what the importer refuses before it judges a finding at all.
function stated(v: unknown): Stated {
  const f = keysOnly(v, FINDING_KEYS);
  const refs = f.refs === undefined ? [] : f.refs;
  const anchor = f.anchor === undefined ? [] : f.anchor;
  if (!Array.isArray(refs) || !Array.isArray(anchor)) throw new Malformed("refs or anchor is not an array");
  const out: Stated = {
    ruleId: optString(f.ruleId), ruleVersion: optString(f.ruleVersion), runId: optString(f.runId),
    severity: enumName(f.severity ?? SEVERITIES[0], SEVERITIES), verdict: enumName(f.verdict ?? VERDICTS[0], VERDICTS),
    source: enumName(f.source ?? SOURCES[0], SOURCES), escalation: enumName(f.escalation ?? ESCALATIONS[0], ESCALATIONS),
    refs: refs.map(ref), refsLeftOut: optInteger(f.refsLeftOut, Number.MAX_SAFE_INTEGER),
    anchor: anchor.map(reqString), detectorVersion: optString(f.detectorVersion),
  };
  if (f.findingId !== undefined) out.findingId = optString(f.findingId);
  if (f.confidencePermille !== undefined) out.confidencePermille = optInteger(f.confidencePermille, 4294967295);
  for (const k of ["tenantId", "projectId", "detectorId", "descriptorDigest"] as const) {
    if (f[k] !== undefined) out[k] = optString(f[k]);
  }
  if (f.rulePack !== undefined) {
    const p = keysOnly(f.rulePack, ["packId", "version", "digest"]);
    out.rulePack = { packId: optString(p.packId), version: optString(p.version), digest: optString(p.digest) };
  }
  return out;
}

function ref(v: unknown): Ref {
  const r = keysOnly(v, ["event", "observation"]);
  if (r.event !== undefined && r.observation !== undefined) throw new Malformed("a reference of two kinds");
  if (r.event !== undefined) {
    const e = keysOnly(r.event, ["eventId", "requestId", "runId"]);
    return { kind: "event", fields: { eventId: optString(e.eventId), requestId: optString(e.requestId), runId: optString(e.runId) } };
  }
  if (r.observation !== undefined) {
    const o = keysOnly(r.observation, ["sourceId", "observationId"]);
    return { kind: "observation", fields: { sourceId: optString(o.sourceId), observationId: optString(o.observationId) } };
  }
  return { kind: "none", fields: {} };
}

const runHex = (s: string) => /^run-[0-9a-f]{32}$/.test(s);

// refusedByLog reports whether the findings log refuses the record: how
// many references it cites, its references, escalation, verdict, severity
// and source, and each string to the identifier rule within its bound.
function refusedByLog(f: Stated, d: DetectorDescriptor): boolean {
  if (f.refs.length > MAX_REFS) return true;
  const events = f.refs.filter((r) => r.kind === "event");
  const unnamed = events.filter((r) => r.fields.runId === "").length;
  if (events.some((r) => r.fields.runId !== "" && (unnamed > 0 || !runHex(r.fields.runId)))) return true;
  if (f.refsLeftOut !== 0 && unnamed > 0) return true;
  if (f.escalation === ESCALATIONS[0] || f.source === SOURCES[0] || f.verdict === VERDICTS[0] || f.severity === SEVERITIES[0]) return true;
  if (f.verdict === "FINDING_VERDICT_CONFIRMED" && f.refs.some((r) => r.kind === "observation")) return true;
  const ids = [f.ruleId, f.ruleVersion, f.runId, f.detectorVersion, d.rulePack.packId, d.rulePack.version,
    ...f.refs.flatMap((r) => Object.values(r.fields))];
  if (ids.some((s) => !boundIdentifier(s, MAX_STRING_BYTES))) return true;
  return f.anchor.length > MAX_ANCHOR_FIELDS || f.anchor.some((a) => !boundIdentifier(a, MAX_ANCHOR_FIELD_BYTES));
}

// record is the finding record as protojson writes it, compact, a member
// at its zero value left out.
function record(f: Stated, id: string, b: Batch, d: DetectorDescriptor): string {
  const w = identity(f, b, d);
  const finding: Record<string, unknown> = { findingId: id };
  if (f.ruleId !== "") finding.ruleId = f.ruleId;
  if (f.ruleVersion !== "") finding.ruleVersion = f.ruleVersion;
  if (f.severity !== SEVERITIES[0]) finding.severity = f.severity;
  if (f.verdict !== VERDICTS[0]) finding.verdict = f.verdict;
  if (f.runId !== "") finding.runId = f.runId;
  if (f.source !== SOURCES[0]) finding.source = f.source;
  if (f.confidencePermille !== undefined) finding.confidencePermille = f.confidencePermille;
  const out: Record<string, unknown> = { schemaVersion: RECORD_SCHEMA };
  if (w.tenantId !== "") out.tenantId = w.tenantId;
  if (w.projectId !== "") out.projectId = w.projectId;
  if (f.escalation !== ESCALATIONS[0]) out.escalation = f.escalation;
  if (f.refs.length > 0) {
    out.refs = f.refs.map((r) => r.kind === "none" ? {}
      : { [r.kind]: Object.fromEntries(Object.entries(r.fields).filter(([, v]) => v !== "")) });
  }
  out.finding = finding;
  if (f.refsLeftOut !== 0) out.refsLeftOut = String(f.refsLeftOut);
  const detector: Record<string, unknown> = {};
  if (w.detectorId !== "") detector.detectorId = w.detectorId;
  if (f.detectorVersion !== "") detector.version = f.detectorVersion;
  if (w.descriptorDigest !== "") detector.descriptorDigest = w.descriptorDigest;
  detector.rulePack = Object.fromEntries(Object.entries(w.rulePack).filter(([, v]) => v !== ""));
  out.detector = detector;
  if (f.anchor.length > 0) out.anchor = f.anchor;
  return JSON.stringify(out);
}

// identity is whose finding a record is: what the finding states, and
// otherwise the batch's scope and the descriptor's detector.
function identity(f: Stated, b: Batch, d: DetectorDescriptor) {
  return {
    tenantId: f.tenantId ?? b.tenantId, projectId: f.projectId ?? b.projectId, detectorId: f.detectorId ?? d.detectorId,
    descriptorDigest: f.descriptorDigest ?? d.digest, rulePack: f.rulePack ?? d.rulePack,
  };
}

const batchRefusal = (cause: string, index?: number) => new DetectorRefusal("batch", cause, index);

// buildBatch signs b with key for the descriptor d, at the clock now, past
// the last sequence the importer accepted from the detector (0 before the
// first). It refuses, in the importer's order, what the importer refuses:
// a file past its bound (bound envelope_size), more findings than a batch
// holds (bound findings), a clock outside the descriptor's window
// (descriptor not_yet_valid, expired), a key other than the descriptor's
// (batch bad_signature), a body that is no batch (batch malformed), a
// scope, digest or sequence other than the import takes (batch wrong_scope,
// wrong_descriptor, replay), a finding refused (batch
// finding_refused.<cause>) and a finding whose log line is past its bound
// (bound line_size).
export function buildBatch(d: DetectorDescriptor, key: KeyObject, b: Batch, now: Date, lastSequence = 0): BuiltBatch {
  let findings: Stated[] | undefined;
  try {
    if (Array.isArray(b.findings)) findings = b.findings.map(stated);
  } catch (e) {
    if (!(e instanceof Malformed)) throw e;
  }
  const wellFormed = [b.tenantId, b.projectId, b.descriptorDigest].every((s) => typeof s === "string" && s.isWellFormed()) &&
    Number.isSafeInteger(b.sequence);
  const signer = publicKeyBytes(key);
  let built: BuiltBatch | undefined;
  let lines: string[] = [];
  if (findings !== undefined && wellFormed) {
    const ids = findings.map((f) => {
      const w = identity(f, b, d);
      return f.findingId ?? findingId(w.detectorId, w.tenantId, w.projectId, f.runId, f.ruleId, f.ruleVersion, f.anchor);
    });
    const records = findings.map((f, i) => record(f, ids[i], b, d));
    const payload = encodeUtf8(`{"descriptor_digest":${JSON.stringify(b.descriptorDigest)},"findings":[${records.join(",")}],` +
      `"kind":${JSON.stringify(BATCH_KIND)},"project_id":${JSON.stringify(b.projectId)},"sequence":${b.sequence},` +
      `"tenant_id":${JSON.stringify(b.tenantId)}}`);
    const envelope = writeEnvelope({ payloadType: BATCH_PAYLOAD_TYPE, payload,
      signatures: [{ keyId: keyId(signer), sig: signPae(BATCH_PAYLOAD_TYPE, payload, key) }] });
    if (envelope.length > MAX_BATCH_FILE_BYTES) throw new DetectorRefusal("bound", "envelope_size");
    built = Object.freeze({ envelope, payload, findingIds: Object.freeze(ids) });
    lines = records;
  }
  if (Array.isArray(b.findings) && b.findings.length > MAX_BATCH_FINDINGS) throw new DetectorRefusal("bound", "findings");
  const at = now.getTime();
  if (Number.isNaN(at) || !(lastSequence >= 0)) throw new DetectorRefusal("descriptor", "unknown");
  if (at < d.notBefore.getTime()) throw new DetectorRefusal("descriptor", "not_yet_valid");
  if (at >= d.expiresAt.getTime()) throw new DetectorRefusal("descriptor", "expired");
  if (Buffer.compare(Buffer.from(signer), Buffer.from(d.publicKey)) !== 0) throw batchRefusal("bad_signature");
  if (built === undefined || findings === undefined || !validId(b.tenantId) || !validId(b.projectId) || b.sequence < 1 ||
    b.sequence > MAX_SERIAL || findings.length === 0) {
    throw batchRefusal("malformed");
  }
  if (b.tenantId !== d.tenantId || b.projectId !== d.projectId) throw batchRefusal("wrong_scope");
  if (b.descriptorDigest !== d.digest) throw batchRefusal("wrong_descriptor");
  if (b.sequence <= lastSequence) throw batchRefusal("replay");
  const seen = new Set<string>();
  findings.forEach((f, i) => {
    const id = built.findingIds[i];
    const w = identity(f, b, d);
    const pack = w.rulePack;
    if (w.tenantId !== d.tenantId || w.projectId !== d.projectId) throw batchRefusal("finding_refused.wrong_scope", i);
    if (w.detectorId !== d.detectorId || w.descriptorDigest !== d.digest || f.detectorVersion === "" ||
      pack.packId !== d.rulePack.packId || pack.version !== d.rulePack.version || pack.digest !== d.rulePack.digest) {
      throw batchRefusal("finding_refused.wrong_detector", i);
    }
    if (rank(f.source) > rank(d.highestSource)) throw batchRefusal("finding_refused.above_cap", i);
    if (id !== findingId(d.detectorId, d.tenantId, d.projectId, f.runId, f.ruleId, f.ruleVersion, f.anchor)) {
      throw batchRefusal("finding_refused.id_mismatch", i);
    }
    if (refusedByLog(f, d)) throw batchRefusal("finding_refused.refused", i);
    if (seen.has(id)) throw batchRefusal("finding_refused.duplicate_id", i);
    seen.add(id);
  });
  checkLineSizes(lines);
  return built;
}

// checkLineSizes refuses the first record, as the batch writes it, whose
// findings log line would be past MAX_LINE_BYTES (bound line_size). No
// finding the record's bounds allow comes near it; the importer judges it
// all the same.
export function checkLineSizes(records: readonly string[]): void {
  records.forEach((r, i) => {
    if (byteLength(`{"findingRecord":${r}}`) > MAX_LINE_BYTES) throw new DetectorRefusal("bound", "line_size", i);
  });
}
