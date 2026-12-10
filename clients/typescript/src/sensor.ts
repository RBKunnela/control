// What a sensor of kind observation-records needs to write lines the importer
// keeps: its descriptor read as the importer reads it, one line built from an
// ended span with the id the importer derives, and a refusal, under the
// importer's own reason, of a span whose line the importer would refuse. It
// imports nothing: the importer completes each line with the descriptor's
// source and its own arrival time.

import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import { JsonError, type JsonValue, encodeUtf8, parseJsonBytes } from "./json.ts";
import { type Decoded, type EnumType, type Schema, type Seconds, encodeMessage, enumType, formatTimestamp } from "./protojson.ts";

export const OBSERVATION_RECORDS = "observation-records";
export const RECORD_VERSION = "0.5";
export const DESCRIPTOR_VERSION = "0.1";
export const MAX_LINE_BYTES = 65536;
export const MAX_TEXT_BYTES = 256;

const MAX_DESCRIPTOR_BYTES = 65536;
const MAX_IDENTIFIER_BYTES = 128;
const MAX_HEARTBEAT_SECONDS = 604800;
const RECORDS_ID_DOMAIN = "observation-id:records:1";

export interface SensorDescriptor {
  readonly sourceId: string;
  readonly tenantId: string;
  readonly projectId: string;
  readonly trust: "TRUST_SELF_REPORTED" | "TRUST_PLATFORM";
}

// DescriptorRefusal names the descriptor member it refuses, or "descriptor"
// for bytes that are not one JSON object.
export class DescriptorRefusal extends Error {
  readonly member: string;

  constructor(member: string, why: string) {
    super(`descriptor refused: ${JSON.stringify(member)}: ${why}`);
    this.member = member;
  }
}

const DESCRIPTOR_MEMBERS: readonly string[] = [
  "schema_version", "source_id", "kind", "trust", "sampling", "heartbeat_seconds", "tenant_id", "project_id",
];

const camel = (wire: string): string => wire.replace(/_([a-z])/g, (_, c: string) => c.toUpperCase());

// A source, tenant or project id: 1 to 128 of [A-Za-z0-9._:-].
const identifier = (s: string): boolean => s.length >= 1 && s.length <= MAX_IDENTIFIER_BYTES && /^[A-Za-z0-9._:-]+$/.test(s);

// readDescriptor reads a source descriptor of kind observation-records: one
// JSON object of the eight members every kind carries, schema 0.1, a trust of
// self-reported or platform, since an unsigned descriptor may not declare
// independent trust. It throws a DescriptorRefusal naming the member. It is
// stricter than the importer in two spellings: an enum only by its name and
// heartbeat_seconds only as a JSON integer.
export function readDescriptor(bytes: Uint8Array): SensorDescriptor {
  const no = (member: string, why: string): never => {
    throw new DescriptorRefusal(member, why);
  };
  if (bytes.length > MAX_DESCRIPTOR_BYTES) no("descriptor", `over ${MAX_DESCRIPTOR_BYTES} bytes`);
  let top: JsonValue | undefined;
  try {
    top = parseJsonBytes(bytes, 8).value;
  } catch (e) {
    if (!(e instanceof JsonError)) throw e;
    no("descriptor", e.message);
  }
  if (top?.kind !== "object") return no("descriptor", "not one JSON object");
  const v = new Map<string, JsonValue>();
  for (const { key, value } of top.members) {
    const name = DESCRIPTOR_MEMBERS.find((n) => n === key || camel(n) === key);
    if (name === undefined) no(key, `not a member of a descriptor of kind ${OBSERVATION_RECORDS}`);
    else if (v.has(name)) no(name, "spelled twice");
    else if (value.kind === "null") no(name, "null");
    else v.set(name, value);
  }
  const text = (name: string): string => {
    const x = v.get(name);
    return x === undefined ? "" : x.kind === "string" ? x.value : no(name, "not a string");
  };
  if (text("schema_version") !== DESCRIPTOR_VERSION) no("schema_version", `want ${DESCRIPTOR_VERSION}`);
  if (!identifier(text("source_id"))) no("source_id", "not 1 to 128 of [A-Za-z0-9._:-]");
  if (text("kind") !== OBSERVATION_RECORDS) no("kind", `want ${OBSERVATION_RECORDS}`);
  const trust = text("trust");
  if (trust !== "TRUST_SELF_REPORTED" && trust !== "TRUST_PLATFORM") no("trust", "neither self-reported nor platform");
  if (v.has("sampling") && !["SAMPLING_COMPLETE", "SAMPLING_PARTIAL"].includes(text("sampling"))) no("sampling", "not a declared name");
  const hb = v.get("heartbeat_seconds");
  if (hb?.kind !== "number" || !/^[1-9][0-9]{0,5}$/.test(hb.literal) || Number(hb.literal) > MAX_HEARTBEAT_SECONDS) {
    no("heartbeat_seconds", `not an integer from 1 to ${MAX_HEARTBEAT_SECONDS}`);
  }
  if (!identifier(text("tenant_id"))) no("tenant_id", "not 1 to 128 of [A-Za-z0-9._:-]");
  if (!identifier(text("project_id"))) no("project_id", "not 1 to 128 of [A-Za-z0-9._:-]");
  return Object.freeze({
    sourceId: text("source_id"), tenantId: text("tenant_id"), projectId: text("project_id"),
    trust: trust as SensorDescriptor["trust"],
  });
}

// observationId is the id the importer derives for a span: "obs-" and the
// first 32 lowercase hex digits of SHA-256 over observation-id:records:1, the
// tenant, project and source ids, the trace id and the span id, each preceded
// by its length in bytes as eight big-endian bytes.
export function observationId(tenantId: string, projectId: string, sourceId: string, traceId: string, spanId: string): string {
  const h = createHash("sha256");
  for (const part of [RECORDS_ID_DOMAIN, tenantId, projectId, sourceId, traceId, spanId]) {
    const bytes = encodeUtf8(part);
    const n = Buffer.alloc(8);
    n.writeBigUInt64BE(BigInt(bytes.length));
    h.update(n);
    h.update(bytes);
  }
  return `obs-${h.digest("hex").slice(0, 32)}`;
}

const UNPRINTABLE = /[\p{Cc}\p{Cf}\p{Co}\p{Zl}\p{Zp}\p{Noncharacter_Code_Point}�]/u;
const ONLY_SPACE = /^\p{White_Space}*$/u;

// copyableText reports text a record keeps from a sensor: at most 256 bytes,
// not only white space, and no control or format character, line or
// paragraph separator, private use code point, noncharacter or U+FFFD.
export function copyableText(s: string): boolean {
  return s.isWellFormed() && Buffer.byteLength(s, "utf8") <= MAX_TEXT_BYTES && !ONLY_SPACE.test(s) && !UNPRINTABLE.test(s);
}

export interface EndedSpan {
  readonly eventTime?: Date | Seconds;
  readonly stage: string;
  readonly subject?: {
    readonly kind?: string;
    readonly name?: string;
    readonly operation?: string;
    readonly provider?: string;
    readonly serverAddress?: string;
  };
  readonly outcome?: { readonly status?: string; readonly errorType?: string };
  readonly correlation: {
    readonly traceId: string;
    readonly spanId: string;
    readonly parentSpanId?: string;
    readonly basis?: string;
    readonly runId?: string;
  };
  readonly contentAttributesDropped?: number;
}

// The importer's reasons a builder can meet, under the importer's names.
export type LineReason = "not_a_record" | "line_too_long" | "run" | "text" | "content_dropped" | "stage" | "record";

export class LineRefusal extends Error {
  readonly reason: LineReason;

  constructor(reason: LineReason, why: string) {
    super(`line refused: ${reason}: ${why}`);
    this.reason = reason;
  }
}

export interface SensorLine {
  // The line and its newline.
  readonly line: string;
  readonly observationId: string;
}

const Stage = enumType(["STAGE_UNSPECIFIED", "STAGE_PROPOSED", "STAGE_STARTED", "STAGE_COMPLETED", "STAGE_FAILED", "STAGE_INDIRECT"]);
const SubjectKind = enumType([
  "SUBJECT_KIND_UNSPECIFIED", "SUBJECT_KIND_TOOL", "SUBJECT_KIND_MODEL", "SUBJECT_KIND_AGENT", "SUBJECT_KIND_CONNECTION",
  "SUBJECT_KIND_PROCESS",
]);
const Status = enumType(["STATUS_UNSPECIFIED", "STATUS_UNSET", "STATUS_OK", "STATUS_ERROR"]);
const Basis = enumType(["BASIS_UNSPECIFIED", "BASIS_NONE", "BASIS_CLAIMED", "BASIS_JOINED", "BASIS_BOUND"]);

const str = (json: string) => ({ json, kind: "string" as const });
const enm = (json: string, enumType: EnumType) => ({ json, kind: "enum" as const, enumType });
const msg = (json: string, message: Schema) => ({ json, kind: "message" as const, message });

const SUBJECT: Schema = [enm("kind", SubjectKind), str("name"), str("operation"), str("provider"), str("serverAddress")];
const OUTCOME: Schema = [enm("status", Status), str("errorType")];
const CORRELATION: Schema = [enm("basis", Basis), str("runId"), str("traceId"), str("spanId"), str("parentSpanId")];
const OBSERVATION: Schema = [
  str("schemaVersion"), str("observationId"), str("tenantId"), str("projectId"), { json: "eventTime", kind: "timestamp" },
  enm("stage", Stage), msg("subject", SUBJECT), msg("outcome", OUTCOME), msg("correlation", CORRELATION),
];
const RECORD: Schema = [msg("observation", OBSERVATION)];

const SPAN_KEYS = ["eventTime", "stage", "subject", "outcome", "correlation", "contentAttributesDropped"];
const SUBJECT_KEYS = ["kind", "name", "operation", "provider", "serverAddress"];
const OUTCOME_KEYS = ["status", "errorType"];
const CORRELATION_KEYS = ["traceId", "spanId", "parentSpanId", "basis", "runId"];

const nonZeroHex = (s: string, n: number): boolean => s.length === n && /^[0-9a-f]+$/.test(s) && /[^0]/.test(s);

type Fields = { readonly [k: string]: unknown };

// fields reads one level of the span as the record's members: an object of
// the keys given, each a string, or the record could not hold it.
function fields(v: unknown, keys: readonly string[], types: Record<string, EnumType>, what: string): Decoded | undefined {
  const no = (why: string): never => {
    throw new LineRefusal("not_a_record", `${what}: ${why}`);
  };
  if (v === undefined) return undefined;
  if (typeof v !== "object" || v === null || Array.isArray(v)) return no("not an object");
  const out: Decoded = {};
  for (const [k, x] of Object.entries(v as Fields)) {
    if (!keys.includes(k)) no(`${k} is not a member of the record`);
    if (x === undefined) continue;
    if (typeof x !== "string") no(`${k} is not a string`);
    const t = types[k];
    if (t === undefined) out[k] = x;
    else if (t.values.has(x as string)) out[k] = t.values.get(x as string);
    else no(`${k} is not a declared name`);
  }
  return Object.values(out).some((x) => x !== "" && x !== 0) ? out : undefined;
}

function eventTime(t: Date | Seconds | undefined): Seconds | undefined {
  if (t === undefined) return undefined;
  let s: Seconds;
  if (t instanceof Date) {
    const ms = t.getTime();
    if (!Number.isSafeInteger(ms)) throw new LineRefusal("not_a_record", "eventTime is not a time");
    s = { seconds: BigInt(Math.floor(ms / 1000)), nanos: (((ms % 1000) + 1000) % 1000) * 1e6 };
  } else {
    s = t;
  }
  if (typeof s.seconds !== "bigint" || !Number.isInteger(s.nanos)) throw new LineRefusal("not_a_record", "eventTime is not a time");
  try {
    formatTimestamp(s);
    return { seconds: s.seconds, nanos: s.nanos };
  } catch {
    throw new LineRefusal("not_a_record", "eventTime is out of a timestamp's range");
  }
}

// buildLine writes one ended span as the line of one observation record and
// returns it with the id the importer derives. It throws a LineRefusal, under
// the importer's reason in the importer's order, for a span whose line the
// importer would refuse; the tenant, project and source are the
// descriptor's, so no line it writes is refused for them.
export function buildLine(d: SensorDescriptor, span: EndedSpan): SensorLine {
  if (typeof span !== "object" || span === null) throw new LineRefusal("not_a_record", "the span is not an object");
  for (const k of Object.keys(span)) {
    if (!SPAN_KEYS.includes(k)) throw new LineRefusal("not_a_record", `${k} is not a member of the record`);
  }
  if (typeof span.stage !== "string" || !Stage.values.has(span.stage)) throw new LineRefusal("not_a_record", "stage is not a declared name");
  const dropped = span.contentAttributesDropped ?? 0;
  if (!Number.isInteger(dropped) || dropped < 0 || dropped > 0xffffffff) {
    throw new LineRefusal("not_a_record", "contentAttributesDropped is not a uint32");
  }
  const subject = fields(span.subject, SUBJECT_KEYS, { kind: SubjectKind }, "subject");
  const outcome = fields(span.outcome, OUTCOME_KEYS, { status: Status }, "outcome");
  const corr = fields(span.correlation, CORRELATION_KEYS, { basis: Basis }, "correlation") ?? {};
  const traceId = (corr.traceId as string | undefined) ?? "";
  const spanId = (corr.spanId as string | undefined) ?? "";
  const id = observationId(d.tenantId, d.projectId, d.sourceId, traceId, spanId);
  const o: Decoded = {
    schemaVersion: RECORD_VERSION, observationId: id, tenantId: d.tenantId, projectId: d.projectId,
    eventTime: eventTime(span.eventTime), stage: Stage.values.get(span.stage), subject, outcome, correlation: corr,
  };
  const line = `${encodeMessage({ observation: o }, RECORD)}\n`;
  if (Buffer.byteLength(line, "utf8") - 1 > MAX_LINE_BYTES) throw new LineRefusal("line_too_long", `over ${MAX_LINE_BYTES} bytes`);
  const basis = (corr.basis as number | undefined) ?? 0;
  if (((corr.runId as string | undefined) ?? "") !== "" || (basis !== 0 && basis !== Basis.values.get("BASIS_NONE"))) {
    throw new LineRefusal("run", "an observation of this kind names no run");
  }
  const texts = [subject?.name, subject?.operation, subject?.provider, subject?.serverAddress, outcome?.errorType];
  if (texts.some((t) => typeof t === "string" && t !== "" && !copyableText(t))) throw new LineRefusal("text", "not printable text");
  if (dropped !== 0) throw new LineRefusal("content_dropped", "only the sensor could have counted it, and nothing checks it");
  if (span.stage !== "STAGE_COMPLETED" && span.stage !== "STAGE_FAILED") throw new LineRefusal("stage", "not an ended span");
  const kind = subject?.kind;
  if (kind === SubjectKind.values.get("SUBJECT_KIND_CONNECTION") || kind === SubjectKind.values.get("SUBJECT_KIND_PROCESS")) {
    throw new LineRefusal("record", "a connection or a process is not a span");
  }
  const parent = (corr.parentSpanId as string | undefined) ?? "";
  if (!nonZeroHex(traceId, 32) || !nonZeroHex(spanId, 16) || (parent !== "" && !nonZeroHex(parent, 16))) {
    throw new LineRefusal("record", "a trace id of 32 or a span id of 16 lowercase hex digits, not all zeros, is missing");
  }
  return Object.freeze({ line, observationId: id });
}
