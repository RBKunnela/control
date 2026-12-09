// A strict reader and a writer of the protobuf JSON mapping for the messages
// this client reads, described by plain schemas. A member the schema does not
// declare is refused, never dropped.

import { Buffer } from "node:buffer";
import type { JsonValue } from "./json.ts";

export class ProtoJsonError extends Error {}

export type Kind = "string" | "bool" | "int64" | "bytes" | "enum" | "message" | "timestamp" | "duration" | "map";

export interface EnumType {
  readonly names: ReadonlyMap<number, string>;
  readonly values: ReadonlyMap<string, number>;
}

export interface Field {
  readonly json: string;
  readonly kind: Kind;
  readonly repeated?: boolean;
  readonly enumType?: EnumType;
  readonly message?: Schema;
  readonly mapValue?: "string" | "int64";
}

export type Schema = readonly Field[];

// A decoded message: each present field under its JSON name. An enum is its
// number, an int64 a bigint, bytes a Uint8Array, a Timestamp or a Duration
// seconds and nanos, a map a Map.
export type Decoded = { [json: string]: unknown };

export interface Seconds {
  seconds: bigint;
  nanos: number;
}

// How lenient the reader is. ANSWER reads only the form a receiver writes;
// ENVELOPE reads what protojson accepts for an action envelope.
export interface Mode {
  readonly protoNames: boolean;
  readonly nullIsAbsent: boolean;
  readonly int64Numbers: boolean;
  readonly timestampOffsets: boolean;
}

export const ANSWER: Mode = { protoNames: false, nullIsAbsent: false, int64Numbers: false, timestampOffsets: false };
export const ENVELOPE: Mode = { protoNames: true, nullIsAbsent: true, int64Numbers: true, timestampOffsets: true };

export function enumType(names: readonly string[]): EnumType {
  return {
    names: new Map(names.map((n, i) => [i, n])),
    values: new Map(names.map((n, i) => [n, i])),
  };
}

export function protoName(json: string): string {
  return json.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`);
}

const INTEGER = /^-?(?:0|[1-9][0-9]*)$/;
const INT64_MAX = 9223372036854775807n;
const INT32_MAX = 2147483647n;
const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const TIMESTAMP = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?(Z|[+-][0-9]{2}:[0-9]{2})$/;
const DURATION = /^(-?)(0|[1-9][0-9]*)(?:\.([0-9]{1,9}))?s$/;
const DURATION_MAX = 315576000000n;
// 0001-01-01T00:00:00Z and 9999-12-31T23:59:59Z, the range a Timestamp holds.
const TIMESTAMP_MIN = -62135596800n;
const TIMESTAMP_MAX = 253402300799n;

export function decodeMessage(node: JsonValue, schema: Schema, mode: Mode, at = ""): Decoded {
  if (node.kind !== "object") {
    throw new ProtoJsonError(`${at || "the body"}: a ${node.kind} where a message belongs`);
  }
  const out: Decoded = {};
  const seen = new Set<string>();
  for (const { key, value } of node.members) {
    const field = schema.find((f) => f.json === key || (mode.protoNames && protoName(f.json) === key));
    if (field === undefined) {
      throw new ProtoJsonError(`${at}: a member the message does not declare`);
    }
    const path = `${at}/${field.json}`;
    if (seen.has(field.json)) {
      throw new ProtoJsonError(`${path}: the member appears twice`);
    }
    seen.add(field.json);
    if (value.kind === "null") {
      if (!mode.nullIsAbsent) {
        throw new ProtoJsonError(`${path}: null`);
      }
      continue;
    }
    out[field.json] = decodeField(value, field, mode, path);
  }
  return out;
}

function decodeField(node: JsonValue, field: Field, mode: Mode, at: string): unknown {
  if (field.repeated) {
    if (node.kind !== "array") {
      throw new ProtoJsonError(`${at}: a ${node.kind} where a list belongs`);
    }
    return node.items.map((item, i) => decodeSingle(item, field, mode, `${at}/${i}`));
  }
  if (field.kind === "map") {
    if (node.kind !== "object") {
      throw new ProtoJsonError(`${at}: a ${node.kind} where a map belongs`);
    }
    const m = new Map<string, unknown>();
    for (const { key, value } of node.members) {
      const kind = field.mapValue === "int64" ? "int64" : "string";
      m.set(key, decodeSingle(value, { json: field.json, kind }, mode, `${at}/${key}`));
    }
    return m;
  }
  return decodeSingle(node, field, mode, at);
}

function decodeSingle(node: JsonValue, field: Field, mode: Mode, at: string): unknown {
  const wrong = (): never => {
    throw new ProtoJsonError(`${at}: a ${node.kind} is not a ${field.kind}`);
  };
  switch (field.kind) {
    case "string":
      return node.kind === "string" ? node.value : wrong();
    case "bool":
      return node.kind === "bool" ? node.value : wrong();
    case "enum":
      return decodeEnum(node, field.enumType as EnumType, at);
    case "int64":
      if (node.kind === "string" || (node.kind === "number" && mode.int64Numbers)) {
        return decodeInt64(node.kind === "string" ? node.value : node.literal, at);
      }
      return wrong();
    case "bytes":
      return node.kind === "string" ? decodeBytes(node.value, at) : wrong();
    case "timestamp":
      return node.kind === "string" ? decodeTimestamp(node.value, mode, at) : wrong();
    case "duration":
      return node.kind === "string" ? decodeDuration(node.value, at) : wrong();
    case "message":
      return decodeMessage(node, field.message as Schema, mode, at);
    case "map":
      return wrong();
  }
}

function decodeEnum(node: JsonValue, type: EnumType, at: string): number {
  if (node.kind === "string") {
    const n = type.values.get(node.value);
    if (n === undefined) {
      throw new ProtoJsonError(`${at}: a name the enum does not declare`);
    }
    return n;
  }
  if (node.kind === "number" && INTEGER.test(node.literal)) {
    const n = BigInt(node.literal);
    if (n <= INT32_MAX && n >= -INT32_MAX - 1n) {
      return Number(n);
    }
  }
  throw new ProtoJsonError(`${at}: neither a declared name nor an integer in int32 range`);
}

function decodeInt64(text: string, at: string): bigint {
  if (INTEGER.test(text)) {
    const n = BigInt(text);
    if (n <= INT64_MAX && n >= -INT64_MAX - 1n) {
      return n;
    }
  }
  throw new ProtoJsonError(`${at}: not a decimal int64`);
}

// Padded standard base64 whose unused bits are zero: the one spelling of
// given bytes, so two readers never decode one text two ways.
function decodeBytes(text: string, at: string): Uint8Array {
  if (BASE64.test(text)) {
    const bytes = Buffer.from(text, "base64");
    if (bytes.toString("base64") === text) {
      return new Uint8Array(bytes);
    }
  }
  throw new ProtoJsonError(`${at}: not padded standard base64`);
}

export function encodeBytes(bytes: Uint8Array): string {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("base64");
}

function daysFromCivil(y: number, m: number, d: number): number {
  const yy = m <= 2 ? y - 1 : y;
  const era = Math.floor(yy / 400);
  const yoe = yy - era * 400;
  const doy = Math.floor((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5) + d - 1;
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
  return era * 146097 + doe - 719468;
}

function daysInMonth(y: number, m: number): number {
  const leap = (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
  return [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][m - 1];
}

function decodeTimestamp(text: string, mode: Mode, at: string): Seconds {
  const m = TIMESTAMP.exec(text);
  const bad = (): never => {
    throw new ProtoJsonError(`${at}: not an RFC 3339 timestamp in range`);
  };
  if (m === null || (m[8] !== "Z" && !mode.timestampOffsets)) {
    return bad();
  }
  const [y, mo, d, h, mi, s] = m.slice(1, 7).map(Number);
  if (y < 1 || mo < 1 || mo > 12 || d < 1 || d > daysInMonth(y, mo) || h > 23 || mi > 59 || s > 59) {
    return bad();
  }
  let offset = 0;
  if (m[8] !== "Z") {
    const oh = Number(m[8].slice(1, 3));
    const om = Number(m[8].slice(4, 6));
    if (oh > 23 || om > 59) {
      return bad();
    }
    offset = (m[8][0] === "-" ? -1 : 1) * (oh * 3600 + om * 60);
  }
  const seconds = BigInt(daysFromCivil(y, mo, d) * 86400 + h * 3600 + mi * 60 + s - offset);
  if (seconds < TIMESTAMP_MIN || seconds > TIMESTAMP_MAX) {
    return bad();
  }
  return { seconds, nanos: Number((m[7] ?? "").padEnd(9, "0")) };
}

function decodeDuration(text: string, at: string): Seconds {
  const m = DURATION.exec(text);
  if (m !== null) {
    const seconds = BigInt(m[2]);
    if (seconds <= DURATION_MAX) {
      const nanos = Number((m[3] ?? "").padEnd(9, "0"));
      return m[1] === "-" ? { seconds: -seconds, nanos: -nanos } : { seconds, nanos };
    }
  }
  throw new ProtoJsonError(`${at}: not a duration of decimal seconds in range`);
}

// formatTimestamp writes RFC 3339 with Z and 0, 3, 6 or 9 fractional digits,
// as protojson does.
export function formatTimestamp(t: Seconds): string {
  if (t.seconds < TIMESTAMP_MIN || t.seconds > TIMESTAMP_MAX || t.nanos < 0 || t.nanos > 999999999) {
    throw new ProtoJsonError("a timestamp out of range");
  }
  const day = Number(t.seconds / 86400n - (t.seconds % 86400n < 0n ? 1n : 0n));
  const rest = Number(t.seconds - BigInt(day) * 86400n);
  const z = day + 719468;
  const era = Math.floor(z / 146097);
  const doe = z - era * 146097;
  const yoe = Math.floor((doe - Math.floor(doe / 1460) + Math.floor(doe / 36524) - Math.floor(doe / 146096)) / 365);
  const doy = doe - (365 * yoe + Math.floor(yoe / 4) - Math.floor(yoe / 100));
  const mp = Math.floor((5 * doy + 2) / 153);
  const d = doy - Math.floor((153 * mp + 2) / 5) + 1;
  const mo = mp < 10 ? mp + 3 : mp - 9;
  const y = yoe + era * 400 + (mo <= 2 ? 1 : 0);
  const p = (n: number, w: number) => String(n).padStart(w, "0");
  let frac = "";
  if (t.nanos !== 0) {
    const nine = p(t.nanos, 9);
    frac = `.${t.nanos % 1000000 === 0 ? nine.slice(0, 3) : t.nanos % 1000 === 0 ? nine.slice(0, 6) : nine}`;
  }
  const hms = `${p(Math.floor(rest / 3600), 2)}:${p(Math.floor(rest / 60) % 60, 2)}:${p(rest % 60, 2)}`;
  return `${p(y, 4)}-${p(mo, 2)}-${p(d, 2)}T${hms}${frac}Z`;
}

function isZero(v: unknown): boolean {
  return v === "" || v === false || v === 0 || v === 0n || (v instanceof Uint8Array && v.length === 0) || (Array.isArray(v) && v.length === 0) || (v instanceof Map && v.size === 0);
}

// encodeMessage writes msg as protojson does: fields under their JSON names
// in the schema's order, a field at its zero value left out.
export function encodeMessage(msg: Decoded, schema: Schema): string {
  const parts: string[] = [];
  for (const field of schema) {
    const v = msg[field.json];
    if (v === undefined || (field.kind !== "message" && isZero(v))) {
      continue;
    }
    const one = (x: unknown) => encodeSingle(x, field);
    const text = field.repeated ? `[${(v as unknown[]).map(one).join(",")}]` : one(v);
    parts.push(`${JSON.stringify(field.json)}:${text}`);
  }
  return `{${parts.join(",")}}`;
}

function encodeSingle(v: unknown, field: Field): string {
  switch (field.kind) {
    case "string":
    case "bool":
      return JSON.stringify(v);
    case "enum": {
      const name = (field.enumType as EnumType).names.get(v as number);
      return name === undefined ? String(v) : JSON.stringify(name);
    }
    case "int64":
      return `"${v as bigint}"`;
    case "bytes":
      return `"${encodeBytes(v as Uint8Array)}"`;
    case "timestamp":
      return `"${formatTimestamp(v as Seconds)}"`;
    case "message":
      return encodeMessage(v as Decoded, field.message as Schema);
    case "duration":
    case "map":
      throw new ProtoJsonError(`writing a ${field.kind} is not supported`);
  }
}
