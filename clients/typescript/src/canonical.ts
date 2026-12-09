// The canonical JSON form of testdata/digest/README.md: RFC 8785, restricted
// so that a second implementation cannot silently differ. Input it cannot
// reproduce is refused, never approximated.

import { foldKey } from "./casefold.ts";
import { type JsonValue, JsonError, encodeUtf8, parseJsonBytes } from "./json.ts";

export class CanonError extends Error {}

export const MAX_ARGUMENTS_BYTES = 65536;
export const MAX_DEPTH = 32;
const MAX_SAFE = 9007199254740991n;

// Already canonical text, written as it stands.
export class Raw {
  text: string;
  constructor(text: string) {
    this.text = text;
  }
}

export type CanonValue = string | CanonValue[] | Map<string, CanonValue> | Raw;

const INTEGER = /^-?(?:0|[1-9][0-9]*)$/;
const LITERAL = /^(-?)(0|[1-9][0-9]*)(?:\.([0-9]+))?(?:[eE]([+-]?[0-9]+))?$/;

// numberText is the canonical text of a number literal: the double it denotes
// as Number::toString writes it, accepted only when that double is exactly
// the value written and its magnitude is at most 2^53 - 1.
export function numberText(literal: string): string {
  if (INTEGER.test(literal)) {
    const n = BigInt(literal);
    if (n > MAX_SAFE || n < -MAX_SAFE) {
      throw new CanonError("an integer outside the JSON-safe range");
    }
    return n.toString();
  }
  const m = LITERAL.exec(literal);
  if (m === null) {
    throw new CanonError("not a JSON number literal");
  }
  const [, sign, whole, fraction = "", exponent = "0"] = m;
  const all = (whole + fraction).replace(/^0+/, "");
  if (all === "") {
    return "0";
  }
  const digits = all.replace(/0+$/, "");
  const exp = BigInt(exponent) - BigInt(fraction.length) + BigInt(all.length - digits.length);
  // A double's shortest decimal has at most 17 digits, and the point of
  // every finite nonzero double lies within these bounds; past them the
  // literal cannot be one exactly, and Number() is exact only up to 20 digits.
  const point = exp + BigInt(digits.length);
  if (digits.length > 17 || point > 400n || point < -400n) {
    throw new CanonError("a number that is not exactly the shortest decimal of a double");
  }
  const f = Number(`${sign}0.${digits}e${point}`);
  if (!Number.isFinite(f) || f === 0 || Math.abs(f) > Number.MAX_SAFE_INTEGER) {
    throw new CanonError("a number outside the JSON-safe range or the range of a double");
  }
  const shortest = decimalOf(String(Math.abs(f)));
  if (shortest.digits !== digits || shortest.exp !== exp) {
    throw new CanonError("a number that is not exactly the shortest decimal of a double");
  }
  return String(f);
}

function decimalOf(text: string): { digits: string; exp: bigint } {
  const m = LITERAL.exec(text);
  if (m === null) {
    throw new CanonError("the runtime wrote a number this form cannot read");
  }
  const [, , whole, fraction = "", exponent = "0"] = m;
  const all = (whole + fraction).replace(/^0+/, "");
  const digits = all.replace(/0+$/, "");
  return { digits, exp: BigInt(exponent) - BigInt(fraction.length) + BigInt(all.length - digits.length) };
}

const NAMED: Record<string, string> = { '"': '\\"', "\\": "\\\\", "\b": "\\b", "\t": "\\t", "\n": "\\n", "\f": "\\f", "\r": "\\r" };

// quote escapes as RFC 8785 section 3.2.2.2 does: the seven named escapes,
// lower-case \u00hh for the other C0 controls, everything else literal.
export function quote(s: string): string {
  const body = s.replace(/["\\\u0000-\u001f]/g, (c) => NAMED[c] ?? `\\u00${c.charCodeAt(0).toString(16).padStart(2, "0")}`);
  return `"${body}"`;
}

// sortUnits sorts as arrays of UTF-16 code units, which is how JavaScript
// compares two strings; it is not code point order above the BMP.
export function sortUnits(values: string[]): string[] {
  return values.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

function refuseFolded(keys: Iterable<string>): void {
  const seen = new Set<string>();
  for (const key of keys) {
    const fold = foldKey(key);
    if (seen.has(fold)) {
      throw new CanonError("two member names in one object fold together");
    }
    seen.add(fold);
  }
}

export function encodeCanonical(v: CanonValue): string {
  if (typeof v === "string") {
    return quote(v);
  }
  if (v instanceof Raw) {
    return v.text;
  }
  if (Array.isArray(v)) {
    return `[${v.map(encodeCanonical).join(",")}]`;
  }
  refuseFolded(v.keys());
  const keys = sortUnits([...v.keys()]);
  return `{${keys.map((k) => `${quote(k)}:${encodeCanonical(v.get(k) as CanonValue)}`).join(",")}}`;
}

function encodeDocument(node: JsonValue): string {
  switch (node.kind) {
    case "null":
      return "null";
    case "bool":
      return node.value ? "true" : "false";
    case "number":
      return numberText(node.literal);
    case "string":
      return quote(node.value);
    case "array":
      return `[${node.items.map(encodeDocument).join(",")}]`;
    case "object": {
      refuseFolded(node.members.map((m) => m.key));
      const byKey = new Map(node.members.map((m) => [m.key, m.value]));
      const keys = sortUnits([...byKey.keys()]);
      return `{${keys.map((k) => `${quote(k)}:${encodeDocument(byKey.get(k) as JsonValue)}`).join(",")}}`;
    }
  }
}

// canonicalJson canonicalizes one JSON document, its containers counted from
// its own root.
export function canonicalJson(bytes: Uint8Array): string {
  let parsed: JsonValue;
  try {
    parsed = parseJsonBytes(bytes, MAX_DEPTH).value;
  } catch (e) {
    if (e instanceof JsonError) {
      throw new CanonError(e.message);
    }
    throw e;
  }
  return encodeDocument(parsed);
}

// canonicalArguments is the arguments document as the digest and the
// arguments hash hold it: {} when absent (no bytes at all), refused when it is
// over the bound or the literal null.
export function canonicalArguments(bytes: Uint8Array): string {
  if (bytes.length > MAX_ARGUMENTS_BYTES) {
    throw new CanonError(`the arguments are ${bytes.length} bytes, over the limit of ${MAX_ARGUMENTS_BYTES}`);
  }
  if (bytes.length === 0) {
    return "{}";
  }
  const text = canonicalJson(bytes);
  if (text === "null") {
    throw new CanonError("the arguments document is null; absent arguments are no bytes");
  }
  return text;
}

export function utf8(text: string): Uint8Array {
  return encodeUtf8(text);
}
