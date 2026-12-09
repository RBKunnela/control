// A strict reader of one JSON document (RFC 8259). It keeps what JSON.parse
// throws away and both contracts need: the literal a number was written as,
// a refusal of a repeated member name, a refusal of an unpaired surrogate,
// a bound on nesting, and where each value starts and ends in the text.

export type JsonValue =
  | { kind: "null"; start: number; end: number }
  | { kind: "bool"; value: boolean; start: number; end: number }
  | { kind: "number"; literal: string; start: number; end: number }
  | { kind: "string"; value: string; start: number; end: number }
  | { kind: "array"; items: JsonValue[]; start: number; end: number }
  | { kind: "object"; members: JsonMember[]; start: number; end: number };

export interface JsonMember {
  key: string;
  value: JsonValue;
}

export class JsonError extends Error {}

const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const encoder = new TextEncoder();

// ignoreBOM keeps a leading U+FEFF in the text, where the grammar refuses it:
// a reader that strips it would read a document this one does not.
export function decodeUtf8(bytes: Uint8Array): string {
  try {
    return decoder.decode(bytes);
  } catch {
    throw new JsonError("the input is not valid UTF-8");
  }
}

export function encodeUtf8(text: string): Uint8Array {
  return encoder.encode(text);
}

export function parseJsonBytes(bytes: Uint8Array, maxDepth: number): { text: string; value: JsonValue } {
  const text = decodeUtf8(bytes);
  return { text, value: parseJson(text, maxDepth) };
}

// maxDepth counts containers: [] is one, [[]] two.
export function parseJson(text: string, maxDepth: number): JsonValue {
  const p = new Parser(text, maxDepth);
  p.space();
  const value = p.value(0);
  p.space();
  if (p.pos !== text.length) {
    throw new JsonError(`trailing data at offset ${p.pos}`);
  }
  return value;
}

const NUMBER = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;

class Parser {
  text: string;
  pos = 0;
  maxDepth: number;

  constructor(text: string, maxDepth: number) {
    this.text = text;
    this.maxDepth = maxDepth;
  }

  fail(what: string): never {
    throw new JsonError(`${what} at offset ${this.pos}`);
  }

  space(): void {
    const t = this.text;
    while (this.pos < t.length) {
      const c = t.charCodeAt(this.pos);
      if (c !== 0x20 && c !== 0x09 && c !== 0x0a && c !== 0x0d) {
        return;
      }
      this.pos++;
    }
  }

  value(depth: number): JsonValue {
    const start = this.pos;
    const c = this.text[this.pos];
    switch (c) {
      case "{":
        return this.object(depth, start);
      case "[":
        return this.array(depth, start);
      case '"':
        return { kind: "string", value: this.string(), start, end: this.pos };
      case "t":
        this.word("true");
        return { kind: "bool", value: true, start, end: this.pos };
      case "f":
        this.word("false");
        return { kind: "bool", value: false, start, end: this.pos };
      case "n":
        this.word("null");
        return { kind: "null", start, end: this.pos };
    }
    NUMBER.lastIndex = this.pos;
    const m = NUMBER.exec(this.text);
    if (m === null) {
      this.fail(c === undefined ? "unexpected end of input" : "unexpected character");
    }
    this.pos += m[0].length;
    return { kind: "number", literal: m[0], start, end: this.pos };
  }

  word(w: string): void {
    if (!this.text.startsWith(w, this.pos)) {
      this.fail("unexpected character");
    }
    this.pos += w.length;
  }

  enter(depth: number): number {
    if (depth + 1 > this.maxDepth) {
      this.fail(`more than ${this.maxDepth} nested containers`);
    }
    return depth + 1;
  }

  array(depth: number, start: number): JsonValue {
    const level = this.enter(depth);
    this.pos++;
    const items: JsonValue[] = [];
    this.space();
    if (this.text[this.pos] === "]") {
      this.pos++;
      return { kind: "array", items, start, end: this.pos };
    }
    for (;;) {
      this.space();
      items.push(this.value(level));
      this.space();
      const c = this.text[this.pos++];
      if (c === "]") {
        return { kind: "array", items, start, end: this.pos };
      }
      if (c !== ",") {
        this.pos--;
        this.fail("expected , or ]");
      }
    }
  }

  object(depth: number, start: number): JsonValue {
    const level = this.enter(depth);
    this.pos++;
    const members: JsonMember[] = [];
    const seen = new Set<string>();
    this.space();
    if (this.text[this.pos] === "}") {
      this.pos++;
      return { kind: "object", members, start, end: this.pos };
    }
    for (;;) {
      this.space();
      if (this.text[this.pos] !== '"') {
        this.fail("expected a member name");
      }
      const key = this.string();
      if (seen.has(key)) {
        this.fail(`member ${members.length} repeats an earlier name`);
      }
      seen.add(key);
      this.space();
      if (this.text[this.pos++] !== ":") {
        this.pos--;
        this.fail("expected :");
      }
      this.space();
      members.push({ key, value: this.value(level) });
      this.space();
      const c = this.text[this.pos++];
      if (c === "}") {
        return { kind: "object", members, start, end: this.pos };
      }
      if (c !== ",") {
        this.pos--;
        this.fail("expected , or }");
      }
    }
  }

  string(): string {
    const t = this.text;
    this.pos++;
    let out = "";
    let run = this.pos;
    for (;;) {
      if (this.pos >= t.length) {
        this.fail("unterminated string");
      }
      const c = t.charCodeAt(this.pos);
      if (c === 0x22) {
        out += t.slice(run, this.pos);
        this.pos++;
        return out;
      }
      if (c < 0x20) {
        this.fail("control character in a string");
      }
      if (c >= 0xd800 && c <= 0xdfff) {
        const next = t.charCodeAt(this.pos + 1);
        if (c > 0xdbff || !(next >= 0xdc00 && next <= 0xdfff)) {
          this.fail("unpaired surrogate in a string");
        }
        this.pos += 2;
        continue;
      }
      if (c !== 0x5c) {
        this.pos++;
        continue;
      }
      out += t.slice(run, this.pos);
      out += this.escape();
      run = this.pos;
    }
  }

  escape(): string {
    const e = this.text[this.pos + 1];
    const simple: Record<string, string> = { '"': '"', "\\": "\\", "/": "/", b: "\b", f: "\f", n: "\n", r: "\r", t: "\t" };
    if (e !== undefined && Object.hasOwn(simple, e)) {
      this.pos += 2;
      return simple[e];
    }
    if (e !== "u") {
      this.fail("unknown escape");
    }
    const high = this.unit();
    if (high < 0xd800 || high > 0xdfff) {
      return String.fromCharCode(high);
    }
    if (high > 0xdbff || this.text[this.pos] !== "\\" || this.text[this.pos + 1] !== "u") {
      this.fail("unpaired surrogate escape");
    }
    const low = this.unit();
    if (low < 0xdc00 || low > 0xdfff) {
      this.fail("unpaired surrogate escape");
    }
    return String.fromCharCode(high, low);
  }

  // unit reads \uXXXX at the cursor.
  unit(): number {
    const hex = this.text.slice(this.pos + 2, this.pos + 6);
    if (!/^[0-9A-Fa-f]{4}$/.test(hex)) {
      this.fail("malformed \\u escape");
    }
    this.pos += 6;
    return parseInt(hex, 16);
  }
}
