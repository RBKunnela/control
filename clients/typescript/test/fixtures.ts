// Reads the shared fixtures in place, from the repository's testdata or from
// the directory TS_CLIENT_TESTDATA names, and lists every golden, literal,
// case and vector a run must cover. A missing or empty fixture directory, or
// an index that disagrees with the files, throws.

import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { type JsonValue, encodeUtf8, parseJsonBytes } from "../src/json.ts";

export function testdata(): string {
  return process.env.TS_CLIENT_TESTDATA ?? fileURLToPath(new URL("../../../testdata/", import.meta.url));
}

export const digestDir = () => join(testdata(), "digest");
export const enforceDir = () => join(testdata(), "enforce");
export const formatsDir = () => join(testdata(), "formats");

// Every read, parse and verify function src exports: the fixture directory
// of testdata/formats whose format it reads, or why it runs none.
export const SRC_READERS: Readonly<Record<string, { reads: string } | { none: string }>> = {
  readNotice: { reads: "notifier" },
  readIncidentPackage: { reads: "incident-package" },
  parseLine: { reads: "stop-list" },
  parseRoute: { reads: "reaction-route" },
  parseEnvelope: { reads: "signed-envelope" },
  readDescriptor: { reads: "source-descriptor" },
  readDescriptorFile: { reads: "detector-descriptor" },
  verifyLift: { reads: "lift" },
  readSignedLift: { reads: "lift" },
  readEnvelope: { none: "an action envelope of the v1 wire contract, which the digest goldens hold; the wire-messages fixtures are evidence events, which this client does not read" },
  verifyPae: { none: "a signature over bytes, no format of its own" },
  parseJsonBytes: { none: "JSON text, which every format here is read through" },
  parseJson: { none: "JSON text, which every format here is read through" },
  verifyRoute: { none: "a route's signature under a key the plane holds; parseRoute reads the reaction-route fixtures" },
  verifySignedRoute: { none: "a signed route's operator, which takes a voucher no fixture holds; parseRoute reads the reaction-route fixtures" },
  readHeaderBody: { none: "a signed stop list header's body, a member of the stop list lines parseLine reads" },
  readObject: { none: "one strict JSON object, the first step of the route and lift readers" },
  readBytes: { none: "one strict JSON object, the first step of the route and lift readers" },
  readDoc: { none: "one document of a kind, the step of the route and lift readers that checks it" },
  readScope: { none: "a route rule's scope member" },
};

// The fixture directories of testdata/formats whose format this client reads.
export const FORMAT_READERS: readonly string[] = [
  ...new Set(Object.values(SRC_READERS).flatMap((r) => ("reads" in r ? [r.reads] : []))),
].sort();

// A fixture document read strictly: a repeated member name is refused.
export interface Doc {
  text: string;
  value: JsonValue;
}

export function readDoc(path: string): Doc {
  return parseJsonBytes(readFileSync(path), 64);
}

export function member(doc: Doc, node: JsonValue, key: string): JsonValue | undefined {
  return node.kind === "object" ? node.members.find((m) => m.key === key)?.value : undefined;
}

// raw is the bytes a value was written as in the document.
export function raw(doc: Doc, node: JsonValue): Uint8Array {
  return encodeUtf8(doc.text.slice(node.start, node.end));
}

// plain converts a value to JavaScript, refusing a member name outside
// allowed at any depth except inside a member free names.
export function plain(node: JsonValue, allowed?: ReadonlySet<string>, free?: ReadonlySet<string>): unknown {
  switch (node.kind) {
    case "null":
      return null;
    case "bool":
      return node.value;
    case "number":
      return Number(node.literal);
    case "string":
      return node.value;
    case "array":
      return node.items.map((i) => plain(i, allowed, free));
    case "object": {
      const out: Record<string, unknown> = Object.create(null);
      for (const m of node.members) {
        if (allowed !== undefined && !allowed.has(m.key)) {
          throw new Error(`member ${JSON.stringify(m.key)} is not part of the fixture format`);
        }
        out[m.key] = free?.has(m.key) ? plain(m.value) : plain(m.value, allowed, free);
      }
      return out;
    }
  }
}

export function readLines(path: string): Doc[] {
  const text = readFileSync(path, "utf8");
  const lines = text.replace(/\n$/, "").split("\n");
  if (text === "" || lines.some((l) => l === "")) {
    throw new Error(`${path} is empty or holds an empty line`);
  }
  return lines.map((l) => parseJsonBytes(encodeUtf8(l), 64));
}

function list(dir: string): string[] {
  const names = readdirSync(dir).sort();
  if (names.length === 0) {
    throw new Error(`${dir} is empty`);
  }
  return names;
}

// The digest fixtures: the files the README's table names, which must be
// exactly the JSON files of the directory.
export function digestFiles(): string[] {
  const readme = readFileSync(join(digestDir(), "README.md"), "utf8");
  const named = [...readme.matchAll(/^\| `([a-z_]+\.json)` \|/gm)].map((m) => m[1]).sort();
  const present = list(digestDir()).filter((n) => n.endsWith(".json"));
  if (named.length === 0 || named.join() !== present.join()) {
    throw new Error(`the README's table names ${named.join(" ")}, the directory holds ${present.join(" ")}`);
  }
  return present;
}

export interface Literals {
  accepted: { literal: string; canonical: string }[];
  refused: string[];
}

export function literals(): Literals {
  const v = plain(readDoc(join(digestDir(), "numbers.json")).value, new Set(["accepted", "refused", "literal", "canonical"])) as Literals;
  if (!Array.isArray(v.accepted) || !Array.isArray(v.refused) || v.accepted.length === 0 || v.refused.length === 0) {
    throw new Error("numbers.json lists no accepted or no refused literal");
  }
  return v;
}

// The client cases: the client side of cases.json, which must be exactly the
// directories of client/, each holding its three files.
export function clientCases(): string[] {
  const index = plain(readDoc(join(enforceDir(), "cases.json")).value) as { cases: { id: string; side: string }[] };
  const listed = index.cases.filter((c) => c.side === "client").map((c) => c.id).sort();
  const dirs = list(join(enforceDir(), "client"));
  if (listed.length === 0 || listed.join() !== dirs.join()) {
    throw new Error(`cases.json lists ${listed.join(" ")}, client/ holds ${dirs.join(" ")}`);
  }
  for (const id of dirs) {
    for (const f of ["call.json", "answers.jsonl", "expect.json"]) {
      if (!statSync(join(enforceDir(), "client", id, f)).isFile()) {
        throw new Error(`client/${id}/${f} is not a file`);
      }
    }
  }
  return dirs;
}

export interface Vector {
  id: string;
  for: "admit" | "complete" | "abort";
  status: number;
  body: string;
  class: "read" | "refused" | "may_refuse";
  expect: { tool_reached: boolean; tool_received?: string; requests: string[]; returns: string; code?: string; ending?: string };
}

const MAX_VECTOR_BODY = 1 << 20;
const VECTOR_KEYS = new Set(["id", "for", "status", "raw", "raw_repeat", "class", "expect", "text", "times",
  "tool_reached", "tool_received", "requests", "returns", "code", "ending"]);

export function vectors(): Vector[] {
  const seen = new Set<string>();
  return readLines(join(enforceDir(), "answers", "vectors.jsonl")).map((doc) => {
    const v = plain(doc.value, VECTOR_KEYS) as Record<string, unknown>;
    const parts = v.raw_repeat as { text: string; times: number }[] | undefined;
    if ((v.raw === undefined) === (parts === undefined) || typeof v.id !== "string" || seen.has(v.id)) {
      throw new Error(`vector ${String(v.id)}: needs a unique id and exactly one of raw and raw_repeat`);
    }
    seen.add(v.id);
    let body = v.raw as string | undefined;
    if (parts !== undefined) {
      body = "";
      for (const p of parts) {
        if (p.text === "" || !(p.times >= 1) || body.length + p.text.length * p.times > MAX_VECTOR_BODY) {
          throw new Error(`vector ${v.id}: a raw_repeat part out of bounds`);
        }
        body += p.text.repeat(p.times);
      }
    }
    if (!["admit", "complete", "abort"].includes(v.for as string) || !["read", "refused", "may_refuse"].includes(v.class as string)) {
      throw new Error(`vector ${v.id}: for ${String(v.for)}, class ${String(v.class)}`);
    }
    return { ...(v as unknown as Vector), body: body as string };
  });
}

// A process port's suite, named by its path from the repository root and
// read from the fixture directory. A member outside the suite's format, a
// suite of another port or format, a case of no rule or one id twice throws.
export interface PortCase {
  rule: string;
  case: string;
  control?: boolean;
  [member: string]: unknown;
}

export function portCases(suite: string, port: string, keys: ReadonlySet<string>, free?: ReadonlySet<string>): PortCase[] {
  const doc = plain(readDoc(join(testdata(), relative("testdata", suite))).value, keys, free) as {
    port: unknown; format: unknown; cases: PortCase[];
  };
  if (doc.port !== port || doc.format !== "0.1" || !Array.isArray(doc.cases) || doc.cases.length === 0) {
    throw new Error(`${suite} is of port ${String(doc.port)}, format ${String(doc.format)}, with no cases or none listed`);
  }
  const seen = new Set<string>();
  for (const c of doc.cases) {
    const id = `${c.rule}/${c.case}`;
    if (typeof c.rule !== "string" || typeof c.case !== "string" || seen.has(id)) {
      throw new Error(`${suite}: case ${id} lacks a rule or a name, or repeats an id`);
    }
    seen.add(id);
  }
  return doc.cases;
}

export const NOTIFIER_SUITE = "testdata/ports/notifier/cases.json";
export const NOTIFIER_KEYS = new Set(["port", "format", "about", "cases", "rule", "case", "control", "notice", "signature",
  "want", "hmac", "timestamp", "body", "header", "now", "refused", "key", "notice_id"]);
export const SENSOR_SUITE = "testdata/ports/sensor/cases.json";
export const SENSOR_KEYS = new Set(["port", "format", "about", "cases", "rule", "case", "control", "descriptor", "received",
  "lines", "tail", "want", "line", "pad_to", "descriptor_refused", "records"]);

export const DETECTOR_SUITE = "testdata/ports/detector/cases.json";
export const DETECTOR_KEYS = new Set(["port", "format", "about", "cases", "rule", "case", "control", "now", "descriptor",
  "floor", "before", "batch", "want", "signer", "members", "repeat", "serial", "digest", "sequence", "refused", "imported"]);
export const DETECTOR_FREE = new Set(["members", "about"]);
export const INCIDENT_SUITE = "testdata/ports/incident/cases.json";
export const INCIDENT_KEYS = new Set(["port", "format", "about", "cases", "rule", "case", "control", "lines", "want",
  "refused", "inputs", "repeat", "pad", "line", "times", "member", "bytes", "insert", "hex"]);
export const INCIDENT_FREE = new Set(["lines", "inputs", "about"]);
export const REACTION_SUITE = "testdata/ports/reaction/cases.json";
export const REACTION_KEYS = new Set(["port", "format", "about", "keys", "route_key", "refusals", "routes", "plane",
  "operators", "cases", "plane_id", "tenant_id", "project_id", "route_file", "list_file", "subject", "key", "level", "rule",
  "case", "control", "layout", "judge", "route", "now", "tolerance_seconds", "want", "lines", "claim", "route_floor", "before",
  "list_floor", "before_now", "tail", "refusal", "may_also", "line", "member", "stops", "permitted", "finding_id", "scope",
  "expires_at", "procedure_id", "procedure_version", "procedure_digest", "rule_id", "rule_version", "created_at", "serial",
  "digest"]);
export const REACTION_FREE = new Set(["keys", "refusals", "routes", "about"]);

// readSuite is a process port's suite whole, held to its format's members.
export function readSuite(suite: string, keys: ReadonlySet<string>, free?: ReadonlySet<string>): Record<string, unknown> {
  return plain(readDoc(join(testdata(), relative("testdata", suite))).value, keys, free) as Record<string, unknown>;
}

// compact drops the white space between the tokens of a JSON text, keeping
// every literal as it was written.
export function compact(text: string): string {
  let out = "";
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inString) {
      out += c;
      if (c === "\\") out += text[++i];
      else if (c === '"') inString = false;
    } else if (c === '"') {
      inString = true;
      out += c;
    } else if (c !== " " && c !== "\t" && c !== "\n" && c !== "\r") {
      out += c;
    }
  }
  return out;
}

// portLines is, for each case of a suite in order, each item of its lines
// array: an object compacted to one line as it was written, and a string
// as the line it spells.
export function portLines(suite: string): string[][] {
  const doc = readDoc(join(testdata(), relative("testdata", suite)));
  const cases = member(doc, doc.value, "cases");
  if (cases?.kind !== "array") throw new Error(`${suite} lists no cases`);
  return cases.items.map((c) => {
    const lines = member(doc, c, "lines");
    if (lines?.kind !== "array" || lines.items.some((l) => l.kind !== "object" && l.kind !== "string")) {
      throw new Error(`${suite}: a case's lines are not objects and strings`);
    }
    return lines.items.map((l) => l.kind === "string" ? l.value : compact(doc.text.slice(l.start, l.end)));
  });
}

// requiredTests names every test a run must pass: one per digest golden,
// arguments hash and binding, one per literal, case and vector, one per
// case of each process port's suite, and one per format fixture directory
// it reads.
export function requiredTests(): string[] {
  const names: string[] = [];
  for (const f of digestFiles()) {
    const doc = readDoc(join(digestDir(), f));
    const before = names.length;
    if (member(doc, doc.value, "expected_digest") !== undefined) names.push(`digest ${f}`);
    if (member(doc, doc.value, "expected_hash") !== undefined) names.push(`hash ${f}`);
    if (member(doc, doc.value, "expected_binding") !== undefined) names.push(`binding ${f}`);
    if (f === "numbers.json") {
      const l = literals();
      l.accepted.forEach((_, i) => names.push(`numbers.json accepted[${i}]`));
      l.refused.forEach((_, i) => names.push(`numbers.json refused[${i}]`));
    }
    if (names.length === before) {
      throw new Error(`${f} pins nothing this runner knows how to check`);
    }
  }
  for (const id of clientCases()) names.push(`case ${id}`);
  for (const v of vectors()) names.push(`vector ${v.id}`);
  names.push("the fold table hashes to the value internal/canon pins");
  for (const c of portCases(NOTIFIER_SUITE, "notifier", NOTIFIER_KEYS)) names.push(`notifier ${c.rule}/${c.case}`);
  names.push("notifier: every case of the suite ran");
  for (const c of portCases(SENSOR_SUITE, "sensor", SENSOR_KEYS, new Set(["records"]))) names.push(`sensor ${c.rule}/${c.case}`);
  names.push("sensor: every case of the suite ran");
  names.push("the identifier and text rules refuse the code points Go refuses at Unicode 17.0.0");
  for (const c of portCases(DETECTOR_SUITE, "detector", DETECTOR_KEYS, DETECTOR_FREE)) names.push(`detector ${c.rule}/${c.case}`);
  names.push("detector: every case of the suite ran");
  names.push("detector: the suite's about states what this builder holds");
  for (const c of portCases(INCIDENT_SUITE, "incident", INCIDENT_KEYS, INCIDENT_FREE)) names.push(`incident ${c.rule}/${c.case}`);
  names.push("incident: every case of the suite ran");
  names.push("incident: the suite's about states the format this reader reads");
  names.push("reaction: every case of the suite ran");
  names.push("reaction: the suite's keys are their seeds' and its refusals the ones this runner knows");
  names.push("reaction: the suite's about states the documents this judge reads");
  names.push("reaction: the suite's about states the rules, lifetimes, entry id and digests this judge holds");
  names.push("reaction: the suite's order and names_member speak of its refusals");
  for (const c of portCases(REACTION_SUITE, "reaction", REACTION_KEYS, REACTION_FREE)) names.push(`reaction ${c.rule}/${c.case}`);
  for (const f of FORMAT_READERS) {
    list(join(formatsDir(), f));
    names.push(`formats ${f}`);
  }
  names.push("the formats this runner reads are the ones the inventory requires");
  names.push("every reader src exports is in the inventory, and each format reader is the one its fixtures run through");
  return names;
}
