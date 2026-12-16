// Runs every case of the sensor suite as a sensor reads it: the descriptor
// through readDescriptor, and each complete input line against the line
// buildLine writes from the span the line states. A kept line must be the
// line the sensor writes, with the id the importer derives; a line refused
// for a reason a span can carry must be refused by the builder for that
// reason; every other refused line must be one the sensor never writes. A
// kept 0.5 line is an upgrade read: the importer keeps it as the 1.0 line the
// builder writes. The import report's own members are the importer's and are
// not compared here.
// It fails on a rule it does not know and on a case it did not run.

import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { test } from "node:test";
import { encodeUtf8, parseJson } from "../src/json.ts";
import { DescriptorRefusal, type EndedSpan, LineRefusal, RECORD_VERSION, buildLine, readDescriptor } from "../src/sensor.ts";
import { type PortCase, SENSOR_KEYS, plain, portCases } from "./fixtures.ts";

const SUITE = "testdata/ports/sensor/cases.json";
const RULES = [
  "valid-line", "trust-from-descriptor", "independent-refused", "supplied-id", "tenant-project", "arrival-time",
  "no-content", "ended-span", "unknown-member", "line-bound", "no-run", "text", "record", "first-reason", "batch-counts",
];
// The reasons a span itself can carry, which the builder must name; a line
// refused for any other reason states what no span handed to it can.
const SPAN_REASONS = new Set(["stage", "run", "text", "content_dropped", "record"]);
const MAX_LINE_BYTES = 65536;
const UPGRADE_READ = "0.5";

type Obj = Record<string, unknown>;

const norm = (v: unknown): unknown => JSON.parse(JSON.stringify(v));
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);

function readValue(text: string): unknown {
  try {
    return plain(parseJson(text, 64));
  } catch {
    return undefined;
  }
}

function pick(v: unknown, keys: readonly string[]): Obj | undefined {
  if (!isObj(v)) return undefined;
  const out: Obj = {};
  for (const k of keys) if (v[k] !== undefined) out[k] = v[k];
  return out;
}

// spanOf is the span a line states, as a sensor would hand it to buildLine:
// the members of an ended span, every other member left behind.
function spanOf(line: string): EndedSpan | undefined {
  const v = readValue(line);
  const o = isObj(v) ? v.observation : undefined;
  if (!isObj(o)) return undefined;
  const span: Obj = {
    stage: o.stage,
    subject: pick(o.subject, ["kind", "name", "operation", "provider", "serverAddress"]),
    outcome: pick(o.outcome, ["status", "errorType"]),
    correlation: pick(o.correlation, ["traceId", "spanId", "parentSpanId", "basis", "runId"]) ?? {},
  };
  if (typeof o.eventTime === "string") span.eventTime = new Date(o.eventTime);
  if (o.contentAttributesDropped !== undefined) span.contentAttributesDropped = o.contentAttributesDropped;
  for (const k of Object.keys(span)) if (span[k] === undefined) delete span[k];
  return span as unknown as EndedSpan;
}

type Verdict = { kept: string; built: Obj } | { refused: string } | { unwritten: true };

function judge(desc: ReturnType<typeof readDescriptor>, line: string): Verdict {
  const span = spanOf(line);
  if (span === undefined) return { unwritten: true };
  let built: ReturnType<typeof buildLine>;
  try {
    built = buildLine(desc, span);
  } catch (e) {
    if (!(e instanceof LineRefusal)) throw e;
    return SPAN_REASONS.has(e.reason) ? { refused: e.reason } : { unwritten: true };
  }
  assert.ok(built.line.endsWith("\n") && Buffer.byteLength(built.line) - 1 <= MAX_LINE_BYTES, "the builder wrote a line out of bounds");
  const mine = readValue(built.line.slice(0, -1));
  const same = Buffer.byteLength(line) <= MAX_LINE_BYTES && sameValue(mine, asWritten(readValue(line)));
  return same ? { kept: built.observationId, built: mine as Obj } : { unwritten: true };
}

// asWritten is a line's value as the importer writes it: a 0.5 observation
// under the version the builder writes, any other value as it is.
function asWritten(v: unknown): unknown {
  const o = isObj(v) ? v.observation : undefined;
  if (!isObj(o) || o.schemaVersion !== UPGRADE_READ) return v;
  return { ...v, observation: { ...o, schemaVersion: RECORD_VERSION } };
}

function sameValue(a: unknown, b: unknown): boolean {
  try {
    assert.deepStrictEqual(norm(a), norm(b));
    return true;
  } catch {
    return false;
  }
}

// lines is the case's input split as the importer splits it: each entry and
// its newline, a padded entry padded with spaces to pad_to bytes, then the
// tail, which follows the last newline and is not a line.
function lines(c: PortCase): string[] {
  let input = "";
  for (const entry of c.lines as unknown[]) {
    if (typeof entry === "string") {
      input += `${entry}\n`;
      continue;
    }
    const { line, pad_to } = entry as { line: string; pad_to: number };
    assert.ok(typeof line === "string" && Number.isInteger(pad_to) && pad_to >= Buffer.byteLength(line), "a line to pad is malformed");
    input += `${line}${" ".repeat(pad_to - Buffer.byteLength(line))}\n`;
  }
  if (c.tail !== undefined) input += c.tail as string;
  return input.split("\n").slice(0, -1);
}

function runCase(c: PortCase): void {
  const want = c.want as { descriptor_refused?: string; records?: unknown[] };
  let desc: ReturnType<typeof readDescriptor>;
  try {
    desc = readDescriptor(encodeUtf8(c.descriptor as string));
  } catch (e) {
    assert.ok(e instanceof DescriptorRefusal, `not a descriptor refusal: ${String(e)}`);
    assert.equal(e.member, want.descriptor_refused, "the descriptor is refused naming another member");
    return;
  }
  assert.equal(want.descriptor_refused, undefined, "the descriptor is read where the importer refuses it");
  assert.ok(Array.isArray(want.records) && want.records.length > 0, "the case states no records");
  const records = want.records as Obj[];
  const report = records[records.length - 1].importReport as { counts?: { read?: string; observed?: string; refusedBy?: Obj } };
  const observations = records.slice(0, -1).map((r) => r.observation as Obj);
  assert.ok(isObj(report) && observations.every(isObj), "the records are not observations and then an import report");

  const input = lines(c);
  const verdicts = input.map((l) => judge(desc, l));
  const counts = report.counts ?? {};
  assert.equal(String(input.length), counts.read ?? "0", "lines read");
  assert.equal(String(observations.length), counts.observed ?? "0", "lines observed");
  const kept = verdicts.filter((v) => "kept" in v);
  assert.deepEqual(kept.map((v) => v.kept), observations.map((o) => o.observationId), "the ids of the kept lines");
  kept.forEach((v, i) => {
    const o = { ...observations[i] };
    delete o.source;
    delete o.receivedTime;
    assert.deepStrictEqual(norm(v.built.observation), norm(o), `kept line ${i + 1} is not the record the importer keeps`);
  });
  const spanRefused: Record<string, number> = {};
  for (const v of verdicts) if ("refused" in v) spanRefused[v.refused] = (spanRefused[v.refused] ?? 0) + 1;
  const wantSpan: Record<string, number> = {};
  let wantOther = 0;
  for (const [reason, n] of Object.entries(counts.refusedBy ?? {})) {
    if (SPAN_REASONS.has(reason)) wantSpan[reason] = Number(n);
    else wantOther += Number(n);
  }
  assert.deepEqual(spanRefused, wantSpan, "the reasons the builder refused for");
  assert.equal(verdicts.filter((v) => "unwritten" in v).length, wantOther, "lines the sensor never writes");
}

const cases: PortCase[] = portCases(SUITE, "sensor", SENSOR_KEYS, new Set(["records"]));
const ran = new Set<string>();
const registered = new Set<string>();
let checked = 0;

for (const c of cases) {
  const id = `${c.rule}/${c.case}`;
  registered.add(id);
  test(`sensor ${id}`, () => {
    assert.ok(RULES.includes(c.rule), `rule ${c.rule} is not one this runner knows`);
    assert.ok(c.want !== undefined && typeof c.descriptor === "string" && Array.isArray(c.lines), "the case lacks a want, a descriptor or lines");
    runCase(c);
    checked++;
    ran.add(id);
  });
}

test("sensor: every case of the suite ran", () => {
  // A case counts once its check returns; an id put in ran any other way
  // leaves checked short of the cases registered with test().
  assert.equal(registered.size, cases.length, "the cases registered with test()");
  assert.equal(checked, registered.size, "the cases whose check returned");
  assert.equal(ran.size, cases.length);
  for (const c of cases) assert.ok(ran.has(`${c.rule}/${c.case}`), `${c.rule}/${c.case} not run`);
});
