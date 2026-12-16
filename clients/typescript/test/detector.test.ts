// Runs every case of the detector suite as a detector meets it: the case's
// descriptor, signed here as its signer would, read with readDescriptorFile,
// and its batch built with buildBatch under the batch signer's key, past the
// floor's sequence and each batch of before. A refusal the detector can judge
// must be the builder's, under the importer's name; a refusal of the
// importer's own state (who signed the descriptor, its scope and floor in
// the state, what the log holds) must be a batch the builder signs. Every
// batch built is checked here apart from the module: the signature over the
// PAE, its members, and each finding as the case states it with the id of
// its members. A case's finding at 0.4 is an upgrade read: the importer
// still takes it, and the builder writes it as 1.0. It fails on a rule it
// does not know and on a case it did not run.

import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { type KeyObject, createHash, createPublicKey, verify } from "node:crypto";
import { test } from "node:test";
import { canonicalJson } from "../src/canonical.ts";
import {
  BATCH_PAYLOAD_TYPE, type Batch, DESCRIPTOR_PAYLOAD_TYPE, type DetectorFinding, DetectorRefusal, MAX_ANCHOR_FIELDS, MAX_LINE_BYTES,
  MAX_REFS, MAX_STRING_BYTES, RECORD_SCHEMA, buildBatch, checkLineSizes, findingId, readDescriptorFile,
} from "../src/detector.ts";
import { keyId, privateKeyFromSeed, signPae, writeEnvelope } from "../src/dsse.ts";
import { DETECTOR_FREE, DETECTOR_KEYS, type PortCase, portCases, readSuite } from "./fixtures.ts";

const SUITE = "testdata/ports/detector/cases.json";
const UPGRADE_READ = "0.4";

const RULES = [
  "descriptor-signer", "descriptor-window", "descriptor-scope", "descriptor-floor", "descriptor-detector",
  "batch-signer", "batch-scope", "batch-descriptor", "batch-sequence",
  "finding-cap", "finding-id", "finding-duplicate", "log-held", "bound-findings",
  "finding-string-bound", "finding-anchor-fields", "finding-identifier", "finding-refs-bound",
  "check-order", "log-event-run", "log-left-out", "log-unspecified", "log-confirmed", "log-version",
];
interface About {
  text: string; keys: Record<string, string>; payload_types: { descriptor: string; batch: string };
  order: { step: string; refusals: string[] }[]; log: Record<string, string>;
}
const about = readSuite(SUITE, DETECTOR_KEYS, DETECTOR_FREE).about as About;
const SEEDS: Record<string, number> = Object.fromEntries(Object.entries(about.keys).map(([k, v]) => [k, Number.parseInt(v, 16)]));
const DESCRIPTOR_TYPE = about.payload_types.descriptor;
const BATCH_TYPE = about.payload_types.batch;
// What only the importer's state decides; a detector signs such a batch.
const IMPORTER_STATE = new Set(["descriptor unknown_key", "descriptor wrong_scope", "descriptor below_floor",
  "descriptor other_detector", "log held"]);

type Obj = Record<string, unknown>;
interface Signed {
  signer: string;
  members: Obj;
  repeat?: number;
}

const key = (name: string): KeyObject => {
  assert.ok(name in SEEDS, `no key named ${name}`);
  return privateKeyFromSeed(Buffer.alloc(32, SEEDS[name]));
};
const publicRaw = (name: string): Buffer =>
  createPublicKey(key(name)).export({ format: "der", type: "spki" }).subarray(12);

// spelledId is the finding id built apart from the module: each field's
// length as sixteen hex digits and its bytes in hex, decoded and hashed.
function spelledId(fields: string[]): string {
  const spelled = fields.map((f) => Buffer.byteLength(f).toString(16).padStart(16, "0") + Buffer.from(f).toString("hex")).join("");
  return `fnd-${createHash("sha256").update(Buffer.from(spelled, "hex")).digest("hex").slice(0, 32)}`;
}

function withKeys(text: string): string {
  return text.replace(/"KEY:([a-z]+)"/g, (_, name: string) => JSON.stringify(publicRaw(name).toString("base64")));
}

// descriptorFile is the case's descriptor as its signer signs it: its
// members' canonical JSON in an envelope of the descriptor's payload type.
function descriptorFile(s: Signed): { file: Uint8Array; digest: string } {
  const payload = Buffer.from(canonicalJson(Buffer.from(withKeys(JSON.stringify(s.members)))));
  const signer = key(s.signer);
  const file = writeEnvelope({ payloadType: DESCRIPTOR_TYPE, payload,
    signatures: [{ keyId: keyId(publicRaw(s.signer)), sig: signPae(DESCRIPTOR_TYPE, payload, signer) }] });
  return { file, digest: `sha256:${createHash("sha256").update(payload).digest("hex")}` };
}

const eq = (got: unknown, want: unknown, what: string) => assert.deepStrictEqual(got, want, what);

// detectorFinding is a finding record of the suite as a detector states it.
function detectorFinding(r: Obj, b: Obj, desc: Obj, digest: string): DetectorFinding {
  const f = r.finding as Obj;
  const det = r.detector as Obj;
  const known = (o: Obj, keys: string[], what: string) =>
    eq(Object.keys(o).filter((k) => !keys.includes(k)), [], `the ${what} holds a member this runner does not map`);
  known(r, ["schemaVersion", "tenantId", "projectId", "escalation", "refs", "refsLeftOut", "finding", "detector", "anchor"], "record");
  known(f, ["findingId", "ruleId", "ruleVersion", "runId", "severity", "verdict", "source"], "finding");
  known(det, ["detectorId", "version", "descriptorDigest", "rulePack"], "detector");
  const out: Record<string, unknown> = {
    ruleId: f.ruleId, ruleVersion: f.ruleVersion, runId: f.runId, severity: f.severity, verdict: f.verdict, source: f.source,
    escalation: r.escalation, refs: r.refs, refsLeftOut: r.refsLeftOut === undefined ? undefined : Number(r.refsLeftOut), anchor: r.anchor, detectorVersion: det.version, tenantId: r.tenantId,
    projectId: r.projectId, detectorId: det.detectorId, descriptorDigest: det.descriptorDigest, rulePack: det.rulePack,
  };
  const id = f.findingId as string | undefined;
  if (id?.startsWith("ID:")) {
    out.findingId = spelledId(["finding-id:detector:1", det.detectorId as string, r.tenantId as string, r.projectId as string,
      f.runId as string, id.slice(3), f.ruleVersion as string, ...(r.anchor as string[])]);
  } else if (id !== undefined) {
    out.findingId = id;
  }
  for (const k of Object.keys(out)) if (out[k] === undefined) delete out[k];
  return out as unknown as DetectorFinding;
}

// ownDefect is what the batch itself holds against its descriptor, judged
// here apart from the module, which the importer names only after its own
// state: a scope other than the descriptor's, or a finding of another scope
// or detector.
function ownDefect(batch: Batch, recs: Obj[], desc: Obj, digest: string): string | undefined {
  if (batch.tenantId !== desc.tenant_id || batch.projectId !== desc.project_id) return "batch wrong_scope";
  if (batch.descriptorDigest !== digest) return "batch wrong_descriptor";
  for (const r of recs) {
    if (r.tenantId !== desc.tenant_id || r.projectId !== desc.project_id) return "batch finding_refused.wrong_scope";
    const det = r.detector as Obj;
    if (det.detectorId !== desc.detector_id || det.descriptorDigest !== digest) return "batch finding_refused.wrong_detector";
  }
  return undefined;
}

// records is the batch's findings, the first repeated with its rule suffixed
// by its index when the case says how many it holds.
function records(s: Signed): Obj[] {
  const items = (s.members.findings as Obj[]).map((r) => JSON.parse(JSON.stringify(r)) as Obj);
  if (s.repeat === undefined) return items;
  return Array.from({ length: s.repeat }, (_, i) => {
    const r = JSON.parse(JSON.stringify(items[0])) as Obj;
    (r.finding as Obj).ruleId = `${(r.finding as Obj).ruleId}${i}`;
    return r;
  });
}

function batchOf(s: Signed, desc: Obj, digest: string): { batch: Batch; recs: Obj[] } {
  const m = JSON.parse(JSON.stringify(s.members).replaceAll("DESCRIPTOR_DIGEST", digest)) as Obj;
  eq(Object.keys(m).sort(), ["descriptor_digest", "findings", "kind", "project_id", "sequence", "tenant_id"], "the batch's members");
  assert.equal(m.kind, "detector-batch/v1alpha1");
  const recs = records({ ...s, members: m });
  const findings = recs.map((r) => detectorFinding(r, m, desc, digest));
  const batch = { tenantId: m.tenant_id, projectId: m.project_id, descriptorDigest: m.descriptor_digest, sequence: m.sequence, findings };
  return { batch: batch as Batch, recs };
}

// checkBuilt holds a built batch to the suite apart from the module: the
// envelope signed over DSSE's PAE by the signer's key, the payload's members
// the batch's, and each finding the case's record with the id of its
// members.
function checkBuilt(env: Uint8Array, signer: string, batch: Batch, recs: Obj[], desc: Obj): void {
  const e = JSON.parse(Buffer.from(env).toString("utf8")) as { payloadType: string; payload: string; signatures: { keyid: string; sig: string }[] };
  eq(Object.keys(e), ["payloadType", "payload", "signatures"], "the envelope's members");
  assert.equal(e.payloadType, BATCH_TYPE);
  assert.equal(e.signatures.length, 1);
  const pub = publicRaw(signer);
  assert.equal(e.signatures[0].keyid, `ed25519-${createHash("sha256").update(pub).digest("hex").slice(0, 16)}`, "the key id");
  const payload = Buffer.from(e.payload, "base64");
  const pae = Buffer.concat([Buffer.from(`DSSEv1 ${BATCH_TYPE.length} ${BATCH_TYPE} ${payload.length} `), payload]);
  assert.ok(verify(null, pae, createPublicKey(key(signer)), Buffer.from(e.signatures[0].sig, "base64")), "the signature is not over the PAE");
  const p = JSON.parse(payload.toString("utf8")) as Obj;
  eq([p.kind, p.tenant_id, p.project_id, p.descriptor_digest, p.sequence],
    ["detector-batch/v1alpha1", batch.tenantId, batch.projectId, batch.descriptorDigest, batch.sequence], "the payload's members");
  const got = p.findings as Obj[];
  assert.equal(got.length, recs.length, "the findings signed");
  got.forEach((g, i) => {
    const want = JSON.parse(JSON.stringify(recs[i])) as Obj;
    want.schemaVersion = RECORD_SCHEMA;
    const f = want.finding as Obj;
    const rule = typeof f.findingId === "string" && f.findingId.startsWith("ID:") ? f.findingId.slice(3) : f.ruleId as string;
    f.findingId = spelledId(["finding-id:detector:1", desc.detector_id as string, want.tenantId as string, want.projectId as string,
      f.runId as string, rule, f.ruleVersion as string, ...(want.anchor as string[])]);
    eq(g, want, `finding ${i} signed is not the case's record with the id of its members`);
  });
}

function runCase(c: PortCase): void {
  const want = c.want as { refused?: string; imported?: number };
  assert.ok((want.refused === undefined) !== (want.imported === undefined), "the case states no want, or both");
  const descSigned = c.descriptor as Signed;
  const { file, digest } = descriptorFile(descSigned);
  const d = readDescriptorFile(file);
  assert.equal(d.digest, digest, "the descriptor's digest");
  const desc = JSON.parse(withKeys(JSON.stringify(descSigned.members))) as Obj;
  const now = new Date(c.now as string);
  const floor = c.floor as { sequence: number } | undefined;
  let last = floor?.sequence ?? 0;
  for (const s of (c.before ?? []) as Signed[]) {
    const { batch } = batchOf(s, desc, digest);
    buildBatch(d, key(s.signer), batch, now, last);
    last = batch.sequence;
  }
  const signed = c.batch as Signed;
  const { batch, recs } = batchOf(signed, desc, digest);
  if (recs.some((r) => r.schemaVersion !== RECORD_SCHEMA && r.schemaVersion !== UPGRADE_READ)) {
    unwritten(c, d, signed, batch, now, last);
    return;
  }
  let built: ReturnType<typeof buildBatch>;
  try {
    built = buildBatch(d, key(signed.signer), batch, now, last);
  } catch (e) {
    assert.ok(e instanceof DetectorRefusal, `not a refusal: ${String(e)}`);
    assert.ok(!IMPORTER_STATE.has(e.refused), "the builder judged the importer's own state");
    if (want.refused !== undefined && IMPORTER_STATE.has(want.refused)) {
      assert.equal(e.refused, ownDefect(batch, recs, desc, digest), "the builder refuses for no defect of the batch's own");
    } else {
      assert.equal(e.refused, want.refused, `the builder refuses ${e.refused}`);
    }
    return;
  }
  if (want.refused !== undefined) {
    assert.ok(IMPORTER_STATE.has(want.refused), `the builder signed a batch the importer refuses as ${want.refused}`);
    assert.equal(ownDefect(batch, recs, desc, digest), undefined, "the builder signed a batch with a defect of its own");
  } else {
    assert.equal(recs.length, want.imported, "the findings imported");
  }
  checkBuilt(built.envelope, signed.signer, batch, recs, desc);
}

// unwritten holds a case whose finding is of a version the builder does not
// write: the importer must refuse it as the log does, and the builder,
// given the same finding, signs it at RECORD_SCHEMA, never at the case's.
function unwritten(c: PortCase, d: ReturnType<typeof readDescriptorFile>, signed: Signed, batch: Batch, now: Date, last: number): void {
  assert.equal((c.want as { refused?: string }).refused, "batch finding_refused.refused", "a finding of a version no builder writes is imported");
  const built = buildBatch(d, key(signed.signer), batch, now, last);
  const p = JSON.parse(Buffer.from(built.payload).toString("utf8")) as { findings: Obj[] };
  assert.ok(p.findings.length > 0 && p.findings.every((f) => f.schemaVersion === RECORD_SCHEMA), "the builder signs another version");
}

const cases: PortCase[] = portCases(SUITE, "detector", DETECTOR_KEYS, DETECTOR_FREE);
const ran = new Set<string>();
const registered = new Set<string>();
let checked = 0;

for (const c of cases) {
  const id = `${c.rule}/${c.case}`;
  registered.add(id);
  test(`detector ${id}`, () => {
    assert.ok(RULES.includes(c.rule), `rule ${c.rule} is not one this runner knows`);
    assert.ok(c.want !== undefined && c.descriptor !== undefined && c.batch !== undefined, "the case lacks a want, a descriptor or a batch");
    runCase(c);
    checked++;
    ran.add(id);
  });
}

test("detector: every case of the suite ran", () => {
  // A case counts once its check returns; an id put in ran any other way
  // leaves checked short of the cases registered with test().
  assert.equal(registered.size, cases.length, "the cases registered with test()");
  assert.equal(checked, registered.size, "the cases whose check returned");
  assert.equal(ran.size, cases.length);
  for (const c of cases) assert.ok(ran.has(`${c.rule}/${c.case}`), `${c.rule}/${c.case} not run`);
});

test("detector: a finding id derives as a pinned literal", () => {
  assert.equal(findingId("acme-scan", "t1", "A", "run-1", "SECRET_IN_ARGS", "3", ["tool", "upstream"]), "fnd-ffe925126f445fb96e1deba858cd7489");
});

// largest builds the suite's first control with one finding of refs event
// references whose ids are each 128 quotes, its run named, and 8 anchor
// fields of 256 backslashes: what the record's bounds allow at most, each
// byte written as two in a log line.
function largest(refs: number): { built: ReturnType<typeof buildBatch> | DetectorRefusal; record: () => string } {
  const c = cases.find((x) => x.control === true) as PortCase;
  const descSigned = c.descriptor as Signed;
  const { file, digest } = descriptorFile(descSigned);
  const desc = JSON.parse(withKeys(JSON.stringify(descSigned.members))) as Obj;
  const signed = c.batch as Signed;
  const { batch } = batchOf(signed, desc, digest);
  const { findingId: _, ...f } = batch.findings[0] as unknown as Obj;
  const runId = ((f.refs as Obj[])[0].event as Obj).runId;
  const event = { eventId: "\"".repeat(MAX_STRING_BYTES), requestId: "\"".repeat(MAX_STRING_BYTES), runId };
  const finding = { ...f, refs: Array.from({ length: refs }, () => ({ event })), anchor: Array(MAX_ANCHOR_FIELDS).fill("\\".repeat(256)) };
  let built: ReturnType<typeof buildBatch> | DetectorRefusal;
  try {
    built = buildBatch(readDescriptorFile(file), key(signed.signer), { ...batch, findings: [finding as unknown as DetectorFinding] },
      new Date(c.now as string), 0);
  } catch (e) {
    if (!(e instanceof DetectorRefusal)) throw e;
    built = e;
  }
  const record = () => {
    assert.ok(!(built instanceof DetectorRefusal), `refused: ${String(built)}`);
    return JSON.stringify((JSON.parse(Buffer.from(built.payload).toString("utf8")) as { findings: Obj[] }).findings[0]);
  };
  return { built, record };
}

test("detector: the largest finding the record's bounds allow is signed, and a 33rd reference is refused", () => {
  const most = largest(MAX_REFS);
  assert.ok(!(most.built instanceof DetectorRefusal), `the largest finding is refused: ${String(most.built)}`);
  assert.ok(Buffer.byteLength(`{"findingRecord":${most.record()}}`) <= MAX_LINE_BYTES, "the largest finding's line is past the bound");
  const over = largest(MAX_REFS + 1).built;
  assert.ok(over instanceof DetectorRefusal, "a finding of 33 references is signed");
  assert.equal(over.refused, "batch finding_refused.refused");
});

test("detector: a log line of the bound is taken, and one a byte longer is refused", () => {
  const record = largest(MAX_REFS).record();
  const wrap = `{"findingRecord":${record}}`;
  const fill = (n: number) => record.replace(`"anchor":[`, `"anchor":["${"x".repeat(n)}",`);
  const pad = MAX_LINE_BYTES - Buffer.byteLength(wrap) - `"",`.length;
  assert.ok(pad > 0, "the largest finding leaves no room below the bound");
  checkLineSizes([record, fill(pad)]);
  assert.equal(Buffer.byteLength(`{"findingRecord":${fill(pad)}}`), MAX_LINE_BYTES);
  assert.throws(() => checkLineSizes([record, fill(pad + 1)]),
    (e) => e instanceof DetectorRefusal && e.refused === "bound line_size" && e.index === 1);
});

test("detector: the suite's about states what this builder holds", () => {
  assert.ok(about.text !== "", "the about text is empty");
  assert.deepEqual([DESCRIPTOR_TYPE, BATCH_TYPE], [DESCRIPTOR_PAYLOAD_TYPE, BATCH_PAYLOAD_TYPE], "payload_types");
  for (const [name, seed] of Object.entries(about.keys)) assert.match(seed, /^[0-9a-f]{2}$/, `the seed of key ${name}`);
  const judged = about.order.flatMap((s) => s.refusals);
  assert.equal(new Set(judged).size, judged.length, "order names a refusal twice");
  const rules = new Map<string, [number, number]>();
  const byLog = new Map<string, boolean>();
  for (const c of cases) {
    const want = c.want as { refused?: string };
    if (want.refused !== undefined) assert.ok(judged.includes(want.refused), `${c.rule}/${c.case}: ${want.refused} is judged at no step`);
    const n = rules.get(c.rule) ?? [0, 0];
    if (c.control !== true) byLog.set(c.rule, want.refused === "batch finding_refused.refused" && (n[0] === 0 || byLog.get(c.rule) === true));
    n[c.control === true ? 1 : 0]++;
    rules.set(c.rule, n);
  }
  for (const rule of Object.keys(about.log)) {
    const n = rules.get(rule) ?? [0, 0];
    assert.ok(RULES.includes(rule) && n[0] > 0 && n[1] > 0, `log states rule ${rule}, which holds ${n[0]} case(s) and ${n[1]} control(s)`);
  }
  for (const [rule, only] of byLog) {
    assert.ok(!only || Object.hasOwn(about.log, rule), `rule ${rule} holds cases the log alone refuses, and log states no rule of it`);
  }
});
