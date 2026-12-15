import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { DESCRIPTOR_PAYLOAD_TYPE, DetectorRefusal, readDescriptorFile } from "../src/detector.ts";
import { EnvelopeError, parseEnvelope } from "../src/dsse.ts";
import { IncidentRefusal, readIncidentPackage } from "../src/incident.ts";
import { NoticeRefusal, readNotice } from "../src/notice.ts";
import { DescriptorRefusal, readDescriptor } from "../src/sensor.ts";
import { parseLine } from "../src/stopline.ts";
import { MAX_ROUTE_BYTES, StopRefusal, parseRoute } from "../src/stoproute.ts";
import { SIGNED_LIFT_PAYLOAD_TYPE, readSignedLift, signedBody, verifyLift } from "../src/stopsign.ts";
import { FORMAT_READERS, SRC_READERS, formatsDir } from "./fixtures.ts";
import { type Reader, run } from "./formatrule.ts";

const bytes = (read: (raw: Uint8Array) => unknown) => (path: string) => void read(readFileSync(path));
const lines = (path: string) => readFileSync(path, "utf8").replace(/\n$/, "").split("\n").map(parseLine);
const stopRefusal = (e: unknown) => (e instanceof StopRefusal ? e.refusal : undefined);

// readLifts reads each lift of a list.jsonl under the route.json beside it,
// as the list's judge does before it asks who signed an operator's lift.
function readLifts(dir: string): void {
  const route = parseRoute(parseEnvelope(readFileSync(join(dir, "route.json")), MAX_ROUTE_BYTES).payload);
  const list = lines(join(dir, "list.jsonl"));
  if (list[0]?.kind !== "header") throw new Error("the list opens with no header");
  let lifts = 0;
  for (const l of list) {
    if (l.kind !== "lift") continue;
    lifts++;
    if (route.format === "v1alpha4") verifyLift(l.lift.envelope, route.liftKey);
    else readSignedLift(signedBody(l.lift.envelope, SIGNED_LIFT_PAYLOAD_TYPE), route.format === "v1alpha2");
  }
  if (lifts === 0) throw new Error("the list holds no lift");
}

// descriptorFile is the file a detector descriptor's body is read from: its
// envelope, under a signature this reader does not verify.
function descriptorFile(body: Uint8Array): Uint8Array {
  const sig = Buffer.alloc(64).toString("base64");
  return new TextEncoder().encode(JSON.stringify({
    payload: Buffer.from(body).toString("base64"), payloadType: DESCRIPTOR_PAYLOAD_TYPE,
    signatures: [{ keyid: "ed25519-0000000000000000", sig }],
  }));
}

// Each format's reader, what stands in for a refusal that does not name its
// token, and where the client reads less than the format holds.
const readers: Record<string, Reader> = {
  notifier: {
    read: bytes(readNotice),
    standIn: (e) => (e instanceof NoticeRefusal ? e.member : undefined),
    want: { kind: "kind" },
  },
  "incident-package": {
    read: bytes(readIncidentPackage),
    standIn: (e) => (e instanceof IncidentRefusal ? e.refused : undefined),
    want: { kind: "version" },
  },
  "stop-list": {
    read: (path) => void lines(path),
    standIn: stopRefusal,
    want: { major: "line_version", retired: "list_retired" },
  },
  "reaction-route": {
    read: bytes((raw) => parseRoute(parseEnvelope(raw, MAX_ROUTE_BYTES).payload)),
    standIn: stopRefusal,
    want: { kind: "route_kind", retired: "route_retired" },
    noTwin: { retired: "a retired route has members no route this client reads has" },
  },
  "signed-envelope": {
    read: bytes((raw) => parseEnvelope(raw, MAX_ROUTE_BYTES)),
    standIn: (e) => (e instanceof EnvelopeError ? e.message : undefined),
    want: { key: "the envelope holds a member DSSE does not have, or lacks one it requires" },
  },
  "source-descriptor": {
    read: bytes(readDescriptor),
    standIn: (e) => (e instanceof DescriptorRefusal ? e.member : undefined),
    want: { major: "schema_version", version: "schema_version" },
    reads: ["0.1"],
  },
  "detector-descriptor": {
    read: bytes((raw) => readDescriptorFile(descriptorFile(raw))),
    standIn: (e) => (e instanceof DetectorRefusal ? `${e.stage} ${e.cause}` : undefined),
    want: {},
    nameless: { kind: "the reader refuses every descriptor it cannot take as descriptor malformed" },
  },
  lift: {
    read: readLifts,
    standIn: stopRefusal,
    want: { kind: "lift_kind" },
  },
};

test("the formats this runner reads are the ones the inventory requires", () => {
  assert.deepEqual(Object.keys(readers).sort(), [...FORMAT_READERS]);
});

test("every reader src exports is in the inventory, and each format reader is the one its fixtures run through", () => {
  const src = fileURLToPath(new URL("../src/", import.meta.url));
  const exported = readdirSync(src).filter((f) => f.endsWith(".ts")).flatMap((f) =>
    [...readFileSync(join(src, f), "utf8").matchAll(/^export (?:async )?(?:function\s+|const\s+|let\s+)((?:read|parse|verify|load)\w*)/gm)].map((m) => m[1]));
  assert.ok(exported.length > 0, "src exports no reader");
  assert.deepEqual([...exported].sort(), Object.keys(SRC_READERS).sort());
  const self = readFileSync(fileURLToPath(import.meta.url), "utf8");
  const body = self.replace(/^import [^;]*;$/gm, "");
  const imported = new Set([...self.matchAll(/^import \{([^}]*)\} from "\.\.\/src\//gm)].flatMap((m) => m[1].split(",").map((n) => n.trim())));
  for (const [name, r] of Object.entries(SRC_READERS)) {
    if (!("reads" in r)) continue;
    assert.ok(imported.has(name), `${name} reads ${r.reads}, and this runner does not import it`);
    assert.ok(new RegExp(`\\b${name}\\b`).test(body), `${name} reads ${r.reads}, and this runner never uses it`);
  }
});

for (const [slug, r] of Object.entries(readers)) {
  test(`formats ${slug}`, () => {
    const dir = join(formatsDir(), slug);
    const { problems, ran } = run(dir, r);
    assert.deepEqual(problems, []);
    const entries = readdirSync(dir).length;
    assert.ok(ran === entries && ran >= 2, `${slug}: ${ran} of the ${entries} fixtures ran`);
  });
}
