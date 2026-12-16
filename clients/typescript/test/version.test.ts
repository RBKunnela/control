import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { test } from "node:test";
import { Client } from "../src/client.ts";
import { encodeUtf8, parseJsonBytes } from "../src/json.ts";
import { ANSWER, type Schema, decodeMessage, enumType } from "../src/protojson.ts";
import { Ending, ErrorBody, ErrorCode, PATH_ADMIT } from "../src/wire.ts";
import { vectors } from "./fixtures.ts";
import { serve } from "./receiver.ts";

// The Error body as the clients of the v1alpha1 API were built to read it,
// written out rather than taken from wire.ts, so that a change there cannot
// carry this copy along with it.
const OLDER_CODES = [
  "ERROR_CODE_UNSPECIFIED", "ERROR_CODE_UNAUTHENTICATED", "ERROR_CODE_MALFORMED",
  "ERROR_CODE_UNSUPPORTED_VERSION", "ERROR_CODE_HANDLE_UNKNOWN", "ERROR_CODE_HANDLE_SPENT",
  "ERROR_CODE_DUPLICATE_REQUEST", "ERROR_CODE_UNAVAILABLE",
];
const OLDER_ENDINGS = ["ENDING_UNSPECIFIED", "ENDING_RECORDED", "ENDING_RECORD_FAILED", "ENDING_UNRECORDED", "ENDING_ABANDONED"];
const OLDER_ERROR_CODE = enumType(OLDER_CODES);
const OLDER_ENDING = enumType(OLDER_ENDINGS);
const OLDER_ERROR_BODY: Schema = [
  { json: "code", kind: "enum", enumType: OLDER_ERROR_CODE },
  { json: "message", kind: "string" },
  { json: "ending", kind: "enum", enumType: OLDER_ENDING },
];

// This client as one built for v1alpha1: a second copy of client.ts and
// wire.ts, loaded under a query that names it, with the v1alpha1 paths and
// the Error schema above in place of v1's. Every module is still resolved as
// any other; only the source of the copy is changed, and each change must
// apply, or the copy would be this client.
const OLDER = "?v1alpha1=.ts";
const olderSource: Record<string, (src: string) => string> = {
  [new URL(`../src/client.ts${OLDER}`, import.meta.url).href]: (src) =>
    substitute(src, /from "\.\/wire\.ts";/, `from "./wire.ts${OLDER}";`),
  [new URL(`../src/wire.ts${OLDER}`, import.meta.url).href]: (src) =>
    substitute(
      substitute(src, /export const API_VERSION = "v1";/, 'export const API_VERSION = "v1alpha1";'),
      /export const ErrorBody: Schema = \[[^\]]*\];/,
      `export const ErrorBody: Schema = [
  { json: "code", kind: "enum", enumType: enumType(${JSON.stringify(OLDER_CODES)}) },
  { json: "message", kind: "string" },
  { json: "ending", kind: "enum", enumType: enumType(${JSON.stringify(OLDER_ENDINGS)}) },
];`,
    ),
};

function substitute(src: string, from: RegExp, to: string): string {
  const out = src.replace(from, to);
  if (out === src) {
    throw new Error(`the v1alpha1 copy of the client: ${from} matched nothing`);
  }
  return out;
}

registerHooks({
  load(url, context, nextLoad) {
    const loaded = nextLoad(url, context);
    const patch = olderSource[url];
    if (patch === undefined) {
      return loaded;
    }
    return { format: loaded.format, source: patch(String(loaded.source)), shortCircuit: true };
  },
});

function vectorBody(id: string): string {
  const v = vectors().find((x) => x.id === id);
  assert.ok(v !== undefined, `no vector ${id}`);
  assert.equal(v.status, 404);
  return v.body;
}

function olderRead(body: string): { code: string | undefined; message: unknown } {
  const e = decodeMessage(parseJsonBytes(encodeUtf8(body), 32).value, OLDER_ERROR_BODY, ANSWER);
  return { code: OLDER_ERROR_CODE.names.get(e.code as number), message: e.message };
}

test("the v1 Error body is the v1alpha1 one", () => {
  const shape = (s: Schema) => s.map((f) => [f.json, f.kind, f.repeated ?? false, f.enumType === undefined ? [] : [...f.enumType.names]]);
  assert.deepEqual(shape(ErrorBody), shape(OLDER_ERROR_BODY));
  assert.deepEqual([...ErrorCode.names], [...OLDER_ERROR_CODE.names]);
  assert.deepEqual([...Ending.names], [...OLDER_ENDING.names]);
});

test("a v1alpha1 client reads the refusal of its paths as a refusal", () => {
  const read = olderRead(vectorBody("admit-refusal-older-version-path"));
  assert.equal(read.code, "ERROR_CODE_UNSUPPORTED_VERSION");
  assert.equal(read.message, "this receiver serves /enforce/v1/admit, complete and abort");
});

test("the v1alpha1 Error schema refuses what it does not declare", () => {
  for (const body of [
    '{"code":"ERROR_CODE_UNSUPPORTED_VERSION","message":"m","detail":"x"}',
    '{"code":"ERROR_CODE_NEWER","message":"m"}',
    '{"code":"ERROR_CODE_UNSUPPORTED_VERSION","message":7}',
    '{"code":"ERROR_CODE_UNSUPPORTED_VERSION"',
  ]) {
    assert.throws(() => olderRead(body), undefined, body);
  }
});

test("a plane that serves another version fails the call closed and is named", async (t) => {
  const r = await serve(t, [{ for: PATH_ADMIT, status: 404, raw: vectorBody("admit-refusal-older-plane") }]);
  const client = new Client({ socket: r.socket, token: "run-token-1", timeoutMs: 5000 });
  let ran = false;
  const result = await client.call("refund", encodeUtf8('{"amount":10,"to":"acct-7"}'), () => {
    ran = true;
    return { status: "COMPLETION_STATUS_SUCCESS" };
  });
  assert.equal(ran, false);
  assert.equal(r.got.length, 1);
  assert.equal(result.error?.kind, "refused");
  assert.equal(result.error?.refusal?.code, ErrorCode.values.get("ERROR_CODE_UNSUPPORTED_VERSION"));
  assert.match(result.error?.message ?? "", /the plane does not serve \/enforce\/v1\/.*older/);
});

test("only an unsupported version names the version", async (t) => {
  const r = await serve(t, [{ for: PATH_ADMIT, status: 409, raw: '{"code":"ERROR_CODE_DUPLICATE_REQUEST","message":"m"}' }]);
  const result = await new Client({ socket: r.socket, token: "run-token-1", timeoutMs: 5000 }).call("refund", encodeUtf8("{}"), () => ({}));
  assert.equal(result.error?.kind, "refused");
  assert.doesNotMatch(result.error?.message ?? "", /\/enforce\//);
});

test("a v1alpha1 client refused by a v1 plane runs nothing", async (t) => {
  const older = (await import(`../src/client.ts${OLDER}`)) as typeof import("../src/client.ts");
  const olderWire = (await import(`../src/wire.ts${OLDER}`)) as typeof import("../src/wire.ts");
  assert.notEqual(olderWire.ErrorBody, ErrorBody);
  assert.equal(olderWire.PATH_ADMIT, "/enforce/v1alpha1/admit");
  const r = await serve(t, [{ for: "/enforce/v1alpha1/admit", status: 404, raw: vectorBody("admit-refusal-older-version-path") }]);
  const client = new older.Client({ socket: r.socket, token: "run-token-1", timeoutMs: 5000 });
  let ran = false;
  const result = await client.call("refund", encodeUtf8('{"amount":10,"to":"acct-7"}'), () => {
    ran = true;
    return { status: "COMPLETION_STATUS_SUCCESS" };
  });
  assert.equal(ran, false);
  assert.deepEqual(r.got.map((g) => g.path), ["/enforce/v1alpha1/admit"]);
  assert.equal(result.ran, false);
  assert.equal(result.error?.kind, "refused");
  assert.equal(result.error?.refusal?.code, OLDER_ERROR_CODE.values.get("ERROR_CODE_UNSUPPORTED_VERSION"));
  assert.equal(result.error?.refusal?.message, "this receiver serves /enforce/v1/admit, complete and abort");
});
