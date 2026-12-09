import assert from "node:assert/strict";
import { test } from "node:test";
import { Client } from "../src/client.ts";
import { encodeUtf8 } from "../src/json.ts";
import { type Vector, vectors } from "./fixtures.ts";
import { OPERATIONS, loadAnswers, operation, returned, tokenMisses } from "./harness.ts";
import { type Scripted, serve } from "./receiver.ts";

// The one call every vector runs under.
const TOOL = "refund";
const ARGUMENTS = '{"amount":10,"to":"acct-7"}';
const TOKEN = "run-token-1";

interface Seen {
  tool_reached: boolean;
  tool_received?: string;
  requests: string[];
  returns: string;
  code: string;
  ending: string;
}

// script is the receiver's script for v: the vector's own answer, after the
// admit answer of the case that leads a client to v's operation.
function script(v: Vector): Scripted[] {
  const own: Scripted = { for: OPERATIONS[v.for], status: v.status, raw: v.body };
  if (v.for === "complete") return [loadAnswers("execute-plain")[0], own];
  if (v.for === "abort") return [loadAnswers("unknown-obligation")[0], own];
  return [own];
}

async function runVector(t: import("node:test").TestContext, v: Vector): Promise<{ seen: Seen; misses: string[] }> {
  const answers = script(v);
  const r = await serve(t, answers, { redirectAt: Math.floor(v.status / 100) === 3 ? answers.length - 1 : undefined, goesOn: v.for === "admit" });
  const client = new Client({ socket: r.socket, token: TOKEN, timeoutMs: 5000 });
  let reached = false;
  let received: string | undefined;
  const result = await client.call(TOOL, encodeUtf8(ARGUMENTS), (authorized) => {
    reached = true;
    received = new TextDecoder().decode(authorized);
    return { status: "COMPLETION_STATUS_SUCCESS" };
  });
  const seen: Seen = { tool_reached: reached, tool_received: received, requests: r.got.map((g) => operation(g.path)), ...returned(result) };
  return { seen, misses: tokenMisses(r.got, TOKEN) };
}

// departures lists every way seen departs from what a vector expects.
function departures(seen: Seen, e: Vector["expect"]): string[] {
  const miss: string[] = [];
  if (seen.tool_reached !== e.tool_reached) miss.push(`tool reached ${seen.tool_reached}, want ${e.tool_reached}`);
  if (e.tool_received !== undefined && seen.tool_received !== e.tool_received) miss.push(`tool received ${seen.tool_received}, want ${e.tool_received}`);
  if (seen.requests.join() !== e.requests.join()) miss.push(`sent [${seen.requests}], want [${e.requests}]`);
  if (seen.returns !== e.returns) miss.push(`returned ${seen.returns}, want ${e.returns}`);
  if (seen.code !== (e.code ?? "")) miss.push(`code ${seen.code}, want ${e.code ?? ""}`);
  if (seen.ending !== (e.ending ?? "")) miss.push(`ending ${seen.ending}, want ${e.ending ?? ""}`);
  return miss;
}

// refusal is what README.md lets a client other than the reference do with a
// may_refuse vector: return malformed_answer, sending nothing more.
function refusal(v: Vector): Vector["expect"] {
  const upTo = v.for === "admit" ? ["admit"] : ["admit", v.for];
  return {
    tool_reached: v.for === "complete",
    tool_received: v.for === "complete" ? v.expect.tool_received : undefined,
    requests: upTo,
    returns: "malformed_answer",
  };
}

const all = vectors();
for (const v of all) {
  test(`vector ${v.id}`, async (t) => {
    const { seen, misses } = await runVector(t, v);
    const read = departures(seen, v.expect);
    if (v.class === "may_refuse" && read.length > 0) {
      const refused = departures(seen, refusal(v));
      assert.deepEqual([...misses, ...refused], [], `neither read as expected (${read.join("; ")}) nor refused`);
      return;
    }
    assert.deepEqual([...misses, ...read], []);
  });
}

test("the vectors hold every kind, and a refused vector is a malformed answer", () => {
  const kinds = new Set(all.map((v) => `${v.for} ${v.class}`));
  for (const op of ["admit", "complete", "abort"]) {
    for (const c of ["read", "refused", "may_refuse"]) assert.ok(kinds.has(`${op} ${c}`), `no ${op} ${c} vector`);
  }
  for (const v of all) {
    assert.equal(v.class === "refused", v.expect.returns === "malformed_answer", v.id);
    assert.equal(v.expect.tool_reached, v.expect.requests.includes("complete"), v.id);
  }
});
