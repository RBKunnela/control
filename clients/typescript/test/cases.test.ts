import assert from "node:assert/strict";
import { join } from "node:path";
import { test } from "node:test";
import { Client, NotSentError, type ToolResult } from "../src/client.ts";
import { encodeUtf8 } from "../src/json.ts";
import { clientCases, enforceDir, plain, readDoc } from "./fixtures.ts";
import { canonical, loadAnswers, matchJSON, returned, tokenMisses } from "./harness.ts";
import { serve } from "./receiver.ts";

const CALL_KEYS = new Set(["tool", "arguments", "run_token", "deadline_ms", "tool_does", "status", "started_at", "ended_at",
  "result_hash", "side_effect_confirmation", "error", "cancel_caller"]);
const EXPECT_KEYS = new Set(["tool_reached", "tool_received", "requests", "path", "body", "abort_cause", "completion_status",
  "returns", "error", "code", "ending", "approval_id", "retry_after"]);

interface Call {
  tool: string;
  arguments: string;
  run_token: string;
  deadline_ms?: number;
  tool_does?: { status?: string; started_at?: string; ended_at?: string; result_hash?: string; side_effect_confirmation?: string; error?: string; cancel_caller?: boolean };
}

interface Expect {
  tool_reached: boolean;
  tool_received?: string;
  requests: { path: string; body: Record<string, unknown> }[];
  abort_cause?: string;
  completion_status?: string;
  returns: { error: string; code?: string; ending?: string; approval_id?: string; retry_after?: string };
}

// lastField holds the abort cause or completion status to the requests: none
// sent when it is not expected, else exactly one carrying it.
function lastField(what: string, bodies: Record<string, unknown>[], key: string, want: string | undefined): string[] {
  if (want === undefined) return bodies.length === 0 ? [] : [`${what} sent, want none`];
  if (bodies.length !== 1) return [`${bodies.length} requests carrying the ${what}, want 1`];
  return bodies[0][key] === want ? [] : [`${what} ${String(bodies[0][key])}, want ${want}`];
}

async function runCase(t: import("node:test").TestContext, id: string): Promise<string[]> {
  const dir = join(enforceDir(), "client", id);
  const call = plain(readDoc(join(dir, "call.json")).value, CALL_KEYS) as Call;
  const want = plain(readDoc(join(dir, "expect.json")).value, EXPECT_KEYS, new Set(["body"])) as Expect;
  const answers = loadAnswers(id);
  const caller = new AbortController();
  const awaits = answers.some((a) => a.then === "await_caller");
  if (awaits && !(call.deadline_ms! > 0)) {
    throw new Error(`${id}: await_caller needs deadline_ms`);
  }
  let timer: NodeJS.Timeout | undefined;
  if (!awaits && call.deadline_ms! > 0) {
    timer = setTimeout(() => caller.abort(new Error("the caller's deadline passed")), call.deadline_ms);
  }
  const r = await serve(t, answers, { caller });
  const client = new Client({ socket: r.socket, token: call.run_token, timeoutMs: 5000 });
  const does = call.tool_does ?? {};
  let reached = false;
  let received: Uint8Array | undefined;
  const exec = (authorized: Uint8Array, signal: AbortSignal): ToolResult => {
    if (does.error === "not_sent") throw new NotSentError("dialling the tool failed");
    reached = true;
    received = authorized.slice();
    if (does.cancel_caller) caller.abort(new Error("the caller cancelled"));
    if (does.error === "timed_out") throw new Error("waiting for the tool timed out");
    if (does.error === "context") throw signal.reason;
    if (does.error !== undefined) throw new Error(`${id}: tool_does.error ${does.error}`);
    return {
      status: does.status,
      startedAt: does.started_at === undefined ? undefined : new Date(does.started_at),
      endedAt: does.ended_at === undefined ? undefined : new Date(does.ended_at),
      resultHash: does.result_hash,
      sideEffectConfirmation: does.side_effect_confirmation,
    };
  };
  const result = await client.call(call.tool, encodeUtf8(call.arguments), exec, { signal: caller.signal });
  clearTimeout(timer);

  const miss: string[] = [];
  if (reached !== want.tool_reached) miss.push(`tool reached ${reached}, want ${want.tool_reached}`);
  if (want.tool_received !== undefined && new TextDecoder().decode(received) !== want.tool_received) {
    miss.push(`tool received ${new TextDecoder().decode(received)}, want ${want.tool_received}`);
  }
  miss.push(...tokenMisses(r.got, call.run_token));
  if (r.got.length !== want.requests.length) miss.push(`${r.got.length} requests, want ${want.requests.length}`);
  const aborts: Record<string, unknown>[] = [];
  const completes: Record<string, unknown>[] = [];
  r.got.forEach((g, i) => {
    let body: Record<string, unknown>;
    try {
      body = canonical(g.path, g.body);
    } catch (e) {
      miss.push(`request ${i + 1} to ${g.path}: ${(e as Error).message}`);
      return;
    }
    if (g.path.endsWith("/abort")) aborts.push(body);
    if (g.path.endsWith("/complete")) completes.push(body);
    const w = want.requests[i];
    if (w === undefined) return void miss.push(`request ${i + 1} to ${g.path} not expected`);
    if (g.path !== w.path) return void miss.push(`request ${i + 1} to ${g.path}, want ${w.path}`);
    miss.push(...matchJSON(`request ${i + 1}`, w.body, body));
  });
  miss.push(...lastField("abort cause", aborts, "cause", want.abort_cause));
  miss.push(...lastField("completion status", completes, "status", want.completion_status));

  const got = returned(result);
  const wr = want.returns;
  if (got.returns !== wr.error || got.code !== (wr.code ?? "")) miss.push(`returned ${got.returns} ${got.code}, want ${wr.error} ${wr.code ?? ""}`);
  if (got.ending !== (wr.ending ?? "")) miss.push(`ending ${got.ending}, want ${wr.ending ?? ""}`);
  const p = result.pending;
  const retry = p?.retryAfter === undefined ? "" : `${Number(p.retryAfter.seconds) + p.retryAfter.nanos / 1e9}s`;
  if ((p?.approvalId ?? "") !== (wr.approval_id ?? "") || retry !== (wr.retry_after ?? "")) {
    miss.push(`pending ${p?.approvalId ?? ""} after ${retry}, want ${wr.approval_id ?? ""} after ${wr.retry_after ?? ""}`);
  }
  return miss;
}

for (const id of clientCases()) {
  test(`case ${id}`, async (t) => {
    assert.deepEqual(await runCase(t, id), []);
  });
}
