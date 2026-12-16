import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { Client, ConfigError, type Exec } from "../src/client.ts";
import { encodeUtf8 } from "../src/json.ts";
import { MAX_ANSWER_BYTES, PATH_ABORT, PATH_ADMIT, PATH_COMPLETE } from "../src/wire.ts";
import { canonical } from "./harness.ts";
import { type Scripted, serve } from "./receiver.ts";

const EXECUTE = '{"outcome":"OUTCOME_EXECUTE","decision":{"schemaVersion":"1.0","verdict":"VERDICT_ALLOW"},"execution":{"handle":"h-1","authorizedArguments":"eyJhIjoxfQ=="}}';
const RECORDED = '{"ending":"ENDING_RECORDED"}';
const ARGS = encodeUtf8('{"a":1}');
const admit = (raw: string, status = 200): Scripted => ({ for: PATH_ADMIT, status, raw });
const complete = (raw = RECORDED): Scripted => ({ for: PATH_COMPLETE, status: 200, raw });
const succeed: Exec = () => ({ status: "COMPLETION_STATUS_SUCCESS" });
const untouched: Exec = () => {
  throw new Error("the tool was run");
};

async function scripted(t: import("node:test").TestContext, answers: Scripted[], now?: () => Date) {
  const r = await serve(t, answers);
  return { r, client: new Client({ socket: r.socket, token: "tok", timeoutMs: 5000, now }) };
}

test("a configuration without a socket, a header-safe token or a timeout a timer can hold is refused", () => {
  for (const cfg of [
    { socket: "", token: "t", timeoutMs: 1 }, { socket: "s", token: "", timeoutMs: 1 },
    { socket: "s", token: "a\r\nX: y", timeoutMs: 1 }, { socket: "s", token: "a b", timeoutMs: 1 },
    { socket: "s", token: "t\u00e9", timeoutMs: 1 },
    { socket: "s", token: "t", timeoutMs: 0 }, { socket: "s", token: "t", timeoutMs: -1 },
    { socket: "s", token: "t", timeoutMs: Number.NaN }, { socket: "s", token: "t", timeoutMs: Number.POSITIVE_INFINITY },
    { socket: "s", token: "t", timeoutMs: 2147483648 },
  ]) {
    assert.throws(() => new Client(cfg), ConfigError, JSON.stringify(cfg));
  }
  assert.ok(new Client({ socket: "s", token: "t", timeoutMs: 1 }));
  assert.ok(new Client({ socket: "s", token: "rt-AZaz09_~", timeoutMs: 2147483647 }));
});

test("an answer is read up to 262144 bytes and not one byte past", async (t) => {
  assert.equal(MAX_ANSWER_BYTES, 262144);
  const padded = (n: number) => EXECUTE + " ".repeat(n - EXECUTE.length);
  let { r, client } = await scripted(t, [admit(padded(262144)), complete()]);
  let res = await client.call("t", ARGS, succeed);
  assert.equal(res.error, undefined);
  assert.equal(res.ran, true);
  ({ r, client } = await scripted(t, [admit(padded(262145))]));
  res = await client.call("t", ARGS, untouched);
  assert.equal(res.error?.kind, "malformed_answer");
  assert.equal(r.got.length, 1);
});

test("a request is bounded by the timeout", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "tsc"));
  const socket = join(dir, "s");
  const server = createServer(() => {});
  await new Promise<void>((resolve) => server.listen(socket, resolve));
  t.after(() => {
    server.closeAllConnections();
    server.close();
    rmSync(dir, { recursive: true, force: true });
  });
  const started = Date.now();
  const res = await new Client({ socket, token: "tok", timeoutMs: 100 }).call("t", ARGS, untouched);
  assert.equal(res.error?.kind, "transport");
  assert.ok(Date.now() - started < 4000, "the call waited past its timeout");
});

test("a caller that gave up before the admit sends nothing", async (t) => {
  const { r, client } = await scripted(t, [admit(EXECUTE), complete()]);
  const res = await client.call("t", ARGS, untouched, { signal: AbortSignal.abort() });
  assert.equal(res.error?.kind, "cancelled");
  assert.equal(r.got.length, 0);
});

test("the tool gets its own copy of the authorized bytes, and complete reports what was authorized", async (t) => {
  const { r, client } = await scripted(t, [admit(EXECUTE), complete()]);
  const res = await client.call("t", ARGS, (b) => {
    b.fill(0x20);
    return { status: "COMPLETION_STATUS_SUCCESS" };
  });
  assert.equal(res.error, undefined);
  assert.equal(canonical(PATH_COMPLETE, r.got[1].body).sentArguments, "eyJhIjoxfQ==");
});

test("a result hash that is not sha256: and 64 lower-case hex digits is not reported", async (t) => {
  for (const hash of [`sha256:${"A".repeat(64)}`, `sha256:${"a".repeat(63)}`, "a".repeat(64), "tool output"]) {
    const { r, client } = await scripted(t, [admit(EXECUTE), complete()]);
    const res = await client.call("t", ARGS, () => ({ status: "COMPLETION_STATUS_SUCCESS", resultHash: hash, sideEffectConfirmation: "c" }));
    assert.equal(res.error?.kind, "tool_error", hash);
    assert.equal(res.error?.badResult, true);
    const body = canonical(PATH_COMPLETE, r.got[1].body);
    assert.equal(body.status, "COMPLETION_STATUS_UNKNOWN");
    assert.equal(body.resultHash, undefined);
    assert.equal(body.sideEffectConfirmation, undefined);
  }
  const ok = `sha256:${"a".repeat(64)}`;
  const { r, client } = await scripted(t, [admit(EXECUTE), complete()]);
  const res = await client.call("t", ARGS, () => ({ status: "COMPLETION_STATUS_SUCCESS", resultHash: ok }));
  assert.equal(res.error, undefined);
  assert.equal(canonical(PATH_COMPLETE, r.got[1].body).resultHash, ok);
});

test("a status the contract does not declare, or a tool that threw, is completed UNKNOWN", async (t) => {
  for (const [status, threw] of [["COMPLETION_STATUS_LATER", false], ["COMPLETION_STATUS_UNSPECIFIED", false], ["COMPLETION_STATUS_SUCCESS", true]] as const) {
    const { r, client } = await scripted(t, [admit(EXECUTE), complete()]);
    const res = await client.call("t", ARGS, () => {
      if (threw) throw new Error("lost");
      return { status };
    });
    assert.equal(canonical(PATH_COMPLETE, r.got[1].body).status, "COMPLETION_STATUS_UNKNOWN", status);
    assert.equal(res.error?.kind, threw ? "tool_error" : undefined);
  }
});

test("times the tool does not report are the client's clock", async (t) => {
  const { r, client } = await scripted(t, [admit(EXECUTE), complete()], () => new Date("2026-10-11T12:00:01.250Z"));
  await client.call("t", ARGS, () => ({}));
  const body = canonical(PATH_COMPLETE, r.got[1].body);
  assert.equal(body.startedAt, "2026-10-11T12:00:01.250Z");
  assert.equal(body.endedAt, "2026-10-11T12:00:01.250Z");
});

test("a caller that can send only the proposed bytes is owed an abort when they differ", async (t) => {
  const { r, client } = await scripted(t, [admit(EXECUTE)]);
  const adm = await client.admit("t", encodeUtf8('{"a":2}'), { carry: "exact" });
  assert.equal(adm.abortOwed, "ABORT_CAUSE_ARGUMENTS_DIFFER");
  assert.equal(adm.authorized, undefined);
  assert.equal(r.got.length, 1);
  const same = await scripted(t, [admit(EXECUTE)]);
  const ok = await same.client.admit("t", ARGS, { carry: "exact" });
  assert.equal(ok.abortOwed, undefined);
  assert.deepEqual(ok.authorized, ARGS);
});

test("abort takes only a declared cause", async (t) => {
  const { r, client } = await scripted(t, [{ for: PATH_ABORT, status: 200, raw: RECORDED }]);
  await assert.rejects(client.abort("h-1", "ABORT_CAUSE_UNSPECIFIED"), ConfigError);
  await assert.rejects(client.abort("h-1", "ABORT_CAUSE_LATER"), ConfigError);
  assert.equal(r.got.length, 0);
  assert.deepEqual(await client.abort("h-1", "ABORT_CAUSE_NOT_SENT"), { ending: "ENDING_RECORDED" });
});

const withDecision = (version: string, outcome = "OUTCOME_EXECUTE") =>
  `{"outcome":"${outcome}","decision":{"schemaVersion":"${version}"},"execution":{"handle":"h-1","authorizedArguments":"eyJhIjoxfQ=="}}`;

test("a decision is read on major 1 with a minor of up to 32 bits, whatever the outcome", async (t) => {
  for (const [version, read] of [["1.0", true], ["1.4294967295", true], ["1.007", true], ["1.0000000000001", true], ["1.4294967296", false], ["1.00004294967296", false], ["01.0", false], ["1.", false], ["1.-1", false], ["1.+1", false], ["", false]] as const) {
    const { client } = await scripted(t, [admit(withDecision(version)), complete()]);
    const res = await client.call("t", ARGS, read ? succeed : untouched);
    assert.equal(res.error?.kind, read ? undefined : "malformed_answer", version);
  }
  const { client } = await scripted(t, [admit(withDecision("2.0", "OUTCOME_BLOCK"))]);
  assert.equal((await client.call("t", ARGS, untouched)).error?.kind, "malformed_answer");
});

test("an EXECUTE with no decision runs nothing", async (t) => {
  const raw = '{"outcome":"OUTCOME_EXECUTE","execution":{"handle":"h-1","authorizedArguments":"eyJhIjoxfQ=="}}';
  const { client } = await scripted(t, [admit(raw)]);
  assert.equal((await client.call("t", ARGS, untouched)).error?.kind, "malformed_answer");
});

const pendingAfter = (retry: string) =>
  `{"outcome":"OUTCOME_PENDING","pending":{"approvalId":"ap-1","retryAfter":"${retry}"}}`;

test("a duration is read up to 315576000000 seconds and refused past it", async (t) => {
  for (const [retry, kind] of [["315576000000s", "pending"], ["315576000000.999999999s", "pending"], ["315576000001s", "malformed_answer"], ["-315576000000s", "pending"], ["030s", "malformed_answer"]]) {
    const { client } = await scripted(t, [admit(pendingAfter(retry))]);
    assert.equal((await client.call("t", ARGS, untouched)).error?.kind, kind, retry);
  }
});

const expiringAt = (ts: string) =>
  `{"outcome":"OUTCOME_EXECUTE","decision":{"schemaVersion":"1.0","verdict":"VERDICT_ALLOW"},"execution":{"handle":"h-1","expiresAt":"${ts}","authorizedArguments":"eyJhIjoxfQ=="}}`;

test("a timestamp is a real day in years 1 to 9999, in UTC", async (t) => {
  for (const [ts, read] of [["2024-02-29T00:00:00Z", true], ["2023-02-29T00:00:00Z", false], ["2000-02-29T00:00:00Z", true], ["1900-02-29T00:00:00Z", false], ["0000-12-31T23:59:59Z", false], ["2026-13-01T00:00:00Z", false], ["2026-04-31T00:00:00Z", false]] as const) {
    const { client } = await scripted(t, [admit(expiringAt(ts)), complete()]);
    assert.equal((await client.call("t", ARGS, read ? succeed : untouched)).error?.kind, read ? undefined : "malformed_answer", ts);
  }
});

test("bytes are padded standard base64 with its unused bits zero", async (t) => {
  for (const [b64, read] of [["eQ==", true], ["eR==", false], ["eWE=", true], ["eWF=", false]] as const) {
    const raw = `{"outcome":"OUTCOME_EXECUTE","decision":{"schemaVersion":"1.0","verdict":"VERDICT_ALLOW"},"execution":{"handle":"h-1","authorizedArguments":"${b64}"}}`;
    const { client } = await scripted(t, [admit(raw), complete()]);
    assert.equal((await client.call("t", ARGS, read ? succeed : untouched)).error?.kind, read ? undefined : "malformed_answer", b64);
  }
});

test("a member written as null is refused, not read as absent", async (t) => {
  for (const [raw, read] of [[EXECUTE, true], [`${EXECUTE.slice(0, -1)},"pending":null}`, false]] as const) {
    const { r, client } = await scripted(t, read ? [admit(raw), complete()] : [admit(raw)]);
    assert.equal((await client.call("t", ARGS, read ? succeed : untouched)).error?.kind, read ? undefined : "malformed_answer", raw);
    assert.equal(r.got.length, read ? 2 : 1, raw);
  }
});
