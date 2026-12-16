// A client of the enforcement API: one run speaking to one receiver over its
// Unix socket. It runs a tool only on an EXECUTE answer it can read in full,
// with exactly the authorized bytes, and never sends an admit, a complete or
// an abort twice.

import { Buffer } from "node:buffer";
import { request } from "node:http";
import { encodeUtf8 } from "./json.ts";
import { type Decoded, type Schema, type Seconds, encodeMessage } from "./protojson.ts";
import {
  API_VERSION, AbortCause, AbortRequest, AbortResponse, AdmitRequest, AdmitResponse, CompleteRequest, CompleteResponse,
  CompletionStatus, Ending, ErrorCode, MAX_ANSWER_BYTES, PATH_ABORT, PATH_ADMIT, PATH_COMPLETE,
  RUN_TOKEN_HEADER, type Answer, type Refusal, decodeAnswer, declared,
} from "./wire.ts";

export class ConfigError extends Error {}

// What a tool throws when it knows its bytes never left, so the call is
// aborted instead of completed. Any other error means it cannot tell.
export class NotSentError extends Error {}

export interface ClientConfig {
  socket: string;
  token: string;
  // Bounds each request, including the complete or abort sent after the
  // caller gave up.
  timeoutMs: number;
  now?: () => Date;
}

// What a tool reports of one run. A status that is not a declared
// COMPLETION_STATUS_ name other than UNSPECIFIED is completed as UNKNOWN; a
// missing time is the client's clock. resultHash is absent or "sha256:" and
// 64 lower-case hex digits; anything else is not reported.
export interface ToolResult {
  status?: string;
  startedAt?: Date;
  endedAt?: Date;
  resultHash?: string;
  sideEffectConfirmation?: string;
}

export type Exec = (authorized: Uint8Array, signal: AbortSignal) => ToolResult | Promise<ToolResult>;

// The error kinds a call returns; none is no error.
export type ErrorKind =
  | "blocked" | "pending" | "refused" | "aborted" | "not_recorded" | "malformed_answer" | "tool_error"
  | "transport" | "cancelled";

export interface CallError {
  kind: ErrorKind;
  message: string;
  // The receiver's refusal, when one was answered.
  refusal?: Refusal;
  // The cause of an abort the client sent.
  abortCause?: string;
  // What the tool threw.
  toolError?: unknown;
  // The tool's result could not be reported as it stood.
  badResult?: boolean;
}

export interface CallResult {
  // As this client read it: anything but EXECUTE or PENDING reads as BLOCK.
  outcome: "OUTCOME_EXECUTE" | "OUTCOME_BLOCK" | "OUTCOME_PENDING";
  decision?: Decoded;
  pending?: { approvalId: string; actionDigest: string; expiresAt?: Seconds; retryAfter?: Seconds };
  // The tool was run, so an effect may have happened.
  ran: boolean;
  result?: ToolResult;
  // How the receiver said the execution ended, when it named a declared
  // ending: from a complete or abort answer, or a HANDLE_SPENT refusal.
  ending?: string;
  error?: CallError;
}

export interface Admission {
  result: CallResult;
  handle?: string;
  authorized?: Uint8Array;
  expiresAt?: Seconds;
  // The cause of the abort the caller owes instead of a run.
  abortOwed?: string;
}

type Reply = { kind: "answer"; status: number; body: Uint8Array } | { kind: "transport"; reason: string };

const RESULT_HASH = /^sha256:[0-9a-f]{64}$/;
const quiet = new AbortController().signal;

export class Client {
  #socket: string;
  #token: string;
  #timeoutMs: number;
  #now: () => Date;

  constructor(config: ClientConfig) {
    if (!config.socket) throw new ConfigError("no socket path");
    if (!config.token) throw new ConfigError("no run token");
    if (!/^[\x21-\x7e]+$/.test(config.token)) throw new ConfigError("the run token holds a byte a header value cannot carry");
    // Node's timers fire at once for a delay above 2^31-1 ms.
    if (!(config.timeoutMs > 0) || !(config.timeoutMs <= 2147483647)) {
      throw new ConfigError("the request timeout must be from 1 to 2147483647 milliseconds");
    }
    this.#socket = config.socket;
    this.#token = config.token;
    this.#timeoutMs = config.timeoutMs;
    this.#now = config.now ?? (() => new Date());
  }

  // call admits tool with args and, on an EXECUTE it can act on, runs exec and
  // reports the run with one complete; it aborts instead when the execution
  // carries an obligation, carries no authorized bytes, or the caller's
  // signal fired before exec started. error is absent only when exec ran,
  // its result could be reported and the receiver answered ENDING_RECORDED.
  async call(tool: string, args: Uint8Array, exec: Exec, options: { signal?: AbortSignal } = {}): Promise<CallResult> {
    const adm = await this.admit(tool, args, { signal: options.signal, carry: "authorized" });
    if (adm.abortOwed !== undefined) {
      return this.#abortCall(adm.result, adm.handle as string, adm.abortOwed);
    }
    if (adm.result.error !== undefined) {
      return adm.result;
    }
    return this.#run(adm.result, adm.handle as string, adm.authorized as Uint8Array, exec, options.signal);
  }

  // admit sends one admit and never a complete or an abort. A result with no
  // error lets the caller run the tool with exactly authorized and report it
  // with one complete on handle; abortOwed names the cause of the one abort
  // the caller must send on handle instead.
  async admit(
    tool: string,
    args: Uint8Array,
    options: { signal?: AbortSignal; requestKey?: string; carry?: "authorized" | "exact" } = {},
  ): Promise<Admission> {
    const result: CallResult = { outcome: "OUTCOME_BLOCK", ran: false };
    if (options.signal?.aborted) {
      result.error = { kind: "cancelled", message: "the caller gave up before the admit was sent" };
      return { result };
    }
    const body = encodeMessage({ tool, arguments: args, requestKey: options.requestKey ?? "" }, AdmitRequest);
    const answer = await this.#exchange(PATH_ADMIT, body, AdmitResponse);
    if (answer.kind !== "message") {
      result.error = answerError(answer);
      return { result };
    }
    const m = answer.message;
    result.decision = m.decision as Decoded | undefined;
    if (m.outcome === 3) {
      const p = (m.pending as Decoded | undefined) ?? {};
      result.outcome = "OUTCOME_PENDING";
      result.pending = {
        approvalId: (p.approvalId as string) ?? "",
        actionDigest: (p.actionDigest as string) ?? "",
        expiresAt: p.expiresAt as Seconds | undefined,
        retryAfter: p.retryAfter as Seconds | undefined,
      };
      result.error = { kind: "pending", message: "the call is held for approval" };
      return { result };
    }
    if (m.outcome !== 1) {
      result.error = { kind: "blocked", message: "the call was blocked" };
      return { result };
    }
    if (m.decision === undefined) {
      result.error = { kind: "malformed_answer", message: "an EXECUTE answer with no decision" };
      return { result };
    }
    const ex = (m.execution as Decoded | undefined) ?? {};
    const handle = (ex.handle as string | undefined) ?? "";
    if (handle === "") {
      result.error = { kind: "malformed_answer", message: "an EXECUTE answer with no handle" };
      return { result };
    }
    result.outcome = "OUTCOME_EXECUTE";
    const authorized = (ex.authorizedArguments as Uint8Array | undefined) ?? new Uint8Array();
    const expiresAt = ex.expiresAt as Seconds | undefined;
    let owed: string | undefined;
    if (((ex.obligations as unknown[] | undefined) ?? []).length > 0) {
      owed = "ABORT_CAUSE_OBLIGATION";
    } else if (authorized.length === 0 || (options.carry !== "authorized" && !sameBytes(authorized, args))) {
      owed = "ABORT_CAUSE_ARGUMENTS_DIFFER";
    } else if (options.signal?.aborted) {
      owed = "ABORT_CAUSE_NOT_SENT";
    }
    if (owed !== undefined) {
      return { result, handle, expiresAt, abortOwed: owed };
    }
    return { result, handle, expiresAt, authorized };
  }

  async #run(result: CallResult, handle: string, authorized: Uint8Array, exec: Exec, signal?: AbortSignal): Promise<CallResult> {
    const started = this.#now();
    let res: ToolResult = {};
    let toolError: unknown;
    let threw = false;
    try {
      res = (await exec(authorized.slice(), signal ?? quiet)) ?? {};
    } catch (e) {
      if (e instanceof NotSentError) {
        return this.#abortCall(result, handle, "ABORT_CAUSE_NOT_SENT");
      }
      threw = true;
      toolError = e;
    }
    const ended = this.#now();
    result.ran = true;
    result.result = { ...res, startedAt: res.startedAt ?? started, endedAt: res.endedAt ?? ended };
    const done = await this.complete(handle, authorized, result.result, threw ? { error: toolError } : undefined);
    result.ending = done.ending;
    if (done.error !== undefined) {
      result.error = done.error;
    }
    return result;
  }

  // complete sends one complete for handle, reporting sent as the bytes that
  // left. A tool that threw could not tell whether the effect happened, so the
  // status is UNKNOWN. error is absent only when r could be reported, the tool
  // did not throw and the receiver answered ENDING_RECORDED.
  async complete(handle: string, sent: Uint8Array, r: ToolResult, thrown?: { error: unknown }): Promise<{ ending?: string; error?: CallError }> {
    let status = CompletionStatus.values.get(r.status ?? "") ?? 0;
    if (status === 0 || thrown !== undefined) {
      status = CompletionStatus.values.get("COMPLETION_STATUS_UNKNOWN") as number;
    }
    const startedAt = toSeconds(r.startedAt ?? this.#now());
    const endedAt = toSeconds(r.endedAt ?? this.#now());
    const bad = (r.resultHash !== undefined && r.resultHash !== "" && !RESULT_HASH.test(r.resultHash)) || startedAt === undefined || endedAt === undefined;
    const req: Decoded = {
      handle,
      sentArguments: sent,
      status: bad ? CompletionStatus.values.get("COMPLETION_STATUS_UNKNOWN") : status,
      startedAt: startedAt ?? toSeconds(this.#now()),
      endedAt: endedAt ?? toSeconds(this.#now()),
      resultHash: bad ? "" : (r.resultHash ?? ""),
      sideEffectConfirmation: bad ? "" : (r.sideEffectConfirmation ?? ""),
    };
    const answer = await this.#exchange(PATH_COMPLETE, encodeMessage(req, CompleteRequest), CompleteResponse);
    if (answer.kind !== "message") {
      return { ending: refusedEnding(answer), error: answerError(answer) };
    }
    const n = answer.message.ending as number | undefined;
    const ending = declared(Ending, n);
    if (n !== 1) {
      return { ending, error: { kind: "not_recorded", message: `the closing record did not land: ${ending ?? "an unspecified ending"}` } };
    }
    if (thrown !== undefined) {
      return { ending, error: { kind: "tool_error", message: "the tool failed", toolError: thrown.error } };
    }
    if (bad) {
      return { ending, error: { kind: "tool_error", message: "the tool's result cannot be reported", badResult: true } };
    }
    return { ending };
  }

  // abort sends one abort for handle with cause, a declared ABORT_CAUSE_ name.
  async abort(handle: string, cause: string): Promise<{ ending?: string; error?: CallError }> {
    const n = AbortCause.values.get(cause);
    if (n === undefined || n === 0) {
      throw new ConfigError(`${cause} is not an abort cause`);
    }
    const answer = await this.#exchange(PATH_ABORT, encodeMessage({ handle, cause: n }, AbortRequest), AbortResponse);
    if (answer.kind !== "message") {
      return { ending: refusedEnding(answer), error: answerError(answer) };
    }
    return { ending: declared(Ending, answer.message.ending as number | undefined) };
  }

  async #abortCall(result: CallResult, handle: string, cause: string): Promise<CallResult> {
    const done = await this.abort(handle, cause);
    result.ending = done.ending;
    const e = done.error;
    if (e !== undefined && e.kind !== "refused") {
      result.error = { ...e, abortCause: cause };
    } else {
      result.error = { kind: "aborted", message: `the execution was aborted: ${cause}`, abortCause: cause, refusal: e?.refusal };
    }
    return result;
  }

  async #exchange(path: string, body: string, schema: Schema): Promise<Answer | { kind: "transport"; reason: string }> {
    const reply = await this.#post(path, body);
    if (reply.kind === "transport") {
      return reply;
    }
    return decodeAnswer(reply.status, reply.body, schema);
  }

  // #post is detached from the caller's signal and bounded by the client's
  // timeout: an answer lost to the caller giving up would leave an execution
  // only the receiver's sweep can close, and only as unknown.
  #post(path: string, body: string): Promise<Reply> {
    const payload = encodeUtf8(body);
    return new Promise((resolve) => {
      let settled = false;
      const settle = (r: Reply) => {
        if (!settled) {
          settled = true;
          resolve(r);
        }
      };
      const req = request({
        socketPath: this.#socket,
        path,
        method: "POST",
        agent: false,
        signal: AbortSignal.timeout(this.#timeoutMs),
        headers: { "Content-Type": "application/json", "Content-Length": payload.length, [RUN_TOKEN_HEADER]: this.#token },
      });
      req.on("error", (e) => settle({ kind: "transport", reason: e.message }));
      req.on("response", (res) => {
        const chunks: Buffer[] = [];
        let size = 0;
        res.on("data", (c: Buffer) => {
          size += c.length;
          if (size > MAX_ANSWER_BYTES) {
            settle({ kind: "answer", status: res.statusCode ?? 0, body: new Uint8Array(MAX_ANSWER_BYTES + 1) });
            req.destroy();
            return;
          }
          chunks.push(c);
        });
        res.on("error", (e) => settle({ kind: "transport", reason: e.message }));
        res.on("aborted", () => settle({ kind: "transport", reason: "the answer was cut off" }));
        res.on("end", () => settle({ kind: "answer", status: res.statusCode ?? 0, body: new Uint8Array(Buffer.concat(chunks)) }));
      });
      req.end(payload);
    });
  }
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

function toSeconds(d: Date): Seconds | undefined {
  const ms = d.getTime();
  if (!Number.isFinite(ms) || ms < -62135596800000 || ms > 253402300799999) {
    return undefined;
  }
  const s = Math.floor(ms / 1000);
  return { seconds: BigInt(s), nanos: (ms - s * 1000) * 1000000 };
}

function refusedEnding(a: Answer | { kind: "transport" }): string | undefined {
  return a.kind === "refusal" ? declared(Ending, a.refusal.ending) : undefined;
}

function answerError(a: Answer | { kind: "transport"; reason: string }): CallError {
  switch (a.kind) {
    case "transport":
      return { kind: "transport", message: `no answer from the receiver: ${a.reason}` };
    case "malformed":
      return { kind: "malformed_answer", message: `the receiver's answer is malformed: ${a.reason}` };
    case "refusal": {
      const code = declared(ErrorCode, a.refusal.code) ?? "an unspecified code";
      // This client sends only its own version's paths, so the refusal means
      // the plane serves another one.
      const version = code === "ERROR_CODE_UNSUPPORTED_VERSION"
        ? `; the plane does not serve /enforce/${API_VERSION}/: it is older than this client or serves another version of the API`
        : "";
      return { kind: "refused", message: `the receiver refused the request: ${a.refusal.status} ${code}${version}`, refusal: a.refusal };
    }
    case "message":
      throw new Error("an answer that was read is not an error");
  }
}
