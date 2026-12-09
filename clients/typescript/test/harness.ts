// What the case and vector tests share: reading a script, reading what a
// client sent as protojson writes it, and describing how a call ended in the
// words of expect.json.

import { join } from "node:path";
import type { CallResult } from "../src/client.ts";
import { parseJsonBytes } from "../src/json.ts";
import { ANSWER, type Schema, decodeMessage, encodeMessage } from "../src/protojson.ts";
import {
  AbortRequest, AdmitRequest, CompleteRequest, ErrorCode, PATH_ABORT, PATH_ADMIT, PATH_COMPLETE, declared,
} from "../src/wire.ts";
import { enforceDir, plain, readLines } from "./fixtures.ts";
import type { Got, Scripted } from "./receiver.ts";

export const OPERATIONS: Record<string, string> = { admit: PATH_ADMIT, complete: PATH_COMPLETE, abort: PATH_ABORT };
const REQUESTS: Record<string, Schema> = { [PATH_ADMIT]: AdmitRequest, [PATH_COMPLETE]: CompleteRequest, [PATH_ABORT]: AbortRequest };

export function operation(path: string): string {
  return Object.keys(OPERATIONS).find((k) => OPERATIONS[k] === path) ?? path;
}

export function loadAnswers(id: string): Scripted[] {
  return readLines(join(enforceDir(), "client", id, "answers.jsonl")).map((doc) => {
    const a = plain(doc.value) as Record<string, unknown>;
    const body = doc.value.kind === "object" ? doc.value.members.find((m) => m.key === "body")?.value : undefined;
    const rawText = a.raw as string | undefined;
    if ((body === undefined) === (rawText === undefined) || typeof a.status !== "number" || typeof a.for !== "string") {
      throw new Error(`client/${id}/answers.jsonl: needs for, status and exactly one of body and raw`);
    }
    if (![undefined, "cancel_caller", "await_caller"].includes(a.then as string | undefined)) {
      throw new Error(`client/${id}/answers.jsonl: then ${String(a.then)}`);
    }
    const text = rawText ?? doc.text.slice((body as { start: number }).start, (body as { end: number }).end);
    return { for: a.for, status: a.status, raw: text, then: a.then as Scripted["then"] };
  });
}

// canonical decodes a request strictly as its path's message and returns it
// as protojson writes it, so member order and spacing do not matter.
export function canonical(path: string, body: Uint8Array): Record<string, unknown> {
  const schema = REQUESTS[path];
  if (schema === undefined) {
    throw new Error(`no operation at ${path}`);
  }
  const decoded = decodeMessage(parseJsonBytes(body, 32).value, schema, ANSWER);
  return JSON.parse(encodeMessage(decoded, schema));
}

// matchJSON compares a value with its expectation, where the string "*"
// matches any present value and a member the expectation does not name must
// be absent.
export function matchJSON(at: string, want: unknown, got: unknown): string[] {
  if (want === "*") {
    return got === undefined ? [`${at}: absent, want a value`] : [];
  }
  const isObj = (v: unknown) => typeof v === "object" && v !== null && !Array.isArray(v);
  if (!isObj(want) || !isObj(got)) {
    return JSON.stringify(want) === JSON.stringify(got) ? [] : [`${at}: ${JSON.stringify(got)}, want ${JSON.stringify(want)}`];
  }
  const w = want as Record<string, unknown>;
  const g = got as Record<string, unknown>;
  const miss: string[] = [];
  for (const k of Object.keys(w)) miss.push(...matchJSON(`${at}.${k}`, w[k], g[k]));
  for (const k of Object.keys(g)) if (!(k in w)) miss.push(`${at}.${k}: present, want absent`);
  return miss;
}

export function tokenMisses(got: Got[], token: string): string[] {
  return got.flatMap((g, i) => (g.token === token ? [] : [`request ${i + 1} presented another run token: ${String(g.token)}`]));
}

// returned describes how a call ended: its error kind, the refusal's code and
// the ending, each a declared name or nothing.
export function returned(r: CallResult): { returns: string; code: string; ending: string } {
  return {
    returns: r.error?.kind ?? "none",
    code: declared(ErrorCode, r.error?.refusal?.code) ?? "",
    ending: r.ending ?? "",
  };
}
