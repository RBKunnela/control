// A scripted receiver on a fresh Unix socket: each request gets the next
// scripted answer, whatever it holds, and is recorded.

import { Buffer } from "node:buffer";
import { mkdtempSync, rmSync } from "node:fs";
import { type IncomingMessage, type ServerResponse, createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { TestContext } from "node:test";
import { PATH_ADMIT } from "../src/wire.ts";

export interface Scripted {
  for: string;
  status: number;
  // The body as text, written as it stands.
  raw: string;
  then?: "cancel_caller" | "await_caller";
}

export interface Got {
  path: string;
  token: string | undefined;
  body: Uint8Array;
}

export interface ReceiverOptions {
  // Fired by then: cancel_caller and await_caller.
  caller?: AbortController;
  // Index of the answer that carries a Location, as a redirect would.
  redirectAt?: number;
  // What the client sends past the script is answered as recorded.
  goesOn?: boolean;
}

export interface Receiver {
  socket: string;
  got: Got[];
}

const RECORDED = '{"ending":"ENDING_RECORDED"}';
const UNSCRIPTED = '{"code":"ERROR_CODE_MALFORMED","message":"unscripted request"}';

export async function serve(t: TestContext, answers: Scripted[], opts: ReceiverOptions = {}): Promise<Receiver> {
  // A socket path is bounded at about 104 bytes, so the directory is short.
  const dir = mkdtempSync(join(tmpdir(), "tsc"));
  const socket = join(dir, "s");
  const got: Got[] = [];
  let next = 0;
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const token = req.headers["run-token"];
      got.push({ path: req.url ?? "", token: typeof token === "string" ? token : undefined, body: new Uint8Array(Buffer.concat(chunks)) });
      const n = next;
      if (opts.goesOn && n === answers.length) {
        answers.push({ for: req.url ?? "", status: 200, raw: RECORDED });
      }
      const a = answers[n];
      if (a !== undefined) {
        next++;
      }
      res.setHeader("Content-Type", "application/json");
      if (a === undefined || a.for !== req.url || req.method !== "POST") {
        res.writeHead(400).end(UNSCRIPTED);
        return;
      }
      if (a.then !== undefined) {
        opts.caller?.abort(new Error(a.then === "await_caller" ? "the caller's deadline passed" : "the caller cancelled"));
      }
      if (opts.redirectAt === n) {
        res.setHeader("Location", PATH_ADMIT);
      }
      res.writeHead(a.status).end(a.raw);
    });
  });
  await new Promise<void>((resolve) => server.listen(socket, resolve));
  t.after(() => {
    server.closeAllConnections();
    server.close();
    rmSync(dir, { recursive: true, force: true });
  });
  return { socket, got };
}
