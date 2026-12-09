// Runs every test file and fails unless each golden, literal, case and
// vector the fixtures hold was run by a test that passed, and no test failed
// or was skipped. Its last line is its verdict.
//
//   node test/run.ts [--testdata <dir>]

import { readdirSync } from "node:fs";
import { join } from "node:path";
import { run } from "node:test";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

const { values } = parseArgs({ options: { testdata: { type: "string" } }, strict: true });
if (values.testdata !== undefined) {
  process.env.TS_CLIENT_TESTDATA = values.testdata;
}
// Read after the variable is set, so the inventory and the tests read one
// directory.
const { requiredTests, testdata } = await import("./fixtures.ts");

const say = (line: string) => process.stdout.write(`${line}\n`);
const version = process.versions.node;
const verdict = (text: string) => say(`run_tests: node ${version}: ${text}`);

let required: string[];
try {
  required = requiredTests();
} catch (e) {
  say(`run_tests: the fixtures in ${testdata()} cannot be listed: ${(e as Error).message}`);
  verdict("the fixtures are missing or do not agree with their index");
  process.exit(1);
}

const dir = fileURLToPath(new URL(".", import.meta.url));
const files = readdirSync(dir).filter((f) => f.endsWith(".test.ts")).sort().map((f) => join(dir, f));
if (files.length === 0) {
  verdict("no test file found");
  process.exit(1);
}

const passed = new Set<string>();
let tests = 0;
let failed = 0;
let skipped = 0;
for await (const event of run({ files, isolation: "process", concurrency: true })) {
  if (event.type !== "test:pass" && event.type !== "test:fail") {
    continue;
  }
  const d = event.data as { name: string; skip?: unknown; todo?: unknown; details: { type?: string; error?: Error } };
  if (d.details.type === "suite") {
    continue;
  }
  tests++;
  if (d.skip !== undefined || d.todo !== undefined) {
    skipped++;
    say(`skipped: ${d.name}`);
  } else if (event.type === "test:fail") {
    failed++;
    const cause = (d.details.error as { cause?: unknown } | undefined)?.cause ?? d.details.error;
    say(`not ok: ${d.name}: ${cause instanceof Error ? cause.message : String(cause)}`);
  } else {
    passed.add(d.name);
  }
}

const unrun = required.filter((name) => !passed.has(name));
for (const name of unrun.slice(0, 20)) {
  say(`not run: ${name}`);
}
if (failed > 0 || skipped > 0 || unrun.length > 0 || tests === 0) {
  verdict(`${tests} tests, ${failed} failed, ${skipped} skipped, ${unrun.length} required test(s) did not pass`);
  process.exit(1);
}
verdict(`${tests} tests, 0 skipped, every required test ran`);
