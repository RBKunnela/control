import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { identifierProblem } from "../src/notice.ts";
import { copyableText } from "../src/sensor.ts";

// SHA-256 over the code points, one lowercase hex number and a newline each in
// ascending order, that Go refuses at Unicode 17.0.0: inside an identifier
// (pkg/contract.CheckIdentifier on "a", the point, "a"), only at its ends, and
// in a sensor's text (internal/observe.CopyableText on "a", the point, "a").
// Both modules use the runtime's own tables, so a runtime at another Unicode
// version that moves any of these sets fails here.
const PINS = {
  inside: { count: 4289, sha256: "490bc1ea8b2af20368b274d6da439a6bb96f5f2277e4ef5ac10f31a111141c94" },
  ends: { count: 1, sha256: "5378796307535df3ec8d8b15a2e2dc5641419c3d3060cfe32238c0fa973f7aa3" },
  text: { count: 137772, sha256: "a361b0c5392d910f2d0c9f9434666226911828d0eb25ed6b1eb65d1297ff394f" },
};

test("the identifier and text rules refuse the code points Go refuses at Unicode 17.0.0", () => {
  assert.equal(process.versions.unicode, "17.0");
  const sets = { inside: createHash("sha256"), ends: createHash("sha256"), text: createHash("sha256") };
  const counts = { inside: 0, ends: 0, text: 0 };
  const add = (set: keyof typeof sets, cp: number) => {
    sets[set].update(`${cp.toString(16)}\n`);
    counts[set]++;
  };
  for (let cp = 0; cp <= 0x10ffff; cp++) {
    if (cp >= 0xd800 && cp <= 0xdfff) continue;
    const s = String.fromCodePoint(cp);
    if (identifierProblem(`a${s}a`) !== undefined) add("inside", cp);
    else if (identifierProblem(`${s}a`) !== undefined) add("ends", cp);
    if (!copyableText(`a${s}a`)) add("text", cp);
  }
  for (const set of ["inside", "ends", "text"] as const) {
    assert.deepEqual({ count: counts[set], sha256: sets[set].digest("hex") }, PINS[set], set);
  }
});
