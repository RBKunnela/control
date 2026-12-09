import assert from "node:assert/strict";
import { join } from "node:path";
import { test } from "node:test";
import { CanonError, numberText } from "../src/canonical.ts";
import { DigestError, approvalBinding, argumentsHashV1, digestV1 } from "../src/digest.ts";
import { type JsonValue, encodeUtf8 } from "../src/json.ts";
import { type Doc, digestDir, digestFiles, literals, member, raw, readDoc } from "./fixtures.ts";

function str(doc: Doc, key: string): string {
  const v = member(doc, doc.value, key);
  assert.ok(v?.kind === "string", `${key} is not a string`);
  return v.value;
}

function bytesOf(doc: Doc, key: string): Uint8Array {
  const v = member(doc, doc.value, key) as JsonValue;
  assert.ok(v !== undefined, `no ${key}`);
  return raw(doc, v);
}

for (const f of digestFiles()) {
  const doc = readDoc(join(digestDir(), f));
  if (member(doc, doc.value, "expected_digest") !== undefined) {
    test(`digest ${f}`, () => {
      assert.equal(digestV1(bytesOf(doc, "envelope"), bytesOf(doc, "authorized_args")), str(doc, "expected_digest"));
    });
  }
  if (member(doc, doc.value, "expected_hash") !== undefined) {
    test(`hash ${f}`, () => {
      assert.equal(argumentsHashV1(bytesOf(doc, "authorized_args")), str(doc, "expected_hash"));
    });
  }
  if (member(doc, doc.value, "expected_binding") !== undefined) {
    test(`binding ${f}`, () => {
      const action = readDoc(join(digestDir(), str(doc, "action_fixture")));
      assert.equal(str(doc, "action_digest"), str(action, "expected_digest"));
      assert.equal(approvalBinding(str(doc, "action_digest"), str(doc, "bundle_digest")), str(doc, "expected_binding"));
    });
  }
}

const numbers = literals();
numbers.accepted.forEach(({ literal, canonical }, i) => {
  test(`numbers.json accepted[${i}]`, () => {
    assert.equal(numberText(literal), canonical);
    const doc = encodeUtf8(`{"n":${literal}}`);
    assert.equal(argumentsHashV1(doc), argumentsHashV1(encodeUtf8(`{"n":${canonical}}`)));
  });
});
numbers.refused.forEach((literal, i) => {
  test(`numbers.json refused[${i}]`, () => {
    assert.throws(() => numberText(literal), CanonError);
    assert.throws(() => argumentsHashV1(encodeUtf8(`{"n":${literal}}`)), DigestError);
  });
});

const hash = (text: string) => argumentsHashV1(encodeUtf8(text));
const refused = (text: string | Uint8Array) =>
  assert.throws(() => argumentsHashV1(typeof text === "string" ? encodeUtf8(text) : text), DigestError, String(text));

test("the arguments document is bounded at 65536 bytes, measured before parsing", () => {
  const padded = (n: number) => `{"a":"${"x".repeat(n - 8)}"}`;
  assert.equal(padded(65536).length, 65536);
  assert.match(hash(padded(65536)), /^sha256:[0-9a-f]{64}$/);
  refused(padded(65537));
});

test("the arguments document nests at most 32 containers from its own root", () => {
  assert.match(hash("[".repeat(32) + "]".repeat(32)), /^sha256:/);
  refused("[".repeat(33) + "]".repeat(33));
  assert.match(hash(`{"a":${"[".repeat(31)}${"]".repeat(31)}}`), /^sha256:/);
  refused(`{"a":${"[".repeat(32)}${"]".repeat(32)}}`);
});

test("only no bytes at all are absent arguments", () => {
  assert.equal(hash(""), hash("{}"));
  refused(" ");
  refused("\n\t");
  refused("null");
  assert.equal(hash('{"memo":null}'), hash('{ "memo" : null }'));
});

test("the arguments are refused for what a second reader would read otherwise", () => {
  refused('{"a":1,"a":1}');
  refused('{"amount":1,"AMOUNT":2}');
  refused('{"k":1,"\\u212a":2}');
  refused('{"s":1,"\\u017f":2}');
  refused('{"\\u00df":1,"\\u1e9e":2}');
  refused('{"x":"\\ud800"}');
  refused('{"x":"\\udc00"}');
  refused('{"x":"\\ud800\\u0041"}');
  refused(new Uint8Array([0xef, 0xbb, 0xbf, 0x7b, 0x7d]));
  refused(new Uint8Array([0x7b, 0x22, 0x61, 0x22, 0x3a, 0x22, 0xff, 0x22, 0x7d]));
  refused('{"a":1} {}');
  refused("{'a':1}");
  refused('{"a":01}');
  refused('{"a":1,}');
  refused('{"a":NaN}');
  refused('{"a":"tab\there"}');
});

test("folding is simple folding, not case mapping or full folding", () => {
  for (const [a, b] of [["\\u00df", "ss"], ["\\ufb00", "ff"], ["\\u0131", "I"], ["\\u0130", "i"], ["amount", "a_mount"]]) {
    assert.match(hash(`{"${a}":1,"${b}":2}`), /^sha256:/, `${a} and ${b}`);
  }
  for (const [a, b] of [["\\u03c3", "\\u03c2"], ["\\u00b5", "\\u03bc"], ["\\u01c5", "\\u01c6"], ["\\u2126", "\\u03c9"], ["\\ud801\\udc00", "\\ud801\\udc28"]]) {
    refused(`{"${a}":1,"${b}":2}`);
  }
});

test("member order, spacing and escapes do not change the arguments hash", () => {
  assert.equal(hash('{"b":[1,2],"a":"\\u00e9\\/"}'), hash('{ "a" : "é/", "b" : [ 1 , 2 ] }'));
  assert.notEqual(hash('{"a":[1,2]}'), hash('{"a":[2,1]}'));
  assert.equal(hash("9007199254740991"), hash("9007199254740991.0"));
  refused("9007199254740992");
  refused("-9007199254740992");
});

test("keys sort by UTF-16 code units, so an astral key sorts below U+E000", () => {
  const astral = hash('{"\\ud83d\\ude00":1,"\\ue000":2}');
  assert.equal(astral, hash('{"\\ue000":2,"\\ud83d\\ude00":1}'));
});

const BUNDLE = `sha256:${"1".repeat(64)}`;
const ACTION = `sha256:${"a".repeat(64)}`;

test("the binding refuses a digest that is not sha256: and 64 lower-case hex digits", () => {
  assert.match(approvalBinding(ACTION, BUNDLE), /^sha256:[0-9a-f]{64}$/);
  for (const bad of [ACTION.toUpperCase(), `sha256:${"A".repeat(64)}`, "a".repeat(64), `sha256:${"a".repeat(63)}`, `sha256:${"a".repeat(65)}`, `sha256:${"g".repeat(64)}`, ""]) {
    assert.throws(() => approvalBinding(bad, BUNDLE), DigestError, bad);
    assert.throws(() => approvalBinding(ACTION, bad), DigestError, bad);
  }
  assert.notEqual(approvalBinding(ACTION, BUNDLE), approvalBinding(BUNDLE, ACTION));
});

function envelope(extra: string, action = '"action":{"name":"n","effect":"EFFECT_CLASS_READ"}'): Uint8Array {
  return encodeUtf8(`{"schemaVersion":"1.0","projectId":"p","tenantId":"t",${action}${extra}}`);
}
const noArgs = new Uint8Array();

test("the envelope is refused for a member it does not declare, at any level", () => {
  assert.match(digestV1(envelope(""), noArgs), /^sha256:/);
  for (const extra of [',"extra":1', ',"principal":{"id":"u","extra":"x"}', ',"delegation":[{"from":"a","extra":"x"}]', ',"destination":{"host":"h","external":true}', ',"data":{"extra":1}', ',"context":{"extra":1}']) {
    assert.throws(() => digestV1(envelope(extra), noArgs), DigestError, extra);
  }
});

test("an enum number the digest has no name for is refused, a named one is its name", () => {
  const read = digestV1(envelope(""), noArgs);
  assert.equal(digestV1(envelope("", '"action":{"name":"n","effect":1}'), noArgs), read);
  assert.throws(() => digestV1(envelope("", '"action":{"name":"n","effect":99}'), noArgs), DigestError);
  assert.throws(() => digestV1(envelope(',"destination":{"trustZone":42}'), noArgs), DigestError);
  assert.throws(() => digestV1(envelope("", '"action":{"name":"n","effect":"EFFECT_CLASS_LATER"}'), noArgs), DigestError);
});

test("an absent member and one at its zero value give one digest; an excluded member changes nothing", () => {
  const plainDigest = digestV1(envelope(""), noArgs);
  assert.equal(digestV1(envelope(',"environment":"","principal":{},"destination":{"trustZone":"TRUST_ZONE_UNSPECIFIED"}'), noArgs), plainDigest);
  assert.equal(digestV1(envelope(',"requestId":"r","traceId":"t","occurredAt":"2026-01-01T00:00:00Z","data":{"containsSecrets":true}'), noArgs), plainDigest);
  assert.notEqual(digestV1(envelope(',"environment":"prod"'), noArgs), plainDigest);
  assert.throws(() => digestV1(envelope(',"principal":{"attributes":{"Role":"a","role":"b"}}'), noArgs), DigestError);
});

test("delegation keeps its order and sorts each hop's scopes, keeping repeats", () => {
  const hop = (from: string, scopes: string) => `{"from":"${from}","scopes":[${scopes}]}`;
  const ab = digestV1(envelope(`,"delegation":[${hop("a", '"x","y"')},${hop("b", '"z"')}]`), noArgs);
  assert.equal(digestV1(envelope(`,"delegation":[${hop("a", '"y","x"')},${hop("b", '"z"')}]`), noArgs), ab);
  assert.notEqual(digestV1(envelope(`,"delegation":[${hop("b", '"z"')},${hop("a", '"x","y"')}]`), noArgs), ab);
  assert.notEqual(digestV1(envelope(`,"delegation":[${hop("a", '"x","x","y"')},${hop("b", '"z"')}]`), noArgs), ab);
});
