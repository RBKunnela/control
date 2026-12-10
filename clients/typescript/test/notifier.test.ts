// Runs every case of the notifier suite: each notice line through readNotice
// and each signed post through checkPost. It fails on a rule it does not
// know and on a case it did not run.

import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { test } from "node:test";
import { encodeUtf8 } from "../src/json.ts";
import { NoticeRefusal, noticeId, noticeKey, readNotice } from "../src/notice.ts";
import { checkPost } from "../src/webhook.ts";
import { NOTIFIER_KEYS, type PortCase, portCases } from "./fixtures.ts";

const SUITE = "testdata/ports/notifier/cases.json";
const RULES = [
  "notice-shape", "unknown-kind", "unknown-source", "no-arguments", "held-approval-id",
  "member-value", "notice-id", "delivery-key", "signature",
];

interface Want {
  refused?: string;
  key?: string;
  notice_id?: string;
}

interface SignedPost {
  hmac: string;
  timestamp: string;
  body: string;
  header: string;
  now: string;
}

function noticeCase(line: string, want: Want): void {
  if (want.refused !== undefined) {
    assert.throws(() => readNotice(encodeUtf8(line)), (e: unknown) => {
      assert.ok(e instanceof NoticeRefusal, `not a refusal: ${String(e)}`);
      assert.equal(e.member, want.refused);
      return true;
    });
    return;
  }
  assert.ok(want.key !== undefined && want.notice_id !== undefined, "a notice the reader takes states no key or notice id");
  const n = readNotice(encodeUtf8(line));
  assert.equal(noticeKey(n), want.key);
  assert.equal(n.noticeId, want.notice_id);
  assert.equal(noticeId(n.tenantId, n.projectId, n.source, want.key), want.notice_id);
}

function signatureCase(p: SignedPost, want: Want): void {
  assert.match(p.now, /^[0-9]+$/, "now is not decimal seconds");
  if (want.refused === undefined) {
    const mac = createHmac("sha256", p.hmac).update(`v1.${p.timestamp}.`).update(p.body).digest("hex");
    assert.equal(`v1=${mac}`, p.header, "the case's header is not the HMAC this runner computes");
  }
  const got = checkPost(p.hmac, { timestamp: p.timestamp, signature: p.header, body: encodeUtf8(p.body) }, new Date(Number(p.now) * 1000));
  if (want.refused === undefined) {
    assert.ok(got.ok, `refused ${got.ok ? "" : `${got.refused} ${got.member ?? ""}`}`);
  } else {
    assert.equal(got.ok ? "taken" : got.refused, want.refused);
  }
}

const cases: PortCase[] = portCases(SUITE, "notifier", NOTIFIER_KEYS);
const ran = new Set<string>();
const registered = new Set<string>();
let checked = 0;

for (const c of cases) {
  const id = `${c.rule}/${c.case}`;
  registered.add(id);
  test(`notifier ${id}`, () => {
    assert.ok(RULES.includes(c.rule), `rule ${c.rule} is not one this runner knows`);
    assert.ok(c.want !== undefined, "the case states no want");
    assert.ok((c.notice === undefined) !== (c.signature === undefined), "the case gives neither or both of a notice and a signed post");
    if (c.notice !== undefined) {
      assert.equal(typeof c.notice, "string");
      noticeCase(c.notice as string, c.want as Want);
    } else {
      signatureCase(c.signature as SignedPost, c.want as Want);
    }
    checked++;
    ran.add(id);
  });
}

test("notifier: every case of the suite ran", () => {
  // A case counts once its check returns; an id put in ran any other way
  // leaves checked short of the cases registered with test().
  assert.equal(registered.size, cases.length, "the cases registered with test()");
  assert.equal(checked, registered.size, "the cases whose check returned");
  assert.equal(ran.size, cases.length);
  for (const c of cases) assert.ok(ran.has(`${c.rule}/${c.case}`), `${c.rule}/${c.case} not run`);
});
