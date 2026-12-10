import assert from "node:assert/strict";
import { test } from "node:test";
import { encodeUtf8 } from "../src/json.ts";
import { NoticeRefusal, identifierProblem, noticeId, readNotice } from "../src/notice.ts";

// A held notice of the notifier suite; its notice id depends on the tenant,
// the project and the approval id only, so the other members can change.
const HELD = '{"kind":"notifier/v1alpha1","notice_id":"ntc-a279c523cc6dfb79a0a58a2f962ba8e8","source":"held",' +
  '"tenant_id":"tenant-1","project_id":"proj-1","approval_id":"WAITING",' +
  '"action_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",' +
  '"tool_name":"refund","principal":"user-1","expires_at":"2026-12-09T10:00:00Z"}';

function refusal(line: string | Uint8Array): string {
  try {
    readNotice(line);
  } catch (e) {
    assert.ok(e instanceof NoticeRefusal, String(e));
    return e.member;
  }
  return "read";
}

test("a line is read as bytes or as text, with or without one newline", () => {
  for (const line of [HELD, `${HELD}\n`, encodeUtf8(HELD), encodeUtf8(`${HELD}\n`)]) {
    const n = readNotice(line);
    assert.equal(n.source, "held");
    assert.equal(n.source === "held" && n.approvalId, "WAITING");
    assert.ok(Object.isFrozen(n));
  }
  assert.equal(refusal(`${HELD}\n\n`), "line");
  assert.equal(refusal(`${HELD}\r\n`), "line");
  assert.equal(refusal(`﻿${HELD}`), "line");
  assert.equal(refusal(""), "line");
});

test("text that is not UTF-8 is refused over the line", () => {
  assert.equal(refusal(HELD.replace("user-1", "user-\uD800")), "line");
  const bytes = encodeUtf8(HELD.replace("user-1", "user-X"));
  bytes[bytes.indexOf("X".charCodeAt(0))] = 0xff;
  assert.equal(refusal(bytes), "line");
});

test("of several members a source does not have, the first in byte order is named", () => {
  const two = HELD.replace("}", ',"！":"a","\u{1F600}":"b"}');
  assert.equal(refusal(two), "！");
  assert.equal(refusal(HELD.replace("}", ',"zeta":"a","alpha":"b"}')), "alpha");
});

test("expires_at is a calendar time in UTC to the second", () => {
  const at = (t: string) => refusal(HELD.replace("2026-12-09T10:00:00Z", t));
  for (const t of ["2028-02-29T00:00:00Z", "2026-12-31T23:59:59Z", "0000-01-01T00:00:00Z"]) assert.equal(at(t), "read", t);
  for (const t of ["2027-02-29T00:00:00Z", "2026-04-31T00:00:00Z", "2026-12-09T24:00:00Z", "2026-12-09T10:60:00Z",
    "2026-12-09T10:00:60Z", "2026-13-09T10:00:00Z", "2026-00-09T10:00:00Z", "2026-12-00T10:00:00Z", "2026-12-09t10:00:00Z",
    "2026-12-09T10:00:00z", "2026-12-09T10:00:00+00:00", "2026-12-09 10:00:00Z", "2100-02-29T00:00:00Z"]) {
    assert.equal(at(t), "expires_at", t);
  }
});

test("an approval id is 1 to 128 letters, digits, - or _, beginning with a letter or digit", () => {
  const withId = (id: string) => {
    const line = HELD.replace('"approval_id":"WAITING"', `"approval_id":"${id}"`);
    return refusal(line.replace("ntc-a279c523cc6dfb79a0a58a2f962ba8e8", noticeId("tenant-1", "proj-1", "held", `${id}:held`)));
  };
  assert.equal(withId(`a${"-".repeat(127)}`), "read");
  assert.equal(withId(`a${"_".repeat(128)}`), "approval_id");
  for (const id of ["_a", "-a", "a.b", "a/b", "ą"]) assert.equal(withId(id), "approval_id", id);
});

test("a value is refused at 1025 bytes counted in UTF-8, not in characters", () => {
  const principal = (p: string) => refusal(HELD.replace('"principal":"user-1"', `"principal":"${p}"`));
  assert.equal(principal(`${"ł".repeat(512)}`), "read");
  assert.equal(principal(`${"ł".repeat(512)}a`), "principal");
});

test("a member that is not a string, or missing, is refused by its name", () => {
  assert.equal(refusal(HELD.replace('"tool_name":"refund"', '"tool_name":7')), "tool_name");
  assert.equal(refusal(HELD.replace('"kind":"notifier/v1alpha1"', '"kind":null')), "kind");
  assert.equal(refusal(HELD.replace('"source":"held",', "")), "source");
  assert.equal(refusal(HELD.replace(',"tool_name":"refund"', "")), "tool_name");
  assert.equal(refusal("[]"), "line");
});

test("the identifier rule names white space at either end and the refused classes", () => {
  assert.equal(identifierProblem("a b"), undefined);
  assert.equal(identifierProblem("zwrot-płatności"), undefined);
  assert.match(identifierProblem("a ") ?? "", /end/);
  assert.match(identifierProblem(" a") ?? "", /start/);
  assert.match(identifierProblem("a b") ?? "", /U\+00A0/);
  assert.match(identifierProblem("a᠎b") ?? "", /U\+180E/);
  assert.match(identifierProblem("a️b") ?? "", /U\+FE0F/);
  assert.match(identifierProblem("a\u{E0001}b") ?? "", /U\+E0001/);
  assert.equal(identifierProblem("ab"), undefined);
});
