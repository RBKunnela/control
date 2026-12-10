import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { test } from "node:test";
import { encodeUtf8 } from "../src/json.ts";
import { type HeaderValue, type PostCheck, checkPost } from "../src/webhook.ts";

// A finding notice of the notifier suite, its notice id as Go derives it.
const LINE = '{"kind":"notifier/v1alpha1","notice_id":"ntc-501e5ce6fce7f9435ca58caa35a4ed3b","source":"finding",' +
  '"tenant_id":"tenant-a","project_id":"project-a","finding_id":"fnd-0123456789abcdef0123456789abcdef",' +
  '"verdict":"FINDING_VERDICT_CONFIRMED","rule_id":"repeated_denial","rule_version":"1",' +
  '"run_id":"run-00112233445566778899aabbccddeeff","procedure_id":"refund","procedure_version":"1"}\n';
const SECRET = "t".repeat(32);
const TS = "1765000000";
const AT = (seconds: number) => new Date(seconds * 1000);

function sign(secret: string, ts: string, body: string): string {
  return `v1=${createHmac("sha256", secret).update(`v1.${ts}.`).update(body).digest("hex")}`;
}

function post(o: { secret?: string | Uint8Array; ts?: HeaderValue; sig?: HeaderValue; body?: string; now?: Date } = {}): PostCheck {
  const body = o.body ?? LINE;
  const sig = "sig" in o ? o.sig : sign(SECRET, TS, body);
  return checkPost(o.secret ?? SECRET, { timestamp: "ts" in o ? o.ts : TS, signature: sig, body: encodeUtf8(body) }, o.now ?? AT(1765000000));
}

const refusedFor = (r: PostCheck) => (r.ok ? "taken" : r.refused);

test("a signed post within the window is taken and names its notice id", () => {
  const r = post();
  assert.ok(r.ok);
  assert.equal(r.notice.noticeId, "ntc-501e5ce6fce7f9435ca58caa35a4ed3b");
});

test("the window holds to the millisecond on both sides of the receiver's clock", () => {
  assert.equal(refusedFor(post({ now: new Date(1765000300000) })), "taken");
  assert.equal(refusedFor(post({ now: new Date(1765000300001) })), "window");
  assert.equal(refusedFor(post({ now: new Date(1764999700000) })), "taken");
  assert.equal(refusedFor(post({ now: new Date(1764999699999) })), "window");
});

test("a clock that reads no time refuses rather than takes", () => {
  assert.equal(refusedFor(post({ now: new Date(Number.NaN) })), "window");
});

test("a secret under 32 bytes is refused before anything else, and 32 bytes are enough", () => {
  const short = SECRET.slice(1);
  assert.equal(refusedFor(post({ secret: short, ts: "x", sig: sign(short, TS, LINE) })), "secret");
  assert.equal(refusedFor(post({ secret: encodeUtf8(short), sig: sign(short, TS, LINE) })), "secret");
  assert.equal(refusedFor(post({ secret: encodeUtf8(SECRET) })), "taken");
});

test("a body changed in one byte does not verify", () => {
  const tampered = LINE.replace('"rule_version":"1"', '"rule_version":"2"');
  assert.equal(refusedFor(post({ body: tampered, sig: sign(SECRET, TS, LINE) })), "signature");
  assert.equal(refusedFor(post({ body: LINE.slice(0, -1), sig: sign(SECRET, TS, LINE) })), "signature");
});

test("a timestamp that is not decimal seconds in an int64's one spelling is refused", () => {
  for (const ts of ["", "x", "1765000000.0", "+1765000000", "01765000000", " 1765000000", "1765000000 ", "1.765e9", "-0",
    "0x6935b880", "9223372036854775808", "-9223372036854775809", "١٧٦٥٠٠٠٠٠٠"]) {
    assert.equal(refusedFor(post({ ts, sig: sign(SECRET, ts, LINE) })), "timestamp", JSON.stringify(ts));
  }
  assert.equal(refusedFor(post({ ts: undefined })), "timestamp");
  assert.equal(refusedFor(post({ ts: [TS, TS] })), "timestamp");
  assert.equal(refusedFor(post({ ts: "9223372036854775807", sig: sign(SECRET, "9223372036854775807", LINE) })), "window");
  assert.equal(refusedFor(post({ ts: "-1", sig: sign(SECRET, "-1", LINE), now: AT(-1) })), "taken");
});

test("a signature header holding two signatures, or sent twice, is refused", () => {
  const good = sign(SECRET, TS, LINE);
  const other = sign("another secret of thirty-two bytes", TS, LINE);
  for (const sig of [`${good},${other}`, `${other},${good}`, `${good} ${good}`, `${good},${good}`]) {
    assert.equal(refusedFor(post({ sig })), "signature", sig);
  }
  assert.equal(refusedFor(post({ sig: [good, good] })), "signature");
  assert.equal(refusedFor(post({ sig: undefined })), "signature");
});

test("a signature is compared whole: a prefix, an extension or another case is refused", () => {
  const good = sign(SECRET, TS, LINE);
  for (const sig of ["v1=", good.slice(0, -1), `${good}0`, good.toUpperCase(), `V${good.slice(1)}`, good.replace("v1=", "v0=")]) {
    assert.equal(refusedFor(post({ sig })), "signature", sig);
  }
});

test("the checks run in the order timestamp, window, signature", () => {
  assert.equal(refusedFor(post({ ts: "x", sig: "v1=", now: AT(0) })), "timestamp");
  assert.equal(refusedFor(post({ sig: "v1=", now: AT(0) })), "window");
});

test("a verified body that is not a notice is refused naming the member", () => {
  const body = LINE.replace('"source":"finding"', '"source":"stop"');
  const r = post({ body });
  assert.deepEqual(r, { ok: false, refused: "notice", member: "source" });
  assert.deepEqual(post({ body: `${LINE}\n` }), { ok: false, refused: "notice", member: "line" });
});
