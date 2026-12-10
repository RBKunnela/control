// A receiver's check of one signed notifier/v1alpha1 post. It keeps no
// state, sends nothing and retries nothing: delivery is at least once, so the
// caller drops a notice whose noticeId it has already taken.

import { Buffer } from "node:buffer";
import { createHmac, timingSafeEqual } from "node:crypto";
import { encodeUtf8 } from "./json.ts";
import { type Notice, NoticeRefusal, readNotice } from "./notice.ts";

export const TIMESTAMP_HEADER = "X-Notice-Timestamp";
export const SIGNATURE_HEADER = "X-Notice-Signature";
export const RECEIVER_WINDOW_SECONDS = 300;
export const MIN_SECRET_BYTES = 32;

const INT64_MAX = 9223372036854775807n;

// A header as a server hands it over: absent, one value, or one per line.
export type HeaderValue = string | readonly string[] | undefined;

export interface Post {
  readonly timestamp: HeaderValue;
  readonly signature: HeaderValue;
  readonly body: Uint8Array;
}

// What a refusal names, in the order the checks run: the receiver's own
// secret, the timestamp header, the window, the signature, then the notice.
export type Refused = "secret" | "timestamp" | "window" | "signature" | "notice";

export type PostCheck =
  | { readonly ok: true; readonly notice: Notice }
  | { readonly ok: false; readonly refused: Refused; readonly member?: string };

const no = (refused: Refused, member?: string): PostCheck =>
  member === undefined ? { ok: false, refused } : { ok: false, refused, member };

// timestampSeconds reads decimal seconds in the one spelling an int64 has:
// no sign but a leading minus, no leading zero, no fraction.
function timestampSeconds(h: HeaderValue): bigint | undefined {
  if (typeof h !== "string" || h.length > 20 || !/^-?(?:0|[1-9][0-9]*)$/.test(h) || h === "-0") return undefined;
  const n = BigInt(h);
  return n <= INT64_MAX && n >= -INT64_MAX - 1n ? n : undefined;
}

// checkPost holds one post to the receiver's rules: a secret of at least 32
// bytes; X-Notice-Timestamp in decimal seconds within 300 seconds of now
// either way; X-Notice-Signature exactly "v1=" and the lowercase hex
// HMAC-SHA256 under the secret of "v1.", the timestamp, "." and the body,
// compared in constant time; then the body read as one notice line.
export function checkPost(secret: Uint8Array | string, post: Post, now: Date): PostCheck {
  const key = typeof secret === "string" ? encodeUtf8(secret) : secret;
  if (key.length < MIN_SECRET_BYTES) return no("secret");
  const ts = timestampSeconds(post.timestamp);
  if (ts === undefined) return no("timestamp");
  const nowMs = now.getTime();
  const bound = BigInt(RECEIVER_WINDOW_SECONDS * 1000);
  if (!Number.isSafeInteger(nowMs)) return no("window");
  const lag = BigInt(nowMs) - ts * 1000n;
  if (lag > bound || lag < -bound) return no("window");
  const mac = createHmac("sha256", key);
  mac.update(`v1.${ts}.`);
  mac.update(post.body);
  const want = Buffer.from(`v1=${mac.digest("hex")}`, "utf8");
  if (typeof post.signature !== "string") return no("signature");
  const got = Buffer.from(post.signature, "utf8");
  if (got.length !== want.length || !timingSafeEqual(got, want)) return no("signature");
  try {
    return { ok: true, notice: readNotice(post.body) };
  } catch (e) {
    if (e instanceof NoticeRefusal) return no("notice", e.member);
    throw e;
  }
}
