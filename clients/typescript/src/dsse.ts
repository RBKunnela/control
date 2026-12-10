// DSSE envelopes signed with Ed25519, as the plane writes and reads them:
// the pre-authentication encoding, the key id of a public key, and a strict
// reader of an envelope file.

import { Buffer } from "node:buffer";
import { type KeyObject, createHash, createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import { canonicalJson } from "./canonical.ts";
import { type JsonValue, decodeUtf8, encodeUtf8, parseJson } from "./json.ts";

export interface Signature {
  readonly keyId: string;
  readonly sig: Uint8Array;
}

export interface Envelope {
  readonly payloadType: string;
  readonly payload: Uint8Array;
  readonly signatures: readonly Signature[];
}

export class EnvelopeError extends Error {}

// The DER that precedes a raw Ed25519 seed in PKCS #8 and a raw public key in
// SubjectPublicKeyInfo (RFC 8410).
const SEED_DER = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_DER = Buffer.from("302a300506032b6570032100", "hex");

// pae is DSSE's pre-authentication encoding, which is what is signed.
export function pae(payloadType: string, payload: Uint8Array): Uint8Array {
  const type = encodeUtf8(payloadType);
  const head = encodeUtf8(`DSSEv1 ${type.length} ${payloadType} ${payload.length} `);
  return Buffer.concat([head, payload]);
}

// keyId is "ed25519-" and the first 16 lowercase hex digits of SHA-256 over
// the 32 bytes of a public key.
export function keyId(publicKey: Uint8Array): string {
  return `ed25519-${createHash("sha256").update(publicKey).digest("hex").slice(0, 16)}`;
}

export function privateKeyFromSeed(seed: Uint8Array): KeyObject {
  if (seed.length !== 32) throw new EnvelopeError("an Ed25519 seed is 32 bytes");
  return createPrivateKey({ key: Buffer.concat([SEED_DER, seed]), format: "der", type: "pkcs8" });
}

export function publicKeyBytes(key: KeyObject): Uint8Array {
  const pub = key.type === "private" ? createPublicKey(key) : key;
  if (pub.asymmetricKeyType !== "ed25519") throw new EnvelopeError("not an Ed25519 key");
  return new Uint8Array(pub.export({ format: "der", type: "spki" }).subarray(SPKI_DER.length));
}

export function signPae(payloadType: string, payload: Uint8Array, key: KeyObject): Uint8Array {
  if (key.type !== "private" || key.asymmetricKeyType !== "ed25519") throw new EnvelopeError("not an Ed25519 private key");
  return new Uint8Array(sign(null, pae(payloadType, payload), key));
}

// verifyPae reports whether sig is the signature of publicKey over the PAE
// of payloadType and payload; a key that is not 32 bytes verifies nothing.
export function verifyPae(payloadType: string, payload: Uint8Array, sig: Uint8Array, publicKey: Uint8Array): boolean {
  if (publicKey.length !== 32 || sig.length !== 64) return false;
  try {
    const key = createPublicKey({ key: Buffer.concat([SPKI_DER, publicKey]), format: "der", type: "spki" });
    return verify(null, pae(payloadType, payload), key, sig);
  } catch {
    return false;
  }
}

// base64Exact decodes standard base64 only in the one spelling it encodes
// back to.
export function base64Exact(s: string): Uint8Array | undefined {
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(s) || s.length % 4 !== 0) return undefined;
  const b = Buffer.from(s, "base64");
  return b.toString("base64") === s ? new Uint8Array(b) : undefined;
}

// writeEnvelope is the envelope file the plane's writer makes: its members in
// DSSE's order, and a newline.
export function writeEnvelope(env: Envelope): Uint8Array {
  const sigs = env.signatures.map((s) => ({ keyid: s.keyId, sig: Buffer.from(s.sig).toString("base64") }));
  return encodeUtf8(`${JSON.stringify({ payloadType: env.payloadType, payload: Buffer.from(env.payload).toString("base64"), signatures: sigs })}\n`);
}

function only(node: JsonValue, names: readonly string[]): Map<string, JsonValue> {
  if (node.kind !== "object") throw new EnvelopeError("not an object");
  const m = new Map(node.members.map((x) => [x.key, x.value]));
  if (m.size !== names.length || names.some((n) => !m.has(n))) {
    throw new EnvelopeError("the envelope holds a member DSSE does not have, or lacks one it requires");
  }
  return m;
}

function str(node: JsonValue | undefined): string {
  if (node?.kind !== "string") throw new EnvelopeError("a value that is not a string");
  return node.value;
}

function b64(node: JsonValue | undefined): Uint8Array {
  const out = base64Exact(str(node));
  if (out === undefined) throw new EnvelopeError("the envelope's payload or sig is not standard base64");
  return out;
}

// parseEnvelope reads an envelope file of at most limit bytes: one strict
// JSON object of exactly payloadType, payload and signatures, each signature
// exactly keyid and sig, payload and sig in standard base64. It checks no
// signature.
export function parseEnvelope(raw: Uint8Array, limit: number): Envelope {
  if (raw.length > limit) throw new EnvelopeError(`the envelope file is over ${limit} bytes`);
  let node: JsonValue;
  try {
    const text = decodeUtf8(raw);
    node = parseJson(text, 64);
    canonicalJson(raw);
  } catch (e) {
    throw new EnvelopeError(`not a DSSE envelope in strict JSON: ${(e as Error).message}`);
  }
  const top = only(node, ["payloadType", "payload", "signatures"]);
  const payloadType = str(top.get("payloadType"));
  const payload = b64(top.get("payload"));
  const list = top.get("signatures");
  if (list?.kind !== "array") throw new EnvelopeError("signatures is not an array");
  const signatures = list.items.map((item) => {
    const s = only(item, ["keyid", "sig"]);
    return { keyId: str(s.get("keyid")), sig: b64(s.get("sig")) };
  });
  return { payloadType, payload, signatures };
}
