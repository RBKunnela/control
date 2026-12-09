// digest_v1, the arguments hash and the approval binding, as
// testdata/digest/README.md defines them.

import { createHash } from "node:crypto";
import { type CanonValue, CanonError, Raw, canonicalArguments, encodeCanonical, sortUnits, utf8 } from "./canonical.ts";
import { JsonError, parseJsonBytes } from "./json.ts";
import { type Decoded, type Schema, ENVELOPE, ProtoJsonError, decodeMessage, enumType } from "./protojson.ts";

export const DIGEST_TAG = "agent-action-digest/v1\n";
export const BINDING_TAG = "agent-approval-binding/v1\n";
export const ARGUMENTS_TAG = "agent-arguments-hash/v1\n";

export class DigestError extends Error {}

const EffectClass = enumType([
  "EFFECT_CLASS_UNSPECIFIED", "EFFECT_CLASS_READ", "EFFECT_CLASS_WRITE", "EFFECT_CLASS_DELETE",
  "EFFECT_CLASS_EXECUTE", "EFFECT_CLASS_COMMUNICATE", "EFFECT_CLASS_TRANSACT",
  "EFFECT_CLASS_IDENTITY_OR_ACCESS", "EFFECT_CLASS_CONFIGURE", "EFFECT_CLASS_SPAWN_OR_DELEGATE",
]);
const TrustZone = enumType([
  "TRUST_ZONE_UNSPECIFIED", "TRUST_ZONE_TRUSTED_INTERNAL", "TRUST_ZONE_PARTNER",
  "TRUST_ZONE_UNTRUSTED_EXTERNAL", "TRUST_ZONE_USER_CONTROLLED", "TRUST_ZONE_MODEL_GENERATED",
]);
const Sensitivity = enumType([
  "SENSITIVITY_UNSPECIFIED", "SENSITIVITY_PUBLIC", "SENSITIVITY_INTERNAL",
  "SENSITIVITY_CONFIDENTIAL", "SENSITIVITY_RESTRICTED", "SENSITIVITY_SECRET",
]);

const str = (json: string) => ({ json, kind: "string" as const });
const ts = (json: string) => ({ json, kind: "timestamp" as const });

const Principal: Schema = [str("id"), str("type"), str("authnStrength"), str("tenantId"), { json: "attributes", kind: "map", mapValue: "string" }];
const Agent: Schema = [str("id"), str("instanceId"), str("framework"), str("version"), str("modelRef")];
const Delegation: Schema = [str("from"), str("to"), { json: "scopes", kind: "string", repeated: true }, str("reason"), ts("issuedAt"), ts("expiresAt")];
const Action: Schema = [str("kind"), str("name"), str("protocol"), { json: "effect", kind: "enum", enumType: EffectClass }, str("provider")];
const Resource: Schema = [str("type"), str("id"), str("tenantId"), str("environment"), { json: "labels", kind: "map", mapValue: "string" }];
const Destination: Schema = [{ json: "trustZone", kind: "enum", enumType: TrustZone }, str("host")];
const DataLabels: Schema = [
  { json: "sensitivities", kind: "enum", enumType: Sensitivity, repeated: true },
  { json: "sources", kind: "string", repeated: true },
  { json: "containsSecrets", kind: "bool" },
];
const Arguments: Schema = [str("canonicalHash"), str("redactedPreview"), str("schemaRef"), str("redactionProfile")];
const RunContext: Schema = [
  str("sessionId"), str("runId"), str("stepId"), str("risk"),
  { json: "budgets", kind: "map", mapValue: "int64" },
  { json: "tags", kind: "string", repeated: true },
];
const msg = (json: string, message: Schema) => ({ json, kind: "message" as const, message });

export const ActionEnvelope: Schema = [
  str("schemaVersion"), str("requestId"), str("traceId"), str("spanId"), ts("occurredAt"),
  str("projectId"), str("tenantId"), str("environment"),
  msg("principal", Principal), msg("agent", Agent),
  { json: "delegation", kind: "message", message: Delegation, repeated: true },
  msg("action", Action), msg("resource", Resource), msg("destination", Destination),
  msg("data", DataLabels), msg("arguments", Arguments), msg("context", RunContext),
];

// readEnvelope decodes an action envelope from its protojson bytes. A member
// the envelope or any message in it does not declare is refused: digesting
// without it would give two actions one digest.
export function readEnvelope(bytes: Uint8Array): Decoded {
  try {
    return decodeMessage(parseJsonBytes(bytes, 64).value, ActionEnvelope, ENVELOPE);
  } catch (e) {
    if (e instanceof JsonError || e instanceof ProtoJsonError) {
      throw new DigestError(`the envelope: ${e.message}`);
    }
    throw e;
  }
}

function sub(m: Decoded, json: string): Decoded {
  return (m[json] as Decoded | undefined) ?? {};
}

function strings(m: Decoded, ...names: string[]): [string, CanonValue][] {
  return names.map((n) => [n, (m[n] as string | undefined) ?? ""]);
}

function stringMap(m: Decoded, json: string): Map<string, CanonValue> {
  return new Map((m[json] as Map<string, string> | undefined) ?? []);
}

function enumName(m: Decoded, json: string, names: ReadonlyMap<number, string>, at: string): string {
  const name = names.get((m[json] as number | undefined) ?? 0);
  if (name === undefined) {
    throw new DigestError(`${at}: the enum has no name for that number`);
  }
  return name;
}

// canonicalAction is the canonical text of the ten-member action.
export function canonicalAction(envelope: Uint8Array, authorizedArguments: Uint8Array): string {
  const env = readEnvelope(envelope);
  const args = guard(() => canonicalArguments(authorizedArguments));
  const principal = sub(env, "principal");
  const action = sub(env, "action");
  const resource = sub(env, "resource");
  const destination = sub(env, "destination");
  const hops = (env.delegation as Decoded[] | undefined) ?? [];
  const value: CanonValue = new Map<string, CanonValue>([
    ...strings(env, "projectId", "tenantId", "environment"),
    ["principal", new Map([...strings(principal, "id", "type", "authnStrength", "tenantId"), ["attributes", stringMap(principal, "attributes")]])],
    ["agent", new Map(strings(sub(env, "agent"), "id", "instanceId", "framework", "version", "modelRef"))],
    ["delegation", hops.map((hop) => new Map<string, CanonValue>([
      ...strings(hop, "from", "to", "reason"),
      ["scopes", sortUnits([...((hop.scopes as string[] | undefined) ?? [])])],
    ]))],
    ["action", new Map([...strings(action, "kind", "name", "protocol", "provider"), ["effect", enumName(action, "effect", EffectClass.names, "/action/effect")]])],
    ["resource", new Map([...strings(resource, "type", "id", "tenantId", "environment"), ["labels", stringMap(resource, "labels")]])],
    ["destination", new Map([["trustZone", enumName(destination, "trustZone", TrustZone.names, "/destination/trustZone")], ...strings(destination, "host")])],
    ["authorizedArguments", new Raw(args)],
  ]);
  return guard(() => encodeCanonical(value));
}

function guard<T>(f: () => T): T {
  try {
    return f();
  } catch (e) {
    if (e instanceof CanonError) {
      throw new DigestError(e.message);
    }
    throw e;
  }
}

function sha256(...parts: string[]): string {
  const h = createHash("sha256");
  for (const p of parts) {
    h.update(utf8(p));
  }
  return `sha256:${h.digest("hex")}`;
}

export function digestV1(envelope: Uint8Array, authorizedArguments: Uint8Array): string {
  return sha256(DIGEST_TAG, canonicalAction(envelope, authorizedArguments));
}

export function argumentsHashV1(authorizedArguments: Uint8Array): string {
  return sha256(ARGUMENTS_TAG, guard(() => canonicalArguments(authorizedArguments)));
}

const DIGEST = /^sha256:[0-9a-f]{64}$/;

// validDigest: "sha256:" and 64 lower-case hex digits. Digests are compared
// for equality to authorize a call, so the case is part of the contract.
export function validDigest(d: string): boolean {
  return DIGEST.test(d);
}

export function approvalBinding(actionDigest: string, bundleDigest: string): string {
  for (const [name, d] of [["action", actionDigest], ["bundle", bundleDigest]]) {
    if (!validDigest(d)) {
      throw new DigestError(`the ${name} digest is not sha256: and 64 lower-case hex digits`);
    }
  }
  return sha256(BINDING_TAG, actionDigest, "\n", bundleDigest);
}
