// The messages of the enforcement API (v1) and the strict reading of a
// receiver's answer.

import { JsonError, parseJsonBytes } from "./json.ts";
import { type Decoded, type Schema, ANSWER, ProtoJsonError, decodeMessage, enumType } from "./protojson.ts";

export const API_VERSION = "v1";
export const PATH_ADMIT = `/enforce/${API_VERSION}/admit`;
export const PATH_COMPLETE = `/enforce/${API_VERSION}/complete`;
export const PATH_ABORT = `/enforce/${API_VERSION}/abort`;
export const RUN_TOKEN_HEADER = "Run-Token";

// An admit answer carries at most one envelope's worth of authorized bytes
// and a decision; anything longer is malformed.
export const MAX_ANSWER_BYTES = 262144;

// The major of the v1 Decision this client reads.
export const DECISION_MAJOR = "1";

export const Outcome = enumType(["OUTCOME_UNSPECIFIED", "OUTCOME_EXECUTE", "OUTCOME_BLOCK", "OUTCOME_PENDING"]);
export const CompletionStatus = enumType([
  "COMPLETION_STATUS_UNSPECIFIED", "COMPLETION_STATUS_SUCCESS", "COMPLETION_STATUS_FAILURE",
  "COMPLETION_STATUS_TIMEOUT", "COMPLETION_STATUS_CANCELLED", "COMPLETION_STATUS_UNKNOWN",
]);
export const Ending = enumType(["ENDING_UNSPECIFIED", "ENDING_RECORDED", "ENDING_RECORD_FAILED", "ENDING_UNRECORDED", "ENDING_ABANDONED"]);
export const AbortCause = enumType(["ABORT_CAUSE_UNSPECIFIED", "ABORT_CAUSE_ARGUMENTS_DIFFER", "ABORT_CAUSE_OBLIGATION", "ABORT_CAUSE_NOT_SENT"]);
export const ErrorCode = enumType([
  "ERROR_CODE_UNSPECIFIED", "ERROR_CODE_UNAUTHENTICATED", "ERROR_CODE_MALFORMED",
  "ERROR_CODE_UNSUPPORTED_VERSION", "ERROR_CODE_HANDLE_UNKNOWN", "ERROR_CODE_HANDLE_SPENT",
  "ERROR_CODE_DUPLICATE_REQUEST", "ERROR_CODE_UNAVAILABLE",
]);
const Verdict = enumType([
  "VERDICT_UNSPECIFIED", "VERDICT_ALLOW", "VERDICT_DENY", "VERDICT_REQUIRE_APPROVAL",
  "VERDICT_ALLOW_WITH_OBLIGATIONS", "VERDICT_INDETERMINATE",
]);
const EnforcementMode = enumType([
  "ENFORCEMENT_MODE_UNSPECIFIED", "ENFORCEMENT_MODE_OBSERVE", "ENFORCEMENT_MODE_SHADOW",
  "ENFORCEMENT_MODE_WARN", "ENFORCEMENT_MODE_APPROVE", "ENFORCEMENT_MODE_ENFORCE", "ENFORCEMENT_MODE_LOCKDOWN",
]);
const PolicyFreshness = enumType(["POLICY_FRESHNESS_UNSPECIFIED", "POLICY_FRESHNESS_FRESH", "POLICY_FRESHNESS_STALE"]);

const str = (json: string) => ({ json, kind: "string" as const });
const strs = (json: string) => ({ json, kind: "string" as const, repeated: true });
const ts = (json: string) => ({ json, kind: "timestamp" as const });
const bytes = (json: string) => ({ json, kind: "bytes" as const });

const Obligation: Schema = [str("type"), { json: "params", kind: "map", mapValue: "string" }, { json: "advisory", kind: "bool" }];
const obligations = { json: "obligations", kind: "message" as const, message: Obligation, repeated: true };

const Decision: Schema = [
  str("schemaVersion"), str("decisionId"), str("requestId"), str("actionDigest"), str("policyBundleDigest"),
  strs("policyRuleIds"), { json: "verdict", kind: "enum", enumType: Verdict }, strs("reasonCodes"), obligations,
  ts("expiresAt"), { json: "decisionLatencyUs", kind: "int64" }, str("pdpType"), str("pdpInstance"), str("pdpVersion"),
  { json: "enforcementMode", kind: "enum", enumType: EnforcementMode },
  { json: "policyFreshness", kind: "enum", enumType: PolicyFreshness },
  ts("policyLoadedAt"), ts("decidedAt"),
];
const Execution: Schema = [str("handle"), ts("expiresAt"), bytes("authorizedArguments"), obligations];
const Pending: Schema = [str("approvalId"), str("actionDigest"), ts("expiresAt"), { json: "retryAfter", kind: "duration" }];

export const AdmitRequest: Schema = [str("tool"), bytes("arguments"), str("requestKey"), str("traceparent")];
export const AdmitResponse: Schema = [
  { json: "outcome", kind: "enum", enumType: Outcome },
  { json: "decision", kind: "message", message: Decision },
  { json: "execution", kind: "message", message: Execution },
  { json: "pending", kind: "message", message: Pending },
];
export const CompleteRequest: Schema = [
  str("handle"), bytes("sentArguments"), { json: "status", kind: "enum", enumType: CompletionStatus },
  ts("startedAt"), ts("endedAt"), str("resultHash"), str("sideEffectConfirmation"),
];
export const CompleteResponse: Schema = [{ json: "ending", kind: "enum", enumType: Ending }];
export const AbortRequest: Schema = [str("handle"), { json: "cause", kind: "enum", enumType: AbortCause }];
export const AbortResponse: Schema = CompleteResponse;
export const ErrorBody: Schema = [
  { json: "code", kind: "enum", enumType: ErrorCode },
  str("message"),
  { json: "ending", kind: "enum", enumType: Ending },
];

// A receiver's Error body, answered with a status other than 200.
export interface Refusal {
  status: number;
  code: number;
  message: string;
  ending: number;
}

export type Answer =
  | { kind: "message"; message: Decoded }
  | { kind: "refusal"; refusal: Refusal }
  | { kind: "malformed"; reason: string };

// decodeAnswer reads a 200 answer strictly as schema, and any other status as
// the receiver's Error body. A redirect is an answer this contract does not
// have, so it is read as an Error body too, and is not one.
export function decodeAnswer(status: number, body: Uint8Array, schema: Schema): Answer {
  if (body.length > MAX_ANSWER_BYTES) {
    return { kind: "malformed", reason: `more than ${MAX_ANSWER_BYTES} bytes` };
  }
  try {
    const node = parseJsonBytes(body, 32).value;
    if (status !== 200) {
      const e = decodeMessage(node, ErrorBody, ANSWER);
      return {
        kind: "refusal",
        refusal: { status, code: (e.code as number) ?? 0, message: (e.message as string) ?? "", ending: (e.ending as number) ?? 0 },
      };
    }
    const message = decodeMessage(node, schema, ANSWER);
    if (schema === AdmitResponse && message.decision !== undefined && !readableDecision(message.decision as Decoded)) {
      return { kind: "malformed", reason: "a decision of a schema version this client does not read" };
    }
    return { kind: "message", message };
  } catch (e) {
    if (e instanceof JsonError || e instanceof ProtoJsonError) {
      return { kind: "malformed", reason: status === 200 ? e.message : `status ${status} with no readable error body: ${e.message}` };
    }
    throw e;
  }
}

const DIGITS = /^[0-9]+$/;

// readableDecision: schemaVersion is MAJOR.MINOR, each an unsigned 32-bit
// decimal, on the major this client reads. Leading zeros are taken, as Go's
// ParseUint takes them.
function readableDecision(d: Decoded): boolean {
  const v = (d.schemaVersion as string | undefined) ?? "";
  const dot = v.indexOf(".");
  if (dot < 0) {
    return false;
  }
  const major = v.slice(0, dot);
  const minor = v.slice(dot + 1);
  const u32 = (s: string) => {
    const digits = s.replace(/^0+(?=.)/, "");
    return DIGITS.test(s) && digits.length <= 10 && Number(digits) <= 4294967295;
  };
  return u32(major) && u32(minor) && major === DECISION_MAJOR;
}

// declared is the name of an enum number, or undefined for UNSPECIFIED and for
// a number the contract does not declare.
export function declared(type: { names: ReadonlyMap<number, string> }, n: number | undefined): string | undefined {
  return n === undefined || n === 0 ? undefined : type.names.get(n);
}
