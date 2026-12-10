import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { test } from "node:test";
import { encodeUtf8 } from "../src/json.ts";
import {
  DescriptorRefusal, type EndedSpan, LineRefusal, type SensorDescriptor, buildLine, observationId, readDescriptor,
} from "../src/sensor.ts";

// The descriptor and the span of the sensor suite's first case; the ids are
// the ones the Go importer derives in that suite.
const DESCRIPTOR = '{"schema_version":"0.1","source_id":"outside-sensor","kind":"observation-records","trust":"TRUST_PLATFORM",' +
  '"sampling":"SAMPLING_PARTIAL","heartbeat_seconds":60,"tenant_id":"tenant-a","project_id":"project-a"}';
const ID = "obs-33a225f5ee8a11a2007d79c2ca3ec863";
const TRACE = "4bf92f3577b34da6a3ce929d0e0e4736";
const SPAN: EndedSpan = {
  eventTime: new Date("2026-12-08T09:59:30Z"),
  stage: "STAGE_COMPLETED",
  subject: { kind: "SUBJECT_KIND_TOOL", name: "read_file", operation: "execute_tool" },
  outcome: { status: "STATUS_OK" },
  correlation: { traceId: TRACE, spanId: "00f067aa0ba902b7" },
};
const desc: SensorDescriptor = readDescriptor(encodeUtf8(DESCRIPTOR));

type Edit = { [k: string]: unknown };
const span = (edit: Edit = {}, corr: Edit = {}, subject: Edit = {}): EndedSpan =>
  ({ ...SPAN, ...edit, correlation: { ...SPAN.correlation, ...corr }, subject: { ...SPAN.subject, ...subject } }) as EndedSpan;

function reason(s: EndedSpan): string {
  try {
    buildLine(desc, s);
  } catch (e) {
    assert.ok(e instanceof LineRefusal, String(e));
    return e.reason;
  }
  return "built";
}

test("the id is the importer's: of the tenant, project, source, trace and span", () => {
  assert.equal(observationId("tenant-a", "project-a", "outside-sensor", TRACE, "00f067aa0ba902b7"), ID);
  assert.equal(observationId("tenant-a", "project-a", "outside-sensor", TRACE, "b7ad6b7169203331"), "obs-b3d67a19d727fdfe4d2766d1f7e5c7a5");
  assert.equal(observationId("tenant-b", "project-a", "outside-sensor", TRACE, "00f067aa0ba902b7"), "obs-01099e0f5740b9688e4f98b544053b75");
  assert.equal(observationId("tenant-a", "project-b", "outside-sensor", TRACE, "00f067aa0ba902b7"), "obs-187a64e7de1c48021b7df0c2c9211e0d");
});

test("a built line is one record line of schema 0.5 that leaves the importer's members out", () => {
  const { line, observationId: id } = buildLine(desc, SPAN);
  assert.equal(id, ID);
  assert.equal(line, `{"observation":{"schemaVersion":"0.5","observationId":"${ID}","tenantId":"tenant-a","projectId":"project-a",` +
    `"eventTime":"2026-12-08T09:59:30Z","stage":"STAGE_COMPLETED","subject":{"kind":"SUBJECT_KIND_TOOL","name":"read_file",` +
    `"operation":"execute_tool"},"outcome":{"status":"STATUS_OK"},"correlation":{"traceId":"${TRACE}","spanId":"00f067aa0ba902b7"}}}\n`);
});

test("an event time keeps its nanoseconds, and a basis of none is written", () => {
  const { line } = buildLine(desc, span({ eventTime: { seconds: 1796723970n, nanos: 1 } }, { basis: "BASIS_NONE" }));
  assert.match(line, /"eventTime":"2026-12-08T09:59:30\.000000001Z"/);
  assert.match(line, /"correlation":\{"basis":"BASIS_NONE",/);
  assert.match(buildLine(desc, span({ eventTime: new Date(Date.UTC(1969, 11, 31, 23, 59, 59, 500)) })).line, /"1969-12-31T23:59:59\.500Z"/);
});

test("each importer reason a span can carry is refused under its name", () => {
  assert.equal(reason(span({ stage: "STAGE_PROPOSED" })), "stage");
  assert.equal(reason(span({ stage: "STAGE_STARTED" })), "stage");
  assert.equal(reason(span({ stage: "STAGE_UNSPECIFIED" })), "stage");
  assert.equal(reason(span({ stage: "STAGE_FAILED" })), "built");
  assert.equal(reason(span({}, { runId: "run-0123456789abcdef0123456789abcdef" })), "run");
  assert.equal(reason(span({}, { basis: "BASIS_CLAIMED" })), "run");
  assert.equal(reason(span({}, { basis: "BASIS_JOINED" })), "run");
  assert.equal(reason(span({}, { basis: "BASIS_UNSPECIFIED" })), "built");
  assert.equal(reason(span({}, {}, { name: "read\u0007file" })), "text");
  assert.equal(reason(span({}, {}, { operation: "a​b" })), "text");
  assert.equal(reason(span({ outcome: { status: "STATUS_ERROR", errorType: "  " } })), "text");
  assert.equal(reason(span({}, {}, { provider: "a".repeat(257) })), "text");
  assert.equal(reason(span({}, {}, { provider: "a".repeat(256) })), "built");
  assert.equal(reason(span({}, {}, { serverAddress: "" })), "text");
  assert.equal(reason(span({ contentAttributesDropped: 1 })), "content_dropped");
  assert.equal(reason(span({ contentAttributesDropped: 0 })), "built");
  assert.equal(reason(span({}, { traceId: "0".repeat(32) })), "record");
  assert.equal(reason(span({}, { spanId: "0".repeat(16) })), "record");
  assert.equal(reason(span({}, { spanId: "00F067AA0BA902B7" })), "record");
  assert.equal(reason(span({}, { parentSpanId: "00f067aa0ba902b" })), "record");
  assert.equal(reason(span({}, { parentSpanId: "b7ad6b7169203331" })), "built");
  assert.equal(reason(span({}, {}, { kind: "SUBJECT_KIND_CONNECTION" })), "record");
  assert.equal(reason(span({}, {}, { kind: "SUBJECT_KIND_PROCESS" })), "record");
});

test("the reasons are tried in the importer's order", () => {
  assert.equal(reason(span({ stage: "STAGE_STARTED", contentAttributesDropped: 2 }, { basis: "BASIS_BOUND" }, { name: "\u0000" })), "run");
  assert.equal(reason(span({ stage: "STAGE_STARTED", contentAttributesDropped: 2 }, { traceId: "" }, { name: "\u0000" })), "text");
  assert.equal(reason(span({ stage: "STAGE_STARTED", contentAttributesDropped: 2 }, { traceId: "" })), "content_dropped");
  assert.equal(reason(span({ stage: "STAGE_STARTED" }, { traceId: "" })), "stage");
  assert.equal(reason(span({}, { basis: "BASIS_BOUND" }, { name: "a".repeat(70000) })), "line_too_long");
});

test("a line is refused past 65536 bytes, its newline excluded, before any other reason", () => {
  const bare = Buffer.byteLength(buildLine(desc, span({}, {}, { name: undefined })).line) - 1;
  // A name adds ,"name":"" and its bytes to the line.
  const named = (n: number) => span({}, {}, { name: "n".repeat(n - bare - ',"name":""'.length) });
  assert.equal(Buffer.byteLength(buildLine(desc, span({}, {}, { name: "n" })).line) - 1, bare + ',"name":"n"'.length);
  assert.equal(reason(named(65536)), "text");
  assert.equal(reason(named(65537)), "line_too_long");
});

test("a span the record cannot hold is refused as not a record", () => {
  assert.equal(reason(span({ stage: "STAGE_DONE" })), "not_a_record");
  assert.equal(reason(span({}, {}, { kind: "SUBJECT_KIND_TOOL_CALL" })), "not_a_record");
  assert.equal(reason(span({ content: "refund 40 EUR" })), "not_a_record");
  assert.equal(reason(span({}, {}, { severity: "high" })), "not_a_record");
  assert.equal(reason(span({}, { traceId: 7 })), "not_a_record");
  assert.equal(reason(span({ eventTime: new Date(Number.NaN) })), "not_a_record");
  assert.equal(reason(span({ eventTime: { seconds: 253402300800n, nanos: 0 } })), "not_a_record");
  assert.equal(reason(span({ contentAttributesDropped: -1 })), "not_a_record");
  assert.equal(reason(span({ contentAttributesDropped: 2 ** 32 })), "not_a_record");
});

test("the descriptor is refused naming the member the importer names", () => {
  const read = (edit: (s: string) => string) => {
    try {
      readDescriptor(encodeUtf8(edit(DESCRIPTOR)));
    } catch (e) {
      assert.ok(e instanceof DescriptorRefusal, String(e));
      return e.member;
    }
    return "read";
  };
  assert.equal(read((s) => s.replace("TRUST_PLATFORM", "TRUST_INDEPENDENT")), "trust");
  assert.equal(read((s) => s.replace("TRUST_PLATFORM", "TRUST_SELF_REPORTED")), "read");
  assert.equal(read((s) => s.replace('"trust":"TRUST_PLATFORM",', "")), "trust");
  assert.equal(read((s) => s.replace('"0.1"', '"0.2"')), "schema_version");
  assert.equal(read((s) => s.replace("observation-records", "otel-genai")), "kind");
  assert.equal(read((s) => s.replace("outside-sensor", "outside sensor")), "source_id");
  assert.equal(read((s) => s.replace('"tenant-a"', '"tenant/a"')), "tenant_id");
  assert.equal(read((s) => s.replace('"project-a"', '""')), "project_id");
  assert.equal(read((s) => s.replace(":60", ":0")), "heartbeat_seconds");
  assert.equal(read((s) => s.replace(":60", ":604801")), "heartbeat_seconds");
  assert.equal(read((s) => s.replace(":60", ":604800")), "read");
  assert.equal(read((s) => s.replace(":60", ':"60"')), "heartbeat_seconds");
  assert.equal(read((s) => s.replace("SAMPLING_PARTIAL", "SAMPLING_SOME")), "sampling");
  assert.equal(read((s) => s.replace("}", ',"convention":{"name":"x"}}')), "convention");
  assert.equal(read((s) => s.replace('"source_id"', '"sourceId"')), "read");
  assert.equal(read((s) => s.replace("}", ',"sourceId":"x"}')), "source_id");
  assert.equal(read((s) => s.replace("}", ',"kind":"x"}')), "descriptor");
  assert.equal(read(() => "[]"), "descriptor");
});
