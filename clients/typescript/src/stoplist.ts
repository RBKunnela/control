// A stop-list judge: a stop list read at the plane's clock against the route
// it was written under, accepted whole with the stops no lift ended, or
// refused with the line that holds the defect.

import { createHash } from "node:crypto";
import type { Envelope } from "./dsse.ts";
import { decodeUtf8 } from "./json.ts";
import { type Header, type LiftLine, type Stop, LIST_VERSION, SIGNED_LIST_VERSION_V2, SIGNED_LIST_VERSION_V3, parseLine } from "./stopline.ts";
import { type Route, StopRefusal, atLine, checkRules, permitsListed, refuse, usableTime, wider, wrap } from "./stoproute.ts";
import { type Binding, type Signer, type Voucher, readSignedLift, signedBody, SIGNED_LIFT_PAYLOAD_TYPE, verifyLift, vouched } from "./stopsign.ts";

export const MAX_LIST_BYTES = 4 << 20;
export const MAX_LIST_LINES = 20000;

export interface Entry extends Stop {
  readonly line: number;
}

// A List is a stop list a judge accepted whole, with what judging its lines
// learned, so judgeFrom judges only the lines after it.
export interface List {
  readonly header: Header;
  readonly signer?: Signer;
  readonly length: number;
  readonly lines: number;
  readonly sum: string;
  readonly headerSum: string;
  // Every stop no lift ended, in line order, expired ones among them.
  readonly entries: readonly Entry[];
  readonly seen: Seen;
}

interface Seen {
  readonly stops: readonly Entry[];
  readonly findings: ReadonlySet<string>;
  readonly lifts: ReadonlySet<string>;
  readonly through: ReadonlyMap<string, number>;
  readonly latest: number;
  readonly latestLine: number;
}

// A judge is the route it judges under, how it was taken (as a serving plane
// does, or as the writer of a lift, which takes a route naming a rule version
// that may no longer stop a run), and, for a route an operator signed, the
// voucher that took it.
export interface Judge {
  readonly route: Route;
  readonly forLift: boolean;
  readonly voucher?: Voucher;
}

const sha = (b: Uint8Array): string => createHash("sha256").update(b).digest("hex");
const countLines = (b: Uint8Array): number => b.reduce((n, c) => (c === 0x0a ? n + 1 : n), 0);
const targetKey = (scope: string, subject: string): string => JSON.stringify([scope, subject]);
const stopTarget = (s: Stop): string => (s.subject === "" ? targetKey("run", s.runId) : targetKey(s.scope, s.subject));

function listVersion(r: Route): string {
  return r.format === "v1alpha4" ? LIST_VERSION : r.format === "v1alpha3" ? SIGNED_LIST_VERSION_V3 : SIGNED_LIST_VERSION_V2;
}

function versionRefusal(n: number, v: string, want: string): StopRefusal {
  if (n === 1 && v === SIGNED_LIST_VERSION_V2 && want === SIGNED_LIST_VERSION_V3) return refuse("list_upgrade");
  return refuse("list_version", undefined, `${v}, and the route's lists are ${want}`);
}

// judgeable is content's complete lines, refused when the route or clock
// cannot judge it or it is over a bound. Bytes after the last newline are a
// line being written and are left out.
function judgeable(j: Judge, content: Uint8Array, now: number, toleranceMs: number): Uint8Array {
  checkRules(j.route, j.forLift);
  if (j.route.format === "v1alpha2" && !j.forLift) throw refuse("route_upgrade");
  if (j.route.format !== "v1alpha4" && j.voucher === undefined) throw refuse("no_voucher");
  if (!usableTime(now) || !(toleranceMs >= 0)) throw refuse("judge_clock");
  if (content.length > MAX_LIST_BYTES) throw refuse("list_too_large");
  const complete = content.subarray(0, content.lastIndexOf(0x0a) + 1);
  if (countLines(complete) > MAX_LIST_LINES) throw refuse("list_lines");
  return complete;
}

class Walk {
  readonly j: Judge;
  readonly now: number;
  readonly tolerance: number;
  header?: Header;
  signer?: Signer;
  stops: Entry[];
  findings: Set<string>;
  lifts: Set<string>;
  through: Map<string, number>;
  latest: number;
  latestLine: number;
  lifted = false;

  constructor(j: Judge, now: number, tolerance: number, from?: List) {
    this.j = j;
    this.now = now;
    this.tolerance = tolerance;
    this.header = from?.header;
    this.signer = from?.signer;
    this.stops = [...(from?.seen.stops ?? [])];
    this.findings = new Set(from?.seen.findings);
    this.lifts = new Set(from?.seen.lifts);
    this.through = new Map(from?.seen.through);
    this.latest = from?.seen.latest ?? -Infinity;
    this.latestLine = from?.seen.latestLine ?? 0;
  }

  line(n: number, raw: Uint8Array): void {
    let text: string;
    try {
      text = decodeUtf8(raw);
    } catch {
      throw refuse("line_json");
    }
    const l = parseLine(text);
    if ((n === 1) !== (l.kind === "header")) throw refuse("header_place");
    const want = listVersion(this.j.route);
    if (l.version !== want) throw versionRefusal(n, l.version, want);
    switch (l.kind) {
      case "header":
        return this.headerLine(l.header, l.envelope);
      case "stop":
        this.named(n, l.stop.findingId, l.stop.createdAt);
        try {
          permitsListed(this.j.route, l.stop);
        } catch (e) {
          throw wrap("stop_refused", e);
        }
        this.stops.push({ ...l.stop, line: n });
        return;
      case "covered":
        this.named(n, l.covered.findingId, l.covered.createdAt);
        if (l.covered.tenantId !== this.j.route.tenantId || l.covered.projectId !== this.j.route.projectId) throw refuse("covered_run");
        return;
      case "lift":
        return this.liftLine(n, l.lift);
    }
  }

  headerLine(h: Header, envelope: Envelope | undefined): void {
    const r = this.j.route;
    if (h.routeId !== r.id || h.routeSerial !== r.serial || h.routeDigest !== r.digest) throw refuse("list_route");
    if (r.format !== "v1alpha4") {
      const s = h.signed;
      if (s === undefined || envelope === undefined || this.j.voucher === undefined) throw refuse("header_unsigned");
      if (s.tenantId !== r.tenantId || s.projectId !== r.projectId) throw refuse("header_other");
      const b: Binding = { format: r.format, plane: s.planeId, tenant: s.tenantId, project: s.projectId, file: s.file };
      try {
        this.signer = vouched(this.j.voucher, "header", envelope, b);
      } catch (e) {
        throw wrap("header_unsigned", e);
      }
    }
    this.header = h;
  }

  named(n: number, findingId: string, created: number): void {
    if (this.findings.has(findingId)) throw refuse("finding_again");
    if (created > this.now + this.tolerance) throw refuse("dated_ahead");
    this.findings.add(findingId);
    if (created > this.latest) {
      this.latest = created;
      this.latestLine = n;
    }
  }

  liftLine(n: number, l: LiftLine): void {
    if (l.throughLine >= n) throw refuse("lift_order");
    let target: string;
    if (l.scope === "" && l.subject === "" && l.runId !== "") target = targetKey("run", l.runId);
    else if ((l.scope === "run" || wider(l.scope)) && l.subject !== "" && l.runId === "") target = targetKey(l.scope, l.subject);
    else throw refuse("line_value", undefined, "a lift that names no stop it ends");
    const key = JSON.stringify([target, l.throughLine]);
    if (this.lifts.has(key)) throw refuse("lift_again");
    if (this.j.route.format === "v1alpha4") this.verifyKeyLift(l);
    else this.verifyOperatorLift(l);
    this.lifts.add(key);
    this.through.set(target, Math.max(this.through.get(target) ?? 0, l.throughLine));
    this.lifted = true;
  }

  verifyKeyLift(l: LiftLine): void {
    const r = this.j.route;
    const h = this.header as Header;
    let signed;
    try {
      signed = verifyLift(l.envelope, r.liftKey);
    } catch (e) {
      throw wrap("lift_unsigned", e);
    }
    if (signed.scope !== l.scope || signed.subject !== l.subject || signed.throughLine !== l.throughLine ||
      signed.listId !== h.listId || signed.routeDigest !== h.routeDigest || h.routeDigest !== r.digest) {
      throw refuse("lift_mismatch");
    }
  }

  verifyOperatorLift(l: LiftLine): void {
    const r = this.j.route;
    const head = this.header?.signed?.digest ?? "";
    if (head === "" || this.j.voucher === undefined) throw refuse("signed_lift_mismatch");
    const v2 = r.format === "v1alpha2";
    let signed;
    try {
      const body = signedBody(l.envelope, SIGNED_LIFT_PAYLOAD_TYPE);
      try {
        signed = readSignedLift(body, v2);
      } catch (e) {
        if (!v2 && e instanceof StopRefusal) {
          let old = true;
          try {
            readSignedLift(body, true);
          } catch {
            old = false;
          }
          if (old) throw new StopRefusal(["lift_upgrade"]);
        }
        throw e;
      }
    } catch (e) {
      if (e instanceof StopRefusal && e.refusal === "lift_upgrade") throw e;
      throw wrap("lift_unsigned", e);
    }
    const same = v2 ? signed.runId === l.runId : signed.scope === l.scope && signed.subject === l.subject;
    if (!same || signed.throughLine !== l.throughLine || signed.listHead !== head || signed.tenantId !== r.tenantId ||
      signed.projectId !== r.projectId) {
      throw refuse("signed_lift_mismatch");
    }
    const b: Binding = { format: r.format, plane: signed.planeId, tenant: signed.tenantId, project: signed.projectId, file: signed.file };
    try {
      vouched(this.j.voucher, "lift", l.envelope, b);
    } catch (e) {
      throw wrap("signed_lift_unvouched", e);
    }
  }
}

function walk(j: Judge, complete: Uint8Array, now: number, tolerance: number, from?: List): List {
  const lines = countLines(complete);
  if (lines === 0) throw refuse("header_place", undefined, "the list holds no line");
  const w = new Walk(j, now, tolerance, from);
  const firstNew = w.stops.length;
  let rest = complete.subarray(from?.length ?? 0);
  for (let n = (from?.lines ?? 0) + 1; rest.length > 0; n++) {
    const end = rest.indexOf(0x0a);
    try {
      w.line(n, rest.subarray(0, end));
    } catch (e) {
      throw atLine(n, e);
    }
    rest = rest.subarray(end + 1);
  }
  const seen: Seen = {
    stops: Object.freeze([...w.stops]), findings: w.findings, lifts: w.lifts, through: w.through, latest: w.latest,
    latestLine: w.latestLine,
  };
  let entries: Entry[];
  if (!w.lifted) entries = [...(from?.entries ?? []), ...w.stops.slice(firstNew)];
  else entries = w.stops.filter((e) => !(e.line <= (w.through.get(stopTarget(e)) ?? 0)));
  const list: List = {
    header: w.header as Header, length: complete.length, lines, sum: sha(complete),
    headerSum: from?.headerSum ?? sha(complete.subarray(0, complete.indexOf(0x0a))), entries: Object.freeze(entries), seen,
    ...(w.signer === undefined ? {} : { signer: w.signer }),
  };
  return Object.freeze(list);
}

// extends refuses complete unless it begins with the accepted list, naming
// a changed header before a shorter or rewritten list. A changed header of
// another version than the route's lists names both, at line 1.
function extendsList(j: Judge, from: List, complete: Uint8Array): void {
  const first = complete.indexOf(0x0a);
  if (first < 0) throw refuse("list_shrunk");
  if (sha(complete.subarray(0, first)) !== from.headerSum) {
    let version: string | undefined;
    try {
      version = parseLine(decodeUtf8(complete.subarray(0, first))).version;
    } catch {
      version = undefined;
    }
    const want = listVersion(j.route);
    if (version === undefined || version === want) throw refuse("list_header");
    throw new StopRefusal(["list_header", ...versionRefusal(1, version, want).holds], 1);
  }
  if (complete.length < from.length) throw refuse("list_shrunk");
  if (sha(complete.subarray(0, from.length)) !== from.sum) throw refuse("list_rewritten");
}

// judge judges content, the stop list as read at the plane's clock now
// (epoch milliseconds), with a tolerance of one poll interval past it.
export function judge(j: Judge, content: Uint8Array, now: number, toleranceMs: number): List {
  const complete = judgeable(j, content, now, toleranceMs);
  return walk(j, complete, now, toleranceMs);
}

// judgeFrom is judge from the list a judge accepted before, judging only the
// lines after it: the accepted part is checked again by its SHA-256, its
// header held to the route, and its latest created_at to now and the
// tolerance.
export function judgeFrom(j: Judge, from: List, content: Uint8Array, now: number, toleranceMs: number): List {
  const complete = judgeable(j, content, now, toleranceMs);
  extendsList(j, from, complete);
  const h = from.header;
  if (h.routeId !== j.route.id || h.routeSerial !== j.route.serial || h.routeDigest !== j.route.digest) {
    throw new StopRefusal(["list_route"], 1);
  }
  if (from.seen.latest > now + toleranceMs) throw new StopRefusal(["dated_ahead"], from.seen.latestLine);
  if (complete.length === from.length) return from;
  return walk(j, complete, now, toleranceMs, from);
}

// active is every entry of l still active at now: now before its expiry.
// An unusable clock ends nothing.
export function active(l: List, now: number): Entry[] {
  return l.entries.filter((e) => !usableTime(now) || now < e.expiresAt);
}

export interface Floor {
  readonly serial: number;
  readonly digest: string;
}

// checkRouteFloor holds a route to its floor: a lower serial, or the floor's
// serial with another digest, is refused.
export function checkRouteFloor(r: Route, f: Floor): void {
  if (r.serial < f.serial) throw refuse("route_below_floor");
  if (r.serial === f.serial && r.digest !== f.digest) throw refuse("route_forked");
}

// checkListFloor holds a signed list's header to the stop list floor: a
// lower serial, the floor's serial with another head, and a higher serial
// whose previous head is not the floor's are refused. A floor of serial 0
// holds nothing yet.
export function checkListFloor(l: List, f: Floor): void {
  if (f.serial === 0) return;
  const s = l.header.signed;
  const serial = s?.serial ?? 0;
  if (serial < f.serial) throw refuse("list_below_floor");
  if (serial === f.serial && s?.digest !== f.digest) throw refuse("list_forked");
  if (serial > f.serial && s?.previous !== f.digest) throw refuse("list_chain");
}
