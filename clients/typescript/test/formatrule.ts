// The rule a format fixture is judged by, as internal/formatcompat judges
// it: each fixture is read from a copy under a neutral name; a refuse- one
// must be a read- one with only its planted token changed, and its refusal
// must name that token exactly, or carry a stand-in the reader gives that
// refusal and not garbage, or be one the inventory says names nothing.

import { cpSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { extname, join, relative } from "node:path";

export interface Reader {
  // read reads the fixture at path as the client does, throwing its refusal.
  read: (path: string) => void;
  // standIn is what a refusal carries in place of the token it refuses: a
  // refusal code or the member it names, or undefined.
  standIn: (e: unknown) => string | undefined;
  // want holds, per refusal case, the stand-in that refusal must carry when
  // its message does not name the token.
  want: Record<string, string>;
  // nameless holds, per case, why the client's refusal names nothing, and
  // noTwin why no refuse- fixture of the case can be a read- one's twin;
  // such a refusal must carry its case's stand-in.
  nameless?: Record<string, string>;
  noTwin?: Record<string, string>;
  // reads lists the read- tokens the client reads, when it reads fewer
  // than the format holds; it refuses every other read- fixture.
  reads?: readonly string[];
}

const GARBAGE = "{not json\n";
const CASES = ["major", "version", "kind", "retired", "key", "form"];
const NUMBER = /^[0-9]+(\.[0-9]+)*$/;
const KIND = /^v[0-9]+((alpha|beta)[0-9]+)?$/;
const WORD = /^[a-z][a-z0-9_-]*$/;

interface Fixture { file: string; read: boolean; tokens: string[]; refusal: string; names: string }

function parse(name: string, dir: boolean): Fixture | undefined {
  const base = dir ? name : name.slice(0, name.lastIndexOf("."));
  if (!dir && name.lastIndexOf(".") <= 0) return undefined;
  if (base === "read") return { file: name, read: true, tokens: [""], refusal: "", names: "" };
  if (base.startsWith("read-")) {
    const tokens = base.slice(5).split("+");
    return tokens.includes("") ? undefined : { file: name, read: true, tokens, refusal: "", names: "" };
  }
  const m = /^refuse-([a-z]+)-(.+)$/.exec(base);
  return m && CASES.includes(m[1]) ? { file: name, read: false, tokens: [], refusal: m[1], names: m[2] } : undefined;
}

const tokenByte = (c: string) => /[A-Za-z0-9_-]/.test(c);

// bounded is where tok stands in s with no letter, digit, underscore, hyphen
// or dot joining it to what is beside it; a full stop after it still counts.
export function bounded(s: string, tok: string): number[] {
  const at: number[] = [];
  for (let i = tok === "" ? s.length + 1 : s.indexOf(tok); i >= 0 && i + tok.length <= s.length; i = s.indexOf(tok, i + 1)) {
    const j = i + tok.length;
    if (i > 0 && (tokenByte(s[i - 1]) || s[i - 1] === ".")) continue;
    if (j < s.length && (tokenByte(s[j]) || (s[j] === "." && j + 1 < s.length && tokenByte(s[j + 1])))) continue;
    at.push(i);
  }
  return at;
}

const names = (text: string, tok: string) => bounded(text, tok).length > 0;

function replaceBounded(s: string, tok: string, by: string): string {
  let out = "";
  let last = 0;
  for (const i of bounded(s, tok)) {
    out += s.slice(last, i) + by;
    last = i + tok.length;
  }
  return out + s.slice(last);
}

// A signed payload is compared decoded and a signature not at all.
function signedView(s: string): string {
  return s.replace(/"payload":"([A-Za-z0-9+/=]*)"/g, (_, b: string) => `"payload":${JSON.stringify(Buffer.from(b, "base64").toString("latin1"))}`)
    .replace(/"sig":"[A-Za-z0-9+/=]*"/g, '"sig":""');
}

function tree(path: string): Map<string, string> {
  const out = new Map<string, string>();
  const walk = (p: string) => {
    if (statSync(p).isDirectory()) for (const n of readdirSync(p)) walk(join(p, n));
    else out.set(relative(path, p), signedView(readFileSync(p, "latin1")));
  };
  walk(path);
  return out;
}

const shape = (a: string, b: string) => [NUMBER, KIND, WORD].find((re) => re.test(a))?.test(b) ?? false;

function tokenAt(r: string, d: string, planted: string): string {
  let i = 0;
  while (i < r.length && i < d.length && r[i] === d[i]) i++;
  for (const s of bounded(r, planted)) {
    if (s > i || i >= s + planted.length) continue;
    let end = s;
    while (end < d.length && (tokenByte(d[end]) || d[end] === ".")) end++;
    const other = d.slice(s, end).replace(/\.+$/, "");
    if (other !== "" && other !== planted && shape(planted, other)) return other;
  }
  return "";
}

const sameKeys = (a: Map<string, string>, b: Map<string, string>) => [...a.keys()].sort().join("\0") === [...b.keys()].sort().join("\0");

function swapped(refused: Map<string, string>, read: Map<string, string>, planted: string): boolean {
  if (!sameKeys(refused, read)) return false;
  let changed = 0;
  for (const [rel, r] of refused) {
    const d = read.get(rel) as string;
    if (r === d) continue;
    const other = tokenAt(r, d, planted);
    if (other === "" || replaceBounded(r, planted, other) !== d) return false;
    changed++;
  }
  return changed > 0;
}

function inserted(refused: Map<string, string>, read: Map<string, string>, planted: string, named: boolean): boolean {
  if (!sameKeys(refused, read)) return false;
  const changed = [...refused.keys()].filter((rel) => refused.get(rel) !== read.get(rel));
  if (changed.length !== 1) return false;
  const r = refused.get(changed[0]) as string;
  const d = read.get(changed[0]) as string;
  let p = 0;
  while (p < r.length && p < d.length && r[p] === d[p]) p++;
  let s = 0;
  while (s < r.length - p && s < d.length - p && r[r.length - 1 - s] === d[d.length - 1 - s]) s++;
  const middle = r.slice(p, r.length - s);
  const kept = d.slice(p, d.length - s);
  const k = middle.indexOf(kept);
  if (k < 0) return false;
  const added = `${middle.slice(0, k)}\0${middle.slice(k + kept.length)}`;
  return added.length > 1 && (!named || names(added, planted));
}

function isTwin(dir: string, fx: Fixture, all: Fixture[]): boolean {
  const refused = tree(join(dir, fx.file));
  return all.filter((f) => f.read).some((rf) => {
    const read = tree(join(dir, rf.file));
    const insertion = fx.refusal === "key" || (fx.refusal === "form" && rf.tokens.join() === "");
    return insertion ? inserted(refused, read, fx.names, fx.refusal === "key") : swapped(refused, read, fx.names);
  });
}

function planted(fx: Fixture, all: Fixture[]): boolean {
  const read = all.filter((f) => f.read).flatMap((f) => f.tokens);
  const p = fx.names;
  const major = (v: string) => v.split(".")[0];
  switch (fx.refusal) {
    case "major":
      return NUMBER.test(p) && read.some((v) => NUMBER.test(v)) && !read.some((v) => NUMBER.test(v) && major(v) === major(p));
    case "version":
      return NUMBER.test(p) && !read.includes(p) &&
        read.some((v) => NUMBER.test(v) && major(v) === major(p) && v.split(".").length === p.split(".").length);
    case "kind":
      return KIND.test(p) && !read.includes(p);
    case "retired":
      return (KIND.test(p) || NUMBER.test(p)) && !read.includes(p);
  }
  return WORD.test(p);
}

// staged reads a copy of the fixture under a neutral name, every file
// garbage if asked, and returns what it threw, its message with the copy's
// path removed.
function staged(read: (path: string) => void, src: string, garbage: boolean): { error?: unknown; text: string } {
  const parent = mkdtempSync(join(tmpdir(), "formats-"));
  try {
    const dst = join(parent, statSync(src).isDirectory() ? "fixture" : `fixture${extname(src)}`);
    cpSync(src, dst, { recursive: true });
    if (garbage) for (const rel of tree(dst).keys()) writeFileSync(join(dst, rel), GARBAGE);
    try {
      read(dst);
      return { text: "" };
    } catch (e) {
      const text = (e instanceof Error ? e.message : String(e)).replaceAll(dst, "").replaceAll(parent, "").replaceAll(src, "");
      return { error: e, text };
    }
  } finally {
    rmSync(parent, { recursive: true });
  }
}

// run judges every fixture of dir and returns its problems and how many ran.
export function run(dir: string, r: Reader): { problems: string[]; ran: number } {
  const problems: string[] = [];
  const all: Fixture[] = [];
  for (const n of readdirSync(dir).sort()) {
    const fx = parse(n, statSync(join(dir, n)).isDirectory());
    if (fx === undefined) problems.push(`${n} is not a fixture name`);
    else all.push(fx);
  }
  for (const fx of all) {
    const p = (s: string) => problems.push(`${fx.file}: ${s}`);
    const got = staged(r.read, join(dir, fx.file), false);
    const reads = fx.read && (r.reads === undefined || fx.tokens.every((t) => r.reads?.includes(t)));
    if (reads) {
      if (got.error !== undefined) p(`is refused: ${got.text}`);
      continue;
    }
    if (got.error === undefined) {
      p("is read, and the client must refuse it");
      continue;
    }
    if (fx.read) continue;
    if (!planted(fx, all)) p(`plants ${JSON.stringify(fx.names)}, which is no ${fx.refusal} refusal of what the read- fixtures read`);
    const noTwin = r.noTwin?.[fx.refusal];
    const twin = isTwin(dir, fx, all);
    if (twin && noTwin !== undefined) p(`is a read- fixture's twin, and its NoTwin reason ${JSON.stringify(noTwin)} says none can be`);
    if (!twin && noTwin === undefined) p(`is no read- fixture with only ${JSON.stringify(fx.names)} changed`);
    const nameless = r.nameless?.[fx.refusal];
    const want = r.want[fx.refusal];
    if (noTwin !== undefined && (want === undefined || nameless !== undefined)) p("has no twin and no stand-in of its own case");
    if (noTwin === undefined && names(got.text, fx.names)) {
      if (nameless !== undefined) p(`is refused by ${JSON.stringify(got.text)}, which names ${fx.names} after all`);
    } else if (want !== undefined) {
      const garbled = staged(r.read, join(dir, fx.file), true);
      if (r.standIn(got.error) !== want) p(`is refused by ${JSON.stringify(got.text)}, which neither names ${fx.names} nor carries ${want}`);
      else if (garbled.error === undefined || r.standIn(garbled.error) === want) p(`carries ${want}, which garbage gets too`);
    } else if (nameless === undefined) {
      p(`is refused by ${JSON.stringify(got.text)}, which does not name ${JSON.stringify(fx.names)}`);
    }
  }
  return { problems, ran: all.length };
}
