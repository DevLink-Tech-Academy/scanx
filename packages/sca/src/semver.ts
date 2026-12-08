import type { Ecosystem } from "./lockfiles/common.js";

/**
 * Version ordering per ecosystem, enough for advisory ranges:
 * - npm / Go / Packagist / NuGet: dotted numeric release (any length, zero-padded),
 *   then a prerelease that sorts BEFORE the release, compared semver-style
 *   (numeric identifiers numerically, lower than alphanumeric ones). A leading
 *   `v` and build metadata (`+...`, Go's `+incompatible`) are ignored.
 * - PyPI: a PEP 440 subset — epoch, release, a/b/rc pre-releases, .post, .dev.
 * - Maven: ComparableVersion's qualifier order (alpha < beta < milestone < rc <
 *   snapshot < release < sp), numeric segments numerically.
 */
export function compareVersions(eco: Ecosystem, a: string, b: string): number {
  if (eco === "PyPI") return comparePep440(a, b);
  if (eco === "Maven") return compareMaven(a, b);
  return compareSemverLike(a, b);
}

const sign = (n: number) => (n < 0 ? -1 : n > 0 ? 1 : 0);

function compareNums(a: number[], b: number[]): number {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const d = (a[i] ?? 0) - (b[i] ?? 0);
    if (d !== 0) return sign(d);
  }
  return 0;
}

function splitSemver(v: string): { release: number[]; pre: string[] } {
  const s = v.trim().replace(/^v/i, "").replace(/\+.*$/, "");
  const m = /^(\d+(?:\.\d+)*)(?:[-.]?(.+))?$/.exec(s);
  if (!m) return { release: [], pre: [s] };
  return { release: m[1]!.split(".").map(Number), pre: m[2] ? m[2].split(/[.-]/) : [] };
}

function compareIdents(a: string[], b: string[]): number {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const x = a[i], y = b[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    const xn = /^\d+$/.test(x), yn = /^\d+$/.test(y);
    if (xn && yn) { const d = Number(x) - Number(y); if (d !== 0) return sign(d); continue; }
    if (xn !== yn) return xn ? -1 : 1;
    const c = x.toLowerCase().localeCompare(y.toLowerCase());
    if (c !== 0) return sign(c);
  }
  return 0;
}

function compareSemverLike(a: string, b: string): number {
  const x = splitSemver(a), y = splitSemver(b);
  const r = compareNums(x.release, y.release);
  if (r !== 0) return r;
  if (x.pre.length === 0 || y.pre.length === 0) return x.pre.length === y.pre.length ? 0 : x.pre.length === 0 ? 1 : -1;
  return compareIdents(x.pre, y.pre);
}

/** PEP 440 key: [epoch, release, phase, phaseNum, post, dev]. */
function pep440(v: string): { epoch: number; release: number[]; pre: [number, number]; post: number; dev: number } {
  let s = v.trim().toLowerCase().replace(/^v/, "").replace(/\+.*$/, "");
  let epoch = 0;
  const e = /^(\d+)!(.*)$/.exec(s);
  if (e) { epoch = Number(e[1]); s = e[2]!; }
  const m = /^(\d+(?:\.\d+)*)(.*)$/.exec(s);
  const release = m ? m[1]!.split(".").map(Number) : [0];
  let rest = m ? m[2]! : s;
  // Phase ranks: dev-only 0 < a 1 < b 2 < rc 3 < release 4.
  let pre: [number, number] = [4, 0];
  const p = /^[-_.]?(a|alpha|b|beta|c|rc|pre|preview)[-_.]?(\d*)/.exec(rest);
  if (p) {
    const kind = p[1]!;
    pre = [kind.startsWith("a") ? 1 : kind.startsWith("b") ? 2 : 3, Number(p[2] || 0)];
    rest = rest.slice(p[0].length);
  }
  let post = -1;
  const po = /^(?:[-_.]?(?:post|rev|r)[-_.]?(\d*)|-(\d+))/.exec(rest);
  if (po) { post = Number(po[1] || po[2] || 0); rest = rest.slice(po[0].length); }
  let dev = Number.POSITIVE_INFINITY;
  const d = /^[-_.]?dev[-_.]?(\d*)/.exec(rest);
  if (d) {
    dev = Number(d[1] || 0);
    if (pre[0] === 4 && post < 0) pre = [0, 0]; // 1.0.dev1 sorts before 1.0a1
  }
  return { epoch, release, pre, post, dev };
}

function comparePep440(a: string, b: string): number {
  const x = pep440(a), y = pep440(b);
  return sign(x.epoch - y.epoch) || compareNums(x.release, y.release)
    || sign(x.pre[0] - y.pre[0]) || sign(x.pre[1] - y.pre[1])
    || sign(x.post - y.post) || (x.dev === y.dev ? 0 : x.dev < y.dev ? -1 : 1);
}

const MAVEN_QUALIFIERS: Record<string, number> = {
  alpha: 1, a: 1, beta: 2, b: 2, milestone: 3, m: 3, rc: 4, cr: 4, snapshot: 5, "": 6, ga: 6, final: 6, release: 6, sp: 7,
};

type MavenItem = { num: number } | { q: string };

function mavenItems(v: string): MavenItem[] {
  const tokens = v.trim().toLowerCase().split(/[.-]|(?<=\d)(?=[a-z])|(?<=[a-z])(?=\d)/).filter((t) => t !== "");
  const items: MavenItem[] = tokens.map((t) => (/^\d+$/.test(t) ? { num: Number(t) } : { q: t }));
  // Trailing zeros and release-equivalent qualifiers carry no order.
  while (items.length > 0) {
    const last = items[items.length - 1]!;
    if (("num" in last && last.num === 0) || ("q" in last && MAVEN_QUALIFIERS[last.q] === 6)) items.pop();
    else break;
  }
  return items;
}

function compareMavenItem(x: MavenItem | undefined, y: MavenItem | undefined): number {
  // A missing item pads as the other side's kind: 0 against a number, the
  // release qualifier against a qualifier (so 1.0-SNAPSHOT < 1.0 = 1.0.0).
  if (x === undefined && y && "num" in y) x = { num: 0 };
  if (y === undefined && x && "num" in x) y = { num: 0 };
  const rank = (i: MavenItem | undefined): [number, number | string] => {
    if (i === undefined) return [6, 0];
    if ("num" in i) return [8, i.num];
    const known = MAVEN_QUALIFIERS[i.q];
    return known !== undefined ? [known, 0] : [7.5, i.q];
  };
  const [ra, va] = rank(x), [rb, vb] = rank(y);
  if (ra !== rb) return sign(ra - rb);
  if (typeof va === "number" && typeof vb === "number") return sign(va - vb);
  return sign(String(va).localeCompare(String(vb)));
}

function compareMaven(a: string, b: string): number {
  const x = mavenItems(a), y = mavenItems(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const c = compareMavenItem(x[i], y[i]);
    if (c !== 0) return c;
  }
  return 0;
}

/** CVSS v3.0 / v3.1 base score from a vector, or null for anything else. */
export function cvss3BaseScore(vector: string): number | null {
  const m = /^CVSS:3\.[01]\/(.+)$/.exec(vector.trim());
  if (!m) return null;
  const f = new Map(m[1]!.split("/").map((kv) => kv.split(":") as [string, string]));
  const AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[f.get("AV") ?? ""];
  const AC = { L: 0.77, H: 0.44 }[f.get("AC") ?? ""];
  const UI = { N: 0.85, R: 0.62 }[f.get("UI") ?? ""];
  const S = f.get("S");
  const PRv = f.get("PR");
  const PR = S === "C" ? { N: 0.85, L: 0.68, H: 0.5 }[PRv ?? ""] : { N: 0.85, L: 0.62, H: 0.27 }[PRv ?? ""];
  const cia = (k: string) => ({ H: 0.56, L: 0.22, N: 0 } as Record<string, number>)[f.get(k) ?? ""];
  const C = cia("C"), I = cia("I"), A = cia("A");
  if ([AV, AC, UI, PR, C, I, A].some((x) => x === undefined) || (S !== "U" && S !== "C")) return null;
  const iss = 1 - (1 - C!) * (1 - I!) * (1 - A!);
  const impact = S === "U" ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  if (impact <= 0) return 0;
  const exploitability = 8.22 * AV! * AC! * PR! * UI!;
  const raw = S === "U" ? Math.min(impact + exploitability, 10) : Math.min(1.08 * (impact + exploitability), 10);
  return roundUp(raw);
}

/** CVSS v3.1 Roundup: the smallest one-decimal number >= x (float-safe). */
function roundUp(x: number): number {
  const i = Math.round(x * 100000);
  return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
}
