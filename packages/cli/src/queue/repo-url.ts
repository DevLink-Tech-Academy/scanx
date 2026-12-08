/**
 * Repo URLs the scan queue accepts: plain https only, parsed by hand (not
 * `new URL`, which silently resolves `..` and decodes segments) so every
 * dot segment, credential or odd character is refused rather than rewritten
 * into something the allowlist then matches.
 */

export interface NormalizedRepo { url: string; host: string; path: string }

const AZURE_HOST = "dev.azure.com";
const VS_HOST = /^([a-z0-9-]+)\.visualstudio\.com$/;
const HOST = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*(?::\d{1,5})?$/;
const BAD_CHAR = /[\s\x00-\x1f\x7f\\]/;

export function normalizeRepoUrl(input: string): NormalizedRepo | { error: string } {
  const s = input.trim();
  if (!/^https:\/\//i.test(s)) return { error: "only https repository URLs are accepted" };
  if (BAD_CHAR.test(s)) return { error: "the URL contains whitespace, control characters or backslashes" };
  const m = /^https:\/\/([^/?#]*)([^?#]*)(\?[^#]*)?(#.*)?$/i.exec(s);
  if (!m) return { error: "not a repository URL" };
  if (m[3] !== undefined || m[4] !== undefined) return { error: "the URL must not carry a query or fragment" };
  const authority = m[1]!;
  const at = authority.lastIndexOf("@");
  const userinfo = at >= 0 ? authority.slice(0, at) : null;
  let host = (at >= 0 ? authority.slice(at + 1) : authority).toLowerCase();
  if (!HOST.test(host)) return { error: "not a valid host name" };

  let raw = m[2]!.replace(/^\//, "");
  if (raw.endsWith("/")) raw = raw.slice(0, -1);
  if (raw === "") return { error: "the URL has no repository path" };
  let segments = raw.split("/");
  for (const seg of segments) {
    let decoded: string;
    try {
      decoded = decodeURIComponent(seg);
    } catch {
      return { error: "the URL has a malformed percent-encoded path segment" };
    }
    if (decoded === "" || decoded === "." || decoded === ".." || /[/\\\x00-\x1f\x7f]/.test(decoded) || decoded.includes("/..")) {
      return { error: "the URL has an empty, '.' or '..' path segment (or an encoded separator)" };
    }
  }
  const last = segments.length - 1;
  segments[last] = segments[last]!.replace(/\.git$/i, "");
  if (segments[last] === "") return { error: "the URL has no repository name" };

  const vs = VS_HOST.exec(host);
  if (vs) {
    const rest = segments[0]?.toLowerCase() === "defaultcollection" ? segments.slice(1) : segments;
    segments = [vs[1]!, ...rest];
    host = AZURE_HOST;
  }
  if (userinfo !== null) {
    // Azure DevOps' own remoteUrl names the organisation as a user (no password): harmless, dropped.
    const orgOnly = host === AZURE_HOST && !userinfo.includes(":") && userinfo.toLowerCase() === segments[0]?.toLowerCase();
    if (!orgOnly) return { error: "the URL must not contain credentials (use SCANX_GITHUB_TOKEN / SCANX_AZDO_TOKEN)" };
  }
  if (segments.length < 2) return { error: "the URL path must name an owner and a repository" };
  const path = segments.join("/");
  return { url: `https://${host}/${path}`, host, path };
}

/**
 * True when the (normalised) URL matches one of the patterns: the host must be
 * equal, and the path must match segment by segment (case-insensitively, as
 * GitHub and Azure DevOps paths are) — `*` is exactly one segment, a trailing
 * `**` one or more. A URL that does not normalise never matches.
 */
export function repoAllowed(url: string, patterns: readonly string[]): boolean {
  const u = normalizeRepoUrl(url);
  if ("error" in u) return false;
  const have = u.path.toLowerCase().split("/");
  return patterns.some((p) => {
    const n = normalizeRepoUrl(p);
    if ("error" in n || n.host !== u.host) return false;
    const want = n.path.toLowerCase().split("/");
    for (let i = 0; i < want.length; i++) {
      const w = want[i]!;
      if (w === "**" && i === want.length - 1) return have.length > i;
      if (i >= have.length) return false;
      if (w !== "*" && w !== have[i]) return false;
    }
    return have.length === want.length;
  });
}

/**
 * Why the queue refuses `url`, or null when it may be scanned: it must match
 * queue.allowedRepos and must not match queue.deniedRepos (which wins).
 */
export function repoRefusal(url: string, q: { allowedRepos: readonly string[]; deniedRepos: readonly string[] }): string | null {
  if (!repoAllowed(url, q.allowedRepos)) return `${url} is not in queue.allowedRepos`;
  if (repoAllowed(url, q.deniedRepos)) return `${url} is excluded by queue.deniedRepos`;
  return null;
}

/** The shared git token variable of each host the queue authenticates to. */
const TOKEN_ENV: Readonly<Record<string, string>> = Object.freeze({ "github.com": "SCANX_GITHUB_TOKEN", [AZURE_HOST]: "SCANX_AZDO_TOKEN" });

/** `Acme-Platform-Products` -> `ACME_PLATFORM_PRODUCTS`: the env-name suffix of an owner's own token. */
export function tokenEnvSuffix(owner: string): string {
  return owner.toUpperCase().replace(/[^A-Z0-9]/g, "_");
}

/**
 * The git token for a (normalised) repository: the owner's own
 * `SCANX_GITHUB_TOKEN_<OWNER>` (GitHub; a fine-grained token covers one
 * resource owner) or the organisation's `SCANX_AZDO_TOKEN_<ORG>` (Azure
 * DevOps), else the shared SCANX_GITHUB_TOKEN / SCANX_AZDO_TOKEN; undefined
 * for another host or when none is set.
 */
export function repoToken(repo: Pick<NormalizedRepo, "host" | "path">, env: Record<string, string | undefined>): string | undefined {
  const base = TOKEN_ENV[repo.host];
  if (!base) return undefined;
  const owner = repo.path.split("/")[0] ?? "";
  return env[`${base}_${tokenEnvSuffix(owner)}`] || env[base] || undefined;
}

/** Every git token value in `env` (shared and per owner / organisation), for masking. */
export function gitTokenValues(env: Record<string, string | undefined>): string[] {
  const bases = Object.values(TOKEN_ENV);
  return Object.entries(env)
    .filter(([k, v]) => !!v && bases.some((b) => k === b || k.startsWith(`${b}_`)))
    .map(([, v]) => v!);
}

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/**
 * Masks secrets in text that may reach a log, stdout or the queue table: each
 * given secret (and its basic-auth encodings as git receives them), every
 * `Authorization` header value, `x-access-token:` values, and URL userinfo.
 */
export function maskSecrets(text: string, secrets: readonly (string | undefined)[]): string {
  let out = text;
  for (const s of secrets) {
    if (!s) continue;
    const forms = [s, Buffer.from(`x-access-token:${s}`).toString("base64"), Buffer.from(`:${s}`).toString("base64")];
    for (const f of forms) out = out.replace(new RegExp(escape(f), "g"), "***");
  }
  return out
    .replace(/(authorization\s*[:=]\s*)[^\r\n'"]+/gi, "$1***")
    .replace(/(x-access-token:)[^\s@'"]+/gi, "$1***")
    .replace(/([a-z][a-z0-9+.-]*:\/\/)[^\s/@'"]+@/gi, "$1***@");
}
