import { describe, expect, it } from "vitest";
import { gitTokenValues, maskSecrets, normalizeRepoUrl, repoAllowed, repoRefusal, repoToken, tokenEnvSuffix } from "../src/queue/repo-url.js";

describe("per-owner git tokens", () => {
  const env = {
    SCANX_GITHUB_TOKEN: "gh-shared", SCANX_GITHUB_TOKEN_ACME_PLATFORM_PRODUCTS: "gh-app", SCANX_GITHUB_TOKEN_EXAMPLELABS: "gh-labs",
    SCANX_AZDO_TOKEN: "az-shared", SCANX_AZDO_TOKEN_CONTOSO: "az-contoso", SCANX_GITHUB_WEBHOOK_SECRET: "hook", OTHER: "x",
  };
  const n = (url: string) => normalizeRepoUrl(url) as { host: string; path: string };
  it("the env name: owner upper-cased, every other character '_'", () => {
    expect(tokenEnvSuffix("Acme-Platform-Products")).toBe("ACME_PLATFORM_PRODUCTS");
    expect(tokenEnvSuffix("ExampleLabs")).toBe("EXAMPLELABS");
    expect(tokenEnvSuffix("a.b_c-9")).toBe("A_B_C_9");
  });
  it("GitHub: the owner's token, else SCANX_GITHUB_TOKEN; Azure DevOps: the organisation's, else SCANX_AZDO_TOKEN", () => {
    expect(repoToken(n("https://github.com/Acme-Platform-Products/app"), env)).toBe("gh-app");
    expect(repoToken(n("https://github.com/ExampleLabs/app"), env)).toBe("gh-labs");
    expect(repoToken(n("https://github.com/acme/app"), env)).toBe("gh-shared");
    expect(repoToken(n("https://dev.azure.com/contoso/Proj/_git/app"), env)).toBe("az-contoso");
    expect(repoToken(n("https://fabrikam.visualstudio.com/Proj/_git/app"), env)).toBe("az-shared");
    expect(repoToken(n("https://gitlab.com/acme/app"), env)).toBeUndefined();
    expect(repoToken(n("https://github.com/ExampleLabs/app"), { SCANX_GITHUB_TOKEN_EXAMPLELABS: "" })).toBeUndefined();
  });
  it("gitTokenValues lists every git token (shared and per owner), nothing else", () => {
    expect(gitTokenValues(env).sort()).toEqual(["az-contoso", "az-shared", "gh-app", "gh-labs", "gh-shared"]);
  });
});

const ok = (input: string) => {
  const r = normalizeRepoUrl(input);
  if ("error" in r) throw new Error(`expected ok for ${input}: ${r.error}`);
  return r;
};
const bad = (input: string) => {
  const r = normalizeRepoUrl(input);
  expect("error" in r, input).toBe(true);
  return (r as { error: string }).error;
};

describe("normalizeRepoUrl", () => {
  it("normalises https GitHub URLs: lower-case host, no .git, no trailing slash", () => {
    expect(ok("https://github.com/acme/app")).toEqual({ url: "https://github.com/acme/app", host: "github.com", path: "acme/app" });
    expect(ok("https://GitHub.COM/acme/app.git").url).toBe("https://github.com/acme/app");
    expect(ok("https://github.com/acme/app/").url).toBe("https://github.com/acme/app");
    expect(ok("  https://github.com/acme/app.git/  ").url).toBe("https://github.com/acme/app");
  });

  it("normalises the Azure DevOps forms to dev.azure.com", () => {
    expect(ok("https://dev.azure.com/acme/Proj/_git/app").url).toBe("https://dev.azure.com/acme/Proj/_git/app");
    expect(ok("https://acme.visualstudio.com/Proj/_git/app")).toEqual({
      url: "https://dev.azure.com/acme/Proj/_git/app", host: "dev.azure.com", path: "acme/Proj/_git/app",
    });
    expect(ok("https://acme.visualstudio.com/DefaultCollection/Proj/_git/app").url).toBe("https://dev.azure.com/acme/Proj/_git/app");
    // Azure DevOps' own remoteUrl carries the organisation as a user name (no password): dropped.
    expect(ok("https://acme@dev.azure.com/acme/Proj/_git/app").url).toBe("https://dev.azure.com/acme/Proj/_git/app");
  });

  it("rejects everything that is not a plain https URL", () => {
    expect(bad("http://github.com/acme/app")).toMatch(/https/);
    expect(bad("file:///srv/git/app.git")).toMatch(/https/);
    expect(bad("ssh://git@github.com/acme/app.git")).toMatch(/https/);
    expect(bad("git@github.com:acme/app.git")).toMatch(/https/);
    expect(bad("/srv/git/app")).toMatch(/https/);
    expect(bad("C:\\repos\\app")).toMatch(/https/);
    expect(bad("")).toMatch(/https/);
    expect(bad("https://")).toBeTruthy();
    expect(bad("https://github.com/")).toMatch(/path/);
  });

  it("rejects credentials in the URL (userinfo)", () => {
    expect(bad("https://tok@github.com/acme/app")).toMatch(/credentials/);
    expect(bad("https://x-access-token:tok@github.com/acme/app")).toMatch(/credentials/);
    expect(bad("https://other@dev.azure.com/acme/Proj/_git/app")).toMatch(/credentials/);
    expect(bad("https://acme:pat@dev.azure.com/acme/Proj/_git/app")).toMatch(/credentials/);
  });

  it("rejects dot segments (also encoded), backslashes, queries and fragments", () => {
    expect(bad("https://github.com/acme/../evil/app")).toMatch(/segment/);
    expect(bad("https://github.com/acme/./app")).toMatch(/segment/);
    expect(bad("https://github.com/acme/%2e%2e/evil")).toMatch(/segment/);
    expect(bad("https://github.com/acme%2F..%2Fevil/app")).toMatch(/segment/);
    expect(bad("https://github.com/acme\\..\\evil/app")).toBeTruthy();
    expect(bad("https://github.com/acme//app")).toMatch(/segment/);
    expect(bad("https://github.com/acme/app?x=1")).toMatch(/query/);
    expect(bad("https://github.com/acme/app#x")).toMatch(/query/);
  });

  it("rejects whitespace and control characters inside the URL", () => {
    expect(bad("https://github.com/acme/a pp")).toBeTruthy();
    expect(bad("https://github.com/ac\tme/app")).toBeTruthy();
    expect(bad("https://github.com/acme/app%00")).toBeTruthy();
  });
});

describe("repoAllowed", () => {
  const patterns = ["https://github.com/acme/*", "https://dev.azure.com/acme/*/_git/*"];

  it("allows repos matching a pattern (one path segment per *)", () => {
    expect(repoAllowed("https://github.com/acme/app", patterns)).toBe(true);
    expect(repoAllowed("https://github.com/acme/app.git", patterns)).toBe(true);
    expect(repoAllowed("https://GITHUB.com/acme/app", patterns)).toBe(true);
    expect(repoAllowed("https://github.com/ACME/App", patterns)).toBe(true); // GitHub paths are case-insensitive
    expect(repoAllowed("https://dev.azure.com/acme/Proj/_git/app", patterns)).toBe(true);
    expect(repoAllowed("https://acme.visualstudio.com/Proj/_git/app", patterns)).toBe(true);
  });

  it("an empty list allows nothing", () => {
    expect(repoAllowed("https://github.com/acme/app", [])).toBe(false);
  });

  it("refuses every bypass shape", () => {
    for (const u of [
      "https://github.com.evil.com/acme/app",
      "https://evil.com/github.com/acme/app",
      "https://github.com/acme/../x",
      "https://github.com/acme/%2e%2e/x",
      "https://github.com/acmex/app",
      "https://github.com/acme/app/extra",
      "https://github.com/acme",
      "file:///github.com/acme/app",
      "ssh://git@github.com/acme/app",
      "git@github.com:acme/app.git",
      "https://tok@github.com/acme/app",
      "http://github.com/acme/app",
      "https://github.com:8443/acme/app",
      "https://dev.azure.com/other/Proj/_git/app",
      "https://dev.azure.com/acme/Proj/app",
    ]) expect(repoAllowed(u, patterns), u).toBe(false);
  });

  it("supports ** for one or more trailing segments, host always exact", () => {
    expect(repoAllowed("https://dev.azure.com/acme/Proj/_git/app", ["https://dev.azure.com/acme/**"])).toBe(true);
    expect(repoAllowed("https://dev.azure.com/acme", ["https://dev.azure.com/acme/**"])).toBe(false);
    expect(repoAllowed("https://github.com/acme/app", ["https://*.com/acme/*"])).toBe(false);
    expect(repoAllowed("https://github.com/acme/app", ["not a url"])).toBe(false);
  });
});

describe("maskSecrets", () => {
  it("masks the given secrets, their basic-auth encodings, Authorization values and URL userinfo", () => {
    const tok = "ghp_abcdefghijklmnop";
    const b64 = Buffer.from(`x-access-token:${tok}`).toString("base64");
    const pat = Buffer.from(`:${tok}`).toString("base64");
    const text = [
      `fatal: could not read from https://${tok}@github.com/acme/app`,
      `header Authorization: Basic ${b64}`,
      `AUTHORIZATION=Bearer abc.def`,
      `raw ${tok} and ${pat}`,
      `https://user:pw@example.com/x`,
      `x-access-token:${tok}`,
    ].join("\n");
    const out = maskSecrets(text, [tok, undefined, ""]);
    expect(out).not.toContain(tok);
    expect(out).not.toContain(b64);
    expect(out).not.toContain(pat);
    expect(out).not.toContain("abc.def");
    expect(out).not.toContain("pw@");
    expect(out).toContain("https://***@github.com/acme/app");
    expect(out.split("\n")).toHaveLength(6);
  });

  it("leaves text without secrets alone", () => {
    expect(maskSecrets("clone of https://github.com/acme/app failed", [])).toBe("clone of https://github.com/acme/app failed");
  });
});

describe("repoRefusal (allowedRepos minus deniedRepos)", () => {
  const q = { allowedRepos: ["https://github.com/acme/**"], deniedRepos: ["https://github.com/acme/scanx", "https://github.com/acme/dashboard"] };

  it("allows what the allowlist matches and the denylist does not", () => {
    expect(repoRefusal("https://github.com/acme/billing", q)).toBeNull();
  });
  it("a denied repo is refused even though the allowlist matches it (any case, .git suffix)", () => {
    expect(repoRefusal("https://github.com/acme/scanx", q)).toMatch(/queue\.deniedRepos/);
    expect(repoRefusal("https://github.com/ACME/Dashboard.git", q)).toMatch(/queue\.deniedRepos/);
  });
  it("a repo outside the allowlist names the allowlist", () => {
    expect(repoRefusal("https://github.com/other/app", q)).toMatch(/queue\.allowedRepos/);
  });
  it("no denylist behaves like repoAllowed", () => {
    expect(repoRefusal("https://github.com/acme/scanx", { allowedRepos: q.allowedRepos, deniedRepos: [] })).toBeNull();
  });
});
