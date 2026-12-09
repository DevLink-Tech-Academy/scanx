import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parseLockfile, isLockfile } from "@scanx-sec/sca";

const fixture = (n: string) => readFileSync(fileURLToPath(new URL(`./fixtures/lockfiles/${n}`, import.meta.url)), "utf8");
const parse = (n: string, opts: Parameters<typeof parseLockfile>[2] = {}) => parseLockfile(`sub/${n}`, fixture(n), opts);

describe("lockfile parsers (Plan 11 Task 1)", () => {
  it("recognises lockfiles by name", () => {
    for (const n of ["package-lock.json", "a/pnpm-lock.yaml", "yarn.lock", "requirements.txt", "requirements-dev.txt", "poetry.lock", "go.mod", "go.sum", "composer.lock", "pom.xml", "gradle.lockfile", "packages.lock.json", "src/App/App.csproj", "Directory.Packages.props", "packages.config"])
      expect(isLockfile(n), n).toBe(true);
    for (const n of ["package.json", "composer.json", "tsconfig.json", "notes.txt"]) expect(isLockfile(n), n).toBe(false);
  });
  it("package-lock.json (v2/v3 packages)", () => {
    expect(parse("package-lock.json")).toEqual([
      { ecosystem: "npm", name: "lodash", version: "4.17.20", direct: true, line: 10 },
      { ecosystem: "npm", name: "@babel/core", version: "7.1.0", direct: true, line: 13 },
      { ecosystem: "npm", name: "semver", version: "5.7.1", direct: false, line: 17 },
    ]);
  });
  it("pnpm-lock.yaml", () => {
    expect(parse("pnpm-lock.yaml")).toEqual([
      { ecosystem: "npm", name: "express", version: "4.18.2", direct: true, line: 16 },
      { ecosystem: "npm", name: "qs", version: "6.11.0", direct: false, line: 21 },
      { ecosystem: "npm", name: "@types/node", version: "20.1.0", direct: true, line: 24 },
    ]);
  });
  it("yarn.lock v1 (direct from the sibling package.json when given)", () => {
    expect(parse("yarn.lock", { manifest: '{"dependencies": {"minimist": "^1.2.0"}}' })).toEqual([
      { ecosystem: "npm", name: "@babel/code-frame", version: "7.12.13", direct: false, line: 5 },
      { ecosystem: "npm", name: "minimist", version: "1.2.5", direct: true, line: 9 },
      { ecosystem: "npm", name: "ms", version: "2.1.2", direct: false, line: 13 },
    ]);
  });
  it("requirements.txt: pinned only, names normalised; ranges warn", () => {
    const warnings: string[] = [];
    expect(parse("requirements.txt", { warn: (m) => warnings.push(m) })).toEqual([
      { ecosystem: "PyPI", name: "django", version: "3.2.4", direct: true, line: 2 },
      { ecosystem: "PyPI", name: "requests", version: "2.25.1", direct: true, line: 3 },
      { ecosystem: "PyPI", name: "pyyaml", version: "5.3.1", direct: true, line: 5 },
    ]);
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toMatch(/flask/);
  });
  it("poetry.lock (direct from the sibling pyproject.toml when given)", () => {
    expect(parse("poetry.lock", { manifest: '[tool.poetry.dependencies]\npython = "^3.8"\nJinja2 = "2.11.2"\n' })).toEqual([
      { ecosystem: "PyPI", name: "jinja2", version: "2.11.2", direct: true, line: 2 },
      { ecosystem: "PyPI", name: "pytest", version: "6.2.0", direct: false, line: 8 },
      { ecosystem: "PyPI", name: "urllib3", version: "1.26.4", direct: false, line: 13 },
    ]);
  });
  it("go.mod: require lines and blocks; // indirect is not direct", () => {
    expect(parse("go.mod")).toEqual([
      { ecosystem: "Go", name: "github.com/gin-gonic/gin", version: "1.7.0", direct: true, line: 5 },
      { ecosystem: "Go", name: "golang.org/x/net", version: "0.0.0-20210405180319-a5a99cb37ef4", direct: false, line: 8 },
      { ecosystem: "Go", name: "github.com/dgrijalva/jwt-go", version: "3.2.0+incompatible", direct: true, line: 9 },
    ]);
  });
  it("go.sum: module versions (not /go.mod lines), de-duplicated", () => {
    const sum = "github.com/a/b v1.0.0 h1:x=\ngithub.com/a/b v1.0.0/go.mod h1:y=\ngithub.com/c/d v0.2.0/go.mod h1:z=\n";
    expect(parseLockfile("go.sum", sum)).toEqual([{ ecosystem: "Go", name: "github.com/a/b", version: "1.0.0", direct: false, line: 1 }]);
  });
  it("composer.lock (v-prefix stripped; direct from composer.json when given)", () => {
    expect(parse("composer.lock", { manifest: '{"require": {"guzzlehttp/guzzle": "^7.0"}}' })).toEqual([
      { ecosystem: "Packagist", name: "guzzlehttp/guzzle", version: "7.2.0", direct: true, line: 4 },
      { ecosystem: "Packagist", name: "symfony/http-kernel", version: "5.2.1", direct: false, line: 8 },
      { ecosystem: "Packagist", name: "phpunit/phpunit", version: "9.5.0", direct: false, line: 14 },
    ]);
  });
  it("pom.xml: explicit and same-file property versions; others skipped with a warning", () => {
    const warnings: string[] = [];
    expect(parse("pom.xml", { warn: (m) => warnings.push(m) })).toEqual([
      { ecosystem: "Maven", name: "com.fasterxml.jackson.core:jackson-databind", version: "2.9.8", direct: true, line: 13 },
      { ecosystem: "Maven", name: "org.apache.logging.log4j:log4j-core", version: "2.14.1", direct: true, line: 18 },
    ]);
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toMatch(/unresolved/);
  });
  it("gradle.lockfile", () => {
    expect(parse("gradle.lockfile")).toEqual([
      { ecosystem: "Maven", name: "com.google.guava:guava", version: "30.0-jre", direct: false, line: 2 },
      { ecosystem: "Maven", name: "org.yaml:snakeyaml", version: "1.26", direct: false, line: 3 },
    ]);
  });
  it("packages.lock.json (NuGet; de-duplicated across target frameworks)", () => {
    expect(parse("packages.lock.json")).toEqual([
      { ecosystem: "NuGet", name: "Newtonsoft.Json", version: "12.0.1", direct: true, line: 5 },
      { ecosystem: "NuGet", name: "System.Text.Encodings.Web", version: "4.7.1", direct: false, line: 10 },
    ]);
  });
  it("*.csproj PackageReference: attribute and element forms; floating / range / property versions skip with a warning (Plan 12)", () => {
    const warnings: string[] = [];
    expect(parse("App.csproj", { warn: (m) => warnings.push(m) })).toEqual([
      { ecosystem: "NuGet", name: "Newtonsoft.Json", version: "12.0.1", direct: true, line: 6 },
      { ecosystem: "NuGet", name: "Serilog", version: "2.10.0", direct: true, line: 7 },
      { ecosystem: "NuGet", name: "AutoMapper", version: "7.0.0", direct: true, line: 11 },
    ]);
    // 2.* and $(SwaggerVersion) warn; a versionless (centrally managed) reference is silent.
    expect(warnings).toHaveLength(2);
    expect(warnings[0]).toMatch(/Dapper/);
    expect(warnings[1]).toMatch(/Swashbuckle/);
  });
  it("Directory.Packages.props (central versions) and packages.config (Plan 12)", () => {
    const warnings: string[] = [];
    expect(parse("Directory.Packages.props", { warn: (m) => warnings.push(m) })).toEqual([
      { ecosystem: "NuGet", name: "Newtonsoft.Json", version: "12.0.1", direct: true, line: 6 },
    ]);
    expect(warnings).toHaveLength(1);
    expect(parse("packages.config")).toEqual([
      { ecosystem: "NuGet", name: "Newtonsoft.Json", version: "12.0.1", direct: true, line: 3 },
      { ecosystem: "NuGet", name: "log4net", version: "2.0.8", direct: true, line: 4 },
    ]);
  });
  it("malformed input yields no dependencies and a warning, never a throw", () => {
    const warnings: string[] = [];
    expect(parseLockfile("package-lock.json", "{ nope", { warn: (m) => warnings.push(m) })).toEqual([]);
    expect(warnings.length).toBe(1);
  });
});
