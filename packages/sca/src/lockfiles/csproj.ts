import { lineAt, type Dependency, type ParseOptions } from "./common.js";

/** The value of attribute `name` in a start tag's text (either quote style), or null. */
const attr = (tag: string, name: string): string | null =>
  new RegExp(`\\s${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, "i").exec(tag)?.slice(1).find((v) => v !== undefined) ?? null;

/**
 * An exact version NuGet resolves to itself: a floating version (`2.*`), a
 * range (`[7.0,8.0)`) or an MSBuild property (`$(X)`) is not one.
 */
const exact = (v: string): boolean => /^\d+(\.\d+){0,3}([-+][0-9A-Za-z.-]+)?$/.test(v);

/**
 * Items of one element name (`PackageReference`, `PackageVersion`, `package`):
 * name and version from attributes, or the version from a `<Version>` child
 * element. Versionless items (centrally managed) are skipped silently; a
 * version that is not exact is skipped with a warning.
 */
function items(path: string, text: string, opts: ParseOptions, element: string, nameAttr: string, versionAttr: string): Dependency[] {
  const warn = opts.warn ?? (() => {});
  const out: Dependency[] = [];
  const re = new RegExp(`<${element}\\b([^>]*?)(/>|>([\\s\\S]*?)</${element}\\s*>)`, "g");
  for (const m of text.matchAll(re)) {
    const tag = m[1]!;
    const name = attr(tag, nameAttr);
    if (!name) continue;
    let version = attr(tag, versionAttr);
    if (version === null && m[3] !== undefined) version = /<Version>\s*([^<]*?)\s*<\/Version>/i.exec(m[3])?.[1] ?? null;
    if (version === null) continue;
    if (!exact(version)) {
      warn(`${path}: ${name} version ${version} is not an exact version — not checked for advisories`);
      continue;
    }
    out.push({ ecosystem: "NuGet", name, version, direct: true, line: lineAt(text, m.index!) });
  }
  return out;
}

/** *.csproj / *.fsproj / *.vbproj `<PackageReference Include Version>` (attribute or `<Version>` element). */
export function parseCsproj(path: string, text: string, opts: ParseOptions): Dependency[] {
  return items(path, text, opts, "PackageReference", "Include", "Version");
}

/** Directory.Packages.props: central package management `<PackageVersion Include Version>`. */
export function parseCentralPackages(path: string, text: string, opts: ParseOptions): Dependency[] {
  return items(path, text, opts, "PackageVersion", "Include", "Version");
}

/** packages.config (classic NuGet): `<package id version>`. */
export function parsePackagesConfig(path: string, text: string, opts: ParseOptions): Dependency[] {
  return items(path, text, opts, "package", "id", "version");
}
