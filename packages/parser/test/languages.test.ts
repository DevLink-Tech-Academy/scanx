import { describe, it, expect } from "vitest";
import { detectLanguage, ParserPool, VIEW_LANGUAGES } from "@scanx-sec/parser";

describe("detectLanguage", () => {
  it("maps extensions to languages", () => {
    expect(detectLanguage("src/app.ts")).toBe("typescript");
    expect(detectLanguage("src/App.tsx")).toBe("tsx");
    expect(detectLanguage("lib/x.mjs")).toBe("javascript");
    expect(detectLanguage("main.py")).toBe("python");
    expect(detectLanguage("A.java")).toBe("java");
    expect(detectLanguage("A.kt")).toBe("kotlin");
    expect(detectLanguage("P.cs")).toBe("csharp");
    expect(detectLanguage("i.php")).toBe("php");
    expect(detectLanguage("m.go")).toBe("go");
    expect(detectLanguage("a.rb")).toBe("ruby");
  });
  it("returns null for unknown extensions", () => {
    expect(detectLanguage("readme.md")).toBeNull();
    expect(detectLanguage("Dockerfile.txt")).toBeNull();
  });
  it("maps config files (Plan 10 Task 1)", () => {
    expect(detectLanguage("k8s/pod.yaml")).toBe("yaml");
    expect(detectLanguage("docker-compose.yml")).toBe("yaml");
    expect(detectLanguage("appsettings.json")).toBe("json");
    expect(detectLanguage("Cargo.toml")).toBe("toml");
    expect(detectLanguage("Dockerfile")).toBe("dockerfile");
    expect(detectLanguage("build/Dockerfile.prod")).toBe("dockerfile");
    expect(detectLanguage("api.dockerfile")).toBe("dockerfile");
    expect(detectLanguage("Dockerfile-dev")).toBe("dockerfile");
    expect(detectLanguage("Dockerfile_desktop")).toBe("dockerfile");
    expect(detectLanguage("Dockerfile.md")).toBeNull();
    // A code file whose NAME is dockerfile keeps its code language (final review I1).
    expect(detectLanguage("src/languages/dockerfile.ts")).toBe("typescript");
    expect(detectLanguage("Dockerfile.py")).toBe("python");
  });
  it("maps XML and .properties config files (Plan 12 Task 10)", () => {
    expect(detectLanguage("web.config")).toBe("xml");
    expect(detectLanguage("src/Web/x.config")).toBe("xml");
    expect(detectLanguage("app/src/main/AndroidManifest.xml")).toBe("xml");
    expect(detectLanguage("WEB-INF/web.xml")).toBe("xml");
    expect(detectLanguage("src/main/resources/application.properties")).toBe("properties");
  });
  it("maps Razor and Web Forms views to the view languages", () => {
    expect(detectLanguage("Views/Home/Index.cshtml")).toBe("razor");
    expect(detectLanguage("Pages/Counter.razor")).toBe("razor");
    expect(detectLanguage("Views/Shared/_Layout.CSHTML")).toBe("razor");
    expect(detectLanguage("Default.aspx")).toBe("aspx");
    expect(detectLanguage("Controls/Menu.ascx")).toBe("aspx");
    expect(detectLanguage("Site.Master")).toBe("aspx");
    expect(detectLanguage("Views/Home/Index.vbhtml")).toBeNull();
    expect(VIEW_LANGUAGES.has("razor")).toBe(true);
    expect(VIEW_LANGUAGES.has("aspx")).toBe(true);
  });
  it("maps Ruby extensions and Ruby basenames to ruby (spec §7.1)", () => {
    expect(detectLanguage("lib/tasks/db.rake")).toBe("ruby");
    expect(detectLanguage("scanx.gemspec")).toBe("ruby");
    expect(detectLanguage("config.ru")).toBe("ruby");
    expect(detectLanguage("Rakefile")).toBe("ruby");
    expect(detectLanguage("app/Gemfile")).toBe("ruby");
    expect(detectLanguage("app\\Guardfile")).toBe("ruby");
    // Exact basename only: a lockfile is SCA input (Phase 4), not Ruby code.
    expect(detectLanguage("Gemfile.lock")).toBeNull();
    expect(detectLanguage("Gemfile.bak")).toBeNull();
    expect(detectLanguage("MyGemfile")).toBeNull();
    // ERB views are Phase 3.
    expect(detectLanguage("app/views/x.erb")).toBeNull();
    expect(detectLanguage("app/views/users/show.html.erb")).toBeNull();
  });
  it("reports view languages available without a grammar", async () => {
    const pool = new ParserPool();
    expect(await pool.grammarAvailable("razor")).toBe(true);
    expect(await pool.grammarAvailable("aspx")).toBe(true);
    pool.dispose();
  });
});
