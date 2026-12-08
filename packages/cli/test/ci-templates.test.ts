import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { parse } from "yaml";

const read = (p: string) => readFileSync(fileURLToPath(new URL(`../../../ci/${p}`, import.meta.url)), "utf8");
const yaml = (p: string) => parse(read(p)) as Record<string, any>;

/** Every string value in a parsed YAML tree, with its key. */
function entries(node: unknown, key = ""): [string, string][] {
  if (typeof node === "string") return [[key, node]];
  if (Array.isArray(node)) return node.flatMap((n) => entries(n, key));
  if (node && typeof node === "object") return Object.entries(node).flatMap(([k, v]) => entries(v, k));
  return [];
}

const SCAN_FLAGS = ["--format pdf", "--output", "--email", "--fail-on-new", "--require-history", "--branch"];
const SECRET_KEY = /PASSWORD|TOKEN|SECRET|DB_URL|SMTP_USER|PAT/;

describe("GitHub reusable workflow (ci/github/scanx.yml)", () => {
  const wf = yaml("github/scanx.yml");
  const on = wf.on as Record<string, unknown>;
  const job = (wf.jobs as Record<string, any>).scan;

  it("runs on push and pull_request, and can be called from other workflows", () => {
    expect(Object.keys(on)).toEqual(expect.arrayContaining(["push", "pull_request", "workflow_call"]));
  });

  it("uses one concurrency group per repository and branch for pushes and pull requests alike", () => {
    expect(wf.concurrency.group).toBe("scanx-${{ github.repository }}-${{ github.head_ref || github.ref_name }}");
  });

  it("fork pull requests never reach the self-hosted runner: the scan job is skipped with a notice", () => {
    const own = "github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository";
    expect(job.if).toBe(own);
    const fork = (wf.jobs as Record<string, any>)["fork-pull-request"];
    expect(fork["runs-on"]).toBe("ubuntu-latest");
    expect(fork.if).toBe("github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name != github.repository");
    expect(JSON.stringify(fork.steps)).toMatch(/::notice/);
    expect(JSON.stringify(fork.steps)).not.toMatch(/scanx scan|actions\/checkout/);
  });

  it("exports the JSON report of exactly the scan it ran (by the recorded scan id)", () => {
    const scan = job.steps.find((s: any) => /scanx scan /.test(String(s.run ?? "")));
    expect(scan.run).toContain("--scan-id-file scanx-scan-id");
    const json = job.steps.find((s: any) => /history export/.test(String(s.run ?? "")));
    expect(json.run).toContain('"$(cat scanx-scan-id)"');
    expect(json.run).not.toContain("latest:");
  });

  it("runs on the self-hosted scanx runner with full history and read-only token permissions", () => {
    expect(job["runs-on"]).toEqual(["self-hosted", "scanx"]);
    const checkout = job.steps.find((s: any) => String(s.uses ?? "").startsWith("actions/checkout@"));
    expect(checkout.with["fetch-depth"]).toBe(0);
    expect(wf.permissions).toEqual({ contents: "read" });
  });

  it("the scan gates on new findings, records history, emails and writes the PDF", () => {
    const scan = job.steps.find((s: any) => /scanx scan /.test(String(s.run ?? "")));
    for (const f of SCAN_FLAGS) expect(scan.run).toContain(f);
    expect(scan["continue-on-error"]).toBeUndefined();
  });

  it("secrets come only from the secrets context; nothing secret-looking is literal", () => {
    for (const [k, v] of entries(wf)) {
      if (SECRET_KEY.test(k)) expect(v, k).toMatch(/^\$\{\{ secrets\.[A-Z_]+ \}\}$/);
    }
    expect(read("github/scanx.yml")).not.toMatch(/ghp_|github_pat_|postgres:\/\/\w+:[^$\s]+@/);
  });

  it("uploads the PDF and JSON reports even when the scan fails", () => {
    const upload = job.steps.find((s: any) => String(s.uses ?? "").startsWith("actions/upload-artifact@"));
    expect(upload.if).toBe("always()");
    expect(upload.with.path).toContain("scanx-report.pdf");
    expect(upload.with.path).toContain("scanx-report.json");
    const json = job.steps.find((s: any) => /history export/.test(String(s.run ?? "")));
    expect(json.if).toBe("always()");
  });
});

describe("central config input (GitHub reusable workflow)", () => {
  const wf = yaml("github/scanx.yml");
  const job = (wf.jobs as Record<string, any>).scan;
  const inputs = (wf.on as Record<string, any>).workflow_call?.inputs ?? {};

  it("workflow_call takes config (path in the central repo), its repository and ref, all optional", () => {
    expect(inputs.config).toMatchObject({ type: "string", required: false, default: "" });
    expect(inputs["config-repository"]).toMatchObject({ type: "string", required: false, default: "" });
    expect(inputs["config-ref"]).toMatchObject({ type: "string", required: false });
  });

  it("the central repo is checked out only when config is set, without persisted credentials, then moved out of the scanned tree", () => {
    const co = job.steps.find((s: any) => String(s.uses ?? "").startsWith("actions/checkout@") && s.with?.repository);
    expect(co.if).toBe("(inputs.config || vars.SCANX_CONFIG) != ''");
    expect(co.with.repository).toBe("${{ inputs.config-repository || vars.SCANX_CONFIG_REPOSITORY }}");
    expect(co.with.ref).toBe("${{ inputs.config-ref || vars.SCANX_CONFIG_REF || 'main' }}");
    expect(co.with["persist-credentials"]).toBe(false);
    const idx = job.steps.indexOf(co);
    const move = job.steps[idx + 1];
    expect(move.if).toBe("(inputs.config || vars.SCANX_CONFIG) != ''");
    expect(move.run).toContain('"$RUNNER_TEMP/scanx-central"');
  });

  it("a config without a config repository fails the job before any checkout (never the scanned repo's own file)", () => {
    const guard = job.steps.find((s: any) => /config-repository/.test(String(s.run ?? "")) && /exit 1/.test(String(s.run ?? "")));
    expect(guard.if).toBe("(inputs.config || vars.SCANX_CONFIG) != '' && (inputs.config-repository || vars.SCANX_CONFIG_REPOSITORY) == ''");
    expect(guard.run).toContain("::error::");
    const co = job.steps.find((s: any) => String(s.uses ?? "").startsWith("actions/checkout@") && s.with?.repository);
    expect(job.steps.indexOf(guard)).toBeLessThan(job.steps.indexOf(co));
  });

  it("the scan passes --config only when the input (or the organisation variable SCANX_CONFIG, for ruleset-required runs) is set", () => {
    const scan = job.steps.find((s: any) => /scanx scan /.test(String(s.run ?? "")));
    expect(scan.env.SCANX_CONFIG).toBe("${{ inputs.config || vars.SCANX_CONFIG }}");
    expect(scan.run).toMatch(/if \[ -n "\$SCANX_CONFIG" \]/);
    expect(scan.run).toContain('--config "$RUNNER_TEMP/scanx-central/$SCANX_CONFIG"');
  });
});

describe("central config parameter (Azure template)", () => {
  const t = yaml("azure/scanx-template.yml");
  const raw = read("azure/scanx-template.yml");

  it("declares a config parameter defaulting to empty", () => {
    expect(t.parameters).toEqual(expect.arrayContaining([{ name: "config", type: "string", default: "" }]));
  });

  it("checks the central repo out next to the code only when config is set, and passes --config", () => {
    expect(raw).toMatch(/\$\{\{ if ne\(parameters\.config, ''\) \}\}:/);
    expect(raw).toMatch(/- checkout: scanx\s+path: scanx-central/);
    expect(raw).toMatch(/- checkout: self\s+(?:[\s\S]{0,200}?)path: s\b/);
    expect(raw).toContain("SCANX_CONFIG: ${{ parameters.config }}");
    expect(raw).toContain('--config "$AGENT_BUILDDIRECTORY/scanx-central/$SCANX_CONFIG"');
  });
});

describe("GitHub caller workflow (ci/github/caller.yml)", () => {
  it("calls the reusable workflow on push and pull_request with inherited secrets", () => {
    const wf = yaml("github/caller.yml");
    const on = Array.isArray(wf.on) ? wf.on : Object.keys(wf.on);
    expect(on).toEqual(expect.arrayContaining(["push", "pull_request"]));
    const job = Object.values(wf.jobs as Record<string, any>)[0];
    expect(job.uses).toMatch(/\/\.github\/workflows\/scanx\.yml@/);
    expect(job.secrets).toBe("inherit");
  });
});

describe("Azure DevOps template (ci/azure/scanx-template.yml)", () => {
  const t = yaml("azure/scanx-template.yml");
  const job = t.stages[0].jobs[0];

  it("runs in the self-hosted scanx pool with the scanx variable group and full history", () => {
    expect(job.pool).toEqual({ name: "scanx" });
    expect(job.variables).toEqual(expect.arrayContaining([{ group: "scanx" }]));
    const checkout = job.steps.find((s: any) => s.checkout === "self");
    expect(checkout.fetchDepth).toBe(0);
  });

  it("the scan gates on new findings, records history, emails and writes the PDF", () => {
    const scan = job.steps.find((s: any) => /scanx scan /.test(String(s.bash ?? s.script ?? "")));
    const cmd = String(scan.bash ?? scan.script);
    for (const f of SCAN_FLAGS) expect(cmd).toContain(f);
    expect(scan.continueOnError).toBeUndefined();
  });

  it("secret variables are mapped from the variable group only", () => {
    for (const [k, v] of entries(t)) {
      if (SECRET_KEY.test(k)) expect(v, k).toMatch(/^\$\([A-Z_]+\)$/);
    }
  });

  it("exports the JSON report of exactly the scan it ran (by the recorded scan id)", () => {
    const scan = job.steps.find((s: any) => /scanx scan /.test(String(s.bash ?? "")));
    expect(scan.bash).toContain('--scan-id-file "$BUILD_ARTIFACTSTAGINGDIRECTORY/scanx-scan-id"');
    const json = job.steps.find((s: any) => /history export/.test(String(s.bash ?? "")));
    expect(json.bash).toContain('"$(cat "$BUILD_ARTIFACTSTAGINGDIRECTORY/scanx-scan-id")"');
    expect(json.bash).not.toContain("latest:");
  });

  it("publishes the reports even when the scan fails", () => {
    const publish = job.steps.find((s: any) => s.task?.startsWith("PublishPipelineArtifact@") || s.publish);
    expect(publish.condition).toBe("always()");
  });

  it("the example pipeline triggers on pushes and pull requests and extends the template", () => {
    const p = yaml("azure/azure-pipelines.example.yml");
    expect(p.trigger).toBeDefined();
    expect(p.pr).toBeDefined();
    expect(String(p.extends.template)).toMatch(/scanx-template\.yml@/);
  });
});

describe("Azure DevOps branch policy script (ci/azure/apply-branch-policies.ps1)", () => {
  const ps = read("azure/apply-branch-policies.ps1");

  it("reads the PAT from the environment and supports -WhatIf", () => {
    expect(ps).toMatch(/\[CmdletBinding\(SupportsShouldProcess\s*=\s*\$true/);
    expect(ps).toMatch(/\$PSCmdlet\.ShouldProcess\(/);
    expect(ps).toContain("$env:AZDO_PAT");
  });

  it("hardcodes no organisation, project or credential", () => {
    expect(ps).toMatch(/\[Parameter\(Mandatory\s*=\s*\$true\)\]\s*\[string\]\s*\$Organization/);
    expect(ps).toMatch(/\[Parameter\(Mandatory\s*=\s*\$true\)\]\s*\[string\]\s*\$Project/);
    expect(ps).not.toMatch(/fabrikam|contoso/i);
    expect(ps).not.toMatch(/dev\.azure\.com\/[A-Za-z]/);
    expect(ps).not.toMatch(/Authorization.{0,40}['"]Basic [A-Za-z0-9+/=]{8,}/);
  });

  it("creates or updates a blocking build-validation policy on each repo's default branch", () => {
    expect(ps).toContain("0609b952-1397-4640-95ec-e00a01b2c241");
    expect(ps).toMatch(/isBlocking\s*=\s*\$true/);
    expect(ps).toMatch(/defaultBranch/);
    expect(ps).toMatch(/Method\s+(Post|Put)/i);
  });
});
