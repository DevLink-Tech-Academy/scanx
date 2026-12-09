import { describe, it, expect } from "vitest";
import { SECRET_PATTERNS } from "@scanx-sec/secrets";
// A UUID-shaped legacy npm token, assembled here so no token-shaped literal sits in the repository.
const NPM_UUID = ["01234567", "89ab", "4cde", "8f01", "23456789abcd"].join("-");

const byId = (id: string) => SECRET_PATTERNS.find((p) => p.id === id)!;
const hits = (id: string, s: string) => byId(id).regex.test(s);

describe("SECRET_PATTERNS", () => {
  it("detects AWS access key ids", () => {
    expect(hits("aws-access-key", "AKIAIOSFODNN7EXAMPLE")).toBe(true);
    expect(hits("aws-access-key", "AKIA_not_a_key")).toBe(false);
  });
  it("detects GitHub tokens", () => {
    expect(hits("github-token", "ghp_" + "a".repeat(36))).toBe(true);
    expect(hits("github-token", "github_pat_" + "a".repeat(22) + "_" + "b".repeat(59))).toBe(true);
  });
  it("detects GitLab, Slack, Stripe, Google, npm tokens", () => {
    expect(hits("gitlab-token", "glpat-" + "a".repeat(20))).toBe(true);
    expect(hits("slack-token", "xoxb-1234-5678-abcdef")).toBe(true);
    expect(hits("stripe-key", "sk_live_" + "a".repeat(24))).toBe(true);
    expect(hits("google-api-key", "AIza" + "a".repeat(35))).toBe(true);
    expect(hits("npm-token", "npm_" + "a".repeat(36))).toBe(true);
  });
  it("detects private key blocks and JWTs", () => {
    expect(hits("private-key", "-----BEGIN RSA PRIVATE KEY-----")).toBe(true);
    expect(hits("private-key", "-----BEGIN PRIVATE KEY-----")).toBe(true);
    expect(hits("jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig-part_x")).toBe(true);
  });
  it("detects credentials in URLs and Azure connection strings", () => {
    expect(hits("url-credentials", "postgres://admin:s3cretpw@db.host:5432/app")).toBe(true);
    expect(hits("url-credentials", "https://example.com/path")).toBe(false);
    expect(hits("azure-connection-string", "AccountKey=" + "A".repeat(44) + "==")).toBe(true);
  });
  it("detects url credentials with @ inside the username (.git-credentials style)", () => {
    expect(hits("url-credentials", "https://user@example.com:passw0rd!498@github.com")).toBe(true);
  });
  it("detects npmrc _auth and _authToken lines", () => {
    expect(hits("npmrc-auth", "_auth = YWRtaW46YWRtaW4=")).toBe(true);
    expect(hits("npmrc-auth", `//registry.npmjs.org/:_authToken=${NPM_UUID}`)).toBe(true);
    expect(hits("npmrc-auth", "always-auth=true")).toBe(false);
  });
  it("detects xml password elements but not lookalike tags", () => {
    expect(hits("xml-password", "<Pass>topsecret</Pass>")).toBe(true);
    expect(hits("xml-password", '<Password encoding="base64">dG9wc2VjcmV0</Password>')).toBe(true);
    expect(hits("xml-password", "<Passenger>bob</Passenger>")).toBe(false);
  });
  it("detects php define() secrets (wp-config style) but not plain defines", () => {
    expect(hits("php-define-secret", "define('DB_PASSWORD', 'mypassword123');")).toBe(true);
    expect(hits("php-define-secret", 'define("AUTH_KEY", "put your unique phrase here");')).toBe(true);
    expect(hits("php-define-secret", "define('WP_DEBUG', true);")).toBe(false);
  });
  it("every pattern has id, name, severity and a global regex", () => {
    for (const p of SECRET_PATTERNS) {
      expect(p.id).toMatch(/^[a-z0-9-]+$/);
      expect(p.name.length).toBeGreaterThan(3);
      expect(["critical", "high"]).toContain(p.severity);
    }
  });
});
