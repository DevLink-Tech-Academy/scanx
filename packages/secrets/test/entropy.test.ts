import { describe, it, expect } from "vitest";
import { shannonEntropy, findEntropySecrets } from "@scanx-sec/secrets";
// A UUID-shaped legacy npm token, assembled here so no token-shaped literal sits in the repository.
const NPM_UUID = ["01234567", "89ab", "4cde", "8f01", "23456789abcd"].join("-");

describe("shannonEntropy", () => {
  it("is low for repetitive strings and high for random ones", () => {
    expect(shannonEntropy("aaaaaaaaaaaaaaaa")).toBeLessThan(1);
    expect(shannonEntropy("f9Xk2LqP8vRn4TzW7mBc")).toBeGreaterThan(3.5);
  });
});

describe("findEntropySecrets", () => {
  it("flags credential-named assignments with high-entropy values", () => {
    const hits = findEntropySecrets('const apiKey = "f9Xk2LqP8vRn4TzW7mBc0dYh";');
    expect(hits).toHaveLength(1);
    expect(hits[0].identifier.toLowerCase()).toContain("apikey");
  });
  it("ignores low-entropy values and non-credential identifiers", () => {
    expect(findEntropySecrets('const apiKey = "not-a-real-secret-here";').length +
           findEntropySecrets('const title = "f9Xk2LqP8vRn4TzW7mBc0dYh";').length).toBe(0);
  });
  it("ignores short values", () => {
    expect(findEntropySecrets('password = "aB3x"')).toHaveLength(0);
  });

  it("flags unquoted INI-style assignments (aws credentials files)", () => {
    const hits = findEntropySecrets("aws_secret_access_key = nAH2VzKrMrRjySLlt8HCdFU3tM2TUuUZgh39NX");
    expect(hits).toHaveLength(1);
    expect(hits[0].identifier).toBe("aws_secret_access_key");
  });
  it("recognizes access_key identifiers", () => {
    const hits = findEntropySecrets("aws_access_key_id = yLryKGwcGc3ez9G8YAnjeYMQOc");
    expect(hits).toHaveLength(1);
  });
  it("stops unquoted values at trailing comments", () => {
    const hits = findEntropySecrets("aws_secret_access_key = nAH2VzKrMrRjySLlt8HCdFU3tM2TUuUZgh39NX # rotate me");
    expect(hits).toHaveLength(1);
    expect(hits[0].value).toBe("nAH2VzKrMrRjySLlt8HCdFU3tM2TUuUZgh39NX");
  });
  it("flags hex-only tokens with an alphabet-aware threshold (40-char oauth)", () => {
    const hits = findEntropySecrets('  oauth_token: "7f9cc25de23d1a255720b0ae4551f4044d600f46"');
    expect(hits).toHaveLength(1);
  });
  it("flags uuid-shaped tokens on credential identifiers", () => {
    const hits = findEntropySecrets(`//registry.npmjs.org/:_authToken=${NPM_UUID}`);
    expect(hits).toHaveLength(1);
  });
  it("still ignores low-entropy unquoted values and digit runs", () => {
    expect(findEntropySecrets("password = supersecretpassword")).toHaveLength(0);
    expect(findEntropySecrets("const tokenCount = 1234567890123456")).toHaveLength(0);
  });
  it("ignores type annotations and digit-free unquoted identifiers", () => {
    expect(findEntropySecrets("passwordComponent: PasswordStrengthComponent")).toHaveLength(0);
    expect(findEntropySecrets("password: UntypedFormControlWithValidators")).toHaveLength(0);
    expect(findEntropySecrets("this.user.password = this.resetForm.userPassword")).toHaveLength(0);
  });
});
