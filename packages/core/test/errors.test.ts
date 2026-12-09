import { describe, expect, it } from "vitest";
import { errorMessage } from "@scanx-sec/core";

describe("errorMessage", () => {
  it("is the message when there is one", () => {
    expect(errorMessage(new Error("boom"))).toBe("boom");
  });
  it("joins an AggregateError's inner messages when its own is empty (connect to localhost: ::1 and 127.0.0.1)", () => {
    const inner = [
      Object.assign(new Error("connect ECONNREFUSED ::1:5432"), { code: "ECONNREFUSED" }),
      Object.assign(new Error("connect ECONNREFUSED 127.0.0.1:5432"), { code: "ECONNREFUSED" }),
    ];
    const agg = Object.assign(new AggregateError(inner, ""), { code: "ECONNREFUSED" });
    expect(errorMessage(agg)).toBe("connect ECONNREFUSED ::1:5432; connect ECONNREFUSED 127.0.0.1:5432");
  });
  it("falls back to the code, then String(err)", () => {
    expect(errorMessage(Object.assign(new AggregateError([], ""), { code: "ECONNREFUSED" }))).toBe("ECONNREFUSED");
    expect(errorMessage("plain")).toBe("plain");
    expect(errorMessage(undefined)).toBe("undefined");
    expect(errorMessage({ code: "ETIMEDOUT" })).toBe("ETIMEDOUT");
  });
});
