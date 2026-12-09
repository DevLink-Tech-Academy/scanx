import { describe, expect, it } from "vitest";
import { newAndFixed } from "@scanx-sec/history";

describe("newAndFixed", () => {
  it("splits fingerprints into new, fixed and still present (sorted)", () => {
    expect(newAndFixed(["c", "a", "b"], ["b", "c", "d"])).toEqual({ newFps: ["a"], fixedFps: ["d"], stillFps: ["b", "c"] });
  });
  it("with no previous scan everything is new", () => {
    expect(newAndFixed(["b", "a"], [])).toEqual({ newFps: ["a", "b"], fixedFps: [], stillFps: [] });
  });
  it("counts a fingerprint repeated within one scan once", () => {
    expect(newAndFixed(["a", "a"], ["a"])).toEqual({ newFps: [], fixedFps: [], stillFps: ["a"] });
  });
});
