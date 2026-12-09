import { describe, it, expect } from "vitest";
import { mapBounded } from "@scanx-sec/core";

/** Resolves after `ms`; used to interleave the workers deterministically enough. */
const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

describe("mapBounded", () => {
  it("returns results in input order regardless of completion order", async () => {
    const items = [5, 1, 4, 2, 3, 0];
    // Slowest first: if results were collected in completion order they would come back sorted.
    const out = await mapBounded(items, 3, async (n) => {
      await sleep(n * 5);
      return n * 10;
    });
    expect(out).toEqual([50, 10, 40, 20, 30, 0]);
  });

  it("never exceeds the concurrency limit", async () => {
    let inflight = 0;
    let maxInflight = 0;
    const items = Array.from({ length: 20 }, (_, i) => i);
    const out = await mapBounded(items, 4, async (n) => {
      inflight++;
      maxInflight = Math.max(maxInflight, inflight);
      await sleep(1);
      inflight--;
      return n;
    });
    expect(out).toEqual(items);
    expect(maxInflight).toBe(4);
    expect(maxInflight).toBeLessThanOrEqual(4);
  });

  it("keeps the pool saturated — it is a worker pool, not lockstep batches", async () => {
    // One slow item must not stall the other workers: with batching, 4 items of
    // 40ms/1ms/1ms/1ms would take 2 batches; with a pool it is one slow task.
    let inflight = 0;
    let maxInflight = 0;
    const delays = [30, 1, 1, 1, 1, 1];
    await mapBounded(delays, 2, async (ms) => {
      inflight++;
      maxInflight = Math.max(maxInflight, inflight);
      await sleep(ms);
      inflight--;
      return ms;
    });
    expect(maxInflight).toBe(2); // the second worker keeps pulling while the first is stuck
  });

  it("returns an empty array for no items and never calls fn", async () => {
    let calls = 0;
    const out = await mapBounded([], 8, async (n: number) => { calls++; return n; });
    expect(out).toEqual([]);
    expect(calls).toBe(0);
  });

  it("handles a limit larger than the item count", async () => {
    let inflight = 0;
    let maxInflight = 0;
    const out = await mapBounded([1, 2, 3], 100, async (n) => {
      inflight++;
      maxInflight = Math.max(maxInflight, inflight);
      await sleep(1);
      inflight--;
      return n + 1;
    });
    expect(out).toEqual([2, 3, 4]);
    expect(maxInflight).toBe(3); // capped by item count, not by the limit
  });

  it("passes the index to fn", async () => {
    const out = await mapBounded(["a", "b", "c"], 2, async (s, i) => `${i}${s}`);
    expect(out).toEqual(["0a", "1b", "2c"]);
  });

  it("treats a limit below 1 as 1 rather than spawning zero workers and hanging", async () => {
    let maxInflight = 0;
    let inflight = 0;
    const out = await mapBounded([1, 2, 3], 0, async (n) => {
      inflight++;
      maxInflight = Math.max(maxInflight, inflight);
      await sleep(1);
      inflight--;
      return n;
    });
    expect(out).toEqual([1, 2, 3]);
    expect(maxInflight).toBe(1);
  });
});
