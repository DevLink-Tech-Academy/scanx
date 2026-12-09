import { describe, expect, it } from "vitest";
import { withTransaction, type Db } from "@scanx-sec/history";

function fakeDb() {
  const released: unknown[][] = [];
  const client = { query: async () => ({ rows: [] }), release: (...a: unknown[]) => { released.push(a); } };
  const db = { pool: { connect: async () => client }, schema: "\"t\"" } as unknown as Db;
  return { db, released };
}

describe("withTransaction", () => {
  it("returns the client to the pool after a commit", async () => {
    const { db, released } = fakeDb();
    expect(await withTransaction(db, async () => 7)).toBe(7);
    expect(released).toEqual([[]]);
  });
  it("discards the client (release(err)) after an error, so a broken connection is not reused", async () => {
    const { db, released } = fakeDb();
    const boom = new Error("boom");
    await expect(withTransaction(db, async () => { throw boom; })).rejects.toBe(boom);
    expect(released).toEqual([[boom]]);
  });
});
