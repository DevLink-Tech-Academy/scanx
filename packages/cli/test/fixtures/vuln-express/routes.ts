// Deliberately vulnerable Express-style route handlers.
// This file exists as an e2e fixture (Task 10) proving the built-in rule
// pack (packages/rules/typescript/base.yaml) catches real taint flows end
// to end via `scanx scan --analyzers sast`. See README.md for the seed list.
//
// `req`/`db` are minimal local stand-ins so this fixture needs no extra
// modules or dependencies — only the shapes the rules care about matter.

import { exec } from "child_process";

interface Req {
  query: Record<string, string>;
  body: Record<string, string>;
  params: Record<string, string>;
}

const db = {
  query(_sql: string, ..._params: unknown[]): void {},
};

// seeded: js.cmd-injection
export function runReport(req: Req): void {
  const userCmd = req.query.cmd;
  const full = `report --user=${userCmd}`;
  exec(full);
}

// seeded: js.sql-injection
export function lookupUser(req: Req): void {
  const id = req.params.id;
  const sql = "SELECT * FROM users WHERE id = " + id;
  db.query(sql);
}

// seeded: js.eval-injection
export function evalField(req: Req): unknown {
  return eval(req.body.expr);
}
