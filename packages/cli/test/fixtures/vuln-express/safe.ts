// Hardened counterparts to routes.ts: same shapes, but sanitized. This file
// must contribute ZERO findings under every built-in rule (packages/rules/typescript/base.yaml)
// — it is the negative half of the Task 10 e2e fixture, proving the engine
// does not false-positive on parameterized queries, shellEscape-wrapped
// exec, and plain literals.

import { exec } from "child_process";

interface Req {
  query: Record<string, string>;
  body: Record<string, string>;
  params: Record<string, string>;
}

const db = {
  query(_sql: string, ..._params: unknown[]): void {},
};

function shellEscape(input: string): string {
  return `'${input.replace(/'/g, "'\\''")}'`;
}

export function safeReport(req: Req): void {
  const userCmd = req.query.cmd;
  exec(shellEscape(userCmd));
}

export function safeLookup(req: Req): void {
  db.query("SELECT * FROM users WHERE id = ?", req.params.id);
}

export function safeParse(req: Req): unknown {
  return JSON.parse(req.body.expr);
}
