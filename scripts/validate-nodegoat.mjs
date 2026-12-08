#!/usr/bin/env node
// Thin alias kept for `npm run validate:nodegoat` (and anyone's muscle
// memory) — the actual harness is scripts/validate-live.mjs's target
// registry. This just invokes its `nodegoat` and `express` targets
// together, exactly as this script used to do inline, reproducing the
// original behavior: same refs (NodeGoat pinned to DEFAULT_NODEGOAT_REF,
// Express unpinned), same expected findings sets, same pass/fail semantics,
// same unhandled-error wrapper, and the same `validate-nodegoat FAILED` /
// `validate-nodegoat: all acceptance criteria met.` banner text — with two
// disclosed, unavoidable cosmetic wording differences (never observed in
// practice, neither changes pass/fail semantics):
//   1. The Express vacuity-guard message (fires only if every Express
//      finding has an absolute path) now names the generic "lib/ subset
//      check" rather than the old literal `underLib()` function name,
//      since that predicate is now a data value
//      (`TARGETS.express.cleanSubset.test`), not a named function.
//   2. The "finding(s) outside the expected pairs" failure message (fires
//      on any live-run false positive or undocumented new true positive)
//      now points at the concrete registry field to edit —
//      `TARGETS.nodegoat.expected in scripts/validate-live.mjs` — instead
//      of the old literal constant name `NODEGOAT_EXPECTED`, so the
//      pointer stays correct for every registry target, not just this one.
//
// NodeGoat: clones OWASP/NodeGoat (Apache-2.0) and asserts it finds EXACTLY
// the six known statically-reachable flows (3x eval() in contributions.js,
// SSRF in research.js, open redirect in index.js, the cross-file $where
// flow into allocations-dao.js) and nothing else — set equality, gating
// spec §2's recall AND zero-false-positive clauses.
// Express: clones expressjs/express (MIT) and asserts its lib/ (the
// framework source, as opposed to examples/test which deliberately trigger
// these rules) scans with zero SAST findings; findings outside lib/ are
// reported informationally, never a failure (Ruling B).
//
// Not wired into vitest/CI (needs network + git). Run manually via
// `npm run validate:nodegoat`. Exits 1 on any assertion failure or unhandled
// error (formatted, not a raw stack — same as the original script).

import { runTargets } from "./validate-live.mjs";

runTargets(["nodegoat", "express"], { runLabel: "validate-nodegoat" }).catch((e) => {
  console.error(`validate-nodegoat: unexpected error: ${e.stack ?? e.message}`);
  process.exitCode = 1;
});
