#!/usr/bin/env node
// Live validation: a registry of network-fetched real-world targets, each
// cloned (pinned or not, per-target) into a temp dir and scanned with the
// real CLI, asserting each target's acceptance criteria as SET EQUALITY —
// see packages/cli/src/live-validate-core.ts for the diffing/partitioning
// algorithms this harness is built on (unit-tested there; this script stays
// a plain, dependency-free Node script and dynamically imports that module
// at runtime via tsx's tsImport, rather than duplicating the logic).
//
// This script is NOT wired into vitest/CI (it needs network + git). Run it
// manually via `npm run validate:live -- --target=<name>` (or `--target=all`,
// the default, which runs every registered target sequentially). Exits 1 on
// any target's assertion failure.
//
// Fingerprint snapshots (the "fingerprint-identical" gate, which count-based
// set equality cannot see — a finding that moves within its file keeps its
// count):
//   --fingerprints-out=<dir>       writes <dir>/<target>.txt for every target
//                                  run, one fingerprintSnapshot line per line;
//   --fingerprints-baseline=<dir>  reads <dir>/<target>.txt and fails the
//                                  target when its snapshot differs (listing
//                                  up to 20 added/removed lines). A missing
//                                  baseline file is a failure, not a skip.
// The two directories must differ. Arguments are parsed strictly
// (parseLiveArgs): only `--target=`, `--fingerprints-out=` and
// `--fingerprints-baseline=` in the `=` form; anything else exits 2.
//
// `npm run validate:nodegoat` keeps working via scripts/validate-nodegoat.mjs,
// a thin alias that imports and invokes this file's `nodegoat` + `express`
// targets — reproducing the original single-purpose script's behavior
// (same refs, same expected sets, same messages) byte-for-byte where the
// generalization allows it (see that file's header for the one cosmetic
// exception).

import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, rmSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { tsImport } from "tsx/esm/api";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const IS_WIN = process.platform === "win32";

// The pure diffing/partitioning algorithms live in packages/cli/src, unit
// tested there (packages/cli/test/live-validate-core.test.ts). Imported once
// at module load via tsx's one-shot TS-aware dynamic import — the script
// itself stays plain Node with no new dependency (tsx is already a
// devDependency, already shelled out to elsewhere in this file for scanning
// TS sources directly).
const {
  compareFingerprintBaseline,
  diffExpected,
  fingerprintSnapshot,
  parseLiveArgs,
  partitionBySubset,
  scoreAgainstCsv,
} = await tsImport(
  "../packages/cli/src/live-validate-core.ts",
  import.meta.url,
);

/**
 * The NodeGoat commit this validation is pinned to, so a re-run measures the
 * scanner and not upstream's latest push. Without it the harness cloned the
 * default branch's moving HEAD, and a new NodeGoat commit could change the
 * expected-findings set — an upstream edit reading as a scanner regression,
 * or (worse) masking one. Overridable via NODEGOAT_REF for deliberate
 * re-pinning.
 */
const DEFAULT_NODEGOAT_REF = "c5cb68a7084e4ae7dcc60e6a98768720a81841e8";

/**
 * The COMPLETE set of sast findings NodeGoat must produce at
 * {@link DEFAULT_NODEGOAT_REF}: the six known statically-reachable flows, as
 * four (ruleId, file-suffix) pairs with exact counts. These are the
 * acceptance criteria this gates (recall AND zero-false-positive).
 *
 * PLAN 8, TASK 6 RE-RUN (credentials / redos): 6 -> 13. All TRUE POSITIVES, adjudicated per line:
 *   - artifacts/db-reset.js x3 js.hardcoded-credential — seeded user objects carry plaintext
 *     passwords ("Admin_123", "User1_123", ...; the bcrypt forms are commented out).
 *   - config/env/all.js (cookieSecret / cryptoKey), development.js and test.js (zapApiKey)
 *     js.hardcoded-credential — reported at the config OBJECT (the pattern's node), one per object.
 *   - app/routes/profile.js:59 js.redos — /([0-9]+)+\#/, the app's own ReDoS lesson.
 *
 * Suffixes are PATH suffixes, not bare file names: `index.js` alone would
 * match any index.js in the repo, so a finding that moved to a different
 * directory would still satisfy the assertion. With the ref pinned these
 * paths are exact and stable, so there is no reason to be vaguer.
 */
/*
 * PLAN 9, TASK 3 RE-RUN (route model: csrf-missing / rate-limit-missing): 13 -> 19. NodeGoat
 * installs no CSRF middleware (its A8 lesson: csurf is the documented fix) and no limiter:
 * app/routes/index.js POST /signup, /profile, /contributions, /benefits, /memos -> js.csrf-missing
 * x5, POST /login -> js.rate-limit-missing. TRUE POSITIVE PER RULE (heuristic route rules).
 */
const NODEGOAT_EXPECTED = [
  { ruleId: "js.csrf-missing", suffix: "app/routes/index.js", count: 5, label: "TRUE POSITIVE PER RULE x5: state-changing express routes, no csurf/lusca anywhere in the project (Plan 9 Task 3)" },
  { ruleId: "js.rate-limit-missing", suffix: "app/routes/index.js", count: 1, label: "TRUE POSITIVE PER RULE: POST /login has no limiter (Plan 9 Task 3)" },
  { ruleId: "js.hardcoded-credential", suffix: "artifacts/db-reset.js", count: 3, label: "TRUE POSITIVE (Plan 8 Task 6) x3: seeded users with plaintext passwords" },
  { ruleId: "js.hardcoded-credential", suffix: "config/env/all.js", count: 1, label: "TRUE POSITIVE (Plan 8 Task 6): cookieSecret / cryptoKey literals in the config object" },
  { ruleId: "js.hardcoded-credential", suffix: "config/env/development.js", count: 1, label: "TRUE POSITIVE (Plan 8 Task 6): zapApiKey literal" },
  { ruleId: "js.hardcoded-credential", suffix: "config/env/test.js", count: 1, label: "TRUE POSITIVE (Plan 8 Task 6): zapApiKey literal" },
  { ruleId: "js.redos", suffix: "app/routes/profile.js", count: 1, label: "TRUE POSITIVE (Plan 8 Task 6): /([0-9]+)+\\#/ — the ReDoS lesson" },
  { ruleId: "js.eval-injection", suffix: "app/routes/contributions.js", count: 3, label: "3x eval() in contributions.js" },
  { ruleId: "js.ssrf", suffix: "app/routes/research.js", count: 1, label: "SSRF in research.js" },
  { ruleId: "js.open-redirect", suffix: "app/routes/index.js", count: 1, label: "open redirect in index.js" },
  { ruleId: "js.nosql-where-injection", suffix: "app/data/allocations-dao.js", count: 1, label: "cross-file $where into allocations-dao.js" },
];

/**
 * The WebGoat (Plan 4, Task 4) commit this validation is pinned to — see
 * task-4-report.md for the ground-truthing session it was resolved from
 * (`git ls-remote https://github.com/WebGoat/WebGoat HEAD`, 2026-09-21).
 * Overridable via WEBGOAT_REF for deliberate re-pinning.
 */
const DEFAULT_WEBGOAT_REF = "872d6149d4ef29e4929c2f4eda279f7fbedc52e8";

/**
 * PLAN 5, TASK 5 RE-GROUND-TRUTH (param-annotation sources landed — Task 4:
 * `{ param-annotation: RequestParam | PathVariable | RequestHeader }` on
 * java.sql-injection/java.cmd-injection, base.yaml). The Plan 4 / Task 4
 * ground truth above (zero taint flows) predates that work and is now
 * stale — re-verified at the SAME pinned ref (872d614) by grepping
 * `lessons/` for every `@RequestParam`/`@PathVariable`/`@RequestHeader`
 * -annotated parameter (103 files) intersected with every
 * `executeQuery(`/`execute(`/`executeUpdate(`/`Runtime.getRuntime().exec`/
 * `new ProcessBuilder` sink-shaped call site (20 files), then reading every
 * one of those 20 files by hand and tracing each candidate per-line —
 * cmd-injection has NOTHING to fire on (grepping ALL of `lessons/` for
 * `Runtime.`/`ProcessBuilder`/`.exec(` returns zero hits; the one
 * `Runtime.getRuntime().exec` site in the whole repo is
 * `org/dummy/insecure/framework/VulnerableTaskHolder.java`, outside
 * `lessons/` AND fed by Java deserialization, not an annotated parameter —
 * confirmed NOT param-annotation-reachable, per the brief). Confirmed by an
 * actual whole-repo scan (1230 files, ~16s): exactly 11 findings, ALL inside
 * `lessons/`, zero elsewhere.
 *
 * NINE verified TRUE POSITIVE java.sql-injection flows (all `lessons/
 * sqlinjection/`, all intra-file — no cross-file candidate exists in this
 * package; every helper an annotated controller calls lives in the same
 * source file):
 *   - `introduction/SqlInjectionLesson2.java` — `completed(@RequestParam
 *     String query)` -> `injectableQuery(query)` (1-hop) ->
 *     `statement.executeQuery(query)`. `query` reaches the sink verbatim.
 *   - `introduction/SqlInjectionLesson3.java` — same shape, ->
 *     `statement.executeUpdate(query)`.
 *   - `introduction/SqlInjectionLesson4.java` — same shape, ->
 *     `statement.executeUpdate(query)`.
 *   - `introduction/SqlInjectionLesson5a.java` — `completed(@RequestParam
 *     String account, @RequestParam String operator, @RequestParam String
 *     injection)` -> `injectableQuery(account + " " + operator + " " +
 *     injection)` (1-hop, concatenated multi-source argument) -> `query =
 *     "... " + accountName + "'"` -> `statement.executeQuery(query)`.
 *   - `introduction/SqlInjectionLesson8.java` — TWO flows in one file:
 *     (1) `completed(@RequestParam String name, @RequestParam String
 *     auth_tan)` -> `injectableQueryConfidentiality(name, auth_tan)` (1-hop)
 *     -> `query = "... " + name + "' AND auth_tan = '" + auth_tan + "'"` ->
 *     `statement.executeQuery(query)`; (2) the SAME `query` also reaches
 *     `log(connection, query)` (a SECOND 1-hop call from the same method) ->
 *     inside `log`, `action = action.replace('\'', '"')` (a single-quote-only
 *     replace, NOT a declared java.sql-injection sanitizer — base.yaml has no
 *     `sanitizers:` clause on this rule at all, so no string transform
 *     suppresses it, same discipline as DVWA medium.php's
 *     `mysqli_real_escape_string`) -> `logQuery = "INSERT ... " + action +
 *     "..."` -> `statement.executeUpdate(logQuery)`. Both are real,
 *     independently-reachable sinks off the same annotated parameters —
 *     count: 2 for this file.
 *   - `introduction/SqlInjectionLesson9.java` — `completed(@RequestParam
 *     String name, @RequestParam String auth_tan)` -> 1-hop -> concatenated
 *     query -> `statement.execute(queryInjection)`.
 *   - `introduction/SqlInjectionLesson10.java` — `completed(@RequestParam
 *     String action_string)` -> 1-hop -> concatenated query ->
 *     `statement.executeQuery(query)`.
 *   - `advanced/SqlInjectionChallenge.java` — `registerNewUser(@RequestParam
 *     ("username_reg") String username, ...)` -> `checkUserQuery = "... " +
 *     username + "'"` -> `statement.executeQuery(checkUserQuery)`, ALL in the
 *     SAME method as the annotated parameter — no call hop needed at all
 *     (the most direct shape: param-annotation seeds the root at function
 *     entry, sink is in the same unit).
 *   - `advanced/SqlInjectionLesson6a.java` — `completed(@RequestParam(value=
 *     "userid_6a") String userId)` -> `injectableQuery(userId)` (hop 1) ->
 *     `query = "... " + accountName + "'"` -> `executeSqlInjection(connection,
 *     query, usedUnion)` (hop 2, SAME file) -> `statement.executeQuery(query)`.
 *     TWO chained interprocedural hops, both intra-file — proves the
 *     linker's fixed-point worklist (linker.ts) closes over more than one
 *     `to-call` edge, not just a single hop.
 *
 * Every flow's sink `$DATA` capture was read by hand and IS the tainted
 * expression itself (not a sibling constant query) — no FP risk realized.
 *
 * SIX read-and-recorded NEAR MISSES (annotated param -> sink BLOCKED by a
 * real shape gap, none tuned around, per this repo's calibration
 * discipline):
 *   - `introduction/SqlInjectionLesson5.java` — `completed(String query)`
 *     (note: NO `@RequestParam` at all; Spring still binds it by
 *     name-matching at runtime, but this pack's source clause only fires on
 *     an explicit annotation) -> would otherwise reach
 *     `statement.executeQuery(query)`. SOURCE SHAPE GAP: implicit
 *     (unannotated) Spring parameter binding is out of v1 scope.
 *   - `introduction/SqlInjectionLesson5b.java` — `@RequestParam String
 *     userid` reaches `queryString = "... " + accountName` ->
 *     `connection.prepareStatement(queryString, ...)` (NOT a declared sink —
 *     `prepareStatement` isn't in base.yaml's sink list) -> the actual
 *     execution is the ARGUMENT-LESS `query.executeQuery()`, which the
 *     `$STMT.executeQuery($DATA)` pattern (requires an argument) cannot
 *     match either. DOUBLE SINK-SHAPE GAP.
 *   - `challenges/challenge5/Assignment5.java` — `@RequestParam String
 *     username_login`/`password_login` concatenated straight into
 *     `connection.prepareStatement(...)`, then `statement.executeQuery()`
 *     with no argument. Same double sink-shape gap as Lesson5b — a real,
 *     unmitigated SQL-injection challenge this pack structurally cannot see.
 *   - `mitigation/Servers.java` — `@RequestParam String column` (an
 *     order-by injection) interpolated into
 *     `connection.prepareStatement(...)`, then parameterless
 *     `statement.executeQuery()`. Same gap again; genuinely real and
 *     genuinely invisible to the v1 sink patterns.
 *   - `advanced/SqlInjectionLesson6b.java` — `@RequestParam String
 *     userid_6b` is compared via `.equals(getPassword())`; `getPassword()`
 *     takes no arguments and never receives the annotated value. TRUE
 *     NEGATIVE (correctly no finding) — the annotated parameter simply never
 *     reaches any sink in this lesson (an auth-logic flaw, not SQLi).
 *   - `jwt/claimmisuse/JWTHeaderKIDEndpoint.java` — a REAL, classic SQLi
 *     lesson (`header.get("kid")` -> string-concatenated
 *     `.executeQuery(...)` inside a `SigningKeyResolverAdapter` callback),
 *     but its taint source is a JWT header field read via `header.get(...)`,
 *     not any `@RequestParam`/`@PathVariable`/`@RequestHeader`-annotated
 *     parameter — the `@RequestParam("token") String token` on this same
 *     controller is unrelated to the vulnerable `kid` value. Out of this
 *     task's coverage axis entirely (no annotation involved), not a
 *     param-annotation near-miss, but recorded for completeness.
 *
 * Two PRECISION checks (annotated param reaches a call that LOOKS
 * `.execute`-shaped but is safely parameterized) confirm no FP:
 * `advanced/SqlInjectionChallengeLogin.java` and
 * `mitigation/SqlInjectionLesson13.java` both build a `?`-placeholder
 * `PreparedStatement`, bind every value with `.setString(...)`, and call
 * argument-less `.executeQuery()` — correctly zero findings. Likewise
 * `pathtraversal/ProfileUpload{,Fix,RemoveUserInput}.java`'s
 * `super.execute(file, fullName, username)` (a 3-argument file-upload
 * `execute` override, unrelated to `java.sql.Statement.execute`) fails the
 * sink pattern's single-argument arity — correctly not matched.
 *
 * PLAN 6, TASK 5 RE-RUN (`{ pattern: "$CONN.prepareStatement($DATA)" }`
 * landed as a new java.sql-injection sink, base.yaml — closing HALF of the
 * "DOUBLE SINK-SHAPE GAP" recorded above for `SqlInjectionLesson5b.java`,
 * `challenges/challenge5/Assignment5.java` and
 * `sqlinjection/mitigation/Servers.java`: the prepareStatement CALL ITSELF
 * is now a reachable sink, independent of whether the statement is later
 * executed with or without arguments). Re-ran at the SAME pinned ref
 * (872d614). Result: 13 findings in `lessons/` (up from 11), 0 outside —
 * re-ground-truthed all three near-miss files per-line PLUS swept the rest
 * of `lessons/` for any other newly-reachable `prepareStatement` call site
 * (9 total call sites under `lessons/`, all 9 read and adjudicated below);
 * the diff against the whole-repo scan confirmed exactly 2 new (ruleId,
 * file) pairs and zero count drift on any of the 10 already-expected
 * entries — nothing else moved.
 *
 * TWO of the three near-miss files flip to TRUE POSITIVE:
 * - `challenges/challenge5/Assignment5.java:43-49` — `login(@RequestParam
 *   String username_login, @RequestParam String password_login)` ->
 *   `connection.prepareStatement("select password from challenge_users
 *   where userid = '" + username_login + "' and password = '" +
 *   password_login + "'")`, a SINGLE-argument call built directly from two
 *   concatenated annotated parameters — a real, unmitigated login-bypass
 *   SQLi challenge. TRUE POSITIVE, verified byte-for-byte against the live
 *   clone, finding lands at line 44 (the `prepareStatement` call's own
 *   line) as the live re-run confirmed.
 * - `sqlinjection/mitigation/Servers.java:45,49-53` — `sort(@RequestParam
 *   String column)` -> `connection.prepareStatement("select id, hostname,
 *   ip, mac, status, description from SERVERS where status <> 'out of
 *   order' order by " + column)`, a SINGLE-argument call, `column`
 *   concatenated straight into an ORDER BY clause — a real, unmitigated
 *   order-by injection. TRUE POSITIVE, finding lands at line 50, matching
 *   the live re-run.
 *
 * ONE near-miss file stands, for a DIFFERENT and narrower reason than
 * originally recorded (the "argument-less executeQuery" half of the
 * original double-gap is now moot — prepareStatement itself is the sink —
 * but a THIRD shape blocks it that the original write-up did not need to
 * distinguish from the executeQuery gap):
 * - `introduction/SqlInjectionLesson5b.java:44-49` — `injectableQuery(String
 *   login_count, String accountName)` (called from `completed(@RequestParam
 *   String userid, @RequestParam String login_count)` with `accountName` =
 *   `userid`) -> `queryString = "SELECT * From user_data WHERE Login_Count =
 *   ? and userid= " + accountName` -> `connection.prepareStatement(
 *   queryString, ResultSet.TYPE_SCROLL_INSENSITIVE,
 *   ResultSet.CONCUR_READ_ONLY)` — a THREE-argument call (the query string
 *   plus two `ResultSet` scroll/concurrency constants). SINK-SHAPE GAP:
 *   `{ pattern: "$CONN.prepareStatement($DATA)" }` is a fixed single-argument
 *   pattern (no trailing `...` the way `new ProcessBuilder($DATA, ...)`
 *   has), so it does not match this 3-argument overload at all — confirmed
 *   by the live re-run producing zero findings here alongside 2 new ones
 *   elsewhere. A real, unmitigated SQLi teaching flow this pack still
 *   cannot see; NOT added to the expected set, per the brief's "out-of-scope
 *   sink shapes get documented as near-misses, not added" instruction.
 *
 * The other 6 `prepareStatement` call sites under `lessons/` (of 9 total,
 * grepped and read) all stay silent, each independently confirmed:
 * `advanced/SqlInjectionChallenge.java:68`,
 * `advanced/SqlInjectionChallengeLogin.java:34-35`,
 * `introduction/SqlInjectionLesson5.java:45` and `:82-83`, and
 * `mitigation/SqlInjectionLesson13.java:46` all build their
 * `PreparedStatement` from a CONSTANT string literal (no annotated parameter
 * concatenated in — `ChallengeLogin`/`Lesson13` additionally bind every
 * value with `.setString(...)` rather than concatenating, the same
 * precision-check shape already recorded above) — correctly silent, no new
 * finding. `mitigation/SqlInjectionLesson10a.java` has no `prepareStatement`
 * CALL at all: `"prepareStatement"` there is only a plain string literal
 * inside a hint-matching `results` array (a guessing-game lesson, not
 * SQL-executing code) — correctly never reaches the pattern matcher.
 *
 * Confirmed by the actual whole-repo re-scan (1230 files) that produced this
 * re-run's 13/0 split: full suite (`npx vitest run`) and `npx tsc -b` stayed
 * green after the sink addition, and the java fixture-pack sweep
 * (`packages/rules/java/fixtures/sql-injection.java`) proves both the new
 * sink fires on a tainted concatenation and stays silent on a constant
 * parameterized `prepareStatement("... ?")` + `setString` call, mirroring
 * this live evidence in miniature.
 */
/*
 * PLAN 8, TASK 6 RE-RUN (credentials): 30 -> 34 (lessons/). TRUE POSITIVES:
 *   - lessons/jwt/JWTRefreshEndpoint.java:45,46 java.hardcoded-credential — PASSWORD /
 *     JWT_PASSWORD static final literals (the JWT signing secret the lesson cracks).
 *   - lessons/securitymisconfiguration/ActuatorExposureTask.java:28 (LEAKED_API_KEY) and
 *     VerboseErrorTask.java:29 (LEAKED_TOKEN) — literal secrets (matched through the java
 *     field_declaration -> local_variable_declaration alias).
 */
/*
 * PLAN 8, TASK 4 RE-RUN (config-in-code family): 25 -> 30 (lessons/).
 *   - lessons/jwt/JWTRefreshEndpoint.java:91,121 and JWTVotesEndpoint.java:141,177,200
 *     java.jwt-unverified — TRUE POSITIVE x5: Jwts.parser().setSigningKey(..).parse(token)
 *     accepts an UNSIGNED token (alg "none"); the votes endpoint is exactly the lesson's
 *     none-algorithm challenge (parseClaimsJws would reject it).
 *   Informational (outside lessons/, not gated): 8 -> 10 (the container's own security
 *   config disables CSRF — java.csrf-disabled in container/ and webwolf/ WebSecurityConfig.java).
 */
/*
 * PLAN 8, TASK 2 RE-RUN (weak-cipher / static-iv / hardcoded-crypto-key / insecure-random): 24 -> 25.
 *   - lessons/challenges/challenge7/PasswordResetLink.java:15 java.insecure-random —
 *     TRUE POSITIVE: createPasswordReset builds the reset link from java.util.Random
 *     (seeded with key.length() for admin) — the predictable-reset-link challenge.
 */
/*
 * PLAN 7, TASK 7 RE-RUN (deserialization / xxe / reflection / code-injection /
 * prototype-pollution): 23 -> 24.
 *   - lessons/vulnerablecomponents/VulnerableComponentsLesson.java:42 java.deserialization —
 *     TRUE POSITIVE: @RequestParam payload -> cosmetic .replace() calls (not a sanitizer) ->
 *     xstream.fromXML(payload) — the XStream CVE-2013-7285 lesson.
 */
/*
 * PLAN 7, TASK 6 RE-RUN (ldap / xpath / nosql / el / graphql / header / host-header /
 * open-redirect / cors-reflection rules): 22 -> 23.
 *   - lessons/openredirect/OpenRedirectRealRedirect.java:21 java.open-redirect — TRUE
 *     POSITIVE: @RequestParam url -> new ModelAndView("redirect:" + url) ("Intentionally
 *     vulnerable: no validation").
 *   - (transient, fixed before acceptance) OpenRedirectSecureController.java:28 — the
 *     lookup-table indirection (DESTINATIONS.getOrDefault(destId, ...)) is the RECOMMENDED
 *     fix; taint flowed through the map key by containment — a FALSE POSITIVE. Map
 *     get/getOrDefault are now java.open-redirect sanitizers (fixture-pinned).
 */
/*
 * PLAN 7, TASK 4 RE-RUN (path-traversal / file-write / file-upload-path rules): 17 -> 22
 * (lessons/). Every new finding is in the pathtraversal lesson package, adjudicated at the
 * pinned ref:
 *   - ProfileUploadBase.java:51 java.path-traversal — TRUE POSITIVE: @RequestParam fullName
 *     -> super.execute(...) [dispatch, candidates=2] -> new File(uploadDirectory, fullName).
 *   - ProfileUploadBase.java:51 java.file-upload-path — TRUE POSITIVE: the RemoveUserInput
 *     variant passes file.getOriginalFilename() into the same new File(...).
 *   - ProfileUploadRetrieval.java:101 java.path-traversal — TRUE POSITIVE: request.getParameter
 *     ("id") -> new File(catPicturesDirectory, id + ".jpg") (the retrieval lesson).
 *   - ProfileZipSlip.java:79 and :81 java.file-upload-path — TRUE POSITIVE LOCATION, IMPRECISE
 *     TRACE: these are the zip-slip lesson's real sinks (new File(dir, entry.getName()) and
 *     Files.copy to it), but the trace runs from the ZIP's own upload name through the
 *     ZipFile object into entry names (whole-object taint propagation), not from archive
 *     content. The entry names ARE attacker-controlled (archive content), so the location is
 *     right and the stated reason is not. Zip-slip rules proper are deferred to Plan 9.
 *   Outside lessons/ (informational, ungated): webwolf/FileServer.java:93,95 — the WebWolf
 *   upload handler resolves multipartFile.getOriginalFilename() under its upload dir: real
 *   upload-path findings (reported by java.file-upload-path and, through the
 *   @RequestParam MultipartFile annotation source, java.file-write / java.path-traversal).
 */
/*
 * PLAN 7, TASK 3 RE-RUN (sink-shape completion): 16 -> 17.
 *   - lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:48 — TRUE POSITIVE: the
 *     3-argument prepareStatement(queryString, TYPE_SCROLL_INSENSITIVE, CONCUR_READ_ONLY)
 *     overload recorded as a near-miss in PLAN 6, TASK 5 now matches
 *     $CONN.prepareStatement($DATA, ...); queryString concatenates @RequestParam userid.
 *   - (transient, fixed before acceptance) lessons/cryptography/CryptoUtil.java:98
 *     Signature.update(message.getBytes()) matched a first-draft unconstrained
 *     $JDBC.update($DATA, ...) sink — a FALSE POSITIVE; java.sql-injection now requires a
 *     JdbcTemplate-named receiver for its $JDBC sinks (fixture-pinned), so it no longer fires.
 */
/*
 * PLAN 7, TASK 2 RE-RUN (shared source sets + Spring @RequestBody/@CookieValue on
 * every java taint rule): 13 -> 16. Each new finding adjudicated at the pinned ref:
 *   - lessons/deserialization/InsecureDeserializationTask.java:43 — TRUE POSITIVE:
 *     @RequestParam token -> Base64 decode -> new ObjectInputStream(...) — the lesson's
 *     own vulnerability; java.deserialization previously had no annotation sources.
 *   - lessons/jwt/claimmisuse/JWTHeaderJKUEndpoint.java:57 — TRUE POSITIVE: @RequestParam
 *     token -> JWT.decode(token).getHeaderClaim("jku") -> new URL(jku.asString()) — the
 *     JKU lesson's attacker-controlled key URL (SSRF + signature bypass).
 *   - lessons/ssrf/SSRFTask2.java:36 — FALSE POSITIVE PER V1 MODEL: @RequestParam url
 *     reaches new URL(url).openStream() only inside if (url.matches("http://ifconfig\\.pro")),
 *     an exact-match allowlist. Guard/allowlist modeling does not exist (same value-
 *     validation class as DVWA impossible.php's is_numeric, labeled there too).
 */
/*
 * PLAN 9, TASK 3 RE-RUN (route model): 34 -> 50 (lessons/). The authz / CSRF / session rules are
 * suppressed project-wide by WebGoat's Spring Security filter chain (authorizeHttpRequests,
 * formLogin). java.rate-limit-missing x16 on credential-accepting lesson endpoints (login /
 * password-reset / verify-account forms), none rate-limited — TRUE POSITIVE PER RULE, except
 * PasswordReset/SecurityQuestions (choosing a question, no secret is checked): FALSE POSITIVE
 * PER V1 MODEL (the "reset" in the class path prefix matches). Precision 15/16 (Review Focus
 * 5 gate >= 60%). First run also matched /crypto/signing/* via "signin" — fixed before
 * acceptance (sign-?in(?!g)).
 */
/*
 * PLAN 12, TASK 1 RE-RUN (route-handler parameters as taint sources): +2. Spring binds handler
 * parameters from the request with or without @RequestParam, so they are sources now.
 * SqlInjectionLesson5.java:65 java.sql-injection — completed(String query) runs the submitted
 * query: TRUE POSITIVE. IDOREditOtherProfile.java:56 java.role-from-request — setRole from the
 * @RequestBody profile: TRUE POSITIVE (the IDOR lesson's privilege escalation).
 * The first run also seeded @CurrentUsername (the logged-in user; 6 path findings in Ping /
 * ProfileUploadBase / ProfileZipSlip) — excluded as framework-injected before acceptance. The
 * zip-slip lesson itself (entries.nextElement() through a variable) is a known FN of java.zip-slip.
 */
/*
 * PLAN 12, TASK 6 RE-RUN (cookies created without HttpOnly): HijackSessionAssignment:67, JWTVotesEndpoint:120
 * (access_token) and SpoofCookieAssignment:74 create cookies with no setHttpOnly: TRUE POSITIVE PER RULE.
 * Deletions (empty value / setMaxAge(0)) were excluded before acceptance.
 */
/*
 * PLAN 12, TASK 8 RE-RUN (mass assignment for java): MissingFunctionACUsers.addUser(@RequestBody User
 * newUser) saves the request-bound entity as-is — User carries the admin flag, so a client can create an
 * admin: TRUE POSITIVE (the lesson's own weakness).
 */
const WEBGOAT_EXPECTED = [
  { ruleId: "java.mass-assignment", suffix: "lessons/missingac/MissingFunctionACUsers.java", count: 1, label: "TRUE POSITIVE: @RequestBody User (with isAdmin) saved as-is via userRepository.save (Plan 12 Task 8)" },
  { ruleId: "java.insecure-cookie", suffix: "lessons/hijacksession/HijackSessionAssignment.java", count: 1, label: "TRUE POSITIVE PER RULE: session cookie without HttpOnly (Plan 12 Task 6)" },
  { ruleId: "java.insecure-random", suffix: "lessons/jwt/JWTRefreshEndpoint.java", count: 1, label: "TRUE POSITIVE (depth phase 4, RandomStringUtils): refresh token = RandomStringUtils.randomAlphabetic(20), a non-cryptographic generator" },
  { ruleId: "java.insecure-cookie", suffix: "lessons/jwt/JWTVotesEndpoint.java", count: 1, label: "TRUE POSITIVE PER RULE: access_token cookie without HttpOnly (Plan 12 Task 6)" },
  { ruleId: "java.insecure-cookie", suffix: "lessons/spoofcookie/SpoofCookieAssignment.java", count: 1, label: "TRUE POSITIVE PER RULE: auth cookie without HttpOnly (Plan 12 Task 6)" },
  { ruleId: "java.sql-injection", suffix: "lessons/sqlinjection/introduction/SqlInjectionLesson5.java", count: 1, label: "TRUE POSITIVE: the submitted query parameter is executed (Plan 12 Task 1)" },
  { ruleId: "java.role-from-request", suffix: "lessons/idor/IDOREditOtherProfile.java", count: 1, label: "TRUE POSITIVE: role copied from the @RequestBody profile (Plan 12 Task 1)" },
  { ruleId: "java.rate-limit-missing", suffix: "lessons/authbypass/VerifyAccount.java", count: 1, label: "TRUE POSITIVE PER RULE: verify-account security answers, no limiter (Plan 9 Task 3)" },
  { ruleId: "java.rate-limit-missing", suffix: "lessons/csrf/CSRFLogin.java", count: 1, label: "TRUE POSITIVE PER RULE: lesson login, no limiter (Plan 9 Task 3)" },
  { ruleId: "java.rate-limit-missing", suffix: "lessons/hijacksession/HijackSessionAssignment.java", count: 1, label: "TRUE POSITIVE PER RULE: lesson login, no limiter (Plan 9 Task 3)" },
  { ruleId: "java.rate-limit-missing", suffix: "lessons/idor/IDORLogin.java", count: 1, label: "TRUE POSITIVE PER RULE: lesson login, no limiter (Plan 9 Task 3)" },
  { ruleId: "java.rate-limit-missing", suffix: "lessons/insecurelogin/InsecureLoginTask.java", count: 2, label: "TRUE POSITIVE PER RULE x2: lesson credential checks, no limiter (Plan 9 Task 3)" },
  { ruleId: "java.rate-limit-missing", suffix: "lessons/jwt/JWTRefreshEndpoint.java", count: 1, label: "TRUE POSITIVE PER RULE: /JWT/refresh/login, no limiter (Plan 9 Task 3)" },
  { ruleId: "java.rate-limit-missing", suffix: "lessons/passwordreset/QuestionsAssignment.java", count: 1, label: "TRUE POSITIVE PER RULE: security-question answer check, no limiter (Plan 9 Task 3)" },
  { ruleId: "java.rate-limit-missing", suffix: "lessons/passwordreset/ResetLinkAssignment.java", count: 2, label: "TRUE POSITIVE PER RULE x2: reset login / change-password, no limiter (Plan 9 Task 3)" },
  { ruleId: "java.rate-limit-missing", suffix: "lessons/passwordreset/ResetLinkAssignmentForgotPassword.java", count: 1, label: "TRUE POSITIVE PER RULE: reset-link creation, no limiter (Plan 9 Task 3)" },
  { ruleId: "java.rate-limit-missing", suffix: "lessons/passwordreset/SecurityQuestionAssignment.java", count: 1, label: "FALSE POSITIVE PER V1 MODEL: choosing a security question checks no secret; the class path prefix /PasswordReset matches 'reset' (Plan 9 Task 3)" },
  { ruleId: "java.rate-limit-missing", suffix: "lessons/passwordreset/SimpleMailAssignment.java", count: 2, label: "TRUE POSITIVE PER RULE x2: reset-mail endpoints, no limiter (Plan 9 Task 3)" },
  { ruleId: "java.rate-limit-missing", suffix: "lessons/spoofcookie/SpoofCookieAssignment.java", count: 1, label: "TRUE POSITIVE PER RULE: lesson login, no limiter (Plan 9 Task 3)" },
  { ruleId: "java.rate-limit-missing", suffix: "lessons/sqlinjection/advanced/SqlInjectionChallengeLogin.java", count: 1, label: "TRUE POSITIVE PER RULE: lesson login, no limiter (Plan 9 Task 3)" },
  { ruleId: "java.hardcoded-credential", suffix: "lessons/jwt/JWTRefreshEndpoint.java", count: 2, label: "TRUE POSITIVE (Plan 8 Task 6) x2: static final PASSWORD / JWT_PASSWORD literals" },
  { ruleId: "java.hardcoded-credential", suffix: "lessons/securitymisconfiguration/ActuatorExposureTask.java", count: 1, label: "TRUE POSITIVE (Plan 8 Task 6): LEAKED_API_KEY literal" },
  { ruleId: "java.hardcoded-credential", suffix: "lessons/securitymisconfiguration/VerboseErrorTask.java", count: 1, label: "TRUE POSITIVE (Plan 8 Task 6): LEAKED_TOKEN literal" },
  { ruleId: "java.jwt-unverified", suffix: "lessons/jwt/JWTRefreshEndpoint.java", count: 2, label: "TRUE POSITIVE (Plan 8 Task 4): Jwts.parser().setSigningKey(..).parse(token) accepts unsigned (alg none) tokens" },
  { ruleId: "java.jwt-unverified", suffix: "lessons/jwt/JWTVotesEndpoint.java", count: 3, label: "TRUE POSITIVE (Plan 8 Task 4): Jwts.parser().parse(accessToken) — the none-algorithm JWT challenge" },
  { ruleId: "java.insecure-random", suffix: "lessons/challenges/challenge7/PasswordResetLink.java", count: 1, label: "TRUE POSITIVE (Plan 8 Task 2): new Random() (seeded with key.length() for admin) generates the password-reset link — the predictable-reset-link challenge" },
  { ruleId: "java.weak-hash-md5", suffix: "lessons/cryptography/HashingAssignment.java", count: 1, label: "MessageDigest.getInstance(\"MD5\") in the crypto-hashing lesson" },
  { ruleId: "java.sql-injection", suffix: "lessons/sqlinjection/introduction/SqlInjectionLesson2.java", count: 1, label: "TRUE POSITIVE: @RequestParam query -> injectableQuery(query) [1-hop] -> statement.executeQuery(query)" },
  { ruleId: "java.sql-injection", suffix: "lessons/sqlinjection/introduction/SqlInjectionLesson3.java", count: 1, label: "TRUE POSITIVE: @RequestParam query -> injectableQuery(query) [1-hop] -> statement.executeUpdate(query)" },
  { ruleId: "java.sql-injection", suffix: "lessons/sqlinjection/introduction/SqlInjectionLesson4.java", count: 1, label: "TRUE POSITIVE: @RequestParam query -> injectableQuery(query) [1-hop] -> statement.executeUpdate(query)" },
  { ruleId: "java.sql-injection", suffix: "lessons/sqlinjection/introduction/SqlInjectionLesson5a.java", count: 1, label: "TRUE POSITIVE: 3x @RequestParam (account/operator/injection) concatenated -> injectableQuery(...) [1-hop] -> statement.executeQuery(query)" },
  { ruleId: "java.sql-injection", suffix: "lessons/sqlinjection/introduction/SqlInjectionLesson8.java", count: 2, label: "TRUE POSITIVE x2: @RequestParam name/auth_tan -> executeQuery(query) [1-hop] AND -> log(connection, query) [1-hop] -> executeUpdate(logQuery) past a non-declared-sanitizer .replace() call" },
  { ruleId: "java.sql-injection", suffix: "lessons/sqlinjection/introduction/SqlInjectionLesson9.java", count: 1, label: "TRUE POSITIVE: @RequestParam name/auth_tan concatenated -> injectableQueryIntegrity(...) [1-hop] -> statement.execute(queryInjection)" },
  { ruleId: "java.sql-injection", suffix: "lessons/sqlinjection/introduction/SqlInjectionLesson10.java", count: 1, label: "TRUE POSITIVE: @RequestParam action_string -> injectableQueryAvailability(...) [1-hop] -> statement.executeQuery(query)" },
  { ruleId: "java.sql-injection", suffix: "lessons/sqlinjection/advanced/SqlInjectionChallenge.java", count: 1, label: "TRUE POSITIVE: @RequestParam(\"username_reg\") username -> checkUserQuery concat -> statement.executeQuery(checkUserQuery), same method as the annotated param (no call hop)" },
  { ruleId: "java.sql-injection", suffix: "lessons/sqlinjection/advanced/SqlInjectionLesson6a.java", count: 1, label: "TRUE POSITIVE: @RequestParam(\"userid_6a\") userId -> injectableQuery(userId) [hop 1] -> executeSqlInjection(connection, query, usedUnion) [hop 2] -> statement.executeQuery(query); proves the linker's 2-hop fixed-point chaining" },
  { ruleId: "java.sql-injection", suffix: "lessons/challenges/challenge5/Assignment5.java", count: 1, label: "TRUE POSITIVE (Task 5, $CONN.prepareStatement($DATA) sink): @RequestParam username_login/password_login concatenated straight into connection.prepareStatement(...) at line 44 — real login-bypass SQLi challenge, unmitigated" },
  { ruleId: "java.sql-injection", suffix: "lessons/sqlinjection/mitigation/Servers.java", count: 1, label: "TRUE POSITIVE (Task 5, $CONN.prepareStatement($DATA) sink): @RequestParam column concatenated into an ORDER BY clause inside connection.prepareStatement(...) at line 50 — real order-by injection, unmitigated" },
  { ruleId: "java.sql-injection", suffix: "lessons/sqlinjection/introduction/SqlInjectionLesson5b.java", count: 1, label: "TRUE POSITIVE (Plan 7 Task 3, $CONN.prepareStatement($DATA, ...)): @RequestParam userid concatenated into queryString -> 3-arg prepareStatement(queryString, TYPE_SCROLL_INSENSITIVE, CONCUR_READ_ONLY) at line 48 — the PLAN 6 TASK 5 near-miss, closed" },
  { ruleId: "java.deserialization", suffix: "lessons/vulnerablecomponents/VulnerableComponentsLesson.java", count: 1, label: "TRUE POSITIVE (Plan 7 Task 7): @RequestParam payload -> .replace() chain -> xstream.fromXML(payload) at line 42 — XStream CVE-2013-7285 lesson" },
  { ruleId: "java.open-redirect", suffix: "lessons/openredirect/OpenRedirectRealRedirect.java", count: 1, label: "TRUE POSITIVE (Plan 7 Task 6): @RequestParam url -> new ModelAndView(\"redirect:\" + url) at line 21, no validation" },
  { ruleId: "java.path-traversal", suffix: "lessons/pathtraversal/ProfileUploadBase.java", count: 1, label: "TRUE POSITIVE (Plan 7 Task 4): @RequestParam fullName -> super.execute(...) [dispatch candidates=2] -> new File(uploadDirectory, fullName) at line 51" },
  { ruleId: "java.file-upload-path", suffix: "lessons/pathtraversal/ProfileUploadBase.java", count: 1, label: "TRUE POSITIVE (Plan 7 Task 4): ProfileUploadRemoveUserInput passes file.getOriginalFilename() -> execute -> new File(uploadDirectory, fullName) at line 51" },
  { ruleId: "java.path-traversal", suffix: "lessons/pathtraversal/ProfileUploadRetrieval.java", count: 1, label: "TRUE POSITIVE (Plan 7 Task 4): request.getParameter(\"id\") -> new File(catPicturesDirectory, id + \".jpg\") at line 101 — the retrieval lesson" },
  { ruleId: "java.file-upload-path", suffix: "lessons/pathtraversal/ProfileZipSlip.java", count: 2, label: "TRUE POSITIVE LOCATION, IMPRECISE TRACE (Plan 7 Task 4): zip-slip lesson sinks new File(dir, e.getName()) (line 79) and Files.copy(is, f.toPath()) (line 81); traced from the zip's upload name through the ZipFile object, while the real attacker control is the archive's entry names" },
  { ruleId: "java.deserialization", suffix: "lessons/deserialization/InsecureDeserializationTask.java", count: 1, label: "TRUE POSITIVE (Plan 7 Task 2, annotation sources on every java rule): @RequestParam token -> Base64.getDecoder().decode(...) -> new ObjectInputStream(new ByteArrayInputStream(...)) at line 43 — the lesson's own gadget-chain entry point" },
  { ruleId: "java.ssrf", suffix: "lessons/jwt/claimmisuse/JWTHeaderJKUEndpoint.java", count: 1, label: "TRUE POSITIVE (Plan 7 Task 2): @RequestParam token -> JWT.decode -> header claim jku -> new URL(jku.asString()) at line 57 — attacker-chosen JWK set URL" },
  { ruleId: "java.ssrf", suffix: "lessons/ssrf/SSRFTask2.java", count: 1, label: "FALSE POSITIVE PER V1 MODEL (Plan 7 Task 2): @RequestParam url -> new URL(url).openStream() at line 36, but only under url.matches(\"http://ifconfig\\\\.pro\") — an exact-match allowlist the engine cannot model (value-validation gap, DVWA impossible.php precedent)" },
  { ruleId: "java.xxe-enabled", suffix: "lessons/xxe/CommentsCache.java", count: 1, label: "TRUE POSITIVE (depth phase 3, JAXB Unmarshaller): jc.createUnmarshaller().unmarshal(xsr) on an XMLInputFactory whose ACCESS_EXTERNAL_DTD hardening runs only when securityEnabled (\"TODO fix me disabled for now\") — the XXE lesson's parser" },
];

/**
 * The govwa (Plan 4, Task 6) commit this validation is pinned to — govwa's
 * only commit at the time of calibration (`git ls-remote
 * https://github.com/0c34/govwa HEAD`, 2026-09-21; see task-6-report.md for
 * the ground-truthing session). Overridable via GOVWA_REF for deliberate
 * re-pinning.
 */
const DEFAULT_GOVWA_REF = "4058f79f31eeb4a36d8f1e64bba1f0c899646e6f";

/**
 * Ground-truthed by reading every `vulnerability/*` module and every
 * `.Query(`/`.Exec(`/`md5.New(`/`sha1.New(`/`exec.Command(`/`http.Get(`/
 * `http.Post(` call site in the repo (20 .go files) at this ref: govwa has
 * no `os/exec` or outbound-HTTP call anywhere, so go.shell-injection,
 * go.cmd-injection and go.ssrf have nothing to fire on. Two SQL sinks and
 * three MD5 pattern sites do:
 *
 * - `vulnerability/sqli/function.go:41` — TRUE POSITIVE, interprocedural.
 *   `vulnerability/sqli/sqli.go:72` `uid := r.FormValue("uid")` reaches
 *   `p.UnsafeQueryGetData(uid)` (line 79), which builds
 *   `getProfileSql := fmt.Sprintf(".. u.id=%s", uid)` and calls
 *   `DB.Query(getProfileSql)` — unsanitized string interpolation into SQL,
 *   textbook SQLi.
 * - `vulnerability/idor/function.go:70` — CONFIRMED FALSE POSITIVE of the v1
 *   go.sql-injection sink pattern, interprocedural. `vulnerability/idor/idor.go:88`
 *   `name := HTMLEscapeString(r.FormValue("name"))` reaches
 *   `p.UpdateProfile(name, city, number, uid)` (line 106), which calls
 *   `stmt.Exec(name, city, phoneNumber, uid)` on a statement PREPARED with
 *   `?` placeholders (function.go:59-70) — a safe, parameterized bind, not
 *   raw SQL text. The `$DB.Exec($DATA, ...)` sink pattern's `$DB`
 *   metavariable matches any receiver name (not literally "DB"), so it
 *   matches `stmt.Exec(...)` too and reads its first bound argument as if it
 *   were the query string. Per task-6-brief.md's calibration discipline this
 *   is recorded, not tuned away — the pattern would need a way to
 *   distinguish a `*sql.DB`/`*sql.Tx` receiver from an already-`Prepare`d
 *   `*sql.Stmt` receiver, which the v1 pack has no type information to do.
 * - `user/user.go:160`, `vulnerability/csa/csa.go:62`,
 *   `vulnerability/idor/idor.go:164` — three `md5.New()` call sites (all
 *   `Md5Sum` helpers hashing passwords/OTPs). go.weak-hash-md5 is a pure
 *   pattern rule (no taint precondition), so all three are true positives by
 *   construction.
 *
 * Confirmed by an actual whole-repo scan (68 files, ~1.5s): exactly these
 * five findings, nothing else.
 */
/*
 * PLAN 8, TASK 4 RE-RUN (config-in-code family): 5 -> 6.
 *   - util/template.go:26 go.cors-permissive — TRUE POSITIVE: RenderAsJson sets
 *     Access-Control-Allow-Origin: * (with Allow-Credentials: true) on every JSON response.
 */
/*
 * PLAN 7, TASK 8 RE-RUN: no gated govwa delta. (transient, fixed before acceptance) the
 * first draft of go.stacktrace-exposure took err.Error() as a source and flagged
 * util/middleware/middleware.go:58 and util/template.go:32 — http.Error(w, err.Error(), 500),
 * the idiomatic Go handler shape that returns an error's TEXT, not a trace. Sources are now
 * debug.Stack() only (fixture-pinned: the idiom is a hardened line).
 */
/*
 * PLAN 7, TASK 5 RE-RUN (xss / template-injection rules): 4 -> 5.
 *   - vulnerability/xss/xss.go:100 go.xss — TRUE POSITIVE: uid (request) and profile fields
 *     -> fmt.Sprintf into an inline <script> -> template.HTML(inlineJS), bypassing html/template
 *     escaping (the source even comments "here is the mistake").
 */
/*
 * PLAN 7, TASK 3 RE-RUN: 5 -> 4. go.sql-injection gained QueryRow/*Context/gorm Raw sinks
 * AND a receiver-name constraint (a receiver named stmt/Stmt/ps/prepared* is a prepared
 * statement whose Query/QueryRow/Exec args are BIND VALUES, not SQL). Effects, each
 * adjudicated at the pinned ref:
 *   - vulnerability/idor/function.go stmt.Exec(...) — the KNOWN FALSE POSITIVE labeled
 *     since Plan 4 — no longer fires (removed from the expected set: an FP retired).
 *   - vulnerability/sqli/function.go:75 SafeQueryGetData stmt.QueryRow(uid) and
 *     user/user.go:154 stmt.QueryRow(username, pass) — both prepared-statement binds that
 *     the new QueryRow sink matched before the constraint — correctly silent.
 */
/*
 * PLAN 9, TASK 3 RE-RUN (route model): 6 -> 13. govwa's httprouter handlers are wrapped in
 * mw.AuthCheck(...) — a guard, so route-missing-authz is silent — but no CSRF middleware exists:
 * POST /setlevel, /setupaction, /verify (csa), /idor1action, /idor2action, /xss1 -> go.csrf-missing
 * x6; POST /login -> go.rate-limit-missing. TRUE POSITIVE PER RULE.
 */
/*
 * PLAN 10, TASK 2 RE-RUN (config scanning): +2. config/config.json:3 iac.secret-in-config — the
 * MySQL password "govwaP@ss" is a literal in the shipped config: TRUE POSITIVE. Dockerfile:31
 * iac.container-root — the final stage sets no USER: TRUE POSITIVE PER RULE.
 */
/*
 * PLAN 12, TASK 6 RE-RUN: util/cookie.go:32 SetCookie builds http.Cookie without HttpOnly: TRUE POSITIVE PER
 * RULE (the deletion helper at :48, Value "", was excluded before acceptance).
 */
const GOVWA_EXPECTED = [
  { ruleId: "go.insecure-cookie", suffix: "util/cookie.go", count: 1, label: "TRUE POSITIVE PER RULE: session cookie without HttpOnly (Plan 12 Task 6)" },
  { ruleId: "go.insecure-cookie", suffix: "user/session/session.go", count: 2, label: "TRUE POSITIVE (depth phase 4, gorilla/sessions): sessions.Options{..., HttpOnly: false} twice (\"set to false for xss :)\")" },
  { ruleId: "iac.secret-in-config", suffix: "config/config.json", count: 1, label: "TRUE POSITIVE: literal database password in config.json (Plan 10 Task 2)" },
  { ruleId: "iac.container-root", suffix: "Dockerfile", count: 1, label: "TRUE POSITIVE PER RULE: final build stage has no USER (runs as root) (Plan 10 Task 2)" },
  { ruleId: "go.csrf-missing", suffix: "setting/setting.go", count: 1, label: "TRUE POSITIVE PER RULE: POST /setlevel, no CSRF middleware in the project (Plan 9 Task 3)" },
  { ruleId: "go.csrf-missing", suffix: "setup/setup.go", count: 1, label: "TRUE POSITIVE PER RULE: POST /setupaction, no CSRF middleware (Plan 9 Task 3)" },
  { ruleId: "go.csrf-missing", suffix: "vulnerability/csa/csa.go", count: 1, label: "TRUE POSITIVE PER RULE: POST /verify, no CSRF middleware (Plan 9 Task 3)" },
  { ruleId: "go.csrf-missing", suffix: "vulnerability/idor/idor.go", count: 2, label: "TRUE POSITIVE PER RULE x2: POST idor actions, no CSRF middleware (Plan 9 Task 3)" },
  { ruleId: "go.csrf-missing", suffix: "vulnerability/xss/xss.go", count: 1, label: "TRUE POSITIVE PER RULE: POST /xss1, no CSRF middleware (Plan 9 Task 3)" },
  { ruleId: "go.rate-limit-missing", suffix: "user/user.go", count: 1, label: "TRUE POSITIVE PER RULE: POST /login, no limiter (Plan 9 Task 3)" },
  { ruleId: "go.cors-permissive", suffix: "util/template.go", count: 1, label: "TRUE POSITIVE (Plan 8 Task 4): w.Header().Set(\"Access-Control-Allow-Origin\", \"*\") on every JSON response (with Allow-Credentials: true)" },
  { ruleId: "go.xss", suffix: "vulnerability/xss/xss.go", count: 1, label: "TRUE POSITIVE (Plan 7 Task 5): request uid -> fmt.Sprintf inline <script> -> template.HTML(inlineJS) at line 100, escaping bypassed" },
  { ruleId: "go.sql-injection", suffix: "vulnerability/sqli/function.go", count: 1, label: "TRUE POSITIVE: FormValue(\"uid\") -> UnsafeQueryGetData -> fmt.Sprintf SQL -> DB.Query" },
  { ruleId: "go.weak-hash-md5", suffix: "user/user.go", count: 1, label: "md5.New() in user/user.go's Md5Sum helper" },
  { ruleId: "go.weak-hash-md5", suffix: "vulnerability/csa/csa.go", count: 1, label: "md5.New() in csa's OTP Md5Sum helper" },
  { ruleId: "go.weak-hash-md5", suffix: "vulnerability/idor/idor.go", count: 1, label: "md5.New() in idor's Md5Sum helper" },
];

/**
 * The DVWA (Plan 4, Task 8) commit this validation is pinned to
 * (`git ls-remote https://github.com/digininja/DVWA HEAD`, 2026-09-22; see
 * task-8-report.md for the ground-truthing session). Overridable via
 * DVWA_REF for deliberate re-pinning.
 */
const DEFAULT_DVWA_REF = "b496a5d3de6b967410155e1b7d3e51e9d035eb22";

/**
 * Ground-truthed by reading every `vulnerabilities/exec/source/*.php` and
 * `vulnerabilities/sqli/source/*.php` file at this ref (8 files) plus
 * confirming `config/` and `setup.php` are untouched by any finding, from an
 * actual whole-repo scan (252 files, ~1.2s; 61 total sast findings across
 * DVWA's many other deliberately-vulnerable lesson categories, which this
 * target does not attempt to account for exactly — see `cleanSubset` below).
 *
 * `vulnerabilities/exec/source/{low,medium,high}.php` all reach
 * `shell_exec('ping ... ' . $target)` with `$target` sourced from
 * `$_REQUEST['ip']` (low: unfiltered; medium/high: run through a
 * `str_replace` character blacklist first) — none of `escapeshellarg`/
 * `escapeshellcmd` (this pack's only declared `php.cmd-injection`
 * sanitizers) appear on any path, so the taint reaches the sink on all three
 * levels. This matches DVWA's own documented posture: medium/high's
 * blacklists are known-incomplete (other shell metacharacters still get
 * through), so all three are TRUE POSITIVES.
 *
 * `vulnerabilities/exec/source/impossible.php` ALSO fires `php.cmd-injection`
 * (lines 22 and 26) — a CONFIRMED FALSE POSITIVE. Real DVWA validates each
 * of the four IP octets with `is_numeric()` before rebuilding and
 * concatenating them into the `shell_exec` argument, which genuinely closes
 * the flow; this pack's v1 taint engine has no value-range/validation
 * modeling (`is_numeric` is not a declared sanitizer for any rule) and
 * conservatively treats `explode()`'s return value as tainted whenever its
 * argument is, so the reconstructed `$target` still reads as tainted.
 * Recorded per the calibration discipline (a real analyzer limitation, not a
 * bug introduced by this task), not tuned away.
 *
 * `vulnerabilities/sqli/source/{low,medium}.php` both fire `php.sql-injection`
 * twice each: once via `mysqli_query($GLOBALS[...], $query)` (the MYSQL
 * case) and once via `$sqlite_db_connection->query($query)` (the SQLITE
 * case) — both branches are reachable in source even though only one runs at
 * a given `$_DVWA['SQLI_DB']` setting, and a static analyzer correctly flags
 * both. `$id` is sourced from `$_REQUEST['id']`/`$_POST['id']` and
 * interpolated directly into the query string (`"... user_id = '$id'"` low,
 * `"... user_id = $id"` medium after an `mysqli_real_escape_string` call);
 * `php.sql-injection` has NO declared sanitizer clause at all (base.yaml),
 * so medium's escape call does not suppress the finding — both levels are
 * TRUE POSITIVES under this pack's v1 model (medium's escaping is real
 * mitigation DVWA itself credits, but this pack cannot represent
 * "escaped enough" without a sanitizer entry, an existing Task 7 rule-pack
 * boundary, not something this task changes). The literal-only `"SELECT
 * COUNT(*) FROM users;"` query later in medium.php (line 55) is correctly
 * NOT flagged — precision check.
 *
 * `vulnerabilities/sqli/source/{high,impossible}.php` fire NOTHING: both
 * source `$id` from `$_SESSION['id']`, not `$_GET`/`$_POST`/`$_REQUEST` —
 * outside this pack's declared source patterns — so there is no taint to
 * track regardless of the (parameterized, genuinely-safe) sink shape used
 * there.
 */
const DVWA_EXPECTED = [
  { ruleId: "php.cmd-injection", suffix: "vulnerabilities/exec/source/low.php", count: 2, label: "TRUE POSITIVE: $_REQUEST['ip'] -> shell_exec, unfiltered" },
  { ruleId: "php.cmd-injection", suffix: "vulnerabilities/exec/source/medium.php", count: 2, label: "TRUE POSITIVE: $_REQUEST['ip'] -> shell_exec, incomplete str_replace blacklist (not a declared sanitizer)" },
  { ruleId: "php.cmd-injection", suffix: "vulnerabilities/exec/source/high.php", count: 2, label: "TRUE POSITIVE: $_REQUEST['ip'] -> shell_exec, larger but still incomplete blacklist" },
  { ruleId: "php.cmd-injection", suffix: "vulnerabilities/exec/source/impossible.php", count: 2, label: "KNOWN FALSE POSITIVE: is_numeric()-validated octets rebuilt via explode()/concat — v1 has no value-validation modeling and conservatively taints explode()'s return" },
  { ruleId: "php.sql-injection", suffix: "vulnerabilities/sqli/source/low.php", count: 2, label: "TRUE POSITIVE: $_REQUEST['id'] interpolated into query string, both the mysqli_query and $DB->query sink shapes (MYSQL/SQLITE branches)" },
  { ruleId: "php.sql-injection", suffix: "vulnerabilities/sqli/source/medium.php", count: 2, label: "TRUE POSITIVE (per v1 model): $_POST['id'] interpolated after mysqli_real_escape_string, which is real mitigation but not a declared php.sql-injection sanitizer; both sink shapes" },
];

/**
 * The WebGoat.NET (Plan 4, Task 10) commit this validation is pinned to
 * (`git ls-remote https://github.com/OWASP/WebGoat.NET HEAD`, 2026-09-22; see
 * task-10-report.md for the ground-truthing session). The primary repo is
 * archived but still clonable (`git -c core.longpaths=true clone` is
 * required on Windows — a handful of vendored image assets under
 * `WebGoatCoins/images/products/other/` have filenames longer than the
 * default 260-char MAX_PATH). The jerryhoff/WebGoat.NET fork was NOT needed
 * as a fallback — the primary OWASP repo cloned cleanly. Overridable via
 * WEBGOAT_NET_REF for deliberate re-pinning.
 */
const DEFAULT_WEBGOAT_NET_REF = "e9603b9d5f401a8894d786540998f28508849140";

/**
 * Ground-truthed by reading every `Request.QueryString[...]`/`Request.Form[...]`
 * call site (7 hits, all `Request.QueryString`; zero `Request.Form` anywhere
 * in the repo) plus every `SqlCommand`/`CommandText`/`Process.Start`/
 * `MD5.Create`/`SHA1.Create` call site at this ref: NONE of this pack's v1
 * cs.* rules match anything in this repo — a stronger negative result than
 * WebGoat (Java)'s Task 4 calibration, which at least had one true
 * `java.weak-hash-md5` pattern hit. Confirmed by an actual whole-repo scan
 * (681 files, ~0.7s): the only findings at all are two pre-existing
 * `js.eval-injection` hits in a vendored jQuery plugin
 * (`Resources/client-scripts/jquery.autocomplete*.js`), unrelated to the C#
 * executor this task calibrates.
 *
 * Per-rule accounting:
 * - cs.cmd-injection / cs.ssrf: zero `Process.Start`/`WebClient.DownloadString`/
 *   `HttpClient.GetStringAsync` call sites anywhere in the repo at all — no
 *   sink to reach regardless of source.
 * - cs.sql-injection: RE-GROUND-TRUTHED for Task 6, which added
 *   `{ pattern: "$CTL.Text" }` as a source and `new SQLiteDataAdapter($DATA,
 *   ...)`/`new MySqlCommand($DATA, ...)` as sinks specifically to close the
 *   two shape gaps this entry used to record against the repo's actual
 *   SQL-injection TEACHING lesson (`Content/SQLInjection.aspx.cs:25`'s
 *   `string name = txtName.Text;` -> `Content/SQLInjection.aspx.cs:26`'s
 *   `du.GetEmailByName(name)` -> `App_Code/DB/SqliteDbProvider.cs:485`'s
 *   `new SQLiteDataAdapter(sql, connection)`, `sql` built by concatenating
 *   `name` one statement above). Both shape gaps ARE now closed — confirmed
 *   by an isolated two-file repro outside this repo (one WebForms-shaped
 *   caller, one single-candidate `GetEmailByName` callee) that DOES produce
 *   a `cs.sql-injection` finding splicing exactly this hop chain — but the
 *   re-run against this actual clone (`npm run validate:live --
 *   target=webgoat-net`, 2026-09-22, post-Task-6) still finds NOTHING: a
 *   THIRD, previously-unrecorded blocker, orthogonal to source/sink pattern
 *   shape, turns out to gate this specific flow. `du` is typed `IDbProvider`
 *   (`Settings.CurrentDbProvider`, resolved at runtime by
 *   `DbProviderFactory.Create` from a config file) and EVERY public method
 *   `IDbProvider` declares — `GetEmailByName` included — is implemented
 *   THREE times with the identical name: `App_Code/DB/SqliteDbProvider.cs:478`,
 *   `App_Code/DB/MySqlDbProvider.cs:515` and `App_Code/DB/DummyDbProvider.cs:109`
 *   (verified: diffing each file's public method names is the same 22-name
 *   set in all three). csharp has no `resolveImport` (cross-file linking
 *   rides linker.ts's plain unique-NAME index — see csharp.ts's own note),
 *   so a call through `du.GetEmailByName(...)` resolves against THREE raw
 *   same-language, same-name candidates; csharp's import set is always
 *   empty, so `linkAcrossFiles`'s `resolve()` narrows those THREE down to
 *   same-file candidates only, which leaves ZERO survivors here (the call
 *   site isn't in any of the three provider files), and `narrowed.length
 *   !== 1` returned null SILENTLY, by design ("AMBIGUITY IS SILENT, AND
 *   NORMAL" — linker.ts's own doc comment, AT THE TIME) — the linker
 *   correctly declining to guess which polymorphic implementation a
 *   runtime-resolved interface dispatch actually reaches, not a bug, but
 *   (as of this Task 6 write-up) only a TIER-1-ONLY linker: Plan 6 (Tasks
 *   2-3) added a second, capped tier that resolves exactly this shape of
 *   ambiguity — see the "PLAN 6 RE-RUN" paragraph below, which supersedes
 *   every "blocks EVERY flow" / "NOT added to the expected set" claim
 *   below in this same paragraph. Removing
 *   the isolated repro's second `GetEmailByName` implementation reproduces
 *   the finding again; adding it back removes it again — pinned live against
 *   both states while ground-truthing this entry. Every other `IDbProvider`
 *   method (`GetCustomerEmail`, `GetOrders`, ... all 22) is triplicated the
 *   same way, and `grep`ping the whole repo for `new SqliteDbProvider|new
 *   MySqlDbProvider|new DummyDbProvider` finds exactly one instantiation site
 *   each, both inside `DbProviderFactory.Create` — there is no direct,
 *   uniquely-named call path into the provider layer anywhere in the repo,
 *   so this blocked EVERY SQL-injection-lesson flow through the DB layer AT
 *   THE TIME OF THIS TASK 6 WRITE-UP, not just this one. A genuine,
 *   correctly-documented v1 boundary AT THE TIME (polymorphic/
 *   interface-dispatched call resolution was out of the THEN-tier-1-only
 *   linker's design entirely, and closing it was correctly deferred as an
 *   engine change, out of Task 6's rule/fixture/live-script-only scope) —
 *   NOT added to the expected set below AS OF TASK 6; Plan 6 (Tasks 2-3)
 *   later added the engine-level tier-2 capped dispatch fan-out this gap
 *   called for — see the "PLAN 6 RE-RUN" paragraph below for the expected
 *   set it unblocked. The `$CMD.CommandText = $DATA` sink form still additionally
 *   matches nothing new either: same membership/profile-provider-internal
 *   `CommandText` sites as before, still never reached by a value this
 *   repo's own code traces back to a source.
 *   RE-CONFIRMED by an actual whole-repo scan post-Task-6 (677 files, ~0.9s,
 *   the same CLI binary the fixtures/rules tests exercise): the ONLY findings
 *   at this ref are still the same two pre-existing `js.eval-injection` hits
 *   in the vendored jQuery plugin — zero `.cs` findings, new sinks/source
 *   included.
 * - cs.weak-hash-md5 / cs.weak-hash-sha1: zero `MD5.Create()`/`SHA1.Create()`
 *   call sites anywhere in the repo. Its "message digest" lesson
 *   (`App_Code/WeakMessageDigest.cs`) is a bespoke non-cryptographic
 *   ASCII-sum toy algorithm, not a real MD5/SHA1 API call; its "encrypt vs
 *   encode" lesson (`Content/EncryptVSEncode.aspx.cs`) uses `SHA1Managed`
 *   and `HashAlgorithm.Create(Membership.HashAlgorithmType)`, neither of
 *   which this pack's v1 pattern rules (which match the literal
 *   `MD5.Create()`/`SHA1.Create()` static-factory call) recognize.
 *
 * AS OF TASK 6 (Plan 4), a genuinely empty expected set was the honest
 * ground truth at this ref, per the task-4/task-8 calibration discipline of
 * recording a smaller-but-true set rather than a padded one — not a gap
 * papered over. Task 6 closed the source/sink shape gaps this entry used to
 * record (re-verified: see the cs.sql-injection accounting above and
 * task-6-report.md for the isolated repro evidence) and the set STAYED
 * correctly empty regardless, for a then-new, more specific reason: the one
 * real SQL-injection-teaching flow this repo has was gated by an
 * interface-dispatch ambiguity the (then tier-1-only) linker's unique-name
 * design intentionally declined to guess through, not by any remaining
 * rule-pack gap. THIS IS NO LONGER THE CURRENT GROUND TRUTH — see the
 * "PLAN 6 RE-RUN" paragraph immediately below, which is what
 * WEBGOAT_NET_EXPECTED now reflects.
 *
 * PLAN 6 RE-RUN (Tasks 2-3 landed capped interface-dispatch fan-out in
 * linker.ts: when tier-1 exact/import/same-file narrowing still leaves 2+
 * candidates, the linker now links the ENTIRE surviving candidate set,
 * provided the FLOW-BEARING members of that set number `sast.linkFanoutMax`
 * or fewer — default 3, `DEFAULT_LINK_FANOUT_MAX` in packages/core/src/
 * config.ts — tagging every resulting finding with `metadata.dispatch =
 * { candidates: N }`, N being the full linked-set size including flow-less
 * declarations/stubs). Re-ran `npm run validate:live -- --target=
 * webgoat-net` at the SAME pinned ref (e9603b9): the previously-blocked
 * `IDbProvider` ambiguity resolves live. Result: 5 new `cs.sql-injection`
 * findings (up from 0), the same 2 pre-existing vendored-jQuery
 * `js.eval-injection` hits unchanged (informational, outside `*.cs`), a
 * fresh whole-repo scan (681 files) turning up nothing else. Every
 * `IDbProvider` method call site this repo actually reaches resolves
 * against exactly 4 raw candidates (the interface declaration +
 * SqliteDbProvider + MySqlDbProvider + DummyDbProvider — confirmed live via
 * `metadata.dispatch.candidates === 4` on all 5 findings, matching the
 * known 1-interface + 3-implementation shape documented above), so tier-2
 * fans out over all 4 every time; ONLY the flow-bearing count is measured
 * against the cap, and it turns out to be 1 in every one of these 5 cases
 * (narrower than the brief's "candidates=3" prediction, ground-truthed and
 * recorded honestly rather than forced to match — see the per-method
 * accounting below for why).
 *
 * THE FLAGSHIP FLOW (the SQLInjection.aspx.cs lesson this whole task
 * targets) is now found: `Content/SQLInjection.aspx.cs:25` `name =
 * txtName.Text` -> `:26` `du.GetEmailByName(name)` ->
 * `App_Code/DB/SqliteDbProvider.cs:478` `GetEmailByName(string name)` ->
 * `:480` raw concatenation -> `:485` `new SQLiteDataAdapter(sql,
 * connection)` — TRUE POSITIVE, read and confirmed byte-for-byte against
 * the live clone. `App_Code/DB/MySqlDbProvider.cs:515-522`'s
 * `GetEmailByName` builds the IDENTICAL concatenated `sql` string but
 * constructs `new MySqlDataAdapter(sql, connection)`, NOT `MySqlCommand` —
 * genuinely vulnerable in the real app, but `MySqlDataAdapter` is not a
 * declared `cs.sql-injection` sink (base.yaml only declares
 * `new MySqlCommand($DATA, ...)`; the comment on that sink list already
 * flagged "the DataAdapter counterpart is out of scope" when it was
 * written). A real sink-shape gap, NOT an engine/linker bug, out of this
 * scripts-only task's edit scope — read, verified, and deliberately NOT
 * added to the expected set below.
 * `App_Code/DB/DummyDbProvider.cs:109`'s `GetEmailByName` is `return
 * null;` — no sink at all, so it fans out with the other three and
 * contributes nothing, live confirmation of the "a flow-less candidate is
 * harmless by construction" property this task set out to prove.
 *
 * FOUR OTHER `IDbProvider`-mediated flows also lit up, each read and
 * adjudicated on its real body (all TRUE POSITIVE, all sharing the exact
 * same pattern — SqliteDbProvider reaches a DECLARED sink, MySqlDbProvider
 * reaches the SAME kind of sink under an UNDECLARED ADO.NET type name,
 * DummyDbProvider is a trivial stub with no sink) except one, which
 * inverts which provider fires:
 * - `IsValidCustomerLogin` (`Content/CustomerLogin.aspx.cs:33,38`
 *   `txtUserName.Text` -> `email` -> `du.IsValidCustomerLogin(email, pwd)`):
 *   `SqliteDbProvider.cs:68-79` concatenates `email` RAW into `sql` and
 *   reaches `new SQLiteDataAdapter(sql, connection)` at line 79 — TRUE
 *   POSITIVE. `MySqlDbProvider.cs:112-123`'s counterpart builds the same
 *   `sql` but calls `new MySqlDataAdapter(sql, connection)` — same
 *   undeclared-sink gap as above, not added. `DummyDbProvider.cs:24`
 *   returns `false` — no sink.
 * - `GetSecurityQuestionAndAnswer` (`Content/ForgotPassword.aspx.cs:27`
 *   `txtEmail.Text` -> `du.GetSecurityQuestionAndAnswer(txtEmail.Text)`):
 *   `SqliteDbProvider.cs:282-292` concatenates `email` RAW and reaches
 *   `new SQLiteDataAdapter(sql, connection)` at line 292 — TRUE POSITIVE.
 *   `MySqlDbProvider.cs:319-343`'s counterpart, same undeclared
 *   `MySqlDataAdapter` gap, not added. `DummyDbProvider.cs:64` returns
 *   `null` — no sink.
 * - `GetPasswordByEmail` (`Content/ForgotPassword.aspx.cs:66,75,77`
 *   `txtEmail.Text` -> local `getPassword(email)` helper [1 hop, same file]
 *   -> `du.GetPasswordByEmail(email)`): `SqliteDbProvider.cs:308-318`
 *   concatenates `email` RAW and reaches `new SQLiteDataAdapter(sql,
 *   connection)` at line 318 — TRUE POSITIVE, and the first live proof in
 *   this target of the linker chaining an interprocedural hop THROUGH a
 *   fan-out (the local `getPassword` hop resolves tier-1/exact; only the
 *   `du.GetPasswordByEmail` hop past it is tier-2). `MySqlDbProvider.cs:
 *   345-375`'s counterpart, same undeclared `MySqlDataAdapter` gap, not
 *   added. `DummyDbProvider.cs:69` returns `string.Empty` — no sink.
 * - `UpdateCustomerPassword` (`WebGoatCoins/ChangePassword.aspx.cs:32`
 *   `txtPassword1.Text` -> `du.UpdateCustomerPassword(int.Parse(
 *   customerNumber), txtPassword1.Text)`) INVERTS the pattern above:
 *   `MySqlDbProvider.cs:295-304` concatenates `password` (run first through
 *   `Encoder.Encode(password)`, `App_Code/Encoder.cs:139` — a plain Base64
 *   encode, not a declared sanitizer) into `sql` and reaches `new
 *   MySqlCommand(sql, connection)` at line 304, a DECLARED sink — TRUE
 *   POSITIVE PER V1 MODEL: Base64-encoding does incidentally strip every
 *   SQL metacharacter from `password` (the Base64 alphabet has none), so
 *   this specific flow is arguably safe in the deployed app, but
 *   `cs.sql-injection` has no `sanitizers:` clause at all (same as every
 *   other language's sql-injection rule in this registry), so this pack's
 *   v1 model correctly-per-precedent still flags it — identical discipline
 *   to DVWA medium.php's `mysqli_real_escape_string` entry and PyGoat's/
 *   govwa's analogous entries above. `SqliteDbProvider.cs:258-280`'s
 *   counterpart builds the identical (unencoded-`customerNumber`,
 *   Base64-encoded-`password`) `sql` but executes it via `new
 *   SQLiteCommand(sql, connection)` at line 267 — NOT `SQLiteDataAdapter` —
 *   a THIRD, symmetric undeclared-sink gap (`SQLiteCommand` is as
 *   undeclared as `MySqlDataAdapter`; only `SqlCommand`/
 *   `SQLiteDataAdapter`/`MySqlCommand` are declared), not added.
 *   `DummyDbProvider.cs:59` returns `string.Empty` — no sink.
 *
 * Two real, honest SINK-SHAPE gaps stand recorded above (`MySqlDataAdapter`
 * and `SQLiteCommand` are not declared `cs.sql-injection` sinks, only
 * `SqlCommand`/`SQLiteDataAdapter`/`MySqlCommand`/`$CMD.CommandText = $DATA`
 * are) — real vulnerabilities in the live app this pack's v1 sink list
 * still cannot see, deliberately NOT added to the expected set (a rules
 * edit, out of this scripts-only task's scope), NOT a linker/engine defect.
 * This is also why every fan-out here, despite a raw dispatch width of 4
 * candidates every time, only ever needed flow-bearing <= 1 to clear the
 * cap: the sibling provider that WOULD have made it 2 or 3 always misses on
 * an undeclared sink shape instead. The brief's prediction that Sqlite AND
 * MySql's `GetEmailByName` would BOTH fire ("both concat SQL — expect both
 * TP") does NOT hold live for that reason — recorded per the
 * ground-truth-over-prediction calibration rule; this is a rule-pack
 * boundary, not a genuine FP, so it is not BLOCKED-worthy.
 *
 * Zero unexpected findings anywhere: the same fresh whole-repo scan (681
 * files, dist runner) that produced the 5 above reproduced exactly them and
 * nothing else — no other `IDbProvider` method (of the ~22 total; grepped
 * and diffed the same way as the Task 6 write-up above) lit up, and the fan
 * out introduced no false positive against any other rule or file. Full
 * suite (`npx vitest run`) and `npx tsc -b` re-confirmed clean after this
 * recalibration — this task changed ONLY this file's expected-set data and
 * comments, no engine/rule/fixture code.
 */
/*
 * PLAN 8, TASK 6 RE-RUN (credentials): 17 -> 18 (*.cs) — WebGoat/Content/EncryptVSEncode.aspx.cs:18
 * cs.hardcoded-credential, TRUE POSITIVE: private string password = "123456" (a field, via the
 * csharp field_declaration -> local_declaration_statement alias).
 */
/*
 * PLAN 7, TASK 6 RE-RUN (xpath / ldap / header / open-redirect / cors rules): 16 -> 17 (*.cs).
 *   - Content/XPathInjection.aspx.cs:28 cs.xpath-injection — TRUE POSITIVE:
 *     Request.QueryString["state"] -> FindSalesPerson(state) [1-hop] ->
 *     xDoc.SelectNodes("//salesperson[state='" + state + "']") — the XPathInjection lesson.
 */
/*
 * PLAN 7, TASK 5 RE-RUN (xss): no WebGoat.NET delta. (WebForms Label/Literal .Text assignment
 * is an XSS sink this pack does not declare yet — the shared source set already uses
 * $CTL.Text as a SOURCE; modeling it as a sink too is future work.)
 */
/*
 * PLAN 7, TASK 4 RE-RUN (path-traversal rules): 15 -> 16 (*.cs).
 *   - Content/PathManipulation.aspx.cs:53 cs.path-traversal — TRUE POSITIVE: Request.QueryString
 *     ["filename"] -> MapPath("~/Downloads/" + filename) -> ResponseFile(...) [1-hop] ->
 *     new FileStream(_fullPath, FileMode.Open, ...) — the PathManipulation lesson itself.
 */
/*
 * PLAN 7, TASK 3 RE-RUN (MySqlDataAdapter / SQLiteCommand / SqlDataAdapter / Npgsql /
 * EF raw sinks): 7 -> 15 (*.cs). The two undeclared-sink near-misses recorded since Plan 6
 * Task 4 are closed: every IDbProvider method's MySql and Sqlite sibling now fires
 * alongside the one that already did (MySqlDbProvider 2 -> 7, SqliteDbProvider 5 -> 8).
 * Each new line adjudicated at the pinned ref (raw string concatenation into the provider
 * command/adapter in every case); see the per-entry labels.
 */
/*
 * PLAN 7, TASK 2 RE-RUN (shared csharp source set adds Request.Cookies/Headers/Query):
 * 5 -> 7 (*.cs). Both new findings adjudicated at the pinned ref, both TRUE POSITIVE,
 * both through the Plan 6 dispatch fan-out (candidates=4):
 *   - MySqlDbProvider.cs:204 GetCustomerEmail <- ProductDetails.aspx.cs:89-91
 *     Request.Cookies["customerNumber"] -> du.GetCustomerEmail(customerNumber) -> sql
 *     concat -> new MySqlCommand(sql, connection). The cookie is client-controlled.
 *   - SqliteDbProvider.cs:193 GetCustomerDetails <- MainPage.aspx.cs:27-29 the same
 *     cookie -> du.GetCustomerDetails(customerNumber) -> sql concat -> new SQLiteDataAdapter.
 */
/*
 * PLAN 9, TASK 3 RE-RUN (idor / enumeration / toctou / header reflection): 18 -> 19 (*.cs).
 * WebGoat/Code/DatabaseUtilities.cs:35 cs.toctou-file — File.Exists(GoatDBFile) then
 * File.Delete(GoatDBFile): TRUE POSITIVE PER RULE (check-then-use on one path; low impact).
 */
const WEBGOAT_NET_EXPECTED = [
  { ruleId: "cs.weak-hash-sha1", suffix: "WebGoat/Content/EncryptVSEncode.aspx.cs", count: 1, label: "TRUE POSITIVE PER RULE (depth phase 4, SHA1Managed): new SHA1Managed() in the hash demo's WG_Hash.Sha1 branch" },
  { ruleId: "cs.toctou-file", suffix: "WebGoat/Code/DatabaseUtilities.cs", count: 1, label: "TRUE POSITIVE PER RULE: File.Exists then File.Delete on the same path (Plan 9 Task 3)" },
  { ruleId: "cs.hardcoded-credential", suffix: "WebGoat/Content/EncryptVSEncode.aspx.cs", count: 1, label: "TRUE POSITIVE (Plan 8 Task 6): private string password = \"123456\"" },
  {
    ruleId: "cs.xpath-injection",
    suffix: "Content/XPathInjection.aspx.cs",
    count: 1,
    label: "TRUE POSITIVE (Plan 7 Task 6): Request.QueryString[\"state\"] -> FindSalesPerson [1-hop] -> xDoc.SelectNodes(\"//salesperson[state='\" + state + \"']\") at line 28 — the XPathInjection lesson",
  },
  {
    ruleId: "cs.path-traversal",
    suffix: "Content/PathManipulation.aspx.cs",
    count: 1,
    label: "TRUE POSITIVE (Plan 7 Task 4): Request.QueryString[\"filename\"] -> MapPath(\"~/Downloads/\" + filename) -> ResponseFile [1-hop] -> new FileStream(_fullPath, ...) at line 53 — the PathManipulation lesson",
  },
  {
    ruleId: "cs.sql-injection",
    suffix: "App_Code/DB/MySqlDbProvider.cs",
    count: 7,
    label:
      "(Plan 7 Task 3 adds lines 123/228/329/355/522 — TRUE POSITIVE x5, the new MySqlDataAdapter sink: IsValidCustomerLogin, GetCustomerDetails, GetSecurityQuestionAndAnswer, GetPasswordByEmail, GetEmailByName, each a raw email/customerNumber/name concat, each dispatch.candidates=4) " +
      "(Plan 7 Task 2 adds line 204: TRUE POSITIVE, ProductDetails.aspx.cs:89 Request.Cookies[\"customerNumber\"] -> du.GetCustomerEmail -> sql concat -> new MySqlCommand, dispatch.candidates=4) " +
      "TRUE POSITIVE PER V1 MODEL (dispatch.candidates=4, flow-bearing=1): WebGoatCoins/ChangePassword.aspx.cs:32 txtPassword1.Text -> du.UpdateCustomerPassword(...) -> MySqlDbProvider.cs:295 password param -> Encoder.Encode(password) (Base64, not a declared sanitizer) -> sql concat -> line 304 new MySqlCommand(sql, connection) (declared sink). SqliteDbProvider's UpdateCustomerPassword builds the identical sql but calls new SQLiteCommand (undeclared sink shape, not SQLiteDataAdapter) so it does not fire; DummyDbProvider returns string.Empty (no sink).",
  },
  {
    ruleId: "cs.sql-injection",
    suffix: "App_Code/DB/SqliteDbProvider.cs",
    count: 8,
    label:
      "(Plan 7 Task 3 adds lines 169/267/505 — the new SQLiteCommand sink: GetCustomerEmail (cookie customerNumber concat, TRUE POSITIVE), UpdateCustomerPassword (TRUE POSITIVE PER V1 MODEL — Base64 Encoder.Encode is not a sanitizer, same as MySql:304), and SQLInjectionDiscovery.aspx.cs:27 txtID.Text -> num concat (TRUE POSITIVE, the discovery lesson)) " +
      "(Plan 7 Task 2 adds line 193: TRUE POSITIVE, MainPage.aspx.cs:27 Request.Cookies[\"customerNumber\"] -> du.GetCustomerDetails -> sql concat -> new SQLiteDataAdapter, dispatch.candidates=4) " +
      "TRUE POSITIVE x4 (each dispatch.candidates=4, flow-bearing=1; MySqlDbProvider's sibling implementation of each method builds the identical sql but constructs new MySqlDataAdapter, an undeclared sink shape, so only Sqlite fires; DummyDbProvider is a trivial stub with no sink in every case): " +
      "line 79 IsValidCustomerLogin <- CustomerLogin.aspx.cs:33,38 txtUserName.Text -> email, raw concat -> new SQLiteDataAdapter; " +
      "line 292 GetSecurityQuestionAndAnswer <- ForgotPassword.aspx.cs:27 txtEmail.Text, raw concat -> new SQLiteDataAdapter; " +
      "line 318 GetPasswordByEmail <- ForgotPassword.aspx.cs:66,75,77 txtEmail.Text -> local getPassword(email) [1-hop] -> du.GetPasswordByEmail(email), raw concat -> new SQLiteDataAdapter; " +
      "line 485 GetEmailByName <- Content/SQLInjection.aspx.cs:25-26 txtName.Text -> du.GetEmailByName(name), raw concat -> new SQLiteDataAdapter — THE flagship SQLInjection lesson flow this task targets, previously blocked by tier-1-only linking, now found via Plan 6's capped tier-2 dispatch fan-out.",
  },
];

/**
 * The InsecureShop (Plan 4, Task 12) commit this validation is pinned to
 * (`git ls-remote https://github.com/hax0rgb/InsecureShop HEAD`,
 * 2026-09-22; see task-12-report.md for the ground-truthing session).
 * Overridable via INSECURESHOP_REF for deliberate re-pinning.
 */
const DEFAULT_INSECURESHOP_REF = "76ed1772a12c61a60f4a685770482e0e1f6cf4a7";

/**
 * Ground-truthed by reading every `.kt` file under `app/src/main/java/` at
 * this ref (24 files; the repo has NO other language's source at all —
 * `find . -iname '*.js' -o -iname '*.java' -o ... ` over the whole tree
 * returns nothing, so a whole-repo scan cannot pick up an unrelated
 * language's findings the way WebGoat.NET's vendored jQuery did) plus an
 * actual whole-repo scan (91 files, ~130ms): exactly the two findings below,
 * nothing else.
 *
 * Per-rule accounting:
 * - kt.sql-injection / kt.cmd-injection / kt.weak-hash-md5: grepping the
 *   whole `.kt` tree for `rawQuery`/`execSQL`/`Runtime`/`ProcessBuilder`/
 *   `exec(`/`MD5`/`SHA`/`Digest`/`Cipher` returns ZERO hits anywhere — this
 *   app has no SQLite, no shell/process spawning and no explicit hashing at
 *   all. All three rules have nothing to fire on, confirmed by the scan
 *   producing zero findings for them. (kt.sql-injection also gained the two
 *   Task 7 source shapes below, but this app has no SQLite call sites at
 *   all for them to reach — no delta here.)
 * - kt.webview-code-loading: FOUR TRUE POSITIVES in `WebView2Activity.kt`
 *   and `WebViewActivity.kt`, all flowing into `webview.loadUrl(...)`:
 *   - `WebViewActivity.kt:45` — `intent.data?.getQueryParameter("url")` via
 *     the local `data` variable hop (declared at line 31/assigned at line
 *     35/38).
 *   - `WebView2Activity.kt:36` — `intent.dataString`, inline. TASK 7: closes
 *     the source-shape FN below — the pack's new `{ pattern:
 *     "intent.dataString" }` clause matches directly (verified against the
 *     real grammar: same `navigation_expression[intent,
 *     navigation_suffix[...]]` shape as `intent.data`, different leaf).
 *   - `WebView2Activity.kt:38` — `intent.data?.getQueryParameter("url")`,
 *     inline. Matches the pack's source pattern via `firstSourceUnder`'s
 *     ANY-SUBTREE-MATCH semantics (`taint.ts`): `intent.data` is a genuine
 *     sub-expression of `intent.data?.getQueryParameter("url")`, so the
 *     `{ pattern: "intent.data" }` source clause matches that sub-node even
 *     though the whole expression is a further method call on it.
 *   - `WebView2Activity.kt:40` — `intent.extras?.getString("url")`, inline.
 *     TASK 7: closes the other source-shape FN below — the pack's new
 *     `{ pattern: "intent.extras?.getString($X)" }` clause matches this
 *     safe-call chain directly. PROBED, not guessed: the pattern text
 *     parses cleanly and matches real code one-for-one, because kotlin's
 *     `?.` token is anonymous in this grammar (the matcher only compares
 *     NAMED children), so the compiled pattern shape is identical to a
 *     plain `.` call — no patternWrapper or object-prefix fallback needed.
 *   All four are read-and-verified real vulnerabilities (the `isNullOrBlank`
 *   / `isNullOrEmpty` guards around each `if`/`else if` branch only skip a
 *   blank/absent value; they never sanitize an attacker-controlled non-blank
 *   one), not FPs from the broadened source coverage.
 *
 * ONE remaining KNOWN FALSE NEGATIVE at this ref, read and recorded honestly
 * (NOT added to the expected set — a real analyzer limitation, not tuned
 * away, per this repo's calibration discipline):
 * - `PrivateActivity.kt:34` — `webview.loadUrl(data)`, where `data =
 *   intent.getStringExtra("url")` (line 29) DOES match this pack's source
 *   pattern and DOES hop through the `var` declaration. CONTROL-FLOW
 *   INSENSITIVITY, not a shape mismatch: lines 30-32 conditionally
 *   reassign `data = "https://www.insecureshopapp.com"` (a clean literal)
 *   ONLY when `data == null` — the real vulnerable path is exactly the
 *   branch where that reassignment does NOT execute. `propagateUnit`
 *   (taint.ts) has no branch modeling at all: it walks every node in
 *   document order and unconditionally clears `data`'s taint at the
 *   reassignment regardless of which branch would actually run, so by the
 *   time the walk reaches line 34 the name reads as clean. A textbook v1
 *   boundary (no CFG), reproduced here rather than papered over.
 *
 * PLAN 5, TASK 3 RE-RUN (kotlin cross-file interprocedural linking landed —
 * SelectorPath, kotlin.ts's callSpecs/paramsField/unitNameSelector): re-ran
 * this target at the same pinned ref. Result: still exactly the same 2 TPs
 * that existed at that time (see above — now FOUR after Task 7, below),
 * 0 non-.kt findings, NO DELTA. Why: this app has no SQLite/shell/
 * hashing call sites at all (per-rule accounting above), so kt.sql-injection/
 * kt.cmd-injection/kt.weak-hash-md5 have nothing to link across files
 * regardless of interprocedural reach, and both webview TPs are intra-method
 * (`data`/inline expression reach `loadUrl` in the same function that reads
 * them) — there is no caller/callee split for the linker to bridge here. The
 * flow-insensitivity FN (`PrivateActivity.kt:34`) stands unchanged — it is a
 * branch-modeling gap (no CFG), orthogonal to interprocedural reach, and
 * cross-file linking cannot fix a within-function control-flow problem. The
 * two source-shape FNs (`WebView2Activity.kt:36` and `:40`) also stand
 * unchanged for the same reason: they are pattern-coverage gaps (the source
 * clause's shape doesn't match `intent.dataString`/`intent.extras?.
 * getString(...)`), not linking gaps, and remained open until Task 7 below
 * closed them by adding source clauses for those shapes to the kotlin pack.
 *
 * PLAN 5, TASK 7 RE-RUN (the two source-shape FNs closed — see the
 * kt.webview-code-loading accounting above): re-ran this target at the same
 * pinned ref. Result: 4 findings now (up from 2), 0 non-.kt findings.
 * `WebView2Activity.kt:36` (`intent.dataString`) and `:40`
 * (`intent.extras?.getString("url")`) both flipped from FN to TP, each
 * per-line verified against the real source and against a whole-repo scan
 * (91 files, ~200ms) — no unexpected findings anywhere else, so the broadened
 * source coverage did not introduce any FP. The flow-insensitivity FN
 * (`PrivateActivity.kt:34`) stands unchanged, exactly as predicted: its
 * source is `intent.getStringExtra("url")`, untouched by this task, and the
 * gap is a branch-modeling one (no CFG), orthogonal to source-shape
 * coverage.
 */
/*
 * PLAN 7, TASK 8 RE-RUN (sensitive-log / plaintext-storage rules): 4 -> 5 (*.kt).
 *   - util/Prefs.kt:35 kt.plaintext-storage — TRUE POSITIVE: the password property's setter
 *     writes sharedpreferences.edit().putString("password", value) — InsecureShop's
 *     documented "insecure data storage" vulnerability (plaintext credentials in prefs).
 */
const INSECURESHOP_EXPECTED = [
  { ruleId: "kt.plaintext-storage", suffix: "app/src/main/java/com/insecureshop/util/Prefs.kt", count: 1, label: "TRUE POSITIVE (Plan 7 Task 8): putString(\"password\", value) at line 35 — plaintext credential in SharedPreferences" },
  { ruleId: "kt.webview-code-loading", suffix: "app/src/main/java/com/insecureshop/WebViewActivity.kt", count: 1, label: "TRUE POSITIVE: intent.data?.getQueryParameter(\"url\") -> webview.loadUrl(data), via the local `data` var hop" },
  { ruleId: "kt.webview-code-loading", suffix: "app/src/main/java/com/insecureshop/WebView2Activity.kt", count: 3, label: "TRUE POSITIVE x3 (Task 7): line 36 intent.dataString, line 38 intent.data?.getQueryParameter(\"url\"), line 40 intent.extras?.getString(\"url\") -> webview.loadUrl(...), all inline in the same if/else-if chain" },
];


/**
 * Juice Shop (Plan 7, Task 9) — OWASP's flagship deliberately-insecure Node/TS app.
 * Pinned commit; graded subset = the server routes/ + lib/ and the Angular app
 * (frontend/src/app/). data/static/codefixes/ holds the coding-challenge SNIPPETS
 * (deliberately vulnerable AND fixed variants of the same code, never executed) and
 * scripts/ is build tooling: both informational. Every entry adjudicated per line at
 * the pinned ref. Two findings were FALSE POSITIVES in the first run and were fixed
 * in the engine/rules before acceptance: routes/dataErasure.ts (a Sequelize
 * findOne({ include: [...] }) read as a Mongo filter — js.nosql-injection now skips
 * Sequelize options objects) and two lib/antiCheat.ts js.sensitive-log hits (a
 * FUNCTION VALUE whose body compared req.body.password was treated as tainted data —
 * engine fix: a function value is code, not data).
 * PLAN 8, TASK 6 RE-RUN: no gated delta. The first run flagged routes/login.ts x7 and
 * verify.ts (req.body.password === '<literal>' / '' — both sides request data or a literal,
 * not a stored password) as js.plaintext-password-compare and routes/dataErasure.ts x2
 * ({ ...req.body } spread into res.render locals) as js.mass-assignment: FALSE POSITIVES,
 * fixed before acceptance (stored side must not be request data; no spread shape).
 * PLAN 8, TASK 2 RE-RUN (crypto family): 21 -> 22 — lib/insecurity.ts:42
 * js.hardcoded-crypto-key, TRUE POSITIVE: crypto.createHmac('sha256', '<literal>') is the
 * app's HMAC with an embedded secret.
 */
export const DEFAULT_JUICE_SHOP_REF = "1618a611b173b4bf114028e6e02549950606e29d";
/*
 * PLAN 9, TASK 3 RE-RUN (route model): 22 -> 23. Its /api and /rest routes are token APIs
 * (excluded by csrf-missing's path filter) and path-scoped app.use(security.isAuthorized()) is
 * modelled as a guard; routes/dataErasure.ts POST / (a server-rendered, cookie-authenticated
 * form) -> js.csrf-missing, TRUE POSITIVE PER RULE (no csurf/lusca anywhere).
 */
/*
 * PLAN 9, TASK 3 RE-RUN (group 2): 23 -> 24. routes/vulnCodeFixes.ts:81 js.toctou-file —
 * fs.existsSync(path) then fs.readFileSync(path) on the same concatenated path: TRUE POSITIVE PER
 * RULE (check-then-use; low impact).
 */
/*
 * PLAN 9, TASK 4 RE-RUN (zip-slip): 24 -> 25. routes/fileUpload.ts:34 js.zip-slip —
 * extractZipBuffer writes fs.createWriteStream('uploads/complaints/' + entry.path); the only check
 * (absolutePath.includes(path.resolve('.'))) does not contain '../' entries: TRUE POSITIVE (Juice
 * Shop's "Arbitrary File Write" zip-slip challenge).
 */
/*
 * PLAN 12, TASK 6 RE-RUN: lib/insecurity.ts:192 and routes/updateUserProfile.ts:42 res.cookie('token', ...) with
 * no httpOnly — the JWT is readable by scripts: TRUE POSITIVE PER RULE.
 */
const JUICE_SHOP_EXPECTED = [
  { ruleId: "js.insecure-cookie", suffix: "lib/insecurity.ts", count: 1, label: "TRUE POSITIVE PER RULE: JWT token cookie without httpOnly (Plan 12 Task 6)" },
  { ruleId: "js.insecure-cookie", suffix: "routes/updateUserProfile.ts", count: 1, label: "TRUE POSITIVE PER RULE: JWT token cookie without httpOnly (Plan 12 Task 6)" },
  { ruleId: "js.zip-slip", suffix: "routes/fileUpload.ts", count: 1, label: "TRUE POSITIVE: unzipper entry.path concatenated into a write path (the Arbitrary File Write challenge) (Plan 9 Task 4)" },
  { ruleId: "js.toctou-file", suffix: "routes/vulnCodeFixes.ts", count: 1, label: "TRUE POSITIVE PER RULE: fs.existsSync then fs.readFileSync on the same path (Plan 9 Task 3)" },
  { ruleId: "js.csrf-missing", suffix: "routes/dataErasure.ts", count: 1, label: "TRUE POSITIVE PER RULE: cookie-authenticated form POST, no CSRF middleware (Plan 9 Task 3)" },
  { ruleId: "js.sql-injection", suffix: "routes/login.ts", count: 1, label: "TRUE POSITIVE: req.body.email/password interpolated into models.sequelize.query(...) — the login-admin SQLi challenge" },
  { ruleId: "js.sql-injection", suffix: "routes/search.ts", count: 1, label: "TRUE POSITIVE: req.query.q criteria interpolated into models.sequelize.query(...) — the union SQLi challenge" },
  { ruleId: "js.ssrf", suffix: "routes/profileImageUrlUpload.ts", count: 1, label: "TRUE POSITIVE: req.body.imageUrl -> fetch(url) — the SSRF challenge" },
  { ruleId: "js.file-write", suffix: "routes/profileImageUrlUpload.ts", count: 1, label: "TRUE POSITIVE: the file EXTENSION is taken from the user's URL (url.split('.').slice(-1)) into fs.createWriteStream(...uploads/<id>.<ext>) — the segment can carry '/' and '..'" },
  { ruleId: "js.file-write", suffix: "routes/profileImageFileUpload.ts", count: 1, label: "FALSE POSITIVE PER V1 MODEL: filePath uses security.authenticatedUsers.get(req.cookies.token).data.id — a server-side LOOKUP keyed by the cookie; call results inherit argument taint (no lookup model), same class as the Java map-get sanitizer case" },
  { ruleId: "js.nosql-where-injection", suffix: "routes/showProductReviews.ts", count: 1, label: "TRUE POSITIVE: req.params.id -> db.reviewsCollection.find({ $where: 'this.product == ' + id })" },
  { ruleId: "js.nosql-where-injection", suffix: "routes/trackOrder.ts", count: 1, label: "TRUE POSITIVE: req.params.id -> db.ordersCollection.find({ $where: ... }) — the NoSQL DoS/exfiltration challenges" },
  { ruleId: "js.nosql-injection", suffix: "routes/likeProductReviews.ts", count: 2, label: "TRUE POSITIVE PER V1 MODEL x2: req.body.id -> db.reviewsCollection.findOne({ _id: id }) (MarsDB); a JSON body can carry an operator object for _id" },
  { ruleId: "js.template-injection", suffix: "routes/userProfile.ts", count: 1, label: "TRUE POSITIVE: username flows into the pug template TEXT -> pug.compile(template) — the SSTI challenge" },
  { ruleId: "js.xss-response", suffix: "routes/userProfile.ts", count: 1, label: "TRUE POSITIVE: res.send(fn(user)) renders the attacker-built template" },
  { ruleId: "js.eval-injection", suffix: "routes/userProfile.ts", count: 1, label: "TRUE POSITIVE: eval(code) on the #{...} username expression — the RCE challenge" },
  { ruleId: "js.eval-injection", suffix: "routes/captcha.ts", count: 1, label: "FALSE POSITIVE OF A PATTERN RULE (js.eval-injection flags every non-literal eval): the expression is server-built captcha arithmetic, not attacker-controlled (Plan 8 Task 8 relabel)" },
  { ruleId: "js.path-traversal", suffix: "routes/vulnCodeFixes.ts", count: 1, label: "TRUE POSITIVE PER V1 MODEL: req.body.key concatenated into fs.readFileSync('./data/static/codefixes/' + key + '.info.yml') — suffix-constrained traversal" },
  { ruleId: "js.path-traversal", suffix: "routes/vulnCodeSnippet.ts", count: 1, label: "TRUE POSITIVE PER V1 MODEL: req.body.key concatenated into fs.readFile('./data/static/codefixes/' + key + '.info.yml')" },
  { ruleId: "js.hardcoded-crypto-key", suffix: "lib/insecurity.ts", count: 1, label: "TRUE POSITIVE (Plan 8 Task 2): crypto.createHmac('sha256', '<literal secret>') — embedded HMAC key" },
  { ruleId: "js.weak-hash-md5", suffix: "lib/insecurity.ts", count: 1, label: "TRUE POSITIVE: crypto.createHash('md5') is the app's password hash" },
  { ruleId: "js.plaintext-storage", suffix: "frontend/src/app/login/login.component.ts", count: 2, label: "DEBATABLE, FLAGGED PER RULE x2 (low severity since Plan 8 Task 8): auth token / TOTP tmp token in localStorage — XSS-exfiltrable, but the documented SPA design" },
  { ruleId: "js.plaintext-storage", suffix: "frontend/src/app/oauth/oauth.component.ts", count: 1, label: "DEBATABLE, FLAGGED PER RULE (low severity since Plan 8 Task 8): auth token in localStorage — XSS-exfiltrable, but the documented SPA design" },
  { ruleId: "js.plaintext-storage", suffix: "frontend/src/app/payment/payment.component.ts", count: 1, label: "DEBATABLE, FLAGGED PER RULE (low severity since Plan 8 Task 8): auth token in localStorage — XSS-exfiltrable, but the documented SPA design" },
  { ruleId: "js.plaintext-storage", suffix: "frontend/src/app/two-factor-auth-enter/two-factor-auth-enter.component.ts", count: 1, label: "DEBATABLE, FLAGGED PER RULE (low severity since Plan 8 Task 8): auth token in localStorage — XSS-exfiltrable, but the documented SPA design" },
];

/**
 * DVNA (Plan 7, Task 9) — Damn Vulnerable NodeJS Application. Pinned commit;
 * whole-repo exactness (a small app). Adjudicated per line; all three are the
 * app's documented lessons. Its Sequelize model finders (db.User.findOne({ where })),
 * first flagged by js.nosql-injection, are NOT injectable (bound SQL) and were fixed
 * PLAN 8, TASK 6 RE-RUN: no gated delta. The first run flagged three password ==
 * confirm-password checks as js.plaintext-password-compare: FALSE POSITIVES, fixed before
 * acceptance.
 * PLAN 8, TASK 5 RE-RUN: 4 -> 5 — core/appHandler.js:235 js.xxe-enabled, TRUE POSITIVE: the XXE
 * lesson, libxmljs.parseXmlString(upload, { noent: true }) — previously listed below as a known
 * false negative; now caught by the configuration rule.
 * PLAN 8, TASK 4 RE-RUN (config-in-code family): 3 -> 4 — server.js:23 js.insecure-cookie,
 * TRUE POSITIVE: express-session with cookie: { secure: false }.
 * in the rule before acceptance. Known false negatives (deliberately absent):
 * the node-serialize / XSS lessons in templates and the XXE lesson.
 */
export const DEFAULT_DVNA_REF = "9ba473add536f66ac9007966acb2a775dd31277a";
/*
 * PLAN 9, TASK 3 RE-RUN (route model): 5 -> 19. DVNA installs no CSRF middleware (its A8
 * lesson) and no limiter: routes/app.js x8 and routes/main.js x3 state-changing POSTs ->
 * js.csrf-missing; POST /login, /forgotpw, /resetpw -> js.rate-limit-missing x3. TRUE POSITIVE
 * PER RULE.
 */
/*
 * PLAN 10, TASK 2 RE-RUN (config scanning): +2. Dockerfile:3 and Dockerfile-dev:4
 * iac.container-root — neither image sets a USER: TRUE POSITIVE PER RULE.
 */
const DVNA_EXPECTED = [
  { ruleId: "iac.container-root", suffix: "Dockerfile", count: 1, label: "TRUE POSITIVE PER RULE: no USER (runs as root) (Plan 10 Task 2)" },
  { ruleId: "iac.container-root", suffix: "Dockerfile-dev", count: 1, label: "TRUE POSITIVE PER RULE: no USER (runs as root) (Plan 10 Task 2)" },
  { ruleId: "js.csrf-missing", suffix: "routes/app.js", count: 8, label: "TRUE POSITIVE PER RULE x8: state-changing POSTs, no CSRF middleware (Plan 9 Task 3)" },
  { ruleId: "js.csrf-missing", suffix: "routes/main.js", count: 3, label: "TRUE POSITIVE PER RULE x3: register / forgot / reset POSTs, no CSRF middleware (Plan 9 Task 3)" },
  { ruleId: "js.rate-limit-missing", suffix: "routes/main.js", count: 3, label: "TRUE POSITIVE PER RULE x3: /login, /forgotpw, /resetpw, no limiter (Plan 9 Task 3)" },
  { ruleId: "js.xxe-enabled", suffix: "core/appHandler.js", count: 1, label: "TRUE POSITIVE (Plan 8 Task 5): libxmljs.parseXmlString(uploaded XML, { noent: true }) — the XXE lesson" },
  { ruleId: "js.insecure-cookie", suffix: "server.js", count: 1, label: "TRUE POSITIVE (Plan 8 Task 4): session({ ..., cookie: { secure: false } })" },
  { ruleId: "js.sql-injection", suffix: "core/appHandler.js", count: 1, label: "TRUE POSITIVE: req.body.login concatenated into db.sequelize.query(query) — the A1 SQLi lesson" },
  { ruleId: "js.cmd-injection", suffix: "core/appHandler.js", count: 1, label: "TRUE POSITIVE: exec('ping -c 2 ' + req.body.address) — the A1 command-injection lesson" },
  { ruleId: "js.open-redirect", suffix: "core/appHandler.js", count: 1, label: "TRUE POSITIVE: res.redirect(req.query.url) — the unvalidated-redirect lesson" },
  { ruleId: "js.weak-hash-md5", suffix: "core/authHandler.js", count: 2, label: "TRUE POSITIVE (depth phase 4, md5 package): password-reset token compared against md5(login) — a predictable, unsalted MD5 token (lines 49, 78)" },
  { ruleId: "js.sensitive-field-serialized", suffix: "models/user.js", count: 1, label: "TRUE POSITIVE PER RULE (depth phase 3, Sequelize): sequelize.define(\"User\", { ..., password, ... }) with no defaultScope excluding the password" },
];

/**
 * OWASP Benchmark (Plan 7, Task 9). Each target ships an answer key
 * (expectedresults-*.csv): thousands of generated test cases, half real
 * vulnerabilities and half engineered decoys. Graded as a SCORECARD, not a per-line
 * expected set: per category, the true-positive rate must not fall below its pinned
 * floor and the false-positive rate must not rise above its pinned ceiling (a
 * two-sided ratchet, pinned at the first run; raise floors / lower ceilings as the
 * engine improves, never the reverse without a ledgered ruling). The decoys are
 * designed to defeat naive taint tracking (constant substitution, container
 * round-trips, dead branches), so FPR is the honest, standard measure there — the
 * answer key IS the adjudication. Categories with no mapped rule (crypto,
 * trustbound, weakrand) are not scored yet; securecookie since Plan 8 Task 4.
 */
export const DEFAULT_OWASP_BENCHMARK_JAVA_REF = "20cbf3d11123347e47ed89541e6942836def53f7";
export const DEFAULT_OWASP_BENCHMARK_PYTHON_REF = "f1291485808b66e20ddb6b01b10dc71b3df8c8ba";
const benchmarkMap = (p) => ({
  cmdi: [`${p}.cmd-injection`], sqli: [`${p}.sql-injection`], ldapi: [`${p}.ldap-injection`], xpathi: [`${p}.xpath-injection`],
  pathtraver: [`${p}.path-traversal`, `${p}.file-write`], xss: [`${p}.xss`], hash: [`${p}.weak-hash-md5`, `${p}.weak-hash-sha1`],
  codeinj: [`${p}.code-injection`], deserialization: [`${p}.deserialization`], redirect: [`${p}.open-redirect`], xxe: [`${p}.xxe`, `${p}.xxe-enabled`],
  securecookie: [`${p}.insecure-cookie`],
  crypto: [`${p}.weak-cipher`, `${p}.static-iv`, `${p}.hardcoded-crypto-key`], weakrand: [`${p}.insecure-random`],
});
// Plan 8 Task 5: xxe also maps xxe-enabled; BenchmarkPython xxe 0/0 -> 100/35 (Youden 0 -> 0.65).
// The 7 FPs are the answer key's dataflow decoys: a parser configured with external
// entities ON, fed a constant — the configuration defect is real, the flow is not.
// Plan 8 Task 8: java hash 0/0 -> 69/0 — weak-hash rules match the fully-qualified receiver and the
// provider form (java.security.MessageDigest.getInstance("SHA1", "SUN")) and "SHA" (= SHA-1).
// Plan 8 Task 7: crypto (weak-cipher / static-iv / hardcoded-crypto-key) and weakrand (insecure-random)
// mapped. Java crypto 32/0 at first run. weakrand 0/0 on both by design: insecure-random is gated on a
// security-named enclosing function (Plan 8 Task 2 ruling) and the Benchmark cases sit in doPost.
// Plan 8 Task 4: securecookie mapped (insecure-cookie) and pinned at its first run, 100/0 on both.
// First-run pins (Plan 7, Task 9). hash 0% (java): fully-qualified MessageDigest calls and
// property-sourced algorithm names — FQN matching is a Plan 8 engine item.
const BENCHMARK_JAVA_PINS = {
  pathtraver: { minTpr: 0.45, maxFpr: 0.38 }, hash: { minTpr: 0.68, maxFpr: 0.01 }, cmdi: { minTpr: 0.13, maxFpr: 0.04 },
  sqli: { minTpr: 0.28, maxFpr: 0.24 }, ldapi: { minTpr: 0.18, maxFpr: 0.22 }, xss: { minTpr: 0.25, maxFpr: 0.21 },
  xpathi: { minTpr: 0.6, maxFpr: 0.3 }, securecookie: { minTpr: 1, maxFpr: 0.01 }, crypto: { minTpr: 0.31, maxFpr: 0.01 }, weakrand: { minTpr: 0, maxFpr: 0.01 },
};
// Depth phase 3 ruling: pathtraver maxFpr 0.05 -> 0.06. The new pathlib read_text sink adds
// one TP (BenchmarkTest00526) and one decoy FP (BenchmarkTest00525: `bar` is constant
// behind `if 7 * 42 - num > 200`, a dead branch the path-insensitive engine does not
// fold — the same decoy class as the existing FPs). The resolve()+startswith decoys
// (00009, 00010, 00527, 00748, 00921) are guarded by py.path-traversal's containment check.
const BENCHMARK_PYTHON_PINS = {
  pathtraver: { minTpr: 0.07, maxFpr: 0.06 }, sqli: { minTpr: 0, maxFpr: 0.01 }, xpathi: { minTpr: 0.09, maxFpr: 0.06 },
  xxe: { minTpr: 1, maxFpr: 0.35 }, hash: { minTpr: 0.52, maxFpr: 0.01 }, redirect: { minTpr: 0, maxFpr: 0.01 },
  codeinj: { minTpr: 0.2, maxFpr: 0.19 }, ldapi: { minTpr: 0.12, maxFpr: 0.01 }, deserialization: { minTpr: 0.22, maxFpr: 0.01 },
  xss: { minTpr: 0, maxFpr: 0.06 }, cmdi: { minTpr: 0, maxFpr: 0.01 }, securecookie: { minTpr: 1, maxFpr: 0.01 }, weakrand: { minTpr: 0, maxFpr: 0.01 },
};

/**
 * The PyGoat (Plan 5, Task 9) commit this validation is pinned to
 * (`git -c core.longpaths=true clone --depth 1
 * https://github.com/adeyosemanputra/pygoat`, 2026-09-22; see
 * task-9-report.md for the ground-truthing session). Overridable via
 * PYGOAT_REF for deliberate re-pinning.
 */
const DEFAULT_PYGOAT_REF = "19d17cc8874861142b330636d068bbde54e86b85";

/**
 * Ground-truthed by reading every `request.GET`/`request.POST`
 * (Django's read API — distinct from Flask's `request.args`/`request.form`,
 * which this pack's v1 sources were originally shaped for) call site (62
 * hits, grepped across the whole repo) intersected with every
 * `os.system`/`subprocess.(call|run|Popen)`/`.execute(`/`eval(`/`exec(`/
 * `requests.get(`/`requests.post(`/`urlopen(`/`hashlib.md5` sink-shaped call
 * site (14 hits, excluding `migrations/`), then tracing each candidate
 * per-line by hand at this ref.
 *
 * FOUR verified TRUE POSITIVE flows, all intra-file/intra-function (no call
 * hop needed — every source and sink below sits in the same function):
 * - `introduction/views.py:460` (`cmd_lab2`) — `val =
 *   request.POST.get('val')` (line 456) -> `eval(val)`. Django source shape.
 * - `introduction/mitre.py:218` (`mitre_lab_25_api`) — `expression =
 *   request.POST.get('expression')` (line 217) -> `eval(expression)`. Django
 *   source shape.
 * - `introduction/views.py:963` (`ssrf_lab2`) — `url = request.POST["url"]`
 *   (line 960) -> `requests.get(url)`. Django subscript source shape.
 * - `dockerized_labs/broken_auth_lab/app.py:86` (`reset_password`) — `token =
 *   hashlib.md5(f"{email}:{datetime.now()}".encode()).hexdigest()`. This one
 *   lab is Flask-shaped (`from flask import ... request`), not Django, but
 *   `py.weak-hash-md5` is a pure pattern rule (no taint precondition, per
 *   base.yaml), so it fires regardless of source shape or framework — no new
 *   source pattern needed for this flow.
 *
 * Two Django source shapes were added to base.yaml to unlock the three
 * Django-framework flows above — `{ pattern: "request.POST.get($X)" }` on
 * `py.code-injection` and `{ pattern: "request.POST[$X]" }` on `py.ssrf` —
 * added ONLY because these specific verified flows need them (not
 * speculatively extended to py.cmd-injection/py.sql-injection, which have no
 * verified PyGoat flow reaching any of their sinks — see near-misses below).
 * Both compiled and matched real PyGoat source via `compilePattern` +
 * `findMatches` before being added (not guessed): `request.POST.get($X)`
 * compiles to a `call` node and matches `request.POST.get('val')`
 * (1 match); `request.POST[$X]` compiles to a `subscript` node and matches
 * `request.POST['url']` (1 match). RED->GREEN fixture lines were added to
 * `packages/rules/python/fixtures/code-injection.py` and `ssrf.py` proving
 * both shapes, and the full suite (452/452, including the whole-pack
 * `runRulesTest` FP-sweep over every other python fixture file) stayed green
 * after the addition — no FP introduced.
 *
 * SIX read-and-recorded NEAR MISSES / blockers, all real vulnerabilities this
 * pack structurally cannot see at v1 (NOT tuned around, NOT added to the
 * expected set):
 * - `introduction/views.py:158` (`sql_lab`) and `introduction/views.py:864`
 *   (`injection_sql_lab`) — TWO classic Django SQL-injection flows:
 *   `name = request.POST.get('name')` concatenated into a raw SQL string,
 *   then `login.objects.raw(sql_query)` / `sql_lab_table.objects.raw(sql_query)`.
 *   SINK-SHAPE GAP: Django's ORM `.objects.raw(...)` call is a different sink
 *   shape than `$CUR.execute($DATA[, ...])` (this pack's only declared
 *   py.sql-injection sink) — the brief authorizes adding Django SOURCE
 *   shapes, not new sinks, so this was recorded rather than added.
 * - `introduction/views.py:427` (`cmd_lab`) and `introduction/mitre.py:242`
 *   (`mitre_lab_17_api`, interprocedural through `command_out`) — TWO command
 *   injection flows via `subprocess.Popen(command, shell=True, ...)`.
 *   SINK-SHAPE GAP: `subprocess.Popen` is not a declared py.cmd-injection
 *   sink (only `os.system`/`subprocess.call`/`subprocess.run`); same
 *   out-of-scope reasoning as the SQL gap above.
 * - `introduction/views.py:588` (`a9_lab2`) — `function_str =
 *   request.POST.get("function")` -> `ImageMath.eval(function_str, img=img,
 *   b=b, r=r, g=g)` (PIL's expression-evaluating `ImageMath.eval`, a real
 *   eval-like sink). DOUBLE SINK-SHAPE GAP: the callee is an attribute
 *   expression (`ImageMath.eval`, not the bare identifier `eval`) AND the
 *   call has 4 arguments against the pack's single-argument `eval($DATA)`
 *   pattern — confirmed by a real-parse probe (`compilePattern` +
 *   `findMatches`) that `eval($DATA)` does not match this call shape at all.
 * - Three `request.GET.get(...)`/`request.GET[...]` call sites
 *   (`introduction/views.py:95,495,1223`) were also traced by hand: none
 *   reach any declared py.* sink (they feed Django ORM `.filter(...)` calls,
 *   an OTP-update flow, and a bare render — none of which are
 *   command/SQL/code/SSRF/hash sinks), so `request.GET.get($X)`/
 *   `request.GET[$X]` were NOT added — no verified flow needs them, per the
 *   brief's per-line-verified-only discipline.
 *
 * Confirmed by an actual whole-repo scan (276 files, 605ms, dist runner):
 * exactly the 4 findings above, on the exact predicted lines, zero
 * unexpected findings anywhere (including zero non-.py findings — pygoat has
 * no vendored third-party JS/PHP/etc. the way WebGoat.NET's jQuery plugin
 * did). Scoped to `*.py` below (matching the WebGoat.NET/InsecureShop
 * precedent) even though, like InsecureShop, this is currently equivalent to
 * whole-repo exactness — the repo has no non-.py source of its own, only
 * markup/config/docs.
 *
 * PLAN 6, TASK 6 RE-RUN (three new python sinks landed in base.yaml:
 * `{ pattern: "$M.objects.raw($DATA, ...)" }` on py.sql-injection,
 * `{ pattern: "subprocess.Popen($DATA, ...)" }` on py.cmd-injection, and
 * `{ pattern: "ImageMath.eval($DATA, ...)" }` on py.code-injection — sink
 * additions only, no new source patterns, per this task's brief). Re-ran at
 * the SAME pinned ref (19d17cc8874861142b330636d068bbde54e86b85). Result: 5
 * findings (*.py) (up from 4), 0 outside — re-ground-truthed all five
 * originally-recorded near-miss flows per-line PLUS grepped and read every
 * OTHER call site of all three new sink shapes across the whole repo (3 more
 * Popen sites, 0 more `.objects.raw` sites, 0 more `ImageMath.eval` sites) to
 * sweep for anything the original near-miss table didn't already predict;
 * the diff against the whole-repo scan confirmed exactly 1 new (ruleId,
 * file) pair and zero count drift on any of the 4 already-expected entries —
 * nothing else moved.
 *
 * ONE of the five near-miss flows flips to TRUE POSITIVE:
 * - `introduction/views.py:588` (`a9_lab2`) — `function_str =
 *   request.POST.get("function")` (line 583) -> `ImageMath.eval(function_str,
 *   img=img, b=b, r=r, g=g)` (line 588). The double sink-shape gap originally
 *   recorded (attribute callee + 4-argument call) is fully closed by the new
 *   sink pattern, and `py.code-injection` already had `request.POST.get($X)`
 *   as a declared source (Plan 5, Task 9) — no source change was needed for
 *   this one. TRUE POSITIVE, verified byte-for-byte against the live clone,
 *   matching the live re-run's reported line 588.
 *
 * FOUR of the five near-miss flows STAND, for a DIFFERENT and more precise
 * reason than originally recorded. This task's brief authorized SINK
 * additions only (no new source patterns), and all four of these flows
 * source from Django's `request.POST.get(...)`, which is NOT a declared
 * source on `py.sql-injection` or `py.cmd-injection` (only on
 * `py.code-injection`/`py.ssrf`, added in Plan 5 Task 9 for the flows
 * already in the expected set). The original "sink-shape gap"
 * characterization is now moot — the sinks exist — the actual, narrower gap
 * is a SOURCE-shape gap on these two specific rules:
 * - `introduction/views.py:150-162` (`sql_lab`) — `name =
 *   request.POST.get('name')` (line 150) -> `sql_query = "..." + name +
 *   "..."` (line 158) -> `val=login.objects.raw(sql_query)` (line 162).
 *   Confirmed live: zero new `py.sql-injection` findings appeared anywhere
 *   in the repo after the ORM `.raw()` sink landed. Real, unmitigated SQLi;
 *   NOT added to the expected set.
 * - `introduction/views.py:858-878` (`injection_sql_lab`) — same shape,
 *   `user = sql_lab_table.objects.raw(sql_query)` (line 878). Same reason,
 *   same verdict.
 * - `introduction/views.py:418-431` (`cmd_lab`) — `domain =
 *   request.POST.get('domain')` (line 418) -> `command =
 *   "nslookup {}".format(domain)` / `"dig {}".format(domain)` (lines
 *   424/426) -> `subprocess.Popen(command, shell=True, stdout=subprocess.
 *   PIPE, stderr=subprocess.PIPE)` (lines 430-434). shell=True IS present on
 *   this call (recorded per the brief's Popen judgment note: a tainted
 *   STRING reaching Popen WITH shell=True is classic shell injection, not
 *   the FP shape the brief warned about), but the flow still does not fire —
 *   `request.POST.get` is simply not wired as a `py.cmd-injection` source.
 *   Real, unmitigated shell injection; NOT added to the expected set.
 * - `introduction/mitre.py:240-242,232-233` (`mitre_lab_17_api`,
 *   interprocedural through `command_out`) — `ip = request.POST.get('ip')`
 *   (line 240) -> `command = "nmap " + ip` (line 241) -> `command_out(command)`
 *   [1-hop] (line 242) -> `subprocess.Popen(command, shell=True,
 *   stdout=subprocess.PIPE, stderr=subprocess.PIPE)` (line 233). shell=True
 *   IS present. Same source-shape reason, same verdict — this one would also
 *   have proven the linker's 1-hop chaining, once/if the source gap closes.
 *
 * A repo-wide sweep of every OTHER call site of the three new sink shapes
 * (not just the near-miss table's four predicted files) confirms no
 * additional ripple, and specifically checks the brief's Popen-without-
 * shell=True FP concern:
 * - `subprocess.Popen`: 3 more call sites exist. `challenge/views.py:50` and
 *   `:81` (`subprocess.Popen(command.split(" "), stdout=subprocess.PIPE)`,
 *   NO shell=True) build `command` from an f-string over `port` (a local int
 *   from `get_free_port`) and `chal.docker_port`/`chal.docker_image` (ORM
 *   model attributes reached via a URL-routed `challenge` kwarg, not any
 *   declared source) — no declared taint source reaches either call, so
 *   correctly silent; `introduction/lab_code/test.py:6`
 *   (`subprocess.Popen(cmd_str, shell=True, ...)`) — `cmd_str = "pwd; ls"` is
 *   a hardcoded constant in a standalone script, not a request handler — no
 *   taint source, correctly silent. NONE of these three had ANY tainted
 *   argument reach them, with or without shell=True, so the brief's
 *   "tainted-STRING-without-shell=True is a potential FP, STOP" condition
 *   was never triggered — there is no live finding to adjudicate as FP here.
 * - `.objects.raw(`: no other call sites exist in the repo besides the two
 *   already-recorded near-miss lines above.
 * - `ImageMath.eval(`: no other call sites exist in the repo besides
 *   `views.py:588` above.
 *
 * Confirmed by the actual whole-repo re-scan (276 files) that produced this
 * re-run's 5/0 split: full suite (`npx vitest run`, 44 files / 461 tests)
 * and `npx tsc -b` stayed green after the three sink additions, and the
 * python fixture-pack sweep (`packages/rules/python/fixtures/{sql-injection,
 * cmd-injection,code-injection}.py`) proves all three new sinks fire on a
 * tainted argument and stay silent on their hardened (constant-argument)
 * counterparts, mirroring this live evidence in miniature.
 */
/*
 * PLAN 8, TASK 6 RE-RUN (credentials / password compare): 48 -> 56. TRUE POSITIVES:
 *   - pygoat/settings.py:25, sensitive_data_lab/settings.py:8 — SECRET_KEY literals;
 *     broken_auth_lab/app.py:8 — app.secret_key literal. py.hardcoded-credential.
 *     (Dropped by the placeholder-alignment follow-up: 'your-secret-key-here' is a placeholder.)
 *   - introduction/views.py:866,870,872 py.hardcoded-credential x3 — seeded
 *     sql_lab_table(password="<md5>") rows ("jack" is under the 6-char floor).
 *   - broken_auth_lab/app.py:41 and introduction/views.py:1200 py.plaintext-password-compare —
 *     users[username]['password'] == password against a plaintext store.
 *   The first run also flagged render_template(..., role=users[u]['role']) as
 *   py.role-from-request (a template variable, not a privilege write): FALSE POSITIVE,
 *   fixed before acceptance (keyword shapes now only on ORM create/update).
 */
/*
 * PLAN 8, TASK 5 RE-RUN (xxe-enabled / unsafe-yaml-load / polymorphic-json / tempfile): 45 -> 48.
 *   - introduction/views.py:259 py.xxe-enabled — TRUE POSITIVE: xxe_parse sets
 *     feature_external_ges True on a SAX parser that parses request.body (the XXE lab).
 *   - introduction/views.py:560 py.unsafe-yaml-load — TRUE POSITIVE: yaml.load(file, yaml.Loader)
 *     on an uploaded file (the A9 lab).
 *   - introduction/lab_code/test.py:23 py.unsafe-yaml-load — TRUE POSITIVE PER RULE: yaml.load(stream)
 *     with no Loader (a local file, but the loader constructs arbitrary objects).
 */
/*
 * PLAN 8, TASK 4 RE-RUN (config-in-code family): 13 -> 45.
 *   REVIEW-FOCUS CAP (>20 from one rule on one target) re-adjudicated: py.csrf-disabled x25
 *   is exactly one finding per @csrf_exempt decorator in the graded files (views.py 15,
 *   apis.py 5, mitre.py 3, playground/A9/{api,archive}.py 1+1 — counted with grep at the
 *   pinned ref); each disables Django's CSRF check on a lab view. TRUE POSITIVE PER RULE.
 *   - introduction/views.py:291,305,319 py.insecure-cookie — TRUE POSITIVE x3:
 *     response.set_cookie('userid', ..., secure=False).
 *   - pygoat/settings.py:30, sensitive_data_lab/settings.py:11 py.debug-enabled — DEBUG = True;
 *     broken_auth_lab/app.py:123 — app.run(..., debug=True). TRUE POSITIVE x3.
 *   - sensitive_data_lab/settings.py:13 py.permissive-hosts — ALLOWED_HOSTS = ['*']. TRUE POSITIVE.
 */
/*
 * PLAN 8, TASK 2 RE-RUN (weak-cipher / static-iv / hardcoded-crypto-key / insecure-random): 11 -> 13.
 *   - introduction/mitre.py:169 py.hardcoded-crypto-key — TRUE POSITIVE: jwt.encode(payload,
 *     'csrf_vulneribility', algorithm='HS256') signs session JWTs with a literal secret.
 *   - dockerized_labs/sensitive_data_exposure/dataexposure/views.py:42 py.insecure-random —
 *     TRUE POSITIVE: generate_api_key() draws API keys from random.choices (the lab's own
 *     comment admits it).
 */
/*
 * PLAN 7, TASK 9 RE-RUN (shared python sources: .get(key, default) forms): 10 -> 11.
 *   - dockerized_labs/insec_des_lab/main.py:36 py.deserialization — TRUE POSITIVE:
 *     request.form.get("serialized_data", "") -> base64.b64decode -> pickle.loads(decoded_data)
 *     ("Intentionally vulnerable deserialization"); reachable once the two-argument .get
 *     source shape landed.
 */
/*
 * PLAN 7, TASK 6 RE-RUN: no PyGoat delta. (transient, fixed before acceptance)
 * dockerized_labs/broken_auth_lab/app.py:67 `users[username] = {...}` matched the first
 * draft's generic `$RESP[$N] = $DATA` response-header sink — a FALSE POSITIVE (a plain dict);
 * py.header-injection / py.cors-reflection now require a response-named receiver.
 */
/*
 * PLAN 7, TASK 4 RE-RUN (path-traversal / file-write rules + nested-function scope fix): 9 -> 10.
 *   - introduction/views.py:927 py.path-traversal — TRUE POSITIVE: ssrf_lab's request.POST
 *     ["blog"] -> os.path.join(dirname, file) -> open(filename, "r") — arbitrary local file read.
 *   - (transient, fixed before acceptance) introduction/views.py:995 py.file-write fired from
 *     cmd_lab's LOCAL `os = request.POST.get('os')` leaking by name into ssti_lab's
 *     `os.path.join(...)` — a FALSE POSITIVE caused by module-level units sharing one name
 *     space across sibling functions. Fixed in the engine (nested function bodies are scopes
 *     for the enclosing walk); the path there is uuid-derived and safe.
 */
/*
 * PLAN 7, TASK 2 RE-RUN (shared python source set: request.POST.get / request.POST[...]
 * now reach EVERY python rule): 5 -> 9. These are exactly the four near-misses the
 * PLAN 6, TASK 6 RE-RUN paragraph recorded as blocked by a SOURCE-shape gap; each
 * re-adjudicated at pinned 19d17cc, all TRUE POSITIVE:
 *   - introduction/views.py:162 — request.POST.get('name') -> sql concat -> login.objects.raw(sql_query)
 *   - introduction/views.py:878 — request.POST.get('name') -> sql concat -> sql_lab_table.objects.raw(sql_query)
 *   - introduction/views.py:430 — request.POST.get('domain') -> re.sub strips only the protocol
 *     prefix (not a sanitizer) -> "dig {}".format(domain) -> subprocess.Popen(command, shell=True)
 *   - introduction/mitre.py:233 — request.POST.get('ip') (line 240) -> "nmap " + ip ->
 *     command_out(command) [1-hop] -> subprocess.Popen(command, shell=True)
 */
/*
 * PLAN 9, TASK 3 RE-RUN (route model): 56 -> 65. The Flask lab apps (dockerized_labs/) have no
 * auth, CSRF or limiter at all: broken_auth_lab POST /register, /reset-password -> py.csrf-missing
 * x2; POST /login, /reset-password -> py.rate-limit-missing x2; insec_des_lab POST /serialize,
 * /deserialize -> py.route-missing-authz x2 and py.csrf-missing x2. TRUE POSITIVE PER RULE.
 * broken_auth_lab GET /dashboard -> py.route-unauthenticated: FALSE POSITIVE PER V1 MODEL (the
 * handler checks the session cookie itself; guard names cannot see handler-internal checks).
 */
/*
 * PLAN 9, TASK 3 RE-RUN (group 2): 65 -> 67. dockerized_labs/broken_auth_lab/app.py:79
 * py.user-enumeration — /reset-password flashes 'Email not found' for unknown accounts: TRUE
 * POSITIVE. uninstaller.py:87 py.toctou-file — os.path.isfile(filename) then os.remove(filename):
 * TRUE POSITIVE PER RULE (low impact).
 */
/*
 * PLAN 9, TASK 4 RE-RUN (python for-loop taint + zip-slip): 67 -> 68.
 * introduction/playground/ssrf/main.py:8 py.path-traversal — apis.py extracts input values from
 * request-submitted HTML, loops over them (for inputs in test_bench1) and passes each to
 * ssrf_lab(), which opens os.path.join(dirname, file): TRUE POSITIVE PER RULE (surfaced by the
 * new for-loop target propagation).
 */
/*
 * PLAN 12, TASK 6 RE-RUN (cookies created without HttpOnly): views.py 3 -> 12 (token, userid, admin,
 * email, auth_cookie, session_id cookies set with no httponly), broken_auth_lab/app.py x2 (session and
 * auth cookies), mitre.py x1 (auth cookie): TRUE POSITIVE PER RULE. The first run also flagged
 * set_cookie(name, None) deletions — excluded (value None / empty) before acceptance.
 */
const PYGOAT_EXPECTED = [
  { ruleId: "py.insecure-cookie", suffix: "dockerized_labs/broken_auth_lab/app.py", count: 2, label: "TRUE POSITIVE PER RULE x2: session / auth cookies without httponly (Plan 12 Task 6)" },
  { ruleId: "py.insecure-cookie", suffix: "introduction/mitre.py", count: 1, label: "TRUE POSITIVE PER RULE: auth cookie without httponly (Plan 12 Task 6)" },
  { ruleId: "py.path-traversal", suffix: "introduction/playground/ssrf/main.py", count: 1, label: "TRUE POSITIVE PER RULE: request-derived loop values reach open(os.path.join(dirname, file)) (Plan 9 Task 4)" },
  { ruleId: "py.user-enumeration", suffix: "dockerized_labs/broken_auth_lab/app.py", count: 1, label: "TRUE POSITIVE: /reset-password answers 'Email not found' for unknown accounts (Plan 9 Task 3)" },
  { ruleId: "py.toctou-file", suffix: "uninstaller.py", count: 1, label: "TRUE POSITIVE PER RULE: os.path.isfile then os.remove on the same path (Plan 9 Task 3)" },
  { ruleId: "py.csrf-missing", suffix: "dockerized_labs/broken_auth_lab/app.py", count: 2, label: "TRUE POSITIVE PER RULE x2: flask POST routes, no CSRFProtect (Plan 9 Task 3)" },
  { ruleId: "py.rate-limit-missing", suffix: "dockerized_labs/broken_auth_lab/app.py", count: 2, label: "TRUE POSITIVE PER RULE x2: /login and /reset-password, no limiter (Plan 9 Task 3)" },
  { ruleId: "py.route-unauthenticated", suffix: "dockerized_labs/broken_auth_lab/app.py", count: 1, label: "FALSE POSITIVE PER V1 MODEL: /dashboard checks the session cookie inside the handler (Plan 9 Task 3)" },
  { ruleId: "py.route-missing-authz", suffix: "dockerized_labs/insec_des_lab/main.py", count: 2, label: "TRUE POSITIVE PER RULE x2: POST /serialize, /deserialize with no auth at all (Plan 9 Task 3)" },
  { ruleId: "py.csrf-missing", suffix: "dockerized_labs/insec_des_lab/main.py", count: 2, label: "TRUE POSITIVE PER RULE x2: flask POST routes, no CSRFProtect (Plan 9 Task 3)" },
  { ruleId: "py.hardcoded-credential", suffix: "pygoat/settings.py", count: 1, label: "TRUE POSITIVE (Plan 8 Task 6): SECRET_KEY literal" },
  { ruleId: "py.hardcoded-credential", suffix: "dockerized_labs/sensitive_data_exposure/sensitive_data_lab/settings.py", count: 1, label: "TRUE POSITIVE (Plan 8 Task 6): SECRET_KEY literal" },
  // dockerized_labs/broken_auth_lab/app.py:8 `app.secret_key = 'your-secret-key-here'` is no longer
  // reported (placeholder alignment follow-up): every pack's hardcoded-credential V now skips
  // placeholder values (your_..., changeme, <...>, ${...}, xxx runs, not supplied / provided / set),
  // the user's decision for parity with js / rb / iac. The value is the Flask docs' placeholder text.
  { ruleId: "py.hardcoded-credential", suffix: "introduction/views.py", count: 3, label: "TRUE POSITIVE (Plan 8 Task 6) x3: seeded password=\"<md5>\" rows" },
  { ruleId: "py.plaintext-password-compare", suffix: "dockerized_labs/broken_auth_lab/app.py", count: 1, label: "TRUE POSITIVE (Plan 8 Task 6): users[username]['password'] == password" },
  { ruleId: "py.plaintext-password-compare", suffix: "introduction/views.py", count: 1, label: "TRUE POSITIVE (Plan 8 Task 6): USER_A7_LAB3[username]['password'] == password" },
  { ruleId: "py.xxe-enabled", suffix: "introduction/views.py", count: 1, label: "TRUE POSITIVE (Plan 8 Task 5): parser.setFeature(feature_external_ges, True) then parseString(request.body) — the XXE lab" },
  { ruleId: "py.unsafe-yaml-load", suffix: "introduction/views.py", count: 1, label: "TRUE POSITIVE (Plan 8 Task 5): yaml.load(uploaded_file, yaml.Loader) — the A9 lab" },
  { ruleId: "py.unsafe-yaml-load", suffix: "introduction/lab_code/test.py", count: 1, label: "TRUE POSITIVE PER RULE (Plan 8 Task 5): yaml.load(stream) with no Loader" },
  { ruleId: "py.csrf-disabled", suffix: "introduction/views.py", count: 15, label: "TRUE POSITIVE PER RULE (Plan 8 Task 4) x15: one per @csrf_exempt lab view" },
  { ruleId: "py.csrf-disabled", suffix: "introduction/apis.py", count: 5, label: "TRUE POSITIVE PER RULE (Plan 8 Task 4) x5: @csrf_exempt API views" },
  { ruleId: "py.csrf-disabled", suffix: "introduction/mitre.py", count: 3, label: "TRUE POSITIVE PER RULE (Plan 8 Task 4) x3: @csrf_exempt lab views" },
  { ruleId: "py.csrf-disabled", suffix: "introduction/playground/A9/api.py", count: 1, label: "TRUE POSITIVE PER RULE (Plan 8 Task 4): @csrf_exempt view" },
  { ruleId: "py.csrf-disabled", suffix: "introduction/playground/A9/archive.py", count: 1, label: "TRUE POSITIVE PER RULE (Plan 8 Task 4): @csrf_exempt view" },
  { ruleId: "py.insecure-cookie", suffix: "introduction/views.py", count: 12, label: "TRUE POSITIVE (Plan 8 Task 4) x3: set_cookie('userid', ..., secure=False); Plan 12 Task 6: +9 cookies set without httponly (token, userid, admin, email, auth_cookie, session_id, cookie)" },
  { ruleId: "py.debug-enabled", suffix: "pygoat/settings.py", count: 1, label: "TRUE POSITIVE (Plan 8 Task 4): DEBUG = True" },
  { ruleId: "py.debug-enabled", suffix: "dockerized_labs/sensitive_data_exposure/sensitive_data_lab/settings.py", count: 1, label: "TRUE POSITIVE (Plan 8 Task 4): DEBUG = True" },
  { ruleId: "py.debug-enabled", suffix: "dockerized_labs/broken_auth_lab/app.py", count: 1, label: "TRUE POSITIVE (Plan 8 Task 4): app.run(host='0.0.0.0', debug=True)" },
  { ruleId: "py.permissive-hosts", suffix: "dockerized_labs/sensitive_data_exposure/sensitive_data_lab/settings.py", count: 1, label: "TRUE POSITIVE (Plan 8 Task 4): ALLOWED_HOSTS = ['*']" },
  { ruleId: "py.hardcoded-crypto-key", suffix: "introduction/mitre.py", count: 1, label: "TRUE POSITIVE (Plan 8 Task 2): jwt.encode(payload, 'csrf_vulneribility', algorithm='HS256') — literal JWT signing secret" },
  { ruleId: "py.insecure-random", suffix: "dockerized_labs/sensitive_data_exposure/dataexposure/views.py", count: 1, label: "TRUE POSITIVE (Plan 8 Task 2): generate_api_key() uses random.choices for API keys" },
  { ruleId: "py.ssrf", suffix: "introduction/views.py", count: 1, label: "TRUE POSITIVE: request.POST[\"url\"] (ssrf_lab2, line 960) -> requests.get(url) (line 963), Django subscript source shape" },
  { ruleId: "py.code-injection", suffix: "introduction/views.py", count: 2, label: "TRUE POSITIVE x2: request.POST.get('val') (cmd_lab2, line 456) -> eval(val) (line 460), Django source shape; AND (Task 6, ImageMath.eval sink) request.POST.get(\"function\") (a9_lab2, line 583) -> ImageMath.eval(function_str, img=img, b=b, r=r, g=g) (line 588)" },
  { ruleId: "py.code-injection", suffix: "introduction/mitre.py", count: 1, label: "TRUE POSITIVE: request.POST.get('expression') (mitre_lab_25_api, line 217) -> eval(expression) (line 218), Django source shape" },
  { ruleId: "py.weak-hash-md5", suffix: "dockerized_labs/broken_auth_lab/app.py", count: 1, label: "TRUE POSITIVE: hashlib.md5(f\"{email}:{datetime.now()}\".encode()) in the (Flask-shaped) password-reset-token lab, pure pattern rule, no source needed" },
  { ruleId: "py.deserialization", suffix: "dockerized_labs/insec_des_lab/main.py", count: 1, label: "TRUE POSITIVE (Plan 7 Task 9): request.form.get(\"serialized_data\", \"\") -> base64.b64decode -> pickle.loads at line 36 — the insecure-deserialization lab" },
  { ruleId: "py.path-traversal", suffix: "introduction/views.py", count: 1, label: "TRUE POSITIVE (Plan 7 Task 4): ssrf_lab request.POST[\"blog\"] -> os.path.join(dirname, file) -> open(filename, \"r\") (line 927), arbitrary local file read" },
  { ruleId: "py.sql-injection", suffix: "introduction/views.py", count: 2, label: "TRUE POSITIVE x2 (Plan 7 Task 2, shared sources): request.POST.get('name') -> concatenated SQL -> login.objects.raw(...) (line 162) AND sql_lab_table.objects.raw(...) (line 878)" },
  { ruleId: "py.cmd-injection", suffix: "introduction/views.py", count: 1, label: "TRUE POSITIVE (Plan 7 Task 2): request.POST.get('domain') -> re.sub protocol strip (not a sanitizer) -> \"dig {}\".format(domain) -> subprocess.Popen(command, shell=True) (line 430)" },
  { ruleId: "py.cmd-injection", suffix: "introduction/mitre.py", count: 1, label: "TRUE POSITIVE (Plan 7 Task 2): request.POST.get('ip') (line 240) -> \"nmap \" + ip -> command_out(command) [1-hop] -> subprocess.Popen(command, shell=True) (line 233)" },
];

export const DEFAULT_RAILSGOAT_REF = "f5951f13089d85c979de09e7da3c8c0fb982f94a";

/*
 * RAILSGOAT. Ground
 * truth established at DEFAULT_RAILSGOAT_REF with an empty expected set: 30 findings in *.rb, every one read
 * and adjudicated per line (30 TP, 0 FP,
 * no rule fix needed). RailsGoat is a test input only: never modified. Notes:
 * - rb.file-write does not fire at app/models/benefits.rb:7 by design: the rule treats `$X.original_filename`
 *   as a sanitizer so an upload's client name is reported once, by rb.file-upload-path (Task 9).
 * - rb.cmd-injection benefits.rb:15 is the 2-hop cross-file flow (traced via full_file_name, argument 2;
 *   since the G7 fix the summary also carries the file.original_filename operand, parameter 0).
 * - Near misses (NOT expected): the analytics SQLi (admin_controller.rb:17 -> analytics.rb:3; needs E4 and
 *   named `scope` lambdas), the RG_IV flow into aes.iv (needs W1.3), admin_controller.rb:45 mass assignment
 *   through locals (rb.mass-assignment is a pattern rule; needs a taint clause), .erb XSS (Phase 3), CSRF /
 *   route rules (Phase 2).
 */
const RAILSGOAT_EXPECTED = [
  { ruleId: "rb.sql-injection", suffix: "app/controllers/users_controller.rb", count: 1, lines: [29], label: "TRUE POSITIVE: User.where(\"id = '#{params[:user][:id]}'\") (string-interpolated SQL)" },
  { ruleId: "rb.mass-assignment", suffix: "app/controllers/users_controller.rb", count: 1, lines: [50], label: "TRUE POSITIVE: params.require(:user).permit!" },
  { ruleId: "rb.role-from-request", suffix: "app/controllers/users_controller.rb", count: 1, lines: [55], label: "TRUE POSITIVE: permit(:email, :admin, ...) lets a user set admin" },
  { ruleId: "rb.deserialization", suffix: "app/controllers/password_resets_controller.rb", count: 1, lines: [6], label: "TRUE POSITIVE: Marshal.load(Base64.decode64(params[:user]))" },
  { ruleId: "rb.xss", suffix: "app/controllers/password_resets_controller.rb", count: 1, lines: [36], label: "TRUE POSITIVE: \"...#{params[:email]}\".html_safe into flash" },
  { ruleId: "rb.weak-hash-md5", suffix: "app/controllers/password_resets_controller.rb", count: 2, lines: [48, 57], label: "TRUE POSITIVE x2: Digest::MD5.hexdigest of the email as the password-reset token" },
  { ruleId: "rb.weak-hash-md5", suffix: "app/models/user.rb", count: 2, lines: [45, 55], label: "TRUE POSITIVE x2: Digest::MD5.hexdigest password hashing (compare and store)" },
  { ruleId: "rb.weak-hash-sha1", suffix: "app/controllers/api/v1/users_controller.rb", count: 1, lines: [42], label: "TRUE POSITIVE: OpenSSL::Digest::SHA1.hexdigest API access token" },
  { ruleId: "rb.open-redirect", suffix: "app/controllers/sessions_controller.rb", count: 1, lines: [26], label: "TRUE POSITIVE: path = params[:url] (line 12) -> redirect_to path" },
  { ruleId: "rb.insecure-cookie", suffix: "app/controllers/sessions_controller.rb", count: 1, lines: [22], label: "TRUE POSITIVE PER RULE: cookies.permanent[:auth_token] = user.auth_token with no httponly (candidate, adjudicated)" },
  { ruleId: "rb.unsafe-reflection", suffix: "app/controllers/api/v1/mobile_controller.rb", count: 2, lines: [10, 17], label: "TRUE POSITIVE x2: params[:class].classify.constantize" },
  { ruleId: "rb.unsafe-reflection", suffix: "app/controllers/benefit_forms_controller.rb", count: 1, lines: [12], label: "TRUE POSITIVE: params[:type].constantize.new(path)" },
  { ruleId: "rb.unsafe-reflection", suffix: "app/controllers/dashboard_controller.rb", count: 1, lines: [16], label: "TRUE POSITIVE: self.try(params[:graph]) calls a request-chosen controller method (found by the ground-truth run)" },
  { ruleId: "rb.path-traversal", suffix: "app/controllers/benefit_forms_controller.rb", count: 1, lines: [13], label: "TRUE POSITIVE: send_file of a path built from params[:name]" },
  { ruleId: "rb.file-upload-path", suffix: "app/models/benefits.rb", count: 1, lines: [7], label: "TRUE POSITIVE: \"#{data_path}/#{file.original_filename}\" -> File.open(..., \"wb+\")" },
  { ruleId: "rb.cmd-injection", suffix: "app/models/benefits.rb", count: 1, lines: [15], label: "TRUE POSITIVE (cross-file, 2 hops, in a block): benefit_forms_controller.rb:58 Benefits.save(file, ...) -> make_backup(..., full_file_name) -> system(\"cp #{full_file_name} ...\")" },
  { ruleId: "rb.hardcoded-crypto-key", suffix: "config/initializers/secret_token.rb", count: 1, lines: [8], label: "TRUE POSITIVE: literal secret_key_base" },
  { ruleId: "rb.hardcoded-crypto-key", suffix: "config/initializers/key.rb", count: 1, lines: [16], label: "TRUE POSITIVE: KEY = \"1234...\" (the AES key of lib/encryption.rb)" },
  { ruleId: "rb.hardcoded-credential", suffix: "config/initializers/constants.rb", count: 1, lines: [2], label: "TRUE POSITIVE: ACCESS_TOKEN_SALT literal, the salt of the API token (candidate, adjudicated)" },
  { ruleId: "rb.static-iv", suffix: "config/initializers/constants.rb", count: 1, lines: [4], label: "TRUE POSITIVE: RG_IV literal, the AES IV of lib/encryption.rb (candidate, adjudicated)" },
  { ruleId: "rb.insecure-cookie", suffix: "config/initializers/session_store.rb", count: 1, lines: [4], label: "TRUE POSITIVE: session_store :cookie_store, ..., httponly: false" },
  { ruleId: "rb.host-header-injection", suffix: "app/controllers/application_controller.rb", count: 1, lines: [15], label: "TRUE POSITIVE: ActionMailer default_url_options[:host] = request.host_with_port" },
  { ruleId: "rb.redos", suffix: "app/controllers/tutorials_controller.rb", count: 2, lines: [23, 57], label: "TRUE POSITIVE x2: nested-quantifier regex literals (the ReDoS lessons; redos_email_safe stays silent)" },
  { ruleId: "rb.cleartext-http-production", suffix: "config/environments/production.rb", count: 1, lines: [2], label: "TRUE POSITIVE: production configure block never enables force_ssl (commented out at :45) (candidate, adjudicated)" },
  { ruleId: "rb.debug-enabled", suffix: "config/environments/mysql.rb", count: 1, lines: [11], label: "TRUE POSITIVE PER RULE: consider_all_requests_local = true in a non-development environment (found by the ground-truth run)" },
  { ruleId: "rb.debug-enabled", suffix: "config/environments/openshift.rb", count: 1, lines: [11], label: "TRUE POSITIVE: consider_all_requests_local = true in the OpenShift deployment environment (found by the ground-truth run)" },
];

/**
 * The target registry: every live-benchmark repo this harness knows how to
 * validate. `cleanSubset: null` means whole-repo set-equality against
 * `expected` (as NodeGoat's does) — in that case `ref` is REQUIRED: a failed
 * pinned checkout is a hard failure, because the exact expected set is only
 * meaningful at that exact ref. `cleanSubset: { label, test }` instead scopes
 * the exactness criterion to the files `test` matches (Express's `lib/`,
 * the framework's shipped source, as opposed to its examples/test dirs which
 * deliberately trigger these rules) — there `ref` is best-effort (a failed
 * checkout falls back to the default branch with a warning, never a
 * failure), because the criterion ("zero findings in the subset") holds for
 * any revision, not just a pinned one. `informational` is the note logged
 * for findings outside the subset when `cleanSubset` is set; it never gates
 * pass/fail.
 */
export const TARGETS = {
  nodegoat: {
    label: "NodeGoat",
    repo: "https://github.com/OWASP/NodeGoat",
    ref: DEFAULT_NODEGOAT_REF,
    analyzers: "sast",
    expected: NODEGOAT_EXPECTED,
    cleanSubset: null,
    informational: null,
  },
  express: {
    label: "Express",
    repo: "https://github.com/expressjs/express",
    ref: undefined,
    analyzers: "sast",
    expected: [],
    cleanSubset: { label: "lib/", test: (f) => /^lib[\\/]/.test(f.file) },
    informational: "examples/test — informational, not gated per Ruling B",
  },
  webgoat: {
    label: "WebGoat",
    repo: "https://github.com/WebGoat/WebGoat",
    ref: DEFAULT_WEBGOAT_REF,
    analyzers: "sast",
    expected: WEBGOAT_EXPECTED,
    // Scoped to the lesson package (see WEBGOAT_EXPECTED's comment for why a
    // subset, not whole-repo exactness like NodeGoat's): WebGoat is a large
    // Spring Boot app (~1230 files) whose non-lesson code (container
    // scaffolding, webwolf, tests) is not the deliberately-vulnerable
    // teaching content this benchmark targets.
    // NOTE: partitionBySubset's predicate is called with the FULL finding
    // object (see packages/cli/src/live-validate-core.ts), not a bare file
    // string — reads `f.file` accordingly, matching Express's `test` above
    // (fixed alongside this entry; see task-4-report.md for how the bug was
    // caught).
    cleanSubset: { label: "lessons/", test: (f) => /^src[\\/]main[\\/]java[\\/]org[\\/]owasp[\\/]webgoat[\\/]lessons[\\/]/.test(f.file) },
    informational: "outside the lessons/ package — informational, not gated",
  },
  govwa: {
    label: "govwa",
    repo: "https://github.com/0c34/govwa",
    ref: DEFAULT_GOVWA_REF,
    analyzers: "sast",
    expected: GOVWA_EXPECTED,
    // Whole-repo exactness, like NodeGoat: govwa is a small deliberately-
    // vulnerable teaching app (20 .go files), not a large production
    // codebase needing a cleanSubset scope.
    cleanSubset: null,
    informational: null,
  },
  dvwa: {
    label: "DVWA",
    repo: "https://github.com/digininja/DVWA",
    ref: DEFAULT_DVWA_REF,
    analyzers: "sast",
    expected: DVWA_EXPECTED,
    // DVWA is deliberately vulnerable across ALL of vulnerabilities/ (61
    // sast findings whole-repo at this ref, spanning many lesson categories
    // this task does not ground-truth) — unlike NodeGoat/govwa, whole-repo
    // exactness would be both impractical to ground-truth and fragile to
    // any unrelated upstream edit. Instead the subset this target grades is
    // the UNION of the two ground-truthed lesson directories
    // (vulnerabilities/exec/, vulnerabilities/sqli/) with the "must stay
    // clean" partition (config/, setup.php — DVWA's install/config surface,
    // confirmed zero findings in the calibration scan). Folding the
    // zero-findings partition into the SAME subset as the graded lessons
    // (rather than leaving it to fall into `outsideSubset`, which is only
    // ever informational) is what actually gates it: any future finding
    // inside config/ or setup.php would show up as an "unexpected finding"
    // against DVWA_EXPECTED and fail the diff, exactly like a regression in
    // the graded lessons themselves would.
    cleanSubset: {
      label: "vulnerabilities/{exec,sqli}/ + config/ + setup.php",
      test: (f) => /^vulnerabilities[\\/](exec|sqli)[\\/]/.test(f.file) || /^config[\\/]/.test(f.file) || f.file === "setup.php",
    },
    informational: "other vulnerabilities/ lesson categories (bac, brute, captcha, csrf, javascript, sqli_blind, weak_id, xss_s) and login.php/view_help.php — informational, not gated (DVWA is deliberately vulnerable there too, but not ground-truthed by this task)",
  },
  "webgoat-net": {
    label: "WebGoat.NET",
    repo: "https://github.com/OWASP/WebGoat.NET",
    ref: DEFAULT_WEBGOAT_NET_REF,
    analyzers: "sast",
    expected: WEBGOAT_NET_EXPECTED,
    // Scoped to .cs files: this task calibrates the C# executor specifically
    // (WEBGOAT_NET_EXPECTED's comment has the full per-rule ground-truthing),
    // and the repo also vendors unrelated third-party client-side JS
    // (jquery.autocomplete*.js) that this pack's js.* rules DO fire on —
    // real findings, but outside this target's scope, exactly like
    // WebGoat (Java)'s lessons/ scoping excludes its own non-lesson
    // scaffolding. Zero .cs findings is the acceptance criterion here (see
    // WEBGOAT_NET_EXPECTED's comment for why it is genuinely, honestly
    // empty at this ref rather than padded).
    cleanSubset: { label: "*.cs", test: (f) => /\.cs$/i.test(f.file) },
    informational: "non-.cs findings (vendored client-side JS) — informational, not gated; out of scope for the C# executor this task calibrates",
  },
  insecureshop: {
    label: "InsecureShop",
    repo: "https://github.com/hax0rgb/InsecureShop",
    ref: DEFAULT_INSECURESHOP_REF,
    analyzers: "sast",
    expected: INSECURESHOP_EXPECTED,
    // Scoped to .kt files: this task calibrates the Kotlin executor
    // specifically (INSECURESHOP_EXPECTED's comment has the full per-rule
    // ground-truthing, including three read-and-recorded known false
    // negatives that are deliberately NOT in the expected set). The repo
    // has no other language's source at all, so in practice this is
    // equivalent to whole-repo exactness at this ref — kept as an explicit
    // *.kt subset anyway, matching WebGoat.NET's *.cs precedent, so the
    // target stays correct if a future ref ever adds non-Kotlin source.
    cleanSubset: { label: "*.kt", test: (f) => /\.kt$/i.test(f.file) },
    informational: "non-.kt findings — informational, not gated; out of scope for the Kotlin executor this task calibrates (none observed at the pinned ref)",
  },
  pygoat: {
    label: "PyGoat",
    repo: "https://github.com/adeyosemanputra/pygoat",
    ref: DEFAULT_PYGOAT_REF,
    analyzers: "sast",
    expected: PYGOAT_EXPECTED,
    // Scoped to .py files: this task calibrates the Python executor
    // specifically (PYGOAT_EXPECTED's comment has the full per-rule
    // ground-truthing, including its "PLAN 6, TASK 6 RE-RUN" paragraph).
    // As of that re-run, FOUR read-and-recorded near misses remain
    // deliberately NOT in the expected set — two Django ORM .raw() SQLi
    // flows and two subprocess.Popen (both WITH shell=True) cmd-injection
    // flows, all four now blocked by a SOURCE-shape gap (request.POST.get
    // is not a declared source on py.sql-injection/py.cmd-injection), not
    // the sink-shape gap originally recorded — the PIL ImageMath.eval flow
    // (originally a double sink-shape gap) flipped to a TRUE POSITIVE once
    // its sink pattern landed. Three request.GET call sites remain traced
    // and confirmed to reach no declared sink. Matches the
    // WebGoat.NET/InsecureShop *.<ext> subset precedent — currently
    // equivalent to whole-repo exactness (pygoat has no non-.py source of
    // its own), kept explicit so the target stays correct if a future ref
    // ever adds non-Python source.
    cleanSubset: { label: "*.py", test: (f) => /\.py$/i.test(f.file) },
    informational: "non-.py findings — informational, not gated; out of scope for the Python executor this task calibrates (none observed at the pinned ref)",
  },
  "juice-shop": {
    label: "JuiceShop",
    repo: "https://github.com/juice-shop/juice-shop",
    ref: DEFAULT_JUICE_SHOP_REF,
    analyzers: "sast",
    expected: JUICE_SHOP_EXPECTED,
    cleanSubset: {
      label: "routes/ + lib/ + frontend/src/app/",
      test: (f) => /^(routes|lib)[\\/]/.test(f.file) || /^frontend[\\/]src[\\/]app[\\/]/.test(f.file),
    },
    informational: "data/static/codefixes/ challenge snippets, scripts/ — informational, not gated",
  },
  dvna: {
    label: "DVNA",
    repo: "https://github.com/appsecco/dvna",
    ref: DEFAULT_DVNA_REF,
    analyzers: "sast",
    expected: DVNA_EXPECTED,
    cleanSubset: null,
    informational: null,
  },
  "owasp-benchmark-java": {
    label: "BenchmarkJava",
    repo: "https://github.com/OWASP-Benchmark/BenchmarkJava",
    ref: DEFAULT_OWASP_BENCHMARK_JAVA_REF,
    analyzers: "sast",
    expected: [],
    cleanSubset: null,
    informational: null,
    scorecard: { csv: "expectedresults-1.2.csv", categoryMap: benchmarkMap("java"), pins: BENCHMARK_JAVA_PINS },
  },
  "owasp-benchmark-python": {
    label: "BenchmarkPython",
    repo: "https://github.com/OWASP-Benchmark/BenchmarkPython",
    ref: DEFAULT_OWASP_BENCHMARK_PYTHON_REF,
    analyzers: "sast",
    expected: [],
    cleanSubset: null,
    informational: null,
    scorecard: { csv: "expectedresults-0.1.csv", categoryMap: benchmarkMap("py"), pins: BENCHMARK_PYTHON_PINS },
  },  railsgoat: {
    label: "RailsGoat",
    repo: "https://github.com/OWASP/railsgoat",
    ref: DEFAULT_RAILSGOAT_REF,
    analyzers: "sast",
    expected: RAILSGOAT_EXPECTED,
    cleanSubset: { label: "*.rb", test: (f) => /\.rb$/i.test(f.file) },
    informational: "non-.rb findings (vendored app/assets JavaScript, Dockerfiles; .erb views are Phase 3) — informational, not gated",
  },
};

/** Runs a command, capturing stdout/stderr. Never throws on a non-zero exit
 * (the CLI legitimately exits 1 when it finds vulnerabilities) — callers
 * check `status`/`ok` themselves. Throws only if the process itself could
 * not be spawned. */
function run(cmd, args, opts = {}) {
  // Only npx is a .cmd shim on Windows and needs a shell to spawn; git and
  // node are real executables and spawn fine (and more safely) without one.
  const needsShell = IS_WIN && cmd === "npx";
  // maxBuffer: a whole-benchmark JSON report (thousands of findings) exceeds the 1MB default.
  // SCANX_HISTORY=off: live validation must never record into a real scan-history database.
  const env = { ...process.env, SCANX_HISTORY: "off", ...(opts.env ?? {}) };
  const r = spawnSync(cmd, args, { encoding: "utf8", shell: needsShell, cwd: REPO_ROOT, maxBuffer: 256 * 1024 * 1024, ...opts, env });
  if (r.error) throw new Error(`failed to spawn ${cmd}: ${r.error.message}`);
  return r;
}

/** Clones `url` at `ref`. Returns true when `ref` was actually checked out
 * (or when no ref was asked for), false when it fell back to the default
 * branch's moving HEAD — which callers whose assertions depend on the pin
 * must treat as a failure, not a warning. */
function cloneRepo(url, dest, ref) {
  if (existsSync(dest)) rmSync(dest, { recursive: true, force: true });
  if (ref) {
    const byBranch = run("git", ["clone", "--depth", "1", "--branch", ref, url, dest]);
    if (byBranch.status === 0) return true;
    // ref is likely a commit sha, not a branch/tag — fall back to a plain
    // shallow clone plus a pinned fetch of that ref.
    if (existsSync(dest)) rmSync(dest, { recursive: true, force: true });
  }
  const plain = run("git", ["clone", "--depth", "1", url, dest]);
  if (plain.status !== 0) throw new Error(`git clone ${url} failed:\n${plain.stderr}`);
  if (!ref) return true;
  const fetched = run("git", ["fetch", "--depth", "1", "origin", ref], { cwd: dest });
  if (fetched.status !== 0) {
    console.warn(`warning: could not fetch ref '${ref}' for ${url}, using default branch HEAD`);
    return false;
  }
  const checkedOut = run("git", ["checkout", "FETCH_HEAD"], { cwd: dest });
  if (checkedOut.status !== 0) {
    console.warn(`warning: could not check out ref '${ref}' for ${url}, using default branch HEAD`);
    return false;
  }
  return true;
}

function buildCli() {
  const built = run("npx", ["tsc", "-b"]);
  return built.status === 0;
}

function runScanCommand(dir, useDist) {
  const distMain = join(REPO_ROOT, "packages", "cli", "dist", "main.js");
  const srcMain = join(REPO_ROOT, "packages", "cli", "src", "main.ts");
  return useDist
    ? run("node", [distMain, "scan", dir, "--analyzers", "sast", "--format", "json"])
    : run("npx", ["tsx", srcMain, "scan", dir, "--analyzers", "sast", "--format", "json"]);
}

/** Runs the CLI against `dir`, preferring the built `dist/main.js` and
 * automatically falling back to `tsx` over the TS source if the dist
 * invocation crashes rather than exiting cleanly (0 = clean/no findings,
 * 1 = findings, both are valid scan outcomes; anything else, or output that
 * isn't parseable JSON, is a crash). Every workspace package's `main`/
 * `exports` now point at its own `dist/*.js` (packaging fix, see
 * packages/*\/package.json and vitest.config.ts's alias, which routes the
 * test suite back to live `src` so building isn't required to run tests),
 * so `dist/main.js` resolves its `@scanx-sec/*` workspace deps at plain-`node`
 * runtime once `npx tsc -b` has run. The tsx path below is now a genuine
 * resilience FALLBACK — used only if `dist/main.js` is missing (no build
 * yet) or somehow fails to produce parseable JSON — not the primary path it
 * used to be; `runner` in this file's results table reports which path
 * actually ran for each target. */
function scanDir(dir) {
  const distMain = join(REPO_ROOT, "packages", "cli", "dist", "main.js");
  const useDist = existsSync(distMain);
  let runner = useDist ? "dist" : "tsx";
  // `start` MUST be taken before the spawn, on every path — moving it after
  // the spawn (fix round 1's bug, fix round 2 review Important) made `ms` on
  // the primary/dist path measure only the JSON.parse call, not the scan.
  let start = Date.now();
  let r = runScanCommand(dir, useDist);
  let parsed;
  try {
    parsed = JSON.parse(r.stdout);
  } catch {
    parsed = undefined;
  }
  let ms = Date.now() - start;
  if (!parsed && useDist) {
    console.warn(`warning: dist/main.js scan of ${dir} did not produce parseable JSON; falling back to tsx`);
    runner = "tsx";
    start = Date.now();
    r = runScanCommand(dir, false);
    ms = Date.now() - start;
    try {
      parsed = JSON.parse(r.stdout);
    } catch {
      parsed = undefined;
    }
  }
  if (!parsed) {
    throw new Error(
      `scan of ${dir} did not produce parseable JSON via dist or tsx (exit ${r.status}):\n` +
        `stdout: ${r.stdout}\nstderr: ${r.stderr}`,
    );
  }
  return { findings: parsed.findings ?? [], summary: parsed.summary ?? {}, ms, runner };
}

/**
 * Vacuity guard (originally Express-specific, generalized here): a subset
 * predicate matching NONE of a target's findings — either because every
 * finding's `file` is an absolute/rooted path (the predicate's
 * root-relative assumption broke) or, less alarmingly, because the subset
 * genuinely contains zero matches this run — is indistinguishable from a
 * healthy "clean" result by count alone. Flag it explicitly so a future
 * path-shape regression fails loud instead of silently reading as
 * "acceptance criterion met".
 */
function suspiciousAllOutOfScope(findings, subsetLabel, targetLabel) {
  if (findings.length === 0) return null;
  const rooted = findings.filter((f) => /^([A-Za-z]:)?[\\/]/.test(f.file));
  if (rooted.length === findings.length) {
    return (
      `all ${findings.length} ${targetLabel} finding(s) have an absolute/rooted 'file' path — ` +
      `the '${subsetLabel}' subset check's root-relative assumption may be broken, not "${targetLabel} is clean"`
    );
  }
  return null;
}

/** Assesses one target's scan result against its registry entry, pushing
 * failure messages (each prefixed with the target's label) and a table row.
 * `name` is the target's registry key (e.g. "nodegoat"), used only to point
 * a maintainer at the exact place to edit when a diff fails (see
 * `expectedSetRef` below). */
function assessTarget(name, target, result, failures, rows, dir) {
  if (target.scorecard) {
    const csvText = readFileSync(join(dir, target.scorecard.csv), "utf8");
    const scores = scoreAgainstCsv(result.findings, csvText, target.scorecard.categoryMap);
    const cells = [];
    for (const [cat, pin] of Object.entries(target.scorecard.pins)) {
      const sc = scores[cat];
      if (!sc) { failures.push(`${target.label}: category '${cat}' has a pin but no scored cases`); continue; }
      const tpr = sc.tpr ?? 0;
      const fpr = sc.fpr ?? 0;
      if (tpr < pin.minTpr) failures.push(`${target.label}: ${cat} TPR ${(tpr * 100).toFixed(1)}% fell below its pinned floor ${pin.minTpr * 100}% (tp ${sc.tp}, fn ${sc.fn})`);
      if (fpr > pin.maxFpr) failures.push(`${target.label}: ${cat} FPR ${(fpr * 100).toFixed(1)}% rose above its pinned ceiling ${pin.maxFpr * 100}% (fp ${sc.fp}, tn ${sc.tn})`);
      cells.push(`${cat} ${Math.round(tpr * 100)}/${Math.round(fpr * 100)}`);
    }
    rows.push({
      repo: target.label, files: result.summary.filesScanned ?? "?", ms: result.ms,
      scanMs: result.summary.durationMs ?? "?", runner: result.runner, findings: `scorecard TPR/FPR%: ${cells.join(", ")}`,
    });
    return;
  }
  // Names the concrete registry entry a maintainer must edit when
  // diffExpected reports an unexpected finding — not just "the expected
  // set", but exactly which field of which file.
  const expectedSetRef = `TARGETS.${name}.expected in scripts/validate-live.mjs`;

  if (target.cleanSubset === null) {
    for (const msg of diffExpected(result.findings, target.expected, expectedSetRef)) {
      failures.push(`${target.label}: ${msg}`);
    }
    rows.push({
      repo: target.label, files: result.summary.filesScanned ?? "?", ms: result.ms,
      scanMs: result.summary.durationMs ?? "?", runner: result.runner, findings: result.findings.length,
    });
    return;
  }

  const { inSubset, outsideSubset } = partitionBySubset(result.findings, target.cleanSubset.test);
  if (target.expected.length === 0) {
    if (inSubset.length !== 0) {
      failures.push(
        `${target.label}: expected zero SAST findings in ${target.cleanSubset.label}, got ${inSubset.length}: ` +
          inSubset.map((f) => `${f.ruleId}@${f.file}:${f.startLine}`).join(", "),
      );
    }
  } else {
    for (const msg of diffExpected(inSubset, target.expected, expectedSetRef)) {
      failures.push(`${target.label}: ${msg}`);
    }
  }
  if (outsideSubset.length > 0 && target.informational) {
    console.log(`${target.label}: ${outsideSubset.length} finding(s) outside ${target.cleanSubset.label} (${target.informational})`);
  }
  const vacuous = suspiciousAllOutOfScope(result.findings, target.cleanSubset.label, target.label);
  if (vacuous) failures.push(`${target.label}: ${vacuous}`);

  // The informational qualifier reuses the registry's own description
  // (target.informational) rather than a hardcoded "informational" literal,
  // so the table row and the console note above stay in sync from one
  // source instead of two copies that can drift.
  rows.push({
    repo: target.label, files: result.summary.filesScanned ?? "?", ms: result.ms,
    scanMs: result.summary.durationMs ?? "?", runner: result.runner,
    findings: `${inSubset.length} (${target.cleanSubset.label}) + ${outsideSubset.length} (${target.informational ?? "outside subset"})`,
  });
}

/** Compares and/or writes `name`'s fingerprint snapshot (see the header's
 * `--fingerprints-out` / `--fingerprints-baseline`), pushing a failure when
 * the baseline is missing or differs. The compare runs BEFORE the write, so
 * even a shared directory (refused by parseLiveArgs) could not compare a
 * snapshot against itself. */
function handleFingerprints(name, target, findings, failures, { fingerprintsOut, fingerprintsBaseline }) {
  if (!fingerprintsOut && !fingerprintsBaseline) return;
  const snapshot = fingerprintSnapshot(findings);
  if (fingerprintsBaseline) {
    const file = join(fingerprintsBaseline, `${name}.txt`);
    const text = existsSync(file) ? readFileSync(file, "utf8") : undefined;
    for (const msg of compareFingerprintBaseline(text, snapshot, file)) {
      failures.push(`${target.label}: ${msg}`);
    }
  }
  if (fingerprintsOut) {
    mkdirSync(fingerprintsOut, { recursive: true });
    const file = join(fingerprintsOut, `${name}.txt`);
    writeFileSync(file, snapshot.length > 0 ? `${snapshot.join("\n")}\n` : "");
    console.log(`${target.label}: wrote ${snapshot.length} fingerprint line(s) to ${file}`);
  }
}

/**
 * Clones, builds once, scans and assesses every target in `names` (registry
 * keys), printing a shared results table and a single pass/fail banner
 * tagged `runLabel`. Returns true iff every target passed. This is the
 * function both the CLI entry point (`--target=`) and
 * scripts/validate-nodegoat.mjs's alias call. `fingerprintsOut` /
 * `fingerprintsBaseline` are the `--fingerprints-*` directories (optional).
 */
export async function runTargets(
  names,
  { runLabel = "validate-live", fingerprintsOut, fingerprintsBaseline } = {},
) {
  const work = mkdtempSync(join(tmpdir(), "scanx-validate-live-"));
  const failures = [];
  const rows = [];

  try {
    console.log(`cloning into ${work} ...`);
    const dirs = {};
    for (const name of names) {
      const target = TARGETS[name];
      if (!target) throw new Error(`unknown target '${name}' (known: ${Object.keys(TARGETS).join(", ")})`);
      const dir = join(work, name);
      dirs[name] = dir;
      const refEnvVar = `${name.toUpperCase()}_REF`;
      const ref = process.env[refEnvVar] || target.ref;
      // Whole-repo exactness targets (cleanSubset === null) depend on the
      // exact pinned commit; a fallback to the moving default branch would
      // turn an upstream edit into a scanner failure, so fail on the pin
      // itself. Subset-scoped targets' criterion holds at any revision, so
      // a failed pin there is only ever a warning (cloneRepo already logs
      // it), matching the original NodeGoat/Express asymmetry exactly.
      const checkedOut = cloneRepo(target.repo, dir, ref);
      if (!checkedOut && target.cleanSubset === null && ref) {
        failures.push(
          `${target.label}: could not check out pinned ref '${ref}'; the exact expected-findings set does not apply to any other revision`,
        );
      }
    }

    console.log("building CLI (npx tsc -b) ...");
    const built = buildCli();
    if (!built) console.warn("warning: npx tsc -b failed; falling back to tsx for scanning");

    for (const name of names) {
      const target = TARGETS[name];
      console.log(`scanning ${target.label} ...`);
      const result = scanDir(dirs[name]);
      assessTarget(name, target, result, failures, rows, dirs[name]);
      handleFingerprints(name, target, result.findings, failures, { fingerprintsOut, fingerprintsBaseline });
    }

    console.log("");
    // "ms" = full child-process wall time (process start + parse/transpile +
    // scan, timed from immediately before the spawn on whichever path
    // actually ran); "scanMs" = the in-process summary.durationMs the scan
    // itself reports, excluding process/tsx startup overhead — the fairer
    // number against the spec's budgets when the tsx fallback is in play.
    // "runner" is which path actually produced the result (dist|tsx).
    console.log("repo      | files | ms     | scanMs | runner | findings");
    console.log("----------|-------|--------|--------|--------|---------");
    for (const row of rows) {
      console.log(
        `${row.repo.padEnd(9)} | ${String(row.files).padEnd(5)} | ${String(row.ms).padEnd(6)} | ` +
          `${String(row.scanMs).padEnd(6)} | ${row.runner.padEnd(6)} | ${row.findings}`,
      );
    }
    console.log("");

    if (failures.length > 0) {
      console.error(`${runLabel} FAILED:`);
      for (const f of failures) console.error(`  - ${f}`);
      process.exitCode = 1;
      return false;
    }
    console.log(`${runLabel}: all acceptance criteria met.`);
    return true;
  } finally {
    if (!process.env.SCANX_KEEP_TMP) rmSync(work, { recursive: true, force: true });
  }
}

/** Exit code for a bad command line (distinct from 1 = a target failed). */
const EXIT_USAGE = 2;

async function main() {
  // Strict: an unknown or malformed flag (e.g. a typo in
  // --fingerprints-baseline) must not run and read as a silent pass.
  const args = parseLiveArgs(process.argv.slice(2), (p) => resolve(p));
  if ("error" in args) {
    console.error(`validate-live: ${args.error}`);
    process.exitCode = EXIT_USAGE;
    return;
  }
  await runTargets(args.targets ?? Object.keys(TARGETS), {
    runLabel: "validate-live",
    fingerprintsOut: args.fingerprintsOut,
    fingerprintsBaseline: args.fingerprintsBaseline,
  });
}

// Only run the CLI when this file is the entry point, not when
// scripts/validate-nodegoat.mjs (or a test) imports it for its exports.
const isMain = resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1] ?? "");
if (isMain) {
  main().catch((e) => {
    console.error(`validate-live: unexpected error: ${e.stack ?? e.message}`);
    process.exitCode = 1;
  });
}
