# Rule authoring

A rule pack is a YAML file with a `rules:` list, discovered from
`@scanx-sec/rules` (built in) and `<scanned repo>/.scanx/rules/**` (repo-local):

```yaml
rules:
  - id: js.cmd-injection
    severity: critical
    languages: [typescript, tsx, javascript]
    cwe: CWE-78
    owasp: "A03:2021"
    message: User-controlled data reaches child-process execution
    fix: Use execFile with an argument array instead of exec with a string.
    taint:
      sources:
        - { pattern: req.query.$X }
      sinks:
        - { pattern: "exec($DATA)" }
        - { pattern: "exec($DATA, ...)" }
      sanitizers:
        - { pattern: "shellEscape($DATA)" }
```

A plain (non-taint) rule uses a top-level `pattern`/`pattern-not` instead of
a `taint:` block — or `pattern-either:`, a list of `{ pattern, pattern-not? }`
entries where any entry matching reports (a node several entries match is
reported once; an entry that only parses in some of the rule's languages, such
as a TypeScript type annotation in a rule that also covers JavaScript, is
skipped quietly elsewhere). `constraints` can further restrict a metavariable
capture (`matches` a regex, `is-not-literal`, or `not-shape: [function, object]`
— the capture is not a function value such as a lambda or method reference, nor
an object creation of a non-text type such as `new Command(id)`; `new String(...)`
/ `new StringBuilder(...)` are text. The shapes come from the language executor,
and a language without them never vetoes); for a taint rule, constraints are
checked against the **sink** clause's captures only.

A `pattern-either` entry may carry its own `if-project-contains` (the entry
reports only when some file of the project matches one of the patterns; the
rule's constraints apply to them), e.g. `java.csrf-disabled` reports a
stateless filter chain only when the project carries a token in a cookie.

Taint does not flow through **non-value positions** the language executor
declares (Java): a ternary's condition, comparisons, `instanceof`, library
boolean calls (`equals`, `isEmpty`, ...), size calls (`size`, `length`, ...).
`taint.scalar-taint: true` turns that off for a rule about scalar request data
(an allocation size, a request-chosen role) and also keeps typed-scalar
parameters (`@RequestParam int n`, `UUID id`) as sources, which are otherwise
not sources.

**Call summaries** (Java). Every named function is summarized once per file,
independently of any rule: which parameters can reach its **returned value**, and
which it **guards**. A call whose callee's returned value does not depend on the
tainted argument is clean through it — a WHERE builder that appends only literal
fragments and pushes the request's values into a bind list (`where(f, args)`)
returns constant SQL, while `buildWhere(name)` returning `"... '" + name + "'"`, or
appending `name` to a `StringBuilder` it returns, still taints. The summaries stay
tainted whenever they cannot account for a value: a compound assignment (`s += p`)
adds, an assignment under a branch, loop or switch adds (loops are walked to a fixed
point), a call may change its receiver and any object argument (`addWhere(sb, p)`)
unless the executor knows it as read-only, a field write changes the object (`return
this`), aliases (`a = sb`) change together, a lambda carries what it captures, and
variadic arguments reach the last parameter. Calls resolve in the file first
(receiverless / `this` calls, and calls on a same-file class) — never a method a
subclass may override (not private / static / final in an extensible class), which
is decided across files with its overrides — else across files once every file has
reported, through the receiver's declared type (a field, local, parameter or static
call). An unknown or library callee keeps the conservative answer, and the linker
never narrows a receiverless call (a static import, an outer class's method); an
anonymous class's methods match every type. A request-bound parameter (or a callee
parameter, outside `scalar-taint` rules) whose type the project declares as an `enum`
carries no payload. Rule options:

- `taint.lookups: clean | source` — a stored-data LOOKUP (`jdbc.query(...)`,
  `queryFor*`, `repo.find*(...)`, `get*ById`; executor-defined, or the anchored
  `sast.lookupCalls`) returns stored data: `clean` (java.sql-injection — finding a
  row with request data is not SQL injection) or `source` (java.sql-injection-stored
  — the second-order half, medium). A lookup counts as clean only on a library /
  unknown receiver or a project method with no body (a repository interface); a
  project helper named `findFilter(p)` whose result carries `p` still taints.
- `taint.guards: [allowlist, pattern, egress]` — a **guard** call in statement
  position clears the name (or the expression) it vets until the end of its block:
  - `allowlist`: the function checks the parameter against a CONSTANT collection —
    inline literals (`Set.of("a", "b").contains(t)`) or a same-file `static final`
    field built from literals and collection factories that is immutable
    (`Set.of`, `Map.ofEntries`) or private and never changed in the file — or parses
    it with a JDK parser (`Integer.parseInt(t)`, `UUID.fromString(t)`) or the
    `valueOf` of a type the project declares as an enum, and throws on failure;
  - `pattern`: `t.matches(RE)` with a literal (or `static final` string constant)
    CLOSED pattern: character classes and literals of identifier characters, `\d`,
    `\w`, groups and quantifiers — never `.`, a negated class, `\S` / `\W`, a
    quote, `/` or `:`. White space (`\s`, a space) is accepted only in a pattern of
    fixed words, where every other free choice is a digit
    (`\d{1,4}\s*(hours?|days?)`): beside a class of letters or `\w` it would let the
    text spell SQL of its own (`1 or 1`). It vets an identifier (SQL, a command),
    never a URL or a path: java.ssrf, open-redirect and path-traversal do not accept it;
  - `egress`: an outbound target's host vetted by a private-address check
    (`isSiteLocalAddress()`, ... — directly, or through a value a function performing
    one produced) in the condition of an `if` whose failure branch throws
    (`guard.requireSafeTarget(url, CTX)`).

  The check must dominate every exit of the guard: no normal `return` before it, not
  under another branch, and inside the guard a try's catch clauses must THROW (one
  that returns lets the call succeed unchecked). Delegation is followed
  (`validateTable(t)` -> `Catalog.validateTable(t)`; a value derived from the
  parameter only to an egress check). On the CALLER's side a try whose every catch
  throws or returns extends the guard past the try, and an `if` whose failure branch
  throws or returns after an allow-list or pattern check guards the code after it. A
  name-only check (`validateNotBlank(t)`) is not a guard. A guard whose result is used
  (`URI target = guard.requireFetchable(url)`) returns only what it vetted.

  A helper that RETURNS what it checked instead of throwing is clean through its
  result, for a rule that accepts the kind of check: `if (ALLOWED.contains(col))
  return col; return "name";`, the same with the failure branch first
  (`if (!key.matches("[a-z_]+")) return "id"; return key;`), in this file or another.
  The check must be on the bare local or parameter the return reads, and the name
  must not occur again between the check and the return. Called as a statement such
  a helper vets nothing: it does not throw.

Constraints may also test a capture's declared type: `type-matches: REGEX` (the type
of a variable, parameter, field or `this`'s class; the capture's text when the type
cannot be read) — java.role-from-request reports `role` / `accessLevel` only on a
user-like object (`UserAccount user; user.setRole(r)`), never on a vendor contact's
job title.

```yaml
sast:
  taintGuards:            # guard METHOD names per rule category (rule id after the language), when a guard
    ssrf: [requireSafeTarget]   # is not summarized as one (its checks live in a library, say). Default: none;
                          # a category no loaded rule has is warned about.
  # lookupCalls: 'query|queryFor\w+|find\w*|get\w*ById'   # anchored; replaces every executor's lookup names
  # lookupCalls: { java: 'find\w*|query\w*' }            # ... or per language
  # summaryRounds: 4      # fixed-point rounds of the per-file summaries (1-50)
```

Context operators (Plan 9) take a pattern or a list of patterns, on a rule or
on a `pattern-either` entry (for a taint rule they filter the sink):

- `pattern-inside` / `pattern-not-inside` — some ancestor of the match, up to
  its enclosing function, does / does not match one of the patterns
  (`pattern-not-inside: ["if ($E.IsDevelopment()) { ...; }", "if ($E.IsDevelopment()) $S;"]`);
- `function-contains` / `function-not-contains` — some node anywhere in the
  enclosing function does / does not match (`function-not-contains:
  ["http.MaxBytesReader(...)"]` — however deeply the call is nested);
- `file-contains` / `file-not-contains` — the same over the whole file (an
  import, a class annotation, a same-file definition).

A taint rule's context operators filter every sink. To scope one to a single
sink, put it on that `taint.sinks` entry — it then filters that sink clause
alone (on a source or sanitizer entry it is not applied, and the loader warns):

```yaml
      sinks:
        - pattern: "$BFS($DATA, ...)"   # a bare readFile(...) is the fs one only when imported from fs
          file-contains: ['import { ..., $BFS, ... } from "fs/promises"']
```

The match's metavariables are pre-bound in every context pattern, so
`pattern: open($P)` + `function-contains: os.path.exists($P)` requires the
same `$P`. In a block, `...;` (or `...` in Python, Kotlin and Go) is
zero-or-more statements in every supported grammar. These operators look at
syntax only: a hardening call inside a conditional branch still counts.

Declaration-level patterns: an annotation or attribute on its own
(`@CrossOrigin(origins = "*")`, `[IgnoreAntiforgeryToken]`) matches wherever it
is applied, and a Java method pattern may start with `@...` for "any
annotations and modifiers" (`@... void checkServerTrusted($T1 $A, $T2 $B) {}`).
An empty `{}` in a pattern also matches a body that holds only comments.

## Route rules

A `route:` rule matches HTTP routes from the route model (express, flask /
fastapi / django, spring, gin / net/http, laravel and asp.net core, including
minimal APIs) instead of a code pattern:

```yaml
  - id: js.rate-limit-missing
    ...
    route:
      methods: [POST, PUT]
      path-matches: 'login|sign-?in(?!g)|reset'   # case-insensitive
      requires-guard: 'rate|limit|throttle'        # a middleware / decorator / annotation name
    unless-project-contains:
      - "$APP.use(rateLimit(...))"
```

`frameworks`, `methods`, `path-matches` / `path-not-matches`, `requires-guard`
/ `forbids-guard` (regexes over guard names: middleware arguments, decorators,
annotations, chained `.middleware(...)` / `.RequireAuthorization()` calls,
scoped `app.use(path, mw)`; a generic installer such as Slim's `->add(...)` is
named by what it adds: `->add(new AuthMiddleware())` is the guard `AuthMiddleware`) and `handler-contains` / `handler-not-contains`
(patterns inside the handler) all have to hold. `unless-project-contains`,
on any rule, drops every finding of the rule when some file of the scanned
project matches one of its patterns — how a globally installed guard silences
per-route findings. `if-project-contains` is the opposite precondition: the
rule keeps its findings only when some file of the project matches one of its
patterns (C# `csrf-missing` requires cookie authentication, `$S.AddCookie(...)`).
Both are judged over the whole scanned project (each fixture file is its own
project in `scanx rules test`). These rules are heuristics: a guard is
recognised by its name, not by what it does.

Any rule can declare `group: { by: project | file, title: "..." }`. Its findings
are still reported one by one (fingerprints, baselines and suppressions are
per finding), but the console prints them under one heading per root cause —
per project, or per file — and JSON adds a `groups` list (`key`, `ruleId`,
`title`, `by`, `severity`, `count`, `fingerprints`) while each grouped finding
carries its `group` (JSON `groups[].members` gives each member's location); SARIF
marks each result with `properties.group`. The route heuristics group per project (a global guard is the
fix), `idor-candidate` per file (one group per controller).

## View rules (Razor / Web Forms)

A `view:` rule (languages `razor` and / or `aspx` only) matches the spans a view
executor reports instead of code. A clause, or a list of clauses (any of them):

```yaml
  - id: cs.view-url-attribute
    languages: [razor, aspx]
    view:
      kind: [encoded]              # encoded | raw | bind | block | directive | form (any of)
      context: [url-attribute]     # html | attribute | url-attribute | event-attribute | script | style
      data: { attrStart: true }    # every key equals the span's data (strings case-insensitive)
      text-not-matches: '^\s*Url\s*\.'   # the span text as written (case-sensitive regex)
```

`directive: { name, attr, value }` matches a Web Forms `<%@ Page ... %>` directive
(case-insensitive regexes on the directive name and the attribute value). A C#
rule that makes no sense on view code (route and controller heuristics) opts out
with `views: false`. Fixture markers in views go in comments: `@* expect-finding: … *@`
and `<%-- expect-finding: … --%>`.

## Keypath rules (config files)

A `keypath:` rule checks values in YAML, JSON (comments allowed), TOML,
Dockerfiles, XML and Java .properties instead of matching code:

```yaml
  - id: iac.debug-config
    ...
    languages: [yaml, json]
    keypath-either:
      - { path: server.error.include-stacktrace, equals: always, file-matches: '(^|/)application[^/]*\.ya?ml$' }
      - { path: "**.securityContext.privileged", equals: true, also: [{ path: apiVersion }] }
      - { path: USER, absent: true, languages: [dockerfile] }
```

A path is dot-separated keys, with `*` (any one key), `[*]` (any list item), `[-1]` (the last item),
`**` (any depth) and `"quoted.keys"`; a key written with dots
(`server.error.include-stacktrace: always`) matches the same path as the
nested form. Conditions: `equals` (the value's text), `matches` /
`not-matches` / `key-matches` / `trail-not-matches` (case-insensitive regexes; the last tests the keys above the value), `absent` (report
a document with no such value, at the document's first line), and `also`
(clauses that must hold in the same YAML document). `keypath-either` lists
alternatives, each optionally limited to some `languages` or to files matching
`file-matches` (also available rule-wide). A Dockerfile is read as its final
build stage, with each instruction a list of its arguments (`USER[*]`).

## Route-handler parameters as sources

Where the language executor declares how a framework binds request data to
handler parameters (ASP.NET Core actions, Spring / Kotlin handlers, Flask /
FastAPI / Django views), every parameter of a route handler is a taint source
for each rule that inherits its pack's sources — model binding needs no read
in the body. Injected services (`[FromServices]`, `CancellationToken`,
`HttpContext`, `ILogger`, `@AuthenticationPrincipal`, FastAPI `Depends(...)`
and the like) are excluded by the executor. A rule with
`inherit-sources: false` opts in explicitly:

```yaml
    inherit-sources: false
    taint:
      sources:
        - { route-params: true }
```

A source may also taint the **address arguments** of a call instead of its
result (Go `rows.Scan(&name)`): `{ pattern: "$R.Scan(...)", taints: address-args }`.

## Annotated parameters as sources

A `taint.sources` entry may name an **annotation a function parameter
carries** instead of an expression shape — the framework-binding case, where
a controller method is an entry point and nothing in its body reads the
request:

```yaml
    taint:
      sources:
        - { pattern: "request.getParameter($X)" }
        - { param-annotation: RequestParam }   # @RequestParam String q
```

Every parameter carrying that annotation is tainted at the function's entry,
so it reports a sink in the same method and also seeds cross-file linking
into whatever it is passed to. Three things to know:

- the name is **bare** (`RequestParam`, not
  `org.springframework.web.bind.annotation.RequestParam`) and matching is by
  name, so it cannot tell two same-named annotations from different packages
  apart; a package-qualified name gets a lint warning and never matches;
- the clause is valid **only** inside `taint.sources` — in `sinks`,
  `sanitizers`, `extends-sources` or as a rule-level key it is a hard load
  error;
- support is per language (`LanguageSupport.paramAnnotationSpec`; Java
  today). A rule using it for a language without that support still loads —
  its other sources keep working — and gets one lint warning saying the
  clause is inert there.

Two grammar-driven gotchas worth knowing before writing a rule, both
documented on `PatternClause` in `packages/rules-engine/src/schema.ts`:

- **`$UPPERCASE` is always a metavariable**, in every language, including
  ones where `$NAME` is also valid source syntax (PHP variables, Kotlin
  string-template interpolation `"...$ID"`). A rule for one of those
  languages cannot pattern-match a literal `$UPPERCASE`-shaped variable or
  interpolation — the loader emits one informational lint warning per rule
  that hits this (gated by that language's `LanguageSupport.metavarSigilCollides`
  flag, not a hardcoded language check). PHP superglobals (`$_GET`, `$_POST`,
  ...) are unaffected — they start with `_`, not an uppercase letter.
- **A standalone `...` means "zero or more remaining arguments"**
  (`f($X, ...)`), uniformly in every supported grammar: `f($X, ...)` matches
  `f(a)`, `f(a, b)` and `f(a, b, c)` alike, so a rule needs one clause per
  sink shape, never one per call arity. A grammar that wraps each call
  argument in its own node (Kotlin's `value_argument`, C#'s `argument`)
  parses the ellipsis inside that wrapper rather than as a direct child of
  the argument list; that language's executor declares the wrapper type in
  `LanguageSupport.argWrapperTypes`, which is the only thing the matcher
  needs to read the ellipsis through it — not a rule author's concern, and
  not a reason to write exact-arity companion clauses (see
  `packages/rules/kotlin/base.yaml`'s single `$DB.rawQuery($DATA, ...)`
  clause, which used to need a 3-arg/1-arg pair before this landed). A
  NAMED argument (Kotlin's `f(x = v)`) is not matched positionally by a
  value pattern.
- **Several ellipses in one list search** (Plan 8): `f(..., verify=False, ...)`,
  `({ ..., secure: false, ... })`, `tls.Config{..., InsecureSkipVerify: true, ...}`,
  `[..., 'verify' => false, ...]` and `@...\n@csrf_exempt\n@...\ndef $F(...): ...`
  find the element at any position (`...` also works as a `{...}`/`[...]`
  element and a `@...` decorator slot). The LAST ellipsis of a list stays
  anchored (it consumes exactly what the rest of the pattern leaves over); an
  earlier one tries each split in turn, and the rule's `constraints` veto a
  split whose bindings they reject — so `{..., $N: $V, ...}` with a
  constraint on `N` finds the member the constraint wants. Source comments
  inside a list are skipped. Binary patterns compare the operator
  (`$A == $B` does not match `$A + $B`).

Validate a pack with `scanx rules lint [path]`; check its fixtures'
`// expect-finding: <ruleId>` annotations against what the engine actually
finds with `scanx rules test [path]`.

