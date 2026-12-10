# Contributing to scanx

Thanks for helping. Bug reports, false-positive / false-negative reports, new
rules and code changes are all welcome.

## Getting set up

Node `>=20` and git are required.

```sh
git clone https://github.com/DevLink-Tech-Academy/scanx.git
cd scanx
npm install
npm run build      # tsc -b
npm test           # vitest; builds dist/ once before the first test
```

Most scan-history tests need a database and are skipped by default. Run them
either way:

- `SCANX_TEST_DB=embedded npx vitest run packages/history` uses the built-in
  database in a throwaway directory: no server needed.
- `SCANX_TEST_DB_URL=postgres://...` uses a PostgreSQL server, and also
  enables the tests that need one (the queue, roles, read-only sessions).
  Never point it at a database you care about: the tests create and drop
  schemas.

## Reporting a false positive or a missed finding

Open an issue with:

- the rule id (for a false positive) or the vulnerability class (for a miss),
- the smallest code sample that reproduces it,
- the language and, where it matters, the framework and version.

Please do not paste proprietary code. Reduce it to a neutral sample first.

## Changing or adding rules

Rules live in `packages/rules/<language>/` as YAML, each with fixtures in
`fixtures/`. [docs/rule-authoring.md](docs/rule-authoring.md) describes the format.

- Every rule needs a fixture with at least one `// expect-finding: <ruleId>`
  line and at least one safe variant that must stay silent.
- `scanx rules lint [path]` validates a pack; `scanx rules test [path]` checks
  the fixtures' annotations against what the engine finds.
- `docs/coverage.md` is generated. After changing `packages/rules/families.yaml`
  run `npm run build && npm run gen:coverage` and commit the result.
- Precision comes first: a rule that adds findings should be checked against
  real code. `npm run validate:live` runs the pinned vulnerable-by-design
  applications (needs network and git).

## Changing code

- TypeScript, strict, NodeNext ESM. `npm run typecheck` must pass.
- Add or update tests with the change; `npm test` must pass.
- Keep a pull request to one topic, and describe what changed and why.
- Add a line to `CHANGELOG.md` under "Unreleased" for anything a user would notice.

## Security issues

Do not open a public issue for a vulnerability in scanx itself. See
[SECURITY.md](SECURITY.md).

## License

By contributing you agree that your contribution is licensed under the
Apache License, Version 2.0 (see [LICENSE](LICENSE)).

## How the build and tests fit together

- Every package's `package.json` points `main` / `exports` / `bin` at its
  compiled `dist/`, so the built CLI runs under plain `node` with no
  TypeScript loader.
- Unit tests do not use `dist/`: `vitest.config.ts` aliases every `@scanx-sec/*`
  import to that package's `src/`, so tests always run the working tree.
- A few tests spawn the CLI as a real subprocess and do need `dist/`. It is
  built once in `vitest.global-setup.ts` before any test file runs, so
  `npx vitest run` is safe on a fresh clone.
- The packages are not on npm yet; users install from source. When they are
  published, it is under the `@scanx-sec` scope with
  `node scripts/publish.mjs` (maintainers only). The unscoped `scanx` package
  on npm is an unrelated project.
- On a slow or busy machine a few tests that spawn git can time out when run
  fully in parallel; `npx vitest run --maxWorkers=2` avoids that.
