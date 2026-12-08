# Security policy

## Reporting a vulnerability

Please report vulnerabilities in scanx privately, not in a public issue.

Use GitHub's private vulnerability reporting: on the repository page open
**Security → Report a vulnerability**
(<https://github.com/DevLink-Tech-Academy/scanx/security/advisories/new>).

Include what you found, how to reproduce it, the scanx version or commit, and
the impact you expect. You should get a reply within a few working days.

## What counts

In scope, for example:

- code execution, path traversal or file disclosure caused by scanning a
  hostile repository,
- bypasses of the queue's repository allowlist or webhook authentication,
- leaks of tokens, database credentials or SMTP credentials,
- privilege escalation between the scan-history database roles.

Not a security issue (open a normal issue instead):

- a missed finding or a false positive in a rule,
- findings scanx reports in its own test fixtures, which are vulnerable on
  purpose (`packages/*/test/fixtures`, `packages/rules/*/fixtures`).

## Supported versions

scanx is pre-1.0. Fixes are made on the default branch only.
