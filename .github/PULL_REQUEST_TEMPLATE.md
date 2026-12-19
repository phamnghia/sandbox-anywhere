## Summary

<!-- Briefly describe what this PR changes and why. -->

## Related Issue

<!-- Fixes #123 / Closes #123 (if applicable) -->

## Type of Change

- [ ] `feat` (new feature)
- [ ] `fix` (bug fix)
- [ ] `refactor` (code restructure with no behavior change)
- [ ] `docs` (documentation / website)
- [ ] `test` (tests only)
- [ ] `chore` (CI, dependencies, build tooling)

## Verification Checklist

- [ ] `bun run typecheck` passes
- [ ] `bun test` passes
- [ ] If touching isolation, proxy, auth, or redaction: regression tests added/updated (`tests/isolation-escape.test.ts`, `tests/security-regressions.test.ts`, `tests/redaction.test.ts`)
- [ ] If touching CLI flags or public APIs: updated `README.md` docs
- [ ] No secrets, `.sqlite` files, or local audit logs committed

## Security Impact

<!-- Note any change to OS isolation, network policy, token verification, or secret redaction. Write "None" if not applicable. -->
