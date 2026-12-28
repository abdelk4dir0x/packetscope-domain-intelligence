## Summary

<!-- What changed and why? -->

## Evidence

<!-- What observation, capture shape, or issue motivated this change? -->

## Checklist

- [ ] No third-party runtime or test dependencies added
- [ ] No network calls during analysis or tests
- [ ] Outputs remain deterministic
- [ ] New/changed behaviour has positive and benign-case tests
- [ ] `node tools/lint.js` passes
- [ ] `node --test` passes
- [ ] `node --import ./tools/offline-guard.js --test` passes
- [ ] Docs updated (`README.md`, `CHANGELOG.md`, `DECISIONS.md` or `ARCHITECTURE.md` as appropriate)
- [ ] No secrets, key logs or personal data included
