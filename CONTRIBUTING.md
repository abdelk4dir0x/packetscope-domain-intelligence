# Contributing

Thanks for helping improve Packet Dossier. The project is deliberately
dependency-free and offline, so contributions should preserve those properties.

## Ground rules

- No third-party runtime or test dependencies.
- No network calls during analysis or tests.
- Never commit real captures, key logs, secrets, or personal data.
- Keep outputs deterministic: same capture + same config = same result.
- Completed analyses are immutable; settings apply only to future analyses.
- Every bug fix needs a regression test. Never weaken an existing test.

## Local workflow

Use `node` directly (PowerShell `npm` shims may be unavailable):

```powershell
node tools/lint.js
node --test
node --import ./tools/offline-guard.js --test
node tools/acceptance.js
```

Optional checks (require local tools):

```powershell
node tools/cross-verify.js    # needs tshark
node tools/browser-e2e.js     # needs Chrome or Edge
node tools/screenshots.js     # needs Chrome or Edge
```

## Where things live

| Area | Location |
|---|---|
| Parsers / analysis | `src/*.js` |
| Detection rules | `src/detection.js` |
| Storyline engine | `src/storyline.js`, `src/services.js` |
| View models / local UI | `src/ui.js`, `src/ui-server/`, `src/ui-client/` |
| Exports | `src/export.js` |
| Tests | `test/*.test.js` |
| Deterministic fixtures | `fixtures/` |

## Adding a detection rule

1. Add the rule id to `DETECTION_RULES` and document its configuration in
   `src/config.js` and `README.md`.
2. Emit evidence-backed findings with `finding(...)`; never invent a domain or
   address.
3. Add both a positive test and a benign-trap regression.
4. Update `README.md`, `CHANGELOG.md` and `DECISIONS.md`.

## Pull requests

- Keep changes focused and explain the evidence behind them.
- State which tests you ran and their results.
- Update docs for user-visible changes.
- Use the PR template checklist.
