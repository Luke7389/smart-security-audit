# Notice

This project contains a modified copy of the `security-audit` skill by Cloudflare, Inc.

- Original repository: https://github.com/cloudflare/security-audit-skill
- Original commit: `ff8913ca900023b4b50b7d0db54fb9c321d7d29f` (2026-12-17)
- Original folder: `skills/security-audit/`, stored here as `skills/smart-security-audit/`
- Licence: MIT, Copyright (c) 2025-2026 Cloudflare, Inc. (see [LICENSE](LICENSE))

This project is not made or endorsed by Cloudflare. "Cloudflare" is used only to name the origin of the files.

The first commit of this repository holds the original files without a change, so `git diff <first commit> HEAD` shows every modification.

## Files added by this project

- `skills/smart-security-audit/BEYOND-SAST.md`
- `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `.gitignore`, `README.md`, `NOTICE.md`

## Files changed by this project

All paths are below `skills/smart-security-audit/`, except `LICENSE`.

| File | Change |
|------|--------|
| `LICENSE` | A second copyright line for the additions |
| `SKILL.md` | Skill name, default output folder, `rules.local.md` line, address of the container kit, a section on what pattern matching misses, `BEYOND-SAST.md` in phase 2 |
| `ATTACK-CLASSES.md` | `BEYOND-SAST.md` in the list of class files |
| `RECONNAISSANCE.md` | Two reconnaissance questions and the result of the applicability checks |
| `HUNTING.md` | A paragraph on the error paths of a security decision |
| `VALIDATION-AND-REPORTING.md` | Library review notes, the class list, and a limits statement in `REPORT.md` |
| `WEB-PROTOCOL-AND-AUTH.md`, `PROTOCOLS-RPC-AND-MESSAGING.md`, `SUPPLY-CHAIN-AND-RELEASE.md` | References to classes of `BEYOND-SAST.md` |
| `UNIT-REVIEW.md` | How a unit gets `BEYOND-SAST.md` |
| `attack-classes.cjs` | `BEYOND-SAST.md` as a companion file that never displaces another one |
| `attack-classes.test.cjs`, `validate-coverage-ledger.test.cjs` | One added test each |
| `deps/scan-deps.cjs`, `diff-review/gate.cjs`, `unit-review/merge-units.cjs` | The name that the tool gives in requests and in SARIF files |
| `diff-review/gate.test.cjs`, `unit-review/merge-units.test.cjs` | The same name in the expected values |
| `diff-review/examples/github-actions.yml`, `diff-review/examples/gitlab-ci.yml`, `unit-review/examples/github-actions.yml`, `unit-review/examples/gitlab-ci.yml`, `examples/sparse-checkout/README.md` | Paths and repository name |

## Files of the original repository that are not here

`README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `.github/`, `.gitignore`, `.dockerignore`, `bench/`, and `containers/`. The skill does not need them to run.
