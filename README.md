# smart-security-audit

This is a modified version of [Cloudflare's security-audit-skill](https://github.com/cloudflare/security-audit-skill). It is not made or endorsed by Cloudflare. It adds one file of review procedures, `BEYOND-SAST.md`, for defects that pattern-based static analysis misses, and the changes that make the workflows of the skill use it.

It is a Claude Code plugin with one skill. The skill is defensive: it reads source code, looks for places where a real trust boundary can be crossed, and reports each one with its evidence and a fix.

Use it only on code that you own or are authorised to test.

## What is added

`BEYOND-SAST.md` holds six classes. Each has an applicability check, a method, a way to prove a finding, and grading rules:

- parser differentials: two components read the same input differently;
- gaps between the code and the specification that it implements (OAuth, JWT, cookies, CORS, TLS, robots.txt), compared section by section;
- business invariants and state machines;
- concurrency, time-of-check to time-of-use, and idempotency;
- review of what a third-party library itself does;
- cryptographic misuse that shows only across several calls.

The rest of the changes:

- The six-phase audit asks for these classes during reconnaissance, hunting, and reporting. Its report must state what the audit cannot rule out.
- Every hunter of the six-phase audit follows the error paths of each security decision.
- A unit review or a diff review gives a reviewer a section of `BEYOND-SAST.md` only when there is room beside Cloudflare's own sections. It never replaces one of them.
- The skill reads your own `rules.local.md`, when you have one.

[NOTICE.md](NOTICE.md) names the exact Cloudflare commit and every file that this project changed or added.

## Install as a plugin

In Claude Code:

```
/plugin marketplace add Luke7389/smart-security-audit
/plugin install smart-security-audit@smart-security-audit
```

## Install by copying the folder

Copy `skills/smart-security-audit/` to `~/.claude/skills/` (all projects) or `.claude/skills/` (one project), then restart Claude Code.

If Cloudflare's `security-audit` skill is installed too, both answer the same requests. Name the one that you want, or remove one.

## Use

Start Claude Code outside the repository that you want to review, and give it the path:

```
security audit the codebase in ~/src/my-service
security review of this branch against main
write a threat model file for this repository
```

The skill chooses a workflow from the request:

- **Guidance**: a security question or a focused review. It writes no audit files.
- **Diff review**: one change, one agent.
- **Unit review**: the default full audit. One read-only agent for each group of about 12 files, then a second check and further passes. It runs no code from the repository.
- **Six-phase audit**: a coverage ledger and independent verifiers. It runs code from the repository only inside a sandbox with no external network.

Before a full audit, the skill shows the steps, the number of agents, and the expected time, and asks for your approval. A full audit can start tens of agents. Cloudflare's README gives the costs that Cloudflare measured for the original skill; this version has no measurements of its own.

The optional dependency check sends the names and versions of public packages to OSV and the package registries. The skill asks first.

## Requirements

- Claude Code with subagents. The original skill also supports other coding agents; `DELEGATION.md` has the notes for each. This version was not tested with them.
- Node.js 18 or later, and git.
- For the six-phase audit, an operating-system sandbox for code from the repository.
- Recommended: a disposable container or virtual machine, because the skill reads code that you may not trust. Cloudflare's repository has a [container kit](https://github.com/cloudflare/security-audit-skill/tree/main/containers), which is not copied here.

## Limits

- A clean report does not mean that the code is secure. The audit reduces the risk of a missed defect; it does not remove it.
- Findings are claims from reading the code. Confirm them before you act.
- The skill cannot see deployed proxies, identity providers, cloud settings, or production timing. Those need tests by the owner.
- Two runs find different defects.
- Skills are instructions, not enforcement. A session can drift from them.

Reports list defects that are not fixed yet. Keep them private.

## Your own rules: `rules.local.md`

Put your own rules in `rules.local.md` beside `SKILL.md`. The skill reads it after `SKILL.md`, and it wins on conflict. `.gitignore` excludes `*.local.md`, so it is not committed. A plugin update can replace the installed plugin folder, so to keep local rules, install by copying the folder.

## Tests

The tests need Node.js and git, and no packages. Run them from a git clone:

```
node --test skills/smart-security-audit/*.test.cjs skills/smart-security-audit/*/*.test.cjs
python3 -B skills/smart-security-audit/delegate/omp-source.test.py
```

One test of the original skill, `dependency sources`, fails when the path of the clone contains a space. Clone to a path without spaces to run the tests.

## License

MIT. Cloudflare's copyright line and licence text are unchanged; a second copyright line covers the additions. See [LICENSE](LICENSE) and [NOTICE.md](NOTICE.md).
