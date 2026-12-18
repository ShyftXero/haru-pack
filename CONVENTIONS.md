# haru-pack — conventions

Source of truth for the issue board, changelog format, and repo practices.
Extend this file when a convention becomes settled; note gaps as "not yet decided."

## Issue board

### Label taxonomy

| Label | Meaning |
|---|---|
| `META` | Board/process work — the issue is about how we work, not about the code |
| `bug` | Something is broken |
| `feat` | New capability |
| `docs` | Documentation only |
| `sec` | Security — invariant gap, threat model update, or vuln |
| `chore` | Maintenance with no user-visible change |
| `proposed` | Tracks a `proposed` invariant gap; closes when the invariant moves to `active` |

Add labels here when they are used consistently. Do not add one speculatively.

### Issue title format

`LABEL: summary` when the label adds signal the title would otherwise lack. Free-form
titles are fine when the type is obvious from context. Examples:

```
META: haru-pack issue board — source of truth (conventions + changelog)
bug: packed binary fails verify on case-insensitive FS
INV-SUPPLY-02: pin nimble deps at link time
```

## Commits

Conventional commits: `type(optional-scope): why, not what`.

```
feat: refuse writable declarations on importable paths (INV-STAGE-NN)
fix(thick): warm cache with pinned uv, not host uv (#53)
chore: stop tracking .claude/
docs: record nimble-link gap as INV-SUPPLY-02
```

Types in use: `feat`, `fix`, `chore`, `docs`, `test`, `refactor`, `sec`.
Append `!` for breaking changes: `feat!: drop Python 3.9/3.10 support`.

> From `docs/PRINCIPLES.md`: *"commit messages that say why rather than what."*

## Branches

`main` is the integration branch. Feature branches: `type/short-description`
(e.g. `docs/conventions`, `fix/thick-offline-cache`). No long-lived branches;
work ships via PR.

## Pull requests

PR title matches the merge commit in conventional-commits form. Description states
*why*, references the closing issue (`Closes #N`), and lists any invariant IDs
touched. Keep the description short — the commit messages are the permanent record.

## Changelog

`CHANGELOG.md` at the repo root is the human-readable trail of what changed and why.

**Format**

```markdown
## YYYY-MM-DD

### Change title (INV-REF if security-relevant)

Prose explaining what changed, what it protects against, and any caveats or
residual limits. Reference PRs/issues as `#N` in prose when useful.
```

**Rules**

- Newest first. Dates are when the change landed on `main`.
- Security precision lives in `INVARIANTS.md`; this file is the narrative, not
  the contract. Cross-reference by invariant ID when the change affects one.
- Do not edit past entries retroactively — the trail is permanent.
- Entries go here when something is **user-visible** or **security-relevant**.
  Pure refactors and chores that change nothing a user would notice go in the
  commit log, not here.
- One `## YYYY-MM-DD` block per landing date, multiple `###` sections within it.

## INVARIANTS.md

IDs: `INV-<CATEGORY>-NN` (two-digit per-category counter, zero-padded). Current
categories: `STAGE`, `LAUNCH`, `PAYLOAD`, `SUPPLY`, `TOOL`, `CANARY`, `REAP`,
`BASE`, `TRUST`, `SECRET`, `OBF`, `MODULARITY`. Add a category for a genuinely new
class; do not stretch an existing one.

Status:

| Status | Contract |
|---|---|
| `active` | ≥ 1 `@pytest.mark.invariant("ID")` test exists and **runs** (not skipped). |
| `proposed` | No test yet. A known gap, honestly labelled, not a promise. |

Red-path is mandatory for every entry. If you cannot write a Red-path, you do not
have an invariant — you have a wish.

## Docs layout

| Path | Audience |
|---|---|
| `README.md`, `INVARIANTS.md`, `THREAT_MODEL.md`, `CHANGELOG.md`, `CONVENTIONS.md` | Anyone using or evaluating haru-pack |
| `docs/` | People working *on* haru-pack (ADRs, harness docs, costed-and-declined designs) |
| `docs/adr/` | Architecture Decision Records — keep decisions that were reached once so they are not re-litigated from scratch |
