# Branching & promotion

A three-stage promotion model. Code always flows **one direction** — never commit
directly to `uat` or `main`.

```
feature/* ──PR──▶ dev ──PR──▶ uat ──PR──▶ main (prod)
                   │           │            │
             environment:  environment:  environment:
             dev           uat           production
             (auto)        (auto)        (manual approval)
```

| Branch | Role | Environment | Gate |
| --- | --- | --- | --- |
| `feature/*` | Your working branches | — | open a PR into `dev` |
| `dev` | Integration | `dev` | PR + CodeQL + Dependency Review |
| `uat` | Pre-prod / acceptance | `uat` | PR + CodeQL + Dependency Review |
| `main` | Production | `production` | PR + checks **+ manual approval** before deploy |

## Daily flow

1. Branch off `dev`: `git checkout dev && git pull && git checkout -b feature/my-change`
2. Open a PR into `dev`. CI must pass to merge.
3. **Promote dev → uat:** open a PR `dev → uat`. This is the acceptance gate.
4. **Promote uat → prod:** open a PR `uat → main`. Merging deploys to `production`
   only after the environment's required reviewer approves.

## Rules

- No direct pushes to `dev`, `uat`, or `main` — everything goes through a PR.
- Promotion PRs are always `dev → uat → main` (never skip a stage, never backwards).
- Hotfix: branch off `main`, PR into `main`, then back-merge `main → uat → dev` to
  keep the lines in sync.
- A branch is deleted after its PR merges (feature branches only; the three
  long-lived branches stay).
