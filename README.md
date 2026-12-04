# Cursor skills

A pack of [Cursor Agent Skills](https://cursor.com/docs) for unfamiliar-repo workflows: safety scan, map the code, triage bugs and security issues, fix with TDD, review diffs, and wrap up.

| Skill | Command | What it does |
|-------|---------|--------------|
| **orient** | `/orient` | Safety scan, then a map of the repo; writes `CONTEXT.md` |
| **triage** | `/triage` | Ranked list of what’s broken (bugs, failing tests) |
| **security-triage** | `/security-triage` | Ranked security findings; writes `SECURITY-FINDINGS.md` |
| **tdd-fix** | `/tdd-fix` | Fix one issue with a failing test first |
| **parallel** | `/parallel` | Run several fix agents in parallel |
| **review-diff** | `/review-diff` | Review local changes |
| **wrap-up** | `/wrap-up` | Summarize what was done and what’s left |

## Install

Copy the skill folders into your Cursor personal skills directory (or attach them from this repo):

```bash
cp -R orient parallel review-diff security-triage tdd-fix triage wrap-up \
  "$HOME/Library/Application Support/Cursor/AgentStores/cursor_agent_stores/<your-store-id>/files/skills/"
```

Or unzip / clone this repo and point Cursor at the skill folders you want.

## Typical flow

1. `/orient` — confirm the repo is safe to run and get a map  
2. `/security-triage` and/or `/triage` — decide what to fix  
3. `/tdd-fix` or `/parallel` — fix  
4. `/review-diff` → `/wrap-up`

## Notes

- `orient` and `security-triage` ship Python helpers under `scripts/` (`preflight.py`, `sweep.py`). They only read the target repo; they do not import or install it.
- Skills write notes like `CONTEXT.md` / `SECURITY-FINDINGS.md` and register them in `.git/info/exclude` so they stay out of normal git status.
