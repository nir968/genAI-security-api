---
name: ship-step
description: Close a development step in this repo: confirm the branch is not main, run the verify skill, make conventional commits locally, and print the final summary in the CLAUDE.md format. Never pushes. Use when a step is finished and ready for the human to review and push.
disable-model-invocation: true
---

# ship-step

Closes the current step. **Never run `git push`, `git push --force`, `gh pr create` or anything else that publishes the branch.** The human pushes and opens the pull request.

## Steps

1. **Branch check.** Run `git branch --show-current`. If it is `main` (or empty), stop and tell the human to create a branch first. Never commit to `main`.
2. **Look at the work.** `git status --short` and `git diff --stat`. Check that nothing secret or generated is about to be committed: no `.env`, no `*.db`, no `node_modules`, no `eval/reports` noise from a throwaway run. If something looks wrong, stop and ask.
3. **Verify.** Run the `verify` skill. If any check fails or could not run, stop here, show the table and do not commit.
4. **Commit.** Group the changes into logical conventional commits (`feat(scope): ...`, `fix`, `docs`, `chore`, `test`): a short subject line, a body that says what and why, and the `Co-Authored-By` trailer from the session's attribution reminder. Stage files by name (no blind `git add -A`). Commit locally only.
5. **Summary.** Print, in this order:
   1. **Commits**: `git log --oneline` for the commits of this branch (`main..HEAD`).
   2. **Test results**: the verify table, with counts and coverage.
   3. **Verification**: anything else that was run (stack up, demo agent, links) and anything that was not.
   4. **Design decisions not in the spec**: short and concrete.
   5. **Things to know**: limitations, risks, caveats.
6. **Hand over.** End with: "Not pushed. Review the commits, then push the branch and open the pull request yourself."
