---
name: explain-step
description: Explain the changes of the current branch versus main for the human's learning, as before, now, why, the files worth reading line by line, one interview sentence and three interview questions with answer hints. Use after a step, or whenever the human asks what a branch did and why.
---

# explain-step

For the human who directs this project with Claude Code and wants to understand every step well enough to explain it. Read-only: change nothing. Write for someone smart who did not write the code.

## Steps

1. Find the changes: `git branch --show-current`, `git log --oneline main..HEAD`, `git diff --stat main...HEAD`. If the branch is `main` or has no commits ahead, say so and stop. Read the important diffs and the surrounding code; do not explain from commit messages alone.
2. Write the explanation with exactly these sections:
   - **What it was before**: how the project behaved or looked at the start of the branch, in plain words (2 to 4 sentences).
   - **What it is now**: what a user, an attacker or a developer sees differently (2 to 4 sentences, concrete: endpoints, files, numbers).
   - **Why**: the problem this solves and the alternatives that were rejected. Name the trade-off.
   - **Read these files line by line** (3 to 5): path, the function or region to read, and one sentence on what to look for. Pick the files that carry the idea, not the biggest diffs.
   - **One interview sentence**: a single sentence in the first person that sums up the step with one concrete fact.
   - **Three interview questions**: each with a short answer hint (the key points, not a script). Mix one "how does it work", one "why this design" and one "what are its limits".
3. Keep it honest: if the step has a known weakness, say it in **Why** or in a question hint. Do not invent numbers; take them from the code, the tests or `eval/reports`.
