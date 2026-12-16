#!/usr/bin/env python3
"""PreToolUse hook: refuse any command that runs `git push`, in any spelling.

Claude Code sends the tool call as JSON on stdin. Exit code 2 blocks the call and shows
stderr to Claude. A permission deny rule only matches commands that begin with `git push`,
so this hook also catches `git -C . push`, `git -c key=value push`, `git.exe push`, and a
push inside a compound command (`cd x; git push`, `a && git push`).

Pushing is the human's job in this project: Claude commits locally and stops.
Standard library only.
"""
import json
import re
import sys

# git, then any global options (-C path, -c k=v, --git-dir=..., --no-pager, ...), then push
GIT_PUSH = re.compile(
    r"(?<![\w.-])git(?:\.exe)?"
    r"(?:\s+(?:-[Cc]\s+\S+|--[\w-]+(?:=\S+)?|-[A-Za-z]))*"
    r"\s+push\b",
    re.IGNORECASE,
)


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except ValueError:
        return 0  # not a tool call we understand: do not block
    tool_input = payload.get("tool_input") if isinstance(payload, dict) else None
    command = tool_input.get("command", "") if isinstance(tool_input, dict) else ""
    if isinstance(command, str) and GIT_PUSH.search(command):
        print(
            "Blocked: this project never pushes from Claude Code. Commit locally and let the human "
            "push the branch and open the pull request.",
            file=sys.stderr,
        )
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
