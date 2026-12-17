#!/usr/bin/env python3
"""Check that every relative link and image in the Markdown files points to something that exists.

    python scripts/check_links.py            # README.md, docs/*.md, eval/README.md
    python scripts/check_links.py FILE...    # specific files

A link to a Markdown heading ("docs/dlp.md#policy-file", "#frontend") must match a heading
in the target file, using GitHub's anchor rules. http(s) links are not fetched.
Standard library only. Exits 1 if anything is broken.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LINK = re.compile(r"!?\[(?:[^\]\\]|\\.)*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
REF_DEF = re.compile(r"^\[[^\]]+\]:\s*(\S+)", re.M)
HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")


def strip_code(text: str) -> str:
    """Remove fenced code blocks and inline code, so example links in them are not checked."""
    out, fenced = [], False
    for line in text.split("\n"):
        if line.lstrip().startswith("```"):
            fenced = not fenced
            continue
        if not fenced:
            out.append(re.sub(r"`[^`]*`", "", line))
    return "\n".join(out)


def slug(heading: str) -> str:
    """GitHub's anchor for a heading: lower case, drop punctuation, spaces become hyphens."""
    text = re.sub(r"`", "", heading).strip().lower()
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)  # [text](url) -> text
    text = re.sub(r"[^\w\- ]", "", text, flags=re.UNICODE)
    return text.replace(" ", "-")


def anchors(path: Path) -> set:
    found, seen, fenced = set(), {}, False
    for line in path.read_text(encoding="utf-8").split("\n"):
        if line.lstrip().startswith("```"):
            fenced = not fenced
            continue
        match = None if fenced else HEADING.match(line)
        if match:
            base = slug(match.group(2))
            count = seen.get(base, 0)
            seen[base] = count + 1
            found.add(base if count == 0 else f"{base}-{count}")
    return found


def check(path: Path) -> list:
    problems = []
    text = strip_code(path.read_text(encoding="utf-8"))
    targets = [m.group(1) for m in LINK.finditer(text)] + [m.group(1) for m in REF_DEF.finditer(text)]
    for target in targets:
        if target.startswith(("http://", "https://", "mailto:")):
            continue
        file_part, _, anchor = target.partition("#")
        resolved = path if not file_part else (path.parent / file_part).resolve()
        if not resolved.exists():
            problems.append(f"{path.relative_to(ROOT)}: {target}  (no such file: {file_part})")
            continue
        if anchor and resolved.suffix == ".md" and anchor not in anchors(resolved):
            problems.append(f"{path.relative_to(ROOT)}: {target}  (no heading '#{anchor}' in {resolved.name})")
    return problems


def main(argv) -> int:
    files = [Path(a).resolve() for a in argv] or [
        ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md")), ROOT / "eval" / "README.md",
    ]
    problems, checked = [], 0
    for path in files:
        if path.exists():
            checked += len(LINK.findall(strip_code(path.read_text(encoding="utf-8"))))
            problems += check(path)
        else:
            problems.append(f"{path}: file not found")
    for problem in problems:
        print("BROKEN", problem)
    print(f"{len(files)} files, {checked} links checked, {len(problems)} broken")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
