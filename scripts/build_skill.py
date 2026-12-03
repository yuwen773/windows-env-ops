#!/usr/bin/env python3
"""Validate the skill payload and build the distributable .skill file.

    python scripts/build_skill.py            # validate + build into dist/
    python scripts/build_skill.py --check    # validate only

Self-contained on purpose: CI should not depend on a tool outside this repo.
The package carries only the runtime payload - SKILL.md, references/ and scripts/.
"""

import io
import os
import shutil
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SKILL_NAME = "windows-env-ops"
SKILL_DIR = ROOT
DIST = os.path.join(ROOT, "dist")
PAYLOAD = ("SKILL.md", "references", "scripts")
REQUIRED_FILES = (
    "SKILL.md",
    "references/env-diagnosis-playbook.md",
    "references/plan-schema.md",
    "scripts/env-common.ps1",
    "scripts/env-audit.ps1",
    "scripts/invoke-env-plan.ps1",
    "scripts/compare-env.ps1",
    "scripts/export-baseline.ps1",
    "scripts/new-admin-launcher.ps1",
    "scripts/verify-skill.ps1",
)

PROBLEMS = []


def fail(message):
    PROBLEMS.append(message)
    print("  FAIL %s" % message)


def ok(message):
    print("  ok   %s" % message)


def read_frontmatter(text):
    """Return (name, description) from a SKILL.md frontmatter block."""
    if not text.startswith("---"):
        return None, None
    end = text.find("\n---", 3)
    if end == -1:
        return None, None
    block = text[3:end]
    try:
        import yaml  # optional
        data = yaml.safe_load(block) or {}
        return data.get("name"), data.get("description")
    except ImportError:
        pass
    name = description = None
    lines = block.split("\n")
    for i, line in enumerate(lines):
        if line.startswith("name:"):
            name = line.split(":", 1)[1].strip()
        elif line.startswith("description:"):
            rest = line.split(":", 1)[1].strip()
            if rest in (">-", ">", "|", "|-"):
                parts = []
                for follow in lines[i + 1:]:
                    if follow.startswith(("  ", "\t")):
                        parts.append(follow.strip())
                    else:
                        break
                description = " ".join(parts)
            else:
                description = rest
    return name, description


def main():
    check_only = "--check" in sys.argv

    print("structure")
    for rel in REQUIRED_FILES:
        if not os.path.isfile(os.path.join(SKILL_DIR, rel)):
            fail("%s is missing" % rel)
    if not PROBLEMS:
        ok("every script and reference is present")

    print("frontmatter")
    text = io.open(os.path.join(SKILL_DIR, "SKILL.md"), encoding="utf-8-sig").read()
    name, description = read_frontmatter(text)
    if not name:
        fail("frontmatter has no name")
    elif name != SKILL_NAME:
        fail("frontmatter name is %r, expected %r" % (name, SKILL_NAME))
    else:
        ok("name is %r" % name)

    if not description:
        fail("frontmatter has no description")
    else:
        ok("description is %d characters" % len(description))
        if len(description) > 1024:
            fail("description is longer than 1024 characters")
        lowered = description.lower()
        for word in ("when", "use"):
            if word not in lowered:
                fail("description does not say %r when to use the skill" % word)
        if len(description) < 80:
            fail("description is too thin to trigger reliably")

    print("hygiene")
    for noise in ("README.md", "README.en.md", "CHANGELOG.md"):
        if os.path.isfile(os.path.join(SKILL_DIR, noise)):
            print("  ok   %s is excluded from the package" % noise)

    for folder, dirs, _files in os.walk(os.path.join(SKILL_DIR, "scripts")):
        for d in list(dirs):
            if d == "__pycache__":
                shutil.rmtree(os.path.join(folder, d))

    if PROBLEMS:
        print("\n%d problem(s) found - not packaging." % len(PROBLEMS))
        return 1

    if check_only:
        print("\nvalidation passed (--check).")
        return 0

    os.makedirs(DIST, exist_ok=True)
    out = os.path.join(DIST, "%s.skill" % SKILL_NAME)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for item in PAYLOAD:
            full = os.path.join(SKILL_DIR, item)
            if os.path.isfile(full):
                zf.write(full, os.path.join(SKILL_NAME, item))
            elif os.path.isdir(full):
                for folder, dirs, files in os.walk(full):
                    dirs[:] = sorted(d for d in dirs if d != "__pycache__")
                    for fn in sorted(files):
                        if fn.endswith((".pyc", ".pyo")):
                            continue
                        fp = os.path.join(folder, fn)
                        rel = os.path.relpath(fp, SKILL_DIR)
                        zf.write(fp, os.path.join(SKILL_NAME, rel))

    print("\npackaged: %s (%d bytes)" % (out, os.path.getsize(out)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
