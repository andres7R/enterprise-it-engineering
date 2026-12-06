"""Portfolio conformance validation.

The original check asserted a hard-coded project count, which had to be edited
every time the catalogue changed and proved nothing about the projects
themselves. This version checks the properties that actually matter and would
otherwise rot silently:

1. ten engineering domains, each with a README
2. the roadmap and the domain READMEs agree, project by project and status by
   status, so the catalogue cannot drift in one place only
3. every local Markdown link resolves
4. every project marked implemented meets the engineering standards: a
   bilingual README, architecture documentation, tests, and a link from its
   domain
5. no generated report directories or Python caches are committed
6. implemented projects declare no third-party runtime dependencies, which is
   the portability claim the READMEs make

Usage:
    python scripts/validate_foundation.py
    python scripts/validate_foundation.py --json

Exit codes: 0 conformant, 2 conformance failures.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOMAIN = re.compile(r"^\d{2}-")
CHECKLIST = re.compile(r"^- \[(?P<state>[ xX])\]\s+(?P<body>.+)$")
LINK = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")
MARKDOWN_LINK = re.compile(r"\]\(([^)]+)\)")
EXPECTED_DOMAINS = 10
FORBIDDEN = ("reports/", "__pycache__/", ".venv/", "node_modules/")
REQUIRED_PROJECT_FILES = ("README.md", "README.es.md")
STDLIB_EXEMPT = {"cloud-migration-toolkit"}


def parse_checklist(path):
    """Return [(title, implemented, target)] for a README or roadmap section."""
    items = []
    for line in path.read_text(encoding="utf-8").splitlines():
        match = CHECKLIST.match(line.strip())
        if not match:
            continue
        body = match.group("body").strip()
        implemented = match.group("state").lower() == "x"
        link = LINK.search(body)
        title = link.group(1) if link else body
        target = link.group(2) if link else ""
        items.append((title.strip(), implemented, target))
    return items


def parse_roadmap(path):
    """Return {section title: [(title, implemented, target)]}."""
    sections, current = {}, None
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith("## "):
            current = stripped[3:].strip()
            sections[current] = []
            continue
        match = CHECKLIST.match(stripped)
        if not match or current is None:
            continue
        body = match.group("body").strip()
        link = LINK.search(body)
        sections[current].append((
            (link.group(1) if link else body).strip(),
            match.group("state").lower() == "x",
            link.group(2) if link else ""))
    return sections


def tracked_files(root):
    """Files git actually tracks, or None when git is unavailable.

    The committed-artefact check has to ask git, not the filesystem: a local
    `reports/` directory from a demonstration run is ignored and harmless,
    while the same path in the index is the thing worth failing on.
    """
    try:
        result = subprocess.run(["git", "-C", str(root), "ls-files", "-z"],
                                capture_output=True, check=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    return {entry for entry in result.stdout.decode("utf-8",
                                                    "replace").split("\0")
            if entry}


def ignored_fixtures(root, projects):
    """Fixture files that git would silently exclude.

    A blanket rule such as `*.pem` is correct for a security repository and
    will happily exclude a project's own test fixtures, leaving a suite that
    passes locally and fails in CI with no obvious cause. This asks git which
    untracked files it is ignoring, rather than `check-ignore`, whose exit
    status and verbose output also report negation matches and would read a
    rescued file as still excluded.
    """
    try:
        result = subprocess.run(
            ["git", "-C", str(root), "ls-files", "--others", "--ignored",
             "--exclude-standard", "-z"],
            capture_output=True, check=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return []
    ignored = {entry for entry in
               result.stdout.decode("utf-8", "replace").split("\0") if entry}
    if not ignored:
        return []
    directories = ("examples/", "fixtures/", "rules/", "tests/")
    problems = []
    for _, _, project in projects:
        try:
            prefix = f"{project.relative_to(root)}/"
        except ValueError:
            continue
        for entry in ignored:
            if not entry.startswith(prefix):
                continue
            tail = entry[len(prefix):]
            if not tail.startswith(directories):
                continue
            if any(part in {"__pycache__", ".pytest_cache"}
                   for part in Path(entry).parts):
                continue
            if Path(entry).suffix in {".pyc", ".pyo"}:
                continue
            problems.append(entry)
    return sorted(set(problems))


def domain_title(path):
    for line in (path / "README.md").read_text(encoding="utf-8").splitlines():
        if line.startswith("# "):
            return line[2:].strip()
    return path.name


def check(root):
    failures, notes = [], []
    domains = sorted(p for p in root.iterdir()
                     if p.is_dir() and DOMAIN.match(p.name))
    if len(domains) != EXPECTED_DOMAINS:
        failures.append(f"expected {EXPECTED_DOMAINS} domains, found "
                        f"{len(domains)}")
    for domain in domains:
        if not (domain / "README.md").exists():
            failures.append(f"{domain.name}: missing README.md")

    roadmap_path = root / "docs" / "ROADMAP.md"
    if not roadmap_path.exists():
        failures.append("docs/ROADMAP.md is missing")
        roadmap = {}
    else:
        roadmap = parse_roadmap(roadmap_path)

    catalogued, implemented_projects = 0, []
    for domain in domains:
        if not (domain / "README.md").exists():
            continue
        items = parse_checklist(domain / "README.md")
        catalogued += len(items)
        title = domain_title(domain)
        section = roadmap.get(title)
        if section is None:
            failures.append(f"{domain.name}: no roadmap section titled "
                            f"{title!r}")
        else:
            domain_titles = [item[0] for item in items]
            roadmap_titles = [item[0] for item in section]
            if domain_titles != roadmap_titles:
                failures.append(
                    f"{domain.name}: roadmap and domain README disagree. "
                    f"README has {domain_titles}; roadmap has "
                    f"{roadmap_titles}")
            else:
                for (name, done, _), (_, roadmap_done, _) in zip(items,
                                                                 section):
                    if done != roadmap_done:
                        failures.append(
                            f"{domain.name}: {name!r} is marked "
                            f"{'implemented' if done else 'planned'} in the "
                            f"domain README but "
                            f"{'implemented' if roadmap_done else 'planned'} "
                            f"in the roadmap")
        for name, done, target in items:
            if not done:
                continue
            if not target:
                failures.append(f"{domain.name}: {name!r} is marked "
                                f"implemented but has no link")
                continue
            project = (domain / target.split("#")[0]).resolve().parent
            implemented_projects.append((domain.name, name, project))

    for domain_name, name, project in implemented_projects:
        if not project.is_dir():
            failures.append(f"{domain_name}: {name!r} links outside a project "
                            f"directory")
            continue
        for required in REQUIRED_PROJECT_FILES:
            if not (project / required).exists():
                failures.append(f"{project.name}: missing {required}; the "
                                f"engineering standards require bilingual "
                                f"documentation")
        docs = project / "docs"
        if not docs.is_dir() or not list(docs.glob("*.md")):
            failures.append(f"{project.name}: missing docs/ with at least one "
                            f"document")
        tests = project / "tests"
        if not tests.is_dir() or not list(tests.glob("test_*.py")):
            failures.append(f"{project.name}: missing tests/test_*.py")
        if project.name not in STDLIB_EXEMPT:
            requirements = list(project.glob("requirements*.txt"))
            if requirements:
                notes.append(f"{project.name}: declares "
                             f"{len(requirements)} requirements file(s); the "
                             f"README claims no third-party dependencies")

    for path in root.rglob("*.md"):
        if any(part in {".git", "node_modules"} for part in path.parts):
            continue
        for target in MARKDOWN_LINK.findall(path.read_text(encoding="utf-8")):
            if target.startswith(("https://", "http://", "#", "mailto:")):
                continue
            resolved = (path.parent / target.split("#")[0])
            if not resolved.exists():
                failures.append(f"broken link in {path.relative_to(root)}: "
                                f"{target}")

    for entry in ignored_fixtures(root, implemented_projects):
        failures.append(
            f"fixture excluded by .gitignore: {entry}. The file is needed by "
            f"a project's tests but would never reach a clone; add a negation "
            f"rule with a comment explaining why it is safe to commit")

    tracked = tracked_files(root)
    if tracked is None:
        notes.append("git is unavailable, so the committed-artefact check "
                     "was skipped")
    else:
        for entry in sorted(tracked):
            if any(f"/{pattern}" in f"/{entry}" for pattern in FORBIDDEN):
                failures.append(f"generated artefact committed: {entry}")

    return {
        "domains": len(domains),
        "catalogued_projects": catalogued,
        "implemented_projects": sorted(name for _, name, _
                                       in implemented_projects),
        "failures": failures,
        "notes": notes,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=str(ROOT))
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    result = check(Path(args.root))
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"{result['domains']} domains · "
              f"{result['catalogued_projects']} catalogued projects · "
              f"{len(result['implemented_projects'])} implemented")
        for note in result["notes"]:
            print(f"NOTE: {note}")
        for failure in result["failures"]:
            print(f"FAIL: {failure}", file=sys.stderr)
        if not result["failures"]:
            print("PASS: catalogue consistent, links resolve, implemented "
                  "projects meet the engineering standards")
    return 2 if result["failures"] else 0


if __name__ == "__main__":
    sys.exit(main())
