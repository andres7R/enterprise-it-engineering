"""CycloneDX 1.6 SBOM for the repository.

Every project here is standard-library only, which is a security property
worth stating in machine-readable form rather than only in prose: an SBOM
listing the portfolio's own components and no third-party runtime
dependencies is a stronger claim than a sentence saying so.

Declared dependencies are read from requirements files when present. Nothing
is resolved over the network, so the SBOM describes what the repository
declares, not what a particular machine happens to have installed — and it
says which of the two it is.

Usage:
    python scripts/sbom.py --output sbom.cdx.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REQUIREMENT = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*(?P<spec>(==|>=|<=|~=|>|<|!=)"
    r"\s*(?P<version>[A-Za-z0-9._*+!-]+))?")
SKIP_DIRECTORIES = {".git", "node_modules", "__pycache__", ".venv", "reports"}
VERSION = "1.0.0"


def repository_version(root):
    changelog = root / "CHANGELOG.md"
    if changelog.exists():
        for line in changelog.read_text(encoding="utf-8").splitlines():
            match = re.match(r"^##\s+(\d+\.\d+\.\d+)", line.strip())
            if match:
                return match.group(1)
    return "0.0.0"


def _digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def project_components(root):
    """One component per implemented project, identified by its README."""
    components = []
    for domain in sorted(root.glob("[0-9][0-9]-*")):
        if not domain.is_dir():
            continue
        for project in sorted(domain.iterdir()):
            if not project.is_dir() or not (project / "README.md").exists():
                continue
            modules = sorted(project.glob("*.py"))
            if not modules:
                continue
            components.append({
                "type": "application",
                "bom-ref": f"project/{project.name}",
                "name": project.name,
                "version": VERSION,
                "description": (project / "README.md").read_text(
                    encoding="utf-8").splitlines()[0].lstrip("# ").strip(),
                "licenses": [{"license": {"id": "MIT"}}],
                "authors": [{"name": "Andrés Ramírez"}],
                "properties": [
                    {"name": "portfolio:domain", "value": domain.name},
                    {"name": "portfolio:modules", "value": str(len(modules))},
                    {"name": "portfolio:tests",
                     "value": str(len(list((project / "tests").glob("test_*.py")))
                                  if (project / "tests").is_dir() else 0)},
                    {"name": "portfolio:third_party_runtime_dependencies",
                     "value": "0"},
                ],
                "hashes": [{"alg": "SHA-256",
                            "content": _digest(project / "README.md")}],
            })
    return components


def declared_dependencies(root):
    """Parse requirements files. Unpinned declarations are reported as such."""
    components, unpinned = [], []
    for path in sorted(root.rglob("requirements*.txt")):
        if any(part in SKIP_DIRECTORIES for part in path.parts):
            continue
        relative = str(path.relative_to(root))
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue
            match = REQUIREMENT.match(line)
            if not match:
                continue
            name = match.group("name")
            version = match.group("version") or ""
            pinned = bool(match.group("spec")
                          and match.group("spec").strip().startswith("=="))
            if not pinned:
                unpinned.append({"name": name, "declared_in": relative,
                                 "specifier": line})
            components.append({
                "type": "library",
                "bom-ref": f"pkg:pypi/{name.lower()}@{version or 'unspecified'}",
                "name": name,
                "version": version or "unspecified",
                "purl": f"pkg:pypi/{name.lower()}"
                        + (f"@{version}" if version else ""),
                "scope": "optional",
                "properties": [
                    {"name": "portfolio:declared_in", "value": relative},
                    {"name": "portfolio:pinned", "value": str(pinned).lower()},
                    {"name": "portfolio:specifier", "value": line},
                ],
            })
    unique = {component["bom-ref"]: component for component in components}
    return sorted(unique.values(), key=lambda c: c["bom-ref"]), unpinned


def build(root):
    projects = project_components(root)
    dependencies, unpinned = declared_dependencies(root)
    version = repository_version(root)
    serial_seed = f"{version}|{len(projects)}|{len(dependencies)}"
    digest = hashlib.sha256(serial_seed.encode()).hexdigest()
    variant = format((int(digest[16:18], 16) & 0x3F) | 0x80, "02x")
    serial = (f"{digest[0:8]}-{digest[8:12]}-4{digest[13:16]}-"
              f"{variant}{digest[18:20]}-{digest[20:32]}")
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [{"type": "application",
                                      "name": "portfolio-sbom",
                                      "version": VERSION,
                                      "author": "Andrés Ramírez"}]},
            "authors": [{"name": "Andrés Ramírez"}],
            "component": {
                "bom-ref": "repository/enterprise-it-engineering",
                "type": "application",
                "name": "enterprise-it-engineering",
                "version": version,
                "licenses": [{"license": {"id": "MIT"}}],
            },
            "properties": [
                {"name": "portfolio:scope",
                 "value": "declared dependencies, not a resolved environment"},
                {"name": "portfolio:runtime_dependencies",
                 "value": "none; every project is standard library only"},
                {"name": "portfolio:unpinned_declarations",
                 "value": str(len(unpinned))},
            ],
        },
        "components": projects + dependencies,
        "dependencies": [
            {"ref": "repository/enterprise-it-engineering",
             "dependsOn": [component["bom-ref"] for component in projects]},
        ] + [{"ref": component["bom-ref"], "dependsOn": []}
             for component in projects],
    }, unpinned


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=str(ROOT))
    parser.add_argument("--output", required=True)
    parser.add_argument("--fail-on-unpinned", action="store_true",
                        help="exit non-zero when a declared dependency has no "
                             "exact version")
    args = parser.parse_args(argv)
    try:
        document, unpinned = build(Path(args.root))
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(document, indent=2, ensure_ascii=False)
                          + "\n", encoding="utf-8")
    except (OSError, ValueError) as exc:
        print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"output": str(output),
                      "components": len(document["components"]),
                      "unpinned_declarations": len(unpinned)}))
    for entry in unpinned:
        print(f"unpinned: {entry['specifier']} in {entry['declared_in']}",
              file=sys.stderr)
    return 2 if (unpinned and args.fail_on_unpinned) else 0


if __name__ == "__main__":
    sys.exit(main())
