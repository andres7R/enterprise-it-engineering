"""Pre-publication secret scan for the whole repository.

The portfolio's security policy says never publish credentials. A policy
without a check is an intention, so this runs in CI on every push and in the
pre-commit hook on every commit.

Design choices that make it usable rather than ignored:

* **The secret is never printed.** Findings carry the path, the line, the
  pattern name and a truncated SHA-256 fingerprint.
* **A baseline, not a mute button.** Accepted findings are recorded by
  fingerprint in `.secrets-baseline.json` with a reason. A fingerprint changes
  the moment the value does, so a rotated or replaced value reappears.
* **Fixtures are declared, not globally excluded.** Paths containing
  deliberate credential-shaped test data are listed explicitly in the
  baseline's `allowed_paths`, each with a reason, instead of a blanket ignore
  that would also hide a real leak.
* **SARIF output**, so the finding lands on the pull request.

Usage:
    python scripts/secret_scan.py
    python scripts/secret_scan.py --sarif reports/secrets.sarif
    python scripts/secret_scan.py --write-baseline   # review the diff first

Exit codes: 0 clean, 1 input error, 2 unaccepted findings.
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import secret_patterns  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / ".secrets-baseline.json"
SKIP_DIRECTORIES = {".git", "node_modules", "__pycache__", ".venv", "dist",
                    ".pytest_cache", ".mypy_cache", "reports", "build"}
BINARY_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".gz",
                   ".tar", ".whl", ".so", ".dylib", ".dll", ".ico", ".woff",
                   ".woff2", ".ttf", ".mp4", ".webp", ".der", ".p12", ".pfx"}
MAX_FILE_BYTES = 2 * 1024 * 1024
SARIF_LEVEL = {"high": "error", "medium": "warning"}


def load_baseline(path):
    if not Path(path).exists():
        return {"allowed_paths": [], "accepted_findings": []}
    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: invalid JSON: {exc}") from exc
    for key in ("allowed_paths", "accepted_findings"):
        document.setdefault(key, [])
    return document


def allowed(relative, baseline):
    for entry in baseline["allowed_paths"]:
        pattern = entry["path"] if isinstance(entry, dict) else entry
        if fnmatch.fnmatch(relative, pattern):
            return entry.get("reason", "") if isinstance(entry, dict) else ""
    return None


def accepted_fingerprints(baseline):
    return {entry["fingerprint"] if isinstance(entry, dict) else entry
            for entry in baseline["accepted_findings"]}


def candidate_files(root):
    for path in sorted(Path(root).rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        if any(part in SKIP_DIRECTORIES for part in path.parts):
            continue
        if path.suffix.lower() in BINARY_SUFFIXES:
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
        except OSError:
            continue
        yield path


def scan(root, baseline):
    findings, skipped = [], []
    for path in candidate_files(root):
        relative = str(path.relative_to(root))
        reason = allowed(relative, baseline)
        if reason is not None:
            skipped.append({"path": relative, "reason": reason})
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for hit in secret_patterns.scan_text(text):
            findings.append({**hit, "path": relative})
    findings.sort(key=lambda f: (f["path"], f["line"], f["kind"]))
    return findings, skipped


def sarif(findings):
    rules, index = [], {}
    for finding in findings:
        if finding["kind"] in index:
            continue
        index[finding["kind"]] = len(rules)
        rules.append({
            "id": f"secret/{finding['kind']}",
            "name": finding["kind"],
            "shortDescription": {"text": f"Credential pattern "
                                         f"{finding['kind']} detected"},
            "fullDescription": {"text": "A value matching a known credential "
                                        "format was found in the repository. "
                                        "The value is not reproduced in this "
                                        "report."},
            "help": {"text": "Remove the value, rotate the credential, and "
                             "replace it with an environment reference or a "
                             "secret store lookup."},
            "defaultConfiguration": {"level": SARIF_LEVEL.get(
                finding["confidence"], "warning")},
            "properties": {"tags": ["security", "secret"],
                           "security-severity": "9.0"},
        })
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {
                "name": "portfolio-secret-scan", "version": "1.0.0",
                "informationUri":
                    "https://github.com/andres7R/enterprise-it-engineering",
                "rules": rules}},
            "invocations": [{"executionSuccessful": True,
                             "endTimeUtc": datetime.now(
                                 timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}],
            "results": [{
                "ruleId": f"secret/{finding['kind']}",
                "ruleIndex": index[finding["kind"]],
                "level": SARIF_LEVEL.get(finding["confidence"], "warning"),
                "message": {"text": f"{finding['kind']} detected "
                                    f"(fingerprint {finding['fingerprint']}, "
                                    f"{finding['length']} characters, entropy "
                                    f"{finding['entropy']}). The value is not "
                                    f"reproduced here."},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": finding["path"]},
                    "region": {"startLine": finding["line"]}}}],
                "partialFingerprints": {
                    "primaryLocationLineHash": hashlib.sha256(
                        f"{finding['path']}|{finding['kind']}|"
                        f"{finding['fingerprint']}".encode()).hexdigest()[:32]},
            } for finding in findings],
        }],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Scan the repository for credential-shaped values. "
                    "Values are never printed.")
    parser.add_argument("--root", default=str(ROOT))
    parser.add_argument("--baseline", default=str(BASELINE))
    parser.add_argument("--sarif", help="write a SARIF log to this path")
    parser.add_argument("--write-baseline", action="store_true",
                        help="record current findings as accepted; review the "
                             "resulting diff before committing it")
    args = parser.parse_args(argv)
    try:
        baseline = load_baseline(args.baseline)
        findings, skipped = scan(Path(args.root), baseline)
    except (OSError, ValueError) as exc:
        print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    if args.write_baseline:
        baseline["accepted_findings"] = [
            {"fingerprint": finding["fingerprint"], "path": finding["path"],
             "kind": finding["kind"],
             "reason": "recorded by --write-baseline; replace this with the "
                       "actual reason before committing"}
            for finding in findings]
        baseline["generated"] = datetime.now(timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ")
        Path(args.baseline).write_text(
            json.dumps(baseline, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({"baseline": args.baseline,
                          "accepted": len(findings)}))
        return 0

    known = accepted_fingerprints(baseline)
    unaccepted = [finding for finding in findings
                  if finding["fingerprint"] not in known]
    if args.sarif:
        Path(args.sarif).parent.mkdir(parents=True, exist_ok=True)
        Path(args.sarif).write_text(
            json.dumps(sarif(unaccepted), indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"files_allowlisted": len(skipped),
                      "findings": len(findings),
                      "accepted": len(findings) - len(unaccepted),
                      "unaccepted": len(unaccepted)}))
    for finding in unaccepted:
        print(f"{finding['path']}:{finding['line']}: {finding['kind']} "
              f"(fingerprint {finding['fingerprint']}, entropy "
              f"{finding['entropy']})", file=sys.stderr)
    return 2 if unaccepted else 0


if __name__ == "__main__":
    sys.exit(main())
