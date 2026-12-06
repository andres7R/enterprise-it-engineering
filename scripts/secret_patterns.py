"""Secret detection patterns and entropy scoring, shared by the repository.

This module is the detection core used both by the AI agent auditor and by the
repository's own pre-publication secret scan. It is duplicated rather than
imported across project boundaries on purpose: each project in this portfolio
stays runnable on its own with nothing but a Python interpreter.

Two signals, deliberately combined. Pattern matching catches credentials whose
shape is known, which is most of them and almost all of the dangerous ones.
Shannon entropy catches the rest, at the cost of false positives that are
suppressed by context rather than by lowering the threshold.

The output never contains the secret. A finding carries the key, the location
and a truncated fingerprint, because a report that quotes credentials is a
second copy of the incident.
"""
from __future__ import annotations

import hashlib
import math
import re

# Ordered most specific first: a GitHub token should be reported as one, not as
# a generic high-entropy string.
PATTERNS = (
    ("aws_access_key_id", r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b"),
    ("github_token", r"\b(gh[pousr]_[A-Za-z0-9]{36,255})\b"),
    ("github_fine_grained_pat", r"\b(github_pat_[A-Za-z0-9_]{22,255})\b"),
    ("gitlab_token", r"\b(glpat-[A-Za-z0-9_-]{20,})\b"),
    ("slack_token", r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b"),
    ("slack_webhook", r"(https://hooks\.slack\.com/services/[A-Za-z0-9/_+-]{20,})"),
    ("stripe_key", r"\b([rs]k_(?:live|test)_[A-Za-z0-9]{20,})\b"),
    ("google_api_key", r"\b(AIza[0-9A-Za-z_-]{35})\b"),
    ("openai_key", r"\b(sk-(?:proj-)?[A-Za-z0-9_-]{32,})\b"),
    ("anthropic_key", r"\b(sk-ant-[A-Za-z0-9_-]{32,})\b"),
    ("azure_client_secret", r"\b([A-Za-z0-9~_.-]{3}8Q~[A-Za-z0-9~_.-]{30,})\b"),
    ("npm_token", r"\b(npm_[A-Za-z0-9]{36})\b"),
    ("pypi_token", r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})\b"),
    ("jwt", r"\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"),
    ("private_key_block", r"(-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA )?"
                          r"PRIVATE KEY-----)"),
    ("basic_auth_url", r"\b([a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s:@]{4,}@[^\s/]+)"),
    ("bearer_literal", r"[Bb]earer\s+([A-Za-z0-9._~+/=-]{24,})"),
)
# Keys whose value is a credential by definition. A literal value under one of
# these is a finding regardless of entropy.
SENSITIVE_KEYS = re.compile(
    r"(?i)(secret|token|password|passwd|pwd|api[_-]?key|apikey|credential|"
    r"private[_-]?key|access[_-]?key|client[_-]?secret|auth|bearer|session|"
    r"connection[_-]?string|sas|dsn)")
# Values that look like credentials but are not, including the reference forms
# a well-configured file should use instead.
PLACEHOLDER = re.compile(
    r"(?i)^(\s*|x+|\.+|-+|none|null|nil|true|false|changeme|change_me|example|"
    r"sample|dummy|placeholder|your[\w-]*|insert[\w-]*|redacted|"
    r"(?:\w+[-_])?(?:token|key|secret|password|value)[-_]here|"
    r"\*{3,}|<[^>]+>|\{\{[^}]+\}\}|\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|"
    r"%[A-Z_]+%|env:[\w.]+|secret(ref|s)?:[\w./-]+|op://[\w./-]+|"
    r"aws-secrets://[\w./-]+|vault:[\w./-]+)$")
# Auth schemes that prefix a value. Stripping them is what lets
# "Authorization: Bearer ${env:TOKEN}" be recognised as a reference rather
# than reported as a literal credential, which is the difference between a
# scanner people keep and one they switch off.
SCHEME_PREFIX = re.compile(r"(?i)^(bearer|basic|token|apikey|api-key|key)\s+")
# A value that only names where the secret lives is the correct form, not a
# finding.
REFERENCE = re.compile(
    r"(\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|\{\{[^}]+\}\}|%[A-Z_]+%|"
    r"op://|vault:|secretref:|aws-secrets://|env:[\w.]+|"
    r"sops:|gcp-secret://|azure-keyvault://)")
# Paths and URLs reach high entropy without being secrets. Excluding them is a
# precision fix, not a threshold reduction: lowering the entropy bar instead
# would hide real findings in noise.
PATHLIKE = re.compile(r"^(/|\./|\.\./|~/|[A-Za-z]:[\\/]|file://)")
FILE_EXTENSION = re.compile(r"\.[A-Za-z0-9]{1,6}$")
ENTROPY_MIN_LENGTH = 20
ENTROPY_THRESHOLD = 3.6
HEX_THRESHOLD = 3.0
HEX = re.compile(r"^[0-9a-fA-F]{32,}$")
BASE64ISH = re.compile(r"^[A-Za-z0-9+/_=-]{20,}$")


def shannon(value):
    if not value:
        return 0.0
    counts = {}
    for character in value:
        counts[character] = counts.get(character, 0) + 1
    length = len(value)
    return -sum((count / length) * math.log2(count / length)
                for count in counts.values())


def fingerprint(value):
    """Stable, non-reversible identifier so findings can be deduplicated."""
    return hashlib.sha256(value.encode()).hexdigest()[:12]


def is_placeholder(value):
    """True when the value is a placeholder or a reference to a secret store."""
    text = str(value).strip()
    if PLACEHOLDER.match(text):
        return True
    stripped = SCHEME_PREFIX.sub("", text).strip()
    if stripped != text and PLACEHOLDER.match(stripped):
        return True
    if REFERENCE.search(stripped) and not any(
            re.search(pattern, stripped) for _, pattern in PATTERNS):
        return True
    return False


def is_pathlike(value):
    """True when the value is a filesystem path rather than a credential."""
    text = str(value).strip()
    if PATHLIKE.match(text):
        return True
    return "/" in text and "=" not in text and bool(
        FILE_EXTENSION.search(text.rsplit("/", 1)[-1]))


def classify_value(key, value):
    """Return (kind, confidence) for one key and value, or None."""
    text = str(value)
    if not text or is_placeholder(text):
        return None
    for name, pattern in PATTERNS:
        match = re.search(pattern, text)
        if match:
            return name, "high", match.group(1)
    if key and SENSITIVE_KEYS.search(str(key)):
        if len(text) >= 8:
            return "sensitive_key_literal", "high", text
        return None
    if is_pathlike(text):
        return None
    if len(text) >= ENTROPY_MIN_LENGTH and (BASE64ISH.match(text)
                                            or HEX.match(text)):
        entropy = shannon(text)
        threshold = HEX_THRESHOLD if HEX.match(text) else ENTROPY_THRESHOLD
        if entropy >= threshold:
            return "high_entropy_string", "medium", text
    return None


def scan_mapping(mapping, path=()):
    """Walk a nested structure and report credential-shaped values."""
    findings = []
    if isinstance(mapping, dict):
        for key, value in mapping.items():
            findings += scan_mapping(value, path + (str(key),))
    elif isinstance(mapping, list):
        for index, value in enumerate(mapping):
            findings += scan_mapping(value, path + (f"[{index}]",))
    else:
        key = path[-1] if path else ""
        verdict = classify_value(key, mapping)
        if verdict:
            kind, confidence, matched = verdict
            findings.append({
                "kind": kind, "confidence": confidence,
                "key_path": ".".join(path),
                "fingerprint": fingerprint(matched),
                "length": len(str(matched)),
                "entropy": round(shannon(str(matched)), 2),
            })
    return findings


def scan_text(text, max_lines=20000):
    """Scan free text, line by line. Values are never echoed back."""
    findings = []
    for number, line in enumerate(text.splitlines()[:max_lines], 1):
        if len(line) > 4000:
            line = line[:4000]
        for name, pattern in PATTERNS:
            for match in re.finditer(pattern, line):
                value = match.group(1)
                if is_placeholder(value):
                    continue
                findings.append({
                    "kind": name, "confidence": "high", "line": number,
                    "fingerprint": fingerprint(value), "length": len(value),
                    "entropy": round(shannon(value), 2)})
    return findings
