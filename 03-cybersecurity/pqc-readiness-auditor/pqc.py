"""Post-quantum readiness: classification, exposure, CBOM and migration plan.

The dates are the point. NIST finalized IR 8547 on 27 October 2026:
quantum-vulnerable public-key algorithms are deprecated after 2030 and
disallowed under NIST standards after 2035. The European Commission's
coordinated roadmap asks Member States to begin the transition by the end of
2026, with high-risk and critical infrastructure migrated by 2030. NSA CNSA 2.0
requires new national-security acquisitions to support post-quantum algorithms
from 1 January 2027. FIPS 140-2 validations moved to the historical list on
21 September 2026.

None of that is a prediction about when a quantum computer will exist. It is a
schedule that already governs procurement and audit, which is why an inventory
and a plan are due now regardless of anyone's view on the physics.

Prioritization uses Mosca's inequality: if the time data must stay
confidential, plus the time migration takes, exceeds the time until the threat,
the migration is already late. That is the only framing that makes a
harvest-now-decrypt-later exposure legible to a budget holder.
"""
from __future__ import annotations

import hashlib
import json
from datetime import date, datetime, timezone

QUANTUM_VULNERABLE = {
    "RSA": ("integer factorisation", "Shor"),
    "RSASSA-PSS": ("integer factorisation", "Shor"),
    "EC": ("elliptic curve discrete log", "Shor"),
    "ECDSA": ("elliptic curve discrete log", "Shor"),
    "ECDH": ("elliptic curve discrete log", "Shor"),
    "DSA": ("finite field discrete log", "Shor"),
    "DH": ("finite field discrete log", "Shor"),
    "X25519": ("elliptic curve discrete log", "Shor"),
    "X448": ("elliptic curve discrete log", "Shor"),
    "Ed25519": ("elliptic curve discrete log", "Shor"),
    "Ed448": ("elliptic curve discrete log", "Shor"),
}
QUANTUM_SAFE = {
    "ML-KEM-512": 1, "ML-KEM-768": 3, "ML-KEM-1024": 5,
    "ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5,
    "SLH-DSA": 1, "LMS": 1, "XMSS": 1, "HSS": 1, "ML-KEM": 3, "ML-DSA": 3,
    "MLKEM": 3, "MLDSA": 3, "KYBER": 3, "DILITHIUM": 3, "SNTRUP": 3,
    "FALCON": 1,
}
# A hybrid identifier names both a lattice scheme and a classical exchange,
# which is how post-quantum key agreement is actually deployed today: the
# session is safe if either half holds.
HYBRID_MARKERS = ("mlkem768x25519", "x25519mlkem", "sntrup761x25519",
                  "mlkem1024x448", "ecdh-nistp256-kyber", "p256_mlkem",
                  "p384_mlkem", "hybrid")
SYMMETRIC = {"AES": 128, "AES-128": 128, "AES-192": 192, "AES-256": 256,
             "ChaCha20": 256, "SHA-256": 256, "SHA-384": 384, "SHA-512": 512,
             "SHA3-256": 256, "SHA3-384": 384}
BROKEN = {"MD5": "collision resistance broken since 2004",
          "SHA-1": "collision resistance broken since 2017",
          "3DES": "64-bit block size, deprecated by NIST SP 800-131A",
          "RC4": "practical plaintext recovery attacks",
          "MD5-RSA": "MD5 signature, forgeable",
          "SHA1-RSA": "SHA-1 signature, forgeable",
          "SHA1-ECDSA": "SHA-1 signature, forgeable"}
MINIMUM_SIZE = {"RSA": 2048, "RSASSA-PSS": 2048, "DSA": 2048, "DH": 2048,
                "EC": 256, "ECDSA": 256, "ECDH": 256}
WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
# Identifiers as they appear in real configuration files, mapped onto the
# primitive they rest on. Without this, an SSH or TLS algorithm name like
# diffie-hellman-group14-sha256 classifies as unknown, and an unknown
# algorithm in a crypto inventory is a gap pretending to be a clean result.
ALIASES = (
    ("diffie-hellman", "DH"), ("dh-group", "DH"), ("modp", "DH"),
    ("ecdh", "ECDH"), ("ecdsa", "ECDSA"), ("nistp", "ECDSA"),
    ("ssh-rsa", "RSA"), ("rsa-sha2", "RSA"), ("ssh-dss", "DSA"),
    ("ssh-ed25519", "Ed25519"), ("curve25519", "X25519"),
    ("x25519", "X25519"), ("x448", "X448"), ("secp", "ECDSA"),
    ("rsassa", "RSASSA-PSS"), ("hmac-sha2", "SHA-256"),
)

# Published migration dates, each with the document it comes from. Dates are
# planning constraints, not forecasts.
DEADLINES = [
    {"date": "2026-09-21", "label": "FIPS 140-2 validations moved to the "
     "CMVP historical list", "source": "NIST CMVP",
     "applies_to": "US federal procurement"},
    {"date": "2026-12-31", "label": "EU Member States should have begun the "
     "PQC transition", "source": "European Commission coordinated roadmap",
     "applies_to": "EU, critical infrastructure"},
    {"date": "2027-01-01", "label": "New national security system "
     "acquisitions must support CNSA 2.0", "source": "NSA CNSA 2.0",
     "applies_to": "US national security systems"},
    {"date": "2030-12-31", "label": "Quantum-vulnerable public-key "
     "cryptography deprecated; EU high-risk infrastructure migrated",
     "source": "NIST IR 8547 (final, 27 October 2026); EU roadmap",
     "applies_to": "broad enterprise guidance"},
    {"date": "2031-12-31", "label": "Post-quantum signatures on high-impact "
     "federal systems", "source": "NIST IR 8547, EO 14412, OMB M-26-15",
     "applies_to": "US federal high-impact systems"},
    {"date": "2033-12-31", "label": "CNSA 2.0 exclusive use for operating "
     "systems, applications and cloud services", "source": "NSA CNSA 2.0",
     "applies_to": "US national security systems"},
    {"date": "2035-12-31", "label": "Quantum-vulnerable public-key "
     "cryptography disallowed under NIST standards",
     "source": "NIST IR 8547; NSM-10 federal target",
     "applies_to": "everyone building to NIST standards"},
]
# Planning horizon for Mosca's inequality. 2035 is not a forecast of
# cryptographically relevant quantum computing; it is the year NIST disallows
# the algorithms, which is the date a plan must satisfy either way.
DEFAULT_THREAT_YEAR = 2035
DEFAULT_MIGRATION_YEARS = 2.0
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


class PqcError(ValueError):
    """Raised when inventory input is malformed."""


def _ref(*parts):
    digest = hashlib.sha256("|".join(str(p) for p in parts).encode())
    return digest.hexdigest()[:12]


def classify_algorithm(name, size=0, curve=""):
    """Classify one algorithm against NIST IR 8547 and current practice."""
    label = str(name or "").strip()
    upper = label.upper()
    record = {"algorithm": label, "size": size, "curve": curve,
              "quantum_status": "unknown", "classical_status": "unknown",
              "nist_quantum_security_level": 0, "reason": "",
              "deprecated_after": "", "disallowed_after": ""}
    lowered = label.lower()
    if any(marker in lowered for marker in HYBRID_MARKERS):
        record.update(quantum_status="quantum-safe hybrid",
                      classical_status="acceptable",
                      nist_quantum_security_level=3,
                      reason="hybrid key agreement: a lattice scheme paired "
                             "with a classical exchange, so the session "
                             "survives a break in either half")
        return record
    for safe, level in sorted(QUANTUM_SAFE.items(), key=lambda kv: -len(kv[0])):
        if upper.startswith(safe.upper()):
            record.update(quantum_status="quantum-safe",
                          classical_status="acceptable",
                          nist_quantum_security_level=level,
                          reason="NIST post-quantum standard or candidate "
                                 "lattice or hash-based scheme")
            return record
    if upper in {key.upper() for key in BROKEN}:
        # Broken by classical cryptanalysis. Calling these quantum-vulnerable
        # would be flattering: they do not need a quantum computer.
        record.update(quantum_status="not a quantum concern",
                      classical_status="broken",
                      reason=BROKEN[next(k for k in BROKEN
                                         if k.upper() == upper)],
                      deprecated_after="already", disallowed_after="already")
        return record
    base = upper.split("-")[0]
    for vulnerable, (problem, algorithm) in QUANTUM_VULNERABLE.items():
        if upper == vulnerable.upper() or base == vulnerable.upper():
            minimum = MINIMUM_SIZE.get(vulnerable, 0)
            classical = "acceptable"
            reason = f"{problem} broken by {algorithm}'s algorithm on a "\
                     f"sufficiently large quantum computer"
            if minimum and size and size < minimum:
                classical = "below current minimum"
                reason += f"; {size}-bit key is already below the {minimum}-bit"\
                          f" minimum"
            record.update(quantum_status="quantum-vulnerable",
                          classical_status=classical, reason=reason,
                          deprecated_after="2030-12-31",
                          disallowed_after="2035-12-31")
            return record
    for symmetric, strength in SYMMETRIC.items():
        if upper.startswith(symmetric.upper()):
            record.update(
                quantum_status="quantum-resistant with adequate key length",
                classical_status="acceptable",
                reason=("symmetric and hash primitives are weakened, not "
                        "broken, by quantum search; 256-bit keys are "
                        "preferred under CNSA 2.0"
                        if strength < 256 else
                        "adequate against quantum search"))
            return record
    for marker, primitive in ALIASES:
        if marker in lowered:
            resolved = classify_algorithm(primitive, size, curve)
            resolved["algorithm"] = label
            resolved["reason"] = (f"{resolved['reason']}; resolved from the "
                                  f"configured identifier via {primitive}")
            return resolved
    if "RSA" in upper or "ECDSA" in upper or "ECDH" in upper:
        record.update(quantum_status="quantum-vulnerable",
                      classical_status="acceptable",
                      reason="composite identifier containing a "
                             "quantum-vulnerable primitive",
                      deprecated_after="2030-12-31",
                      disallowed_after="2035-12-31")
    return record


def mosca(data_lifetime_years, migration_years=DEFAULT_MIGRATION_YEARS,
          threat_year=DEFAULT_THREAT_YEAR, today=None):
    """Mosca's inequality: X + Y > Z means the migration is already late."""
    today = today or date.today()
    current = today.year + (today.timetuple().tm_yday - 1) / 365.25
    years_to_threat = threat_year - current
    exposure = float(data_lifetime_years) + float(migration_years) \
        - years_to_threat
    latest_start = threat_year - float(data_lifetime_years) \
        - float(migration_years)
    return {
        "data_lifetime_years": float(data_lifetime_years),
        "migration_years": float(migration_years),
        "threat_year": threat_year,
        "years_to_threat": round(years_to_threat, 2),
        "latest_safe_start_year": round(latest_start, 2),
        "exposure_years": round(exposure, 2),
        "already_late": exposure > 0,
        "interpretation": (
            "Data protected today must stay confidential past the planning "
            "horizon, so a recording made now is exposed: migrate this first."
            if exposure > 0 else
            "Migration can be scheduled without creating a "
            "harvest-now-decrypt-later exposure, provided it actually starts "
            "by the latest safe start year."),
    }


def _finding(asset, severity, title, detail, control, deadline=""):
    return {"id": f"PQC-{_ref(asset.get('location', ''), title)}",
            "severity": severity, "title": title, "detail": detail,
            "location": asset.get("location", ""),
            "source": asset.get("source", ""),
            "recommended_control": control, "deadline": deadline}


def _crossing_deadline(not_after, boundary="2030-12-31"):
    try:
        expiry = datetime.strptime(not_after, "%Y-%m-%dT%H:%M:%SZ").date()
    except (ValueError, TypeError):
        return False
    return expiry > date.fromisoformat(boundary)


def analyse_certificate(asset, policy):
    """Findings for one certificate."""
    key = asset.get("public_key", {})
    classification = classify_algorithm(key.get("algorithm", ""),
                                        key.get("size", 0),
                                        key.get("curve", ""))
    signature = classify_algorithm(asset.get("signature_algorithm", ""))
    findings = []
    if classification["quantum_status"] == "quantum-vulnerable":
        severity = "high" if asset.get("source") == "tls_endpoint" else "medium"
        if classification["classical_status"] == "below current minimum":
            severity = "critical"
        findings.append(_finding(
            asset, severity,
            f"Quantum-vulnerable certificate key: "
            f"{key.get('algorithm')}-{key.get('size')}"
            f"{' ' + key['curve'] if key.get('curve') else ''}",
            classification["reason"],
            "Plan reissue with a post-quantum or hybrid signature once the "
            "issuing CA supports ML-DSA; until then shorten validity so the "
            "certificate does not outlive the 2030 deprecation.",
            classification["deprecated_after"]))
    if signature["classical_status"] == "broken":
        findings.append(_finding(
            asset, "critical",
            f"Broken signature algorithm: {asset.get('signature_algorithm')}",
            signature["reason"],
            "Reissue immediately with SHA-256 or stronger. This is not a "
            "quantum problem; it is exploitable today."))
    if _crossing_deadline(asset.get("not_after", ""), "2030-12-31") and \
            classification["quantum_status"] == "quantum-vulnerable":
        findings.append(_finding(
            asset, "medium",
            "Certificate validity crosses the 2030 deprecation",
            f"Expires {asset.get('not_after')}, after quantum-vulnerable "
            f"public-key cryptography is deprecated under NIST IR 8547. The "
            f"certificate will need replacing before it expires anyway.",
            "Align validity with the migration schedule rather than the "
            "maximum the CA allows.",
            "2030-12-31"))
    if asset.get("self_signed") and asset.get("source") == "tls_endpoint":
        findings.append(_finding(
            asset, "low", "Self-signed certificate on a TLS endpoint",
            "Self-signed material complicates algorithm rotation because "
            "there is no issuing authority to coordinate it.",
            "Move to a managed PKI before the migration, not during it."))
    return classification, signature, findings


def analyse_tls(asset):
    findings = []
    protocol = asset.get("protocol", "")
    if protocol in WEAK_PROTOCOLS:
        findings.append(_finding(
            asset, "critical", f"Obsolete TLS protocol: {protocol}",
            "Deprecated by RFC 8996 and unrelated to quantum risk.",
            "Disable and require TLS 1.2 at minimum, TLS 1.3 preferred, "
            "because hybrid key exchange is only available in TLS 1.3."))
    elif protocol == "TLSv1.2":
        findings.append(_finding(
            asset, "medium", "TLS 1.2 blocks hybrid key exchange",
            "Hybrid post-quantum key agreement is deployed through TLS 1.3 "
            "key share groups; a TLS 1.2 endpoint cannot adopt it.",
            "Enable TLS 1.3 so hybrid groups can be negotiated when the "
            "platform supports them.", "2030-12-31"))
    cipher = asset.get("cipher_suite", "")
    if cipher and "ECDHE" in cipher.upper():
        findings.append(_finding(
            asset, "medium",
            f"Classical-only key exchange: {cipher}",
            "Ephemeral elliptic curve key agreement is quantum-vulnerable, "
            "and a recorded session can be decrypted later once the key "
            "exchange is broken.",
            "Adopt a hybrid group such as X25519MLKEM768 as soon as the "
            "endpoint's TLS stack offers it.", "2030-12-31"))
    if cipher and any(weak in cipher.upper() for weak in ("3DES", "RC4", "CBC")):
        findings.append(_finding(
            asset, "high", f"Weak cipher suite: {cipher}",
            "Legacy construction with known practical weaknesses.",
            "Restrict to AEAD suites."))
    return findings


def analyse_ssh(asset):
    """Findings for one SSH policy directive."""
    findings = []
    directive = asset.get("directive", "")
    algorithms = asset.get("algorithms", [])
    lowered = [a.lower() for a in algorithms]
    if directive == "KexAlgorithms":
        hybrid = [a for a in lowered
                  if any(marker in a for marker in HYBRID_MARKERS)]
        if not hybrid:
            findings.append(_finding(
                asset, "high",
                "SSH key exchange offers no post-quantum or hybrid group",
                f"Configured: {', '.join(algorithms) or 'none'}. Every "
                f"listed group relies on a discrete logarithm problem that "
                f"Shor's algorithm solves, and SSH sessions are a classic "
                f"harvest-now-decrypt-later target.",
                "Prefer a hybrid group such as mlkem768x25519-sha256 or "
                "sntrup761x25519-sha512 where OpenSSH supports it, keeping a "
                "classical group as fallback.", "2030-12-31"))
        legacy = [a for a in lowered if "sha1" in a or
                  a.startswith("diffie-hellman-group1-")]
        if legacy:
            findings.append(_finding(
                asset, "critical",
                "SSH key exchange permits broken groups",
                f"Permitted: {', '.join(legacy)}",
                "Remove SHA-1 based and group1 key exchange entirely."))
    if directive in ("HostKeyAlgorithms", "PubkeyAcceptedAlgorithms",
                     "PubkeyAcceptedKeyTypes", "CASignatureAlgorithms"):
        broken = [a for a in lowered if "ssh-rsa" == a or "-sha1" in a
                  or a.startswith("ssh-dss")]
        if broken:
            findings.append(_finding(
                asset, "high",
                f"{directive} permits SHA-1 or DSA host keys",
                f"Permitted: {', '.join(broken)}",
                "Restrict to rsa-sha2-512, rsa-sha2-256, "
                "ssh-ed25519 and ecdsa-sha2-nistp256 pending PQC support."))
    if directive == "Ciphers":
        weak = [a for a in lowered if "cbc" in a or "arcfour" in a
                or "3des" in a]
        if weak:
            findings.append(_finding(
                asset, "medium", "SSH permits legacy ciphers",
                f"Permitted: {', '.join(weak)}",
                "Restrict to AEAD ciphers: chacha20-poly1305 and "
                "aes256-gcm."))
    return findings


def analyse_source(hits):
    """Aggregate source findings per primitive rather than per line."""
    grouped = {}
    for hit in hits:
        grouped.setdefault(hit["primitive"], []).append(hit)
    findings = []
    for primitive, entries in sorted(grouped.items()):
        classification = classify_algorithm(primitive)
        locations = sorted({entry["location"] for entry in entries})
        sample = entries[0]
        if classification["classical_status"] == "broken":
            findings.append(_finding(
                sample, "high",
                f"Broken primitive {primitive} referenced in source",
                f"{len(entries)} references across {len(locations)} files, "
                f"for example {sample['location']}:{sample['line']}. A hit is "
                f"evidence the primitive appears, not that it is reachable.",
                "Confirm reachability, then replace. Where the use is a "
                "non-security checksum, record that decision in the code so "
                "the next audit does not reopen it."))
        elif classification["quantum_status"] == "quantum-vulnerable":
            findings.append(_finding(
                sample, "medium",
                f"Quantum-vulnerable primitive {primitive} hardcoded in source",
                f"{len(entries)} references across {len(locations)} files. "
                f"{classification['reason']}",
                "Move the algorithm choice behind configuration so it can be "
                "changed without a code release. Crypto-agility is the "
                "deliverable; the replacement algorithm is a parameter.",
                "2030-12-31"))
        elif classification["quantum_status"].startswith("quantum-safe"):
            findings.append(_finding(
                sample, "info",
                f"Post-quantum primitive {primitive} already present",
                f"{len(entries)} references across {len(locations)} files.",
                "Confirm the implementation is a validated module and that "
                "parameter sets match the target security category."))
    return findings


def assess(certificates, tls_endpoints, ssh_directives, source_hits, *,
           policy=None, today=None):
    """Build the full inventory, findings and readiness position."""
    today = today or date.today()
    policy = policy or {}
    assets, findings = [], []
    for asset in certificates + tls_endpoints:
        classification, signature, cert_findings = analyse_certificate(asset,
                                                                       policy)
        if asset.get("source") == "tls_endpoint":
            cert_findings += analyse_tls(asset)
        findings += cert_findings
        assets.append({**asset, "classification": classification,
                       "signature_classification": signature})
    for directive in ssh_directives:
        findings += analyse_ssh(directive)
        assets.append({**directive, "classification": {
            "algorithm": directive.get("directive", ""),
            "quantum_status": "policy",
            "classical_status": "policy",
            "nist_quantum_security_level": 0, "reason": "", "size": 0,
            "curve": "", "deprecated_after": "", "disallowed_after": ""}})
    findings += analyse_source(source_hits)
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["title"],
                                 f["location"]))

    vulnerable = [a for a in assets
                  if a["classification"]["quantum_status"]
                  == "quantum-vulnerable"]
    safe = [a for a in assets
            if a["classification"]["quantum_status"].startswith("quantum-safe")]
    # Readiness is measured over assets where the question applies. Counting
    # SSH policy lines and symmetric primitives in the denominator would make
    # the number move for reasons that have nothing to do with the migration.
    classified = vulnerable + safe
    hybrid_policies = [
        {"location": a.get("location", ""), "line": a.get("line", 0),
         "directive": a.get("directive", ""),
         "algorithms": [alg for alg in a.get("algorithms", [])
                        if any(marker in alg.lower()
                               for marker in HYBRID_MARKERS)]}
        for a in assets
        if a.get("directive") == "KexAlgorithms"
        and any(marker in alg.lower() for alg in a.get("algorithms", [])
                for marker in HYBRID_MARKERS)]
    exposure = mosca(policy.get("data_lifetime_years", 7),
                     policy.get("migration_years", DEFAULT_MIGRATION_YEARS),
                     policy.get("threat_year", DEFAULT_THREAT_YEAR), today)
    upcoming = [dict(entry,
                     days_remaining=(date.fromisoformat(entry["date"])
                                     - today).days)
                for entry in DEADLINES]
    inventoried = len(assets)
    readiness = (round(100 * len(safe) / len(classified), 1)
                 if classified else 0.0)
    return {
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "as_of": today.isoformat(),
        "assets": assets,
        "findings": findings,
        "mosca": exposure,
        "deadlines": upcoming,
        "summary": {
            "assets_inventoried": inventoried,
            "certificates": len(certificates),
            "tls_endpoints": len(tls_endpoints),
            "ssh_directives": len(ssh_directives),
            "source_references": len(source_hits),
            "quantum_vulnerable_assets": len(vulnerable),
            "quantum_safe_assets": len(safe),
            "assets_in_scope_for_readiness": len(classified),
            "pqc_readiness_pct": readiness,
            "hybrid_capable_policies": hybrid_policies,
            "findings_by_severity": {
                severity: sum(1 for f in findings if f["severity"] == severity)
                for severity in SEVERITY_ORDER},
            "already_late": exposure["already_late"],
            "next_deadline": next((entry for entry in upcoming
                                   if entry["days_remaining"] >= 0), None),
            "algorithms_in_use": sorted({
                f"{a['classification']['algorithm']}"
                f"{'-' + str(a['classification']['size']) if a['classification'].get('size') else ''}"
                for a in assets if a["classification"]["algorithm"]}),
        },
    }


def cbom(report, product_name="enterprise-estate", product_version="2026.12"):
    """Emit a CycloneDX 1.6 Cryptography Bill of Materials.

    CBOM support arrived in CycloneDX 1.6 (ECMA-424): cryptographic assets are
    first-class components of type `cryptographic-asset` carrying a
    `cryptoProperties` object, and dependencies express which certificate uses
    which algorithm. A migration programme needs exactly this, because the
    first question every vendor asks is which of their algorithms you use and
    where.
    """
    components, dependencies, seen = [], [], {}

    def algorithm_component(classification):
        name = classification["algorithm"]
        if not name:
            return ""
        size = classification.get("size") or 0
        curve = classification.get("curve") or ""
        identifier = "-".join(str(part) for part in (name, size or "", curve)
                              if part)
        ref = f"crypto/algorithm/{identifier.lower()}"
        if ref in seen:
            return ref
        seen[ref] = True
        primitive = ("signature" if name in ("RSA", "DSA", "ECDSA", "Ed25519",
                                             "Ed448") or "DSA" in name
                     else "kem" if "KEM" in name
                     else "key-agree" if name in ("DH", "ECDH", "X25519",
                                                  "X448", "EC")
                     else "hash" if name.startswith("SHA")
                     else "ae" if name.startswith("AES") else "other")
        components.append({
            "type": "cryptographic-asset", "bom-ref": ref, "name": identifier,
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": primitive,
                    "parameterSetIdentifier": str(size) if size else "",
                    "curve": curve,
                    "executionEnvironment": "software-plain-ram",
                    "implementationPlatform": "generic",
                    "cryptoFunctions": {
                        "signature": ["keygen", "sign", "verify"],
                        "kem": ["keygen", "encapsulate", "decapsulate"],
                        "key-agree": ["keygen", "keyderive"],
                        "hash": ["digest"],
                        "ae": ["encrypt", "decrypt"],
                    }.get(primitive, ["other"]),
                    "classicalSecurityLevel": size or 0,
                    "nistQuantumSecurityLevel":
                        classification["nist_quantum_security_level"],
                },
                "oid": classification.get("oid", ""),
            },
            "properties": [
                {"name": "pqc:quantum_status",
                 "value": classification["quantum_status"]},
                {"name": "pqc:classical_status",
                 "value": classification["classical_status"]},
                {"name": "pqc:deprecated_after",
                 "value": classification.get("deprecated_after", "")},
                {"name": "pqc:disallowed_after",
                 "value": classification.get("disallowed_after", "")},
            ],
        })
        return ref

    for asset in report["assets"]:
        classification = asset["classification"]
        if classification["quantum_status"] == "policy":
            continue
        key_ref = algorithm_component({
            **classification,
            "oid": asset.get("public_key", {}).get("oid", "")})
        signature = asset.get("signature_classification") or {}
        signature_ref = algorithm_component(signature) if signature.get(
            "algorithm") else ""
        if asset.get("source") in ("certificate_file", "tls_endpoint"):
            cert_ref = f"crypto/certificate/{_ref(asset.get('location', ''), asset.get('subject_cn', ''))}"
            components.append({
                "type": "cryptographic-asset", "bom-ref": cert_ref,
                "name": asset.get("subject_cn") or asset.get("location", ""),
                "cryptoProperties": {
                    "assetType": "certificate",
                    "certificateProperties": {
                        "subjectName": asset.get("subject_cn", ""),
                        "issuerName": asset.get("issuer_cn", ""),
                        "notValidBefore": asset.get("not_before", ""),
                        "notValidAfter": asset.get("not_after", ""),
                        "signatureAlgorithmRef": signature_ref,
                        "subjectPublicKeyRef": key_ref,
                        "certificateFormat": "X.509",
                        "certificateExtension": "pem",
                    },
                },
                "properties": [
                    {"name": "pqc:location", "value": asset.get("location", "")},
                    {"name": "pqc:self_signed",
                     "value": str(bool(asset.get("self_signed"))).lower()},
                ],
            })
            dependencies.append({"ref": cert_ref,
                                 "dependsOn": [r for r in (key_ref,
                                                           signature_ref) if r]})
        if asset.get("source") == "tls_endpoint":
            protocol_ref = f"crypto/protocol/{_ref(asset.get('location', ''))}"
            components.append({
                "type": "cryptographic-asset", "bom-ref": protocol_ref,
                "name": f"TLS at {asset.get('location', '')}",
                "cryptoProperties": {
                    "assetType": "protocol",
                    "protocolProperties": {
                        "type": "tls",
                        "version": asset.get("protocol", ""),
                        "cipherSuites": [{"name": asset.get("cipher_suite", "")}]
                        if asset.get("cipher_suite") else [],
                    },
                },
            })
            dependencies.append({"ref": protocol_ref,
                                 "dependsOn": [r for r in (key_ref,) if r]})
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": "urn:uuid:" + _uuid_from(product_name,
                                                 report["as_of"],
                                                 len(components)),
        "version": 1,
        "metadata": {
            "timestamp": report["generated"],
            "tools": {"components": [{"type": "application",
                                      "name": "pqc-readiness-auditor",
                                      "version": "1.0.0",
                                      "author": "Andrés Ramírez"}]},
            "component": {"bom-ref": f"product/{product_name}",
                          "type": "application", "name": product_name,
                          "version": product_version},
        },
        "components": sorted(components, key=lambda c: c["bom-ref"]),
        "dependencies": sorted(dependencies, key=lambda d: d["ref"]),
    }


def _uuid_from(*parts):
    digest = hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()
    variant = format((int(digest[16:18], 16) & 0x3F) | 0x80, "02x")
    return (f"{digest[0:8]}-{digest[8:12]}-4{digest[13:16]}-"
            f"{variant}{digest[18:20]}-{digest[20:32]}")


def migration_plan(report):
    """Group findings into waves anchored to the published deadlines."""
    buckets = {entry["date"]: {"deadline": entry, "findings": []}
               for entry in report["deadlines"]}
    immediate = []
    for finding in report["findings"]:
        if finding["severity"] in ("critical",) and not finding["deadline"]:
            immediate.append(finding)
            continue
        deadline = finding["deadline"] or "2030-12-31"
        if deadline == "already":
            immediate.append(finding)
            continue
        buckets.setdefault(deadline, {"deadline": {"date": deadline,
                                                   "label": "", "source": "",
                                                   "applies_to": ""},
                                      "findings": []})
        buckets[deadline]["findings"].append(finding)
    waves = [{
        "wave_id": "WAVE-NOW",
        "deadline": {"date": report["as_of"],
                     "label": "Already exploitable, independent of quantum "
                              "risk",
                     "source": "current cryptographic practice",
                     "applies_to": "everything"},
        "findings": immediate,
        "finding_count": len(immediate),
    }] if immediate else []
    for index, (deadline_date, bucket) in enumerate(sorted(buckets.items()), 1):
        if not bucket["findings"]:
            continue
        waves.append({
            "wave_id": f"WAVE-{deadline_date[:4]}-{index:02d}",
            "deadline": bucket["deadline"],
            "findings": bucket["findings"],
            "finding_count": len(bucket["findings"]),
        })
    return waves


def markdown(report, waves, cbom_document):
    """The readiness report."""
    summary = report["summary"]
    exposure = report["mosca"]
    lines = [
        "# Post-quantum readiness assessment",
        "",
        f"As of {report['as_of']} · {summary['assets_inventoried']} "
        f"cryptographic assets inventoried · "
        f"{summary['quantum_vulnerable_assets']} quantum-vulnerable · "
        f"readiness {summary['pqc_readiness_pct']}% of "
        f"{summary['assets_in_scope_for_readiness']} assets where the question "
        f"applies",
        "",
        "## Position",
        "",
        "| Metric | Value |",
        "|---|---:|",
        f"| Certificates parsed | {summary['certificates']} |",
        f"| TLS endpoints probed | {summary['tls_endpoints']} |",
        f"| SSH policy directives | {summary['ssh_directives']} |",
        f"| Source references | {summary['source_references']} |",
        f"| Quantum-vulnerable assets | {summary['quantum_vulnerable_assets']} |",
        f"| Quantum-safe assets | {summary['quantum_safe_assets']} |",
        f"| Critical findings | {summary['findings_by_severity']['critical']} |",
        f"| High findings | {summary['findings_by_severity']['high']} |",
        f"| Hybrid-capable SSH policies | "
        f"{len(summary['hybrid_capable_policies'])} |",
        f"| CBOM components | {len(cbom_document['components'])} |",
        "",
        "## Harvest now, decrypt later",
        "",
        f"Mosca's inequality with a {exposure['data_lifetime_years']}-year data "
        f"confidentiality lifetime and {exposure['migration_years']} years of "
        f"migration effort, against a {exposure['threat_year']} planning "
        f"horizon:",
        "",
        f"- Years until the horizon: **{exposure['years_to_threat']}**",
        f"- Latest safe start: **{exposure['latest_safe_start_year']}**",
        f"- Exposure: **{exposure['exposure_years']} years** "
        f"({'already late' if exposure['already_late'] else 'within tolerance'})",
        "",
        exposure["interpretation"],
        "",
        "The horizon is not a prediction about quantum computing. It is the "
        "year NIST disallows these algorithms, which a plan has to satisfy "
        "either way.",
        "",
        "## Deadlines",
        "",
        "| Date | Requirement | Applies to | Source | Days |",
        "|---|---|---|---|---:|",
    ]
    for entry in report["deadlines"]:
        lines.append(f"| {entry['date']} | {entry['label']} | "
                     f"{entry['applies_to']} | {entry['source']} | "
                     f"{entry['days_remaining']} |")
    lines += ["", "## Migration waves", ""]
    for wave in waves:
        lines += [f"### {wave['wave_id']} · due {wave['deadline']['date']}",
                  "",
                  f"{wave['deadline']['label']}"
                  + (f" ({wave['deadline']['source']})"
                     if wave['deadline']['source'] else ""),
                  "",
                  "| Severity | Finding | Location | Control |",
                  "|---|---|---|---|"]
        for finding in wave["findings"][:20]:
            lines.append(f"| {finding['severity']} | {finding['title']} | "
                         f"`{finding['location']}` | "
                         f"{finding['recommended_control']} |")
        if wave["finding_count"] > 20:
            lines.append(f"| … | {wave['finding_count'] - 20} further findings "
                         f"| | |")
        lines.append("")
    lines += ["## Algorithms in use", "",
              ", ".join(summary["algorithms_in_use"]) or "none detected", "",
              "## Limitations", "",
              "Discovery is evidence of what is configured and what appears in "
              "source, not proof of what executes. A source match means the "
              "primitive is referenced; reachability needs confirmation. TLS "
              "probing records one negotiated connection from one client, not "
              "the full set a server supports. Hardware modules, firmware, "
              "embedded devices and third-party services are out of scope "
              "unless they expose a TLS endpoint, and those are usually where "
              "the hardest migration sits. The identifiers for ML-KEM and "
              "ML-DSA should be verified against the current registry before "
              "being used in a conformance claim. Dates are cited from "
              "published policy; verify them against the source documents "
              "before committing a programme to them.", ""]
    return "\n".join(lines)
