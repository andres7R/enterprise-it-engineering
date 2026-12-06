"""Cryptographic discovery: certificates, TLS endpoints, SSH policy, source.

A post-quantum migration is an inventory problem before it is a cryptography
problem: nobody can replace algorithms they cannot enumerate. This module does
the enumeration with the standard library only, which matters because the hosts
that most need auditing are the ones where installing packages is a change
request.

X.509 parsing is a minimal DER reader rather than a dependency. It extracts
exactly what a crypto inventory needs — public key algorithm and size, named
curve, signature algorithm, validity and names — and refuses anything it does
not understand instead of guessing. Guessing a key size is worse than
reporting it as unknown.
"""
from __future__ import annotations

import base64
import re
import socket
import ssl
from datetime import datetime, timezone
from pathlib import Path

# Object identifiers. The ML-KEM and ML-DSA identifiers sit in the NIST arc
# 2.16.840.1.101.3.4; verify them against the current registry before relying
# on them for conformance claims, as PQC identifiers were assigned recently.
PUBLIC_KEY_OIDS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10045.2.1": "EC",
    "1.2.840.10040.4.1": "DSA",
    "1.2.840.113549.1.3.1": "DH",
    "1.3.101.110": "X25519",
    "1.3.101.111": "X448",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}
SIGNATURE_OIDS = {
    "1.2.840.113549.1.1.4": "MD5-RSA",
    "1.2.840.113549.1.1.5": "SHA1-RSA",
    "1.2.840.113549.1.1.11": "SHA256-RSA",
    "1.2.840.113549.1.1.12": "SHA384-RSA",
    "1.2.840.113549.1.1.13": "SHA512-RSA",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10045.4.1": "SHA1-ECDSA",
    "1.2.840.10045.4.3.2": "SHA256-ECDSA",
    "1.2.840.10045.4.3.3": "SHA384-ECDSA",
    "1.2.840.10045.4.3.4": "SHA512-ECDSA",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}
CURVE_OIDS = {
    "1.2.840.10045.3.1.7": ("secp256r1", 256),
    "1.3.132.0.34": ("secp384r1", 384),
    "1.3.132.0.35": ("secp521r1", 521),
    "1.3.132.0.10": ("secp256k1", 256),
    "1.3.132.0.33": ("secp224r1", 224),
}
NAME_OIDS = {"2.5.4.3": "CN", "2.5.4.10": "O", "2.5.4.11": "OU",
             "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST"}
SAN_OID = "2.5.29.17"
PEM_BLOCK = re.compile(
    r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", re.S)

SSH_DIRECTIVES = ("KexAlgorithms", "Ciphers", "MACs", "HostKeyAlgorithms",
                  "PubkeyAcceptedAlgorithms", "PubkeyAcceptedKeyTypes",
                  "HostbasedAcceptedAlgorithms", "CASignatureAlgorithms")
# Source patterns: deliberately conservative. A hit is evidence that a
# primitive appears in the codebase, not proof that it is reachable at runtime.
SOURCE_PATTERNS = {
    "RSA": r"\b(RSA(?:\.generate|PrivateKey|PublicKey)?|rsa_generate_key|"
           r"PKCS1_OAEP|rsa\.GenerateKey|RSACryptoServiceProvider)\b",
    "ECDSA": r"\b(ECDSA|ecdsa\.|SECP\d{3}R1|ec\.generate_private_key|"
             r"ECDsaCng)\b",
    "ECDH": r"\b(ECDH|ecdh\.|X25519|x25519|ECDiffieHellman)\b",
    "DH": r"\b(DiffieHellman|dh_generate|DHParameterNumbers|"
          r"MODP|dhparam)\b",
    "DSA": r"\b(DSA\.generate|dsa\.generate_private_key|DSACryptoServiceProvider)\b",
    "AES": r"\b(AES|aes-\d{3}|Aes\.Create|AESGCM|aes_gcm)\b",
    "3DES": r"\b(3DES|DES3|TripleDES|des-ede3)\b",
    "RC4": r"\b(RC4|ARC4|arcfour)\b",
    "MD5": r"\b(md5|MD5|hashlib\.md5|MD5\.Create)\b",
    "SHA-1": r"\b(sha1|SHA1|hashlib\.sha1|SHA1\.Create)\b",
    "SHA-256": r"\b(sha256|SHA256|hashlib\.sha256)\b",
    "ML-KEM": r"\b(ML[_-]?KEM|mlkem|Kyber|kyber)\b",
    "ML-DSA": r"\b(ML[_-]?DSA|mldsa|Dilithium|dilithium)\b",
    "SLH-DSA": r"\b(SLH[_-]?DSA|slhdsa|SPHINCS)\b",
    "TLS": r"\b(TLSv1[._]?[0-3]?|PROTOCOL_TLS|SSLv3|ssl_version)\b",
}
SOURCE_SUFFIXES = (".py", ".js", ".ts", ".go", ".java", ".cs", ".rb", ".php",
                   ".c", ".cc", ".cpp", ".h", ".sh", ".yaml", ".yml", ".conf",
                   ".tf", ".ini", ".toml", ".json", ".ps1")
MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_FILES = 20000


class ScanError(ValueError):
    """Raised when input cannot be parsed or a target is malformed."""


# --- minimal DER reader -----------------------------------------------------

def _read_tlv(data, offset):
    """Read one DER tag-length-value triple. Returns (tag, body, next)."""
    if offset >= len(data):
        raise ScanError("truncated DER: no tag")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise ScanError("truncated DER: no length")
    first = data[offset]
    offset += 1
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4:
            raise ScanError("unsupported DER length encoding")
        if offset + count > len(data):
            raise ScanError("truncated DER length")
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    end = offset + length
    if end > len(data):
        raise ScanError("truncated DER value")
    return tag, data[offset:end], end


def _children(body):
    items, offset = [], 0
    while offset < len(body):
        tag, value, offset = _read_tlv(body, offset)
        items.append((tag, value))
    return items


def _oid(body):
    """Decode an OBJECT IDENTIFIER into dotted form."""
    if not body:
        raise ScanError("empty OID")
    first = body[0]
    parts = [str(first // 40), str(first % 40)]
    value = 0
    for byte in body[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(str(value))
            value = 0
    return ".".join(parts)


def _integer_bits(body):
    trimmed = body.lstrip(b"\x00")
    if not trimmed:
        return 0
    return (len(trimmed) - 1) * 8 + trimmed[0].bit_length()


def _time(tag, body):
    text = body.decode("ascii", "replace")
    try:
        if tag == 0x17:  # UTCTime, two digit year
            stamp = datetime.strptime(text, "%y%m%d%H%M%SZ")
        else:            # GeneralizedTime
            stamp = datetime.strptime(text, "%Y%m%d%H%M%SZ")
    except ValueError as exc:
        raise ScanError(f"unsupported certificate time {text!r}") from exc
    return stamp.replace(tzinfo=timezone.utc)


def _name(body):
    attributes = {}
    for _, rdn in _children(body):
        for _, pair in _children(rdn):
            items = _children(pair)
            if len(items) != 2:
                continue
            key = NAME_OIDS.get(_oid(items[0][1]))
            if key:
                attributes.setdefault(
                    key, items[1][1].decode("utf-8", "replace"))
    return attributes


def _algorithm(body):
    items = _children(body)
    if not items:
        raise ScanError("empty AlgorithmIdentifier")
    oid = _oid(items[0][1])
    parameters = items[1] if len(items) > 1 else None
    return oid, parameters


def _public_key(body):
    algorithm, parameters = _algorithm(_children(body)[0][1])
    name = PUBLIC_KEY_OIDS.get(algorithm, f"unknown ({algorithm})")
    bit_string = _children(body)[1][1]
    key_bytes = bit_string[1:] if bit_string else b""
    size, curve = 0, ""
    if name in ("RSA", "RSASSA-PSS"):
        try:
            _, sequence, _ = _read_tlv(key_bytes, 0)
            modulus = _children(sequence)[0][1]
            size = _integer_bits(modulus)
        except (ScanError, IndexError):
            size = 0
    elif name == "EC" and parameters and parameters[0] == 0x06:
        curve, size = CURVE_OIDS.get(_oid(parameters[1]),
                                     (f"unknown ({_oid(parameters[1])})", 0))
    elif name in ("Ed25519", "X25519"):
        size = 255
    elif name in ("Ed448", "X448"):
        size = 448
    elif name == "DSA" or name == "DH":
        if parameters and parameters[0] == 0x30:
            prime = _children(parameters[1])
            if prime:
                size = _integer_bits(prime[0][1])
    return {"algorithm": name, "oid": algorithm, "size": size, "curve": curve}


def _subject_alt_names(tbs_children):
    """Extract dNSName entries from the subjectAltName extension.

    The extensions live in the TBSCertificate's context tag 3, which wraps a
    SEQUENCE OF Extension; each Extension is an OID, an optional critical
    BOOLEAN, and an OCTET STRING whose contents are the extension's own DER.
    """
    for tag, value in tbs_children:
        if tag != 0xA3:
            continue
        try:
            _, extension_sequence, _ = _read_tlv(value, 0)
        except ScanError:
            return []
        for _, extension in _children(extension_sequence):
            items = _children(extension)
            if len(items) < 2:
                continue
            try:
                if _oid(items[0][1]) != SAN_OID:
                    continue
                _, general_names, _ = _read_tlv(items[-1][1], 0)
            except ScanError:
                continue
            return [entry.decode("utf-8", "replace")
                    for entry_tag, entry in _children(general_names)
                    if entry_tag == 0x82]
    return []


def parse_certificate(der):
    """Extract the crypto inventory fields from a DER certificate."""
    tag, body, _ = _read_tlv(der, 0)
    if tag != 0x30:
        raise ScanError("certificate is not a DER SEQUENCE")
    top = _children(body)
    if len(top) < 3:
        raise ScanError("certificate has too few elements")
    tbs = _children(top[0][1])
    index = 1 if tbs and tbs[0][0] == 0xA0 else 0
    index += 1                                   # serialNumber
    signature_oid, _ = _algorithm(tbs[index][1])
    index += 1
    issuer = _name(tbs[index][1])
    index += 1
    validity = _children(tbs[index][1])
    not_before = _time(validity[0][0], validity[0][1])
    not_after = _time(validity[1][0], validity[1][1])
    index += 1
    subject = _name(tbs[index][1])
    index += 1
    key = _public_key(tbs[index][1])
    outer_signature, _ = _algorithm(top[1][1])
    return {
        "subject": subject, "issuer": issuer,
        "subject_cn": subject.get("CN", ""),
        "issuer_cn": issuer.get("CN", ""),
        "self_signed": subject == issuer,
        "not_before": not_before.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "not_after": not_after.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "public_key": key,
        "signature_algorithm": SIGNATURE_OIDS.get(
            outer_signature, f"unknown ({outer_signature})"),
        "signature_oid": outer_signature,
        "tbs_signature_matches": outer_signature == signature_oid,
        "subject_alt_names": _subject_alt_names(tbs),
    }


def pem_certificates(text):
    """Yield DER blobs from a PEM bundle."""
    blocks = PEM_BLOCK.findall(text)
    if not blocks:
        raise ScanError("no PEM CERTIFICATE block found")
    for block in blocks:
        yield base64.b64decode("".join(block.split()))


def scan_cert_files(paths):
    """Parse certificate files, PEM or DER, and report every failure."""
    assets, errors = [], []
    for path in sorted(Path(p) for p in paths):
        if not path.exists():
            errors.append({"path": str(path), "error": "file not found"})
            continue
        if path.stat().st_size > MAX_FILE_BYTES:
            errors.append({"path": str(path), "error": "exceeds size guard"})
            continue
        raw = path.read_bytes()
        try:
            blobs = (list(pem_certificates(raw.decode("utf-8", "replace")))
                     if b"-----BEGIN" in raw else [raw])
        except ScanError as exc:
            errors.append({"path": str(path), "error": str(exc)})
            continue
        for index, der in enumerate(blobs):
            try:
                record = parse_certificate(der)
            except (ScanError, IndexError, ValueError) as exc:
                errors.append({"path": str(path), "index": index,
                               "error": str(exc)})
                continue
            record.update(source="certificate_file", location=str(path),
                          chain_index=index)
            assets.append(record)
    return assets, errors


def scan_tls(targets, timeout=6.0, authorized=False):
    """Connect to TLS endpoints and record what was negotiated.

    Refuses to run without an explicit authorization flag. Scanning TLS
    endpoints is an active network action against systems that may not be
    yours, and a tool that does it by default is a liability.
    """
    if not authorized:
        raise ScanError("TLS scanning requires --authorized: it makes live "
                        "connections to the named endpoints")
    results, errors = [], []
    for target in targets:
        text = str(target).strip()
        if not text or text.startswith("#"):
            continue
        host, _, port_text = text.partition(":")
        try:
            port = int(port_text or 443)
        except ValueError:
            errors.append({"target": text, "error": "invalid port"})
            continue
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=timeout) as raw:
                with context.wrap_socket(raw, server_hostname=host) as tls:
                    cipher = tls.cipher() or ("", "", 0)
                    der = tls.getpeercert(binary_form=True)
                    record = parse_certificate(der) if der else {}
                    record.update({
                        "source": "tls_endpoint",
                        "location": f"{host}:{port}",
                        "protocol": cipher[1],
                        "cipher_suite": cipher[0],
                        "cipher_bits": cipher[2],
                        "alpn": tls.selected_alpn_protocol() or "",
                    })
                    results.append(record)
        except (OSError, ssl.SSLError, ScanError, ValueError) as exc:
            errors.append({"target": text, "error": str(exc)})
    return results, errors


def scan_ssh_config(paths):
    """Parse sshd_config and ssh_config algorithm policy."""
    assets, errors = [], []
    for path in sorted(Path(p) for p in paths):
        if not path.exists():
            errors.append({"path": str(path), "error": "file not found"})
            continue
        for number, line in enumerate(
                path.read_text(encoding="utf-8", errors="replace").splitlines(),
                1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            parts = stripped.replace("=", " ").split()
            if len(parts) < 2:
                continue
            directive = parts[0]
            canonical = next((d for d in SSH_DIRECTIVES
                              if d.lower() == directive.lower()), "")
            if not canonical:
                continue
            values = [item for chunk in parts[1:] for item in chunk.split(",")
                      if item]
            assets.append({"source": "ssh_config", "location": str(path),
                           "line": number, "directive": canonical,
                           "algorithms": values})
    return assets, errors


def scan_source(root, suffixes=SOURCE_SUFFIXES, max_files=MAX_FILES):
    """Grep a tree for cryptographic primitives, with file and line evidence."""
    root = Path(root)
    if not root.exists():
        raise ScanError(f"{root}: path not found")
    compiled = {name: re.compile(pattern)
                for name, pattern in SOURCE_PATTERNS.items()}
    hits, scanned, skipped = [], 0, []
    paths = sorted(root.rglob("*")) if root.is_dir() else [root]
    for path in paths:
        if not path.is_file() or path.suffix.lower() not in suffixes:
            continue
        if any(part in {".git", "node_modules", "__pycache__", ".venv"}
               for part in path.parts):
            continue
        if path.stat().st_size > MAX_FILE_BYTES:
            skipped.append({"path": str(path), "reason": "exceeds size guard"})
            continue
        scanned += 1
        if scanned > max_files:
            skipped.append({"path": str(path), "reason": "file limit reached"})
            break
        for number, line in enumerate(
                path.read_text(encoding="utf-8",
                               errors="replace").splitlines(), 1):
            if len(line) > 1000:
                line = line[:1000]
            for name, pattern in compiled.items():
                match = pattern.search(line)
                if match:
                    hits.append({"source": "source_code",
                                 "location": str(path), "line": number,
                                 "primitive": name,
                                 "evidence": match.group(0)[:60],
                                 "context": line.strip()[:120]})
    return hits, {"files_scanned": scanned, "skipped": skipped}
