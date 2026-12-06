"""Synthetic laboratory module: hardcoded cryptography, by design.

This file exists so the auditor has something to find. It is not a
recommendation, and nothing here is wired to anything.
"""
import hashlib
import hmac
import ssl
from cryptography.hazmat.primitives.asymmetric import ec, rsa

CIPHER_SUITE_POLICY = "ECDHE-RSA-AES256-GCM-SHA384"


def new_signing_key():
    # Hardcoded algorithm choice: the audit finding is the hardcoding, not
    # the key size.
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def new_agreement_key():
    return ec.generate_private_key(ec.SECP256R1())


def legacy_checksum(payload: bytes) -> str:
    # Non-security checksum retained for an upstream protocol.
    return hashlib.md5(payload).hexdigest()


def receipt_tag(key: bytes, payload: bytes) -> str:
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


def tls_context() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context
