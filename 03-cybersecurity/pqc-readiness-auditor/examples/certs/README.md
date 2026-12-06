# Certificate fixtures

Maintainer: Andrés Ramírez.

Self-signed laboratory certificates, generated with OpenSSL for the sole
purpose of exercising the DER reader and the classification rules. They
contain **public keys only**: the private keys were deleted at generation time
and were never committed.

The repository's `.gitignore` excludes `*.pem` by default, which is the right
rule for a security repository and silently excluded these files on the first
attempt — the tests passed locally and failed in CI with no obvious cause.
There is now an explicit negation rule for this directory, and
`scripts/validate_foundation.py` fails the build if any project fixture is
git-ignored, so the same mistake cannot recur quietly.

| File | Purpose |
|---|---|
| `rsa2048.pem` | RSA-2048, SHA-256 signature, with subject alternative names |
| `rsa1024.pem` | RSA-1024, SHA-1 signature — below the current minimum and classically broken |
| `ec256.pem` | P-256, SHA-256 ECDSA |
| `ec384.pem` | P-384, SHA-384 ECDSA |
| `ed25519.pem` | Ed25519 |
| `internal-ca-longlived.pem` | RSA-4096 with validity past the 2030 deprecation, to exercise the deadline-crossing check |

## Regenerating

```bash
openssl req -x509 -newkey rsa:2048 -keyout /tmp/k -out rsa2048.pem -days 400 \
  -nodes -subj "/CN=legacy.lab.example/O=Example Lab" -sha256 \
  -addext "subjectAltName=DNS:legacy.lab.example,DNS:www.legacy.lab.example"
openssl req -x509 -newkey rsa:1024 -keyout /tmp/k -out rsa1024.pem -days 200 \
  -nodes -subj "/CN=ancient.lab.example" -sha1
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout /tmp/k -out ec256.pem -days 400 -nodes \
  -subj "/CN=api.lab.example/O=Example Lab" -sha256
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 \
  -keyout /tmp/k -out ec384.pem -days 800 -nodes -subj "/CN=vpn.lab.example" -sha384
openssl req -x509 -newkey ed25519 -keyout /tmp/k -out ed25519.pem -days 400 \
  -nodes -subj "/CN=modern.lab.example"
openssl req -x509 -newkey rsa:4096 -keyout /tmp/k -out internal-ca-longlived.pem \
  -days 2700 -nodes -subj "/CN=internal-ca.lab.example/O=Example Lab" -sha256
rm -f /tmp/k
```

Tests assert the parsed algorithm, key size, named curve, signature algorithm
and subject alternative names, so regenerated certificates must keep the same
subjects and parameters. The long-lived certificate's expiry must stay beyond
2030 for the deadline-crossing test to mean anything.
