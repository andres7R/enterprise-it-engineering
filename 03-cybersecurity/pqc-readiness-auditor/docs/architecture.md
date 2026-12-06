# Architecture

Maintainer: Andrés Ramírez.

```mermaid
flowchart LR
  C[Certificate files] --> D[DER reader]
  T[TLS endpoints] --> D
  S[sshd_config / ssh_config] --> P[Policy parser]
  R[Source tree] --> G[Primitive scan]
  D --> X[Classification vs NIST IR 8547]
  P --> X
  G --> X
  X --> M[Mosca exposure]
  X --> F[Findings]
  F --> W[Migration waves by deadline]
  X --> B[CBOM · CycloneDX 1.6]
  F --> O[Report · CSV · Prometheus]
  W --> I[Slack · Jira · Elastic]
```

## Why a DER reader instead of a dependency

The hosts that most need a crypto inventory are the ones where installing a
package is a change request. A minimal DER reader keeps the auditor runnable
with nothing but a Python interpreter, and it extracts exactly what an
inventory needs: public key algorithm, key size, named curve, signature
algorithm, validity and names. It refuses what it does not understand rather
than guessing, because a guessed key size in a migration inventory is worse
than a gap that is visible.

## Classification

Every discovered algorithm is classified on two independent axes:

- **quantum status** — vulnerable (factorisation or discrete log), safe (NIST
  post-quantum standards), hybrid (a lattice scheme paired with a classical
  exchange), resistant with adequate key length (symmetric and hash), or not a
  quantum concern
- **classical status** — acceptable, below current minimum, or broken

Separating them matters. SHA-1 is broken today and needs no quantum computer;
calling it quantum-vulnerable would flatter it. RSA-4096 is classically sound
and still has a 2030 deprecation date. A single "weak crypto" verdict hides
both facts.

Configuration identifiers are resolved through an alias table, so
`diffie-hellman-group14-sha256` and `ecdh-sha2-nistp256` classify as the
primitives they rest on. Without that, real configuration files produce an
inventory full of "unknown", which reads as a clean result and is not one.

## Prioritization

Mosca's inequality: if the time data must stay confidential (X) plus the time
migration takes (Y) exceeds the time until the threat (Z), the migration is
already late. The planning horizon defaults to 2035, the year NIST disallows
quantum-vulnerable public-key cryptography — not a forecast about quantum
computing, but the date a plan has to satisfy either way.

Waves are anchored to published deadlines rather than invented quarters, and
each wave carries the document the date comes from. Findings that are
exploitable today, independent of quantum risk, go into an immediate wave:
a SHA-1 certificate is not a 2030 problem.

## Readiness measurement

Readiness is the share of **assets where the question applies** — those with a
quantum-vulnerable or quantum-safe public-key algorithm. SSH policy lines and
symmetric primitives are reported but kept out of the denominator, because
including them would make the headline number move for reasons unrelated to
the migration. Hybrid-capable key exchange policies are credited separately.

## Limitations

Discovery is evidence of configuration and of source references, not proof of
what executes at runtime. A source match means a primitive is referenced;
reachability needs confirmation, and the report says so. TLS probing records
one negotiated connection from one client, not the server's full supported set,
and it refuses to run without an explicit authorization flag. Hardware security
modules, firmware, embedded devices and third-party services are out of scope
unless they expose a TLS endpoint — and that is usually where the hardest part
of the migration actually sits. The ML-KEM and ML-DSA object identifiers should
be verified against the current registry before being used in a conformance
claim.
