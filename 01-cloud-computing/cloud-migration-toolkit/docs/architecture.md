# Architecture

Maintainer: Andrés Ramírez.

```mermaid
flowchart LR
 A[CSV and JSON inputs] --> B[Validation]
 B --> C[Assessment engine]
 C --> D[Flavor and network checks]
 D --> E[Capacity and reports]
```

Deterministic, offline assessment. Invalid inputs abort; planning blockers remain in reports. All inputs are synthetic. CSV formula prefixes are neutralized. No credentials or cloud API calls.
