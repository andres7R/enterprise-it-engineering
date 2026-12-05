# Migration Studio — operator guide

Maintainer: Andrés Ramírez. Version 0.2.0.

Run locally from the project directory:

```bash
python -m venv .venv
python -m pip install -r requirements-studio.txt
python -m streamlit run studio.py
```

Activate the virtual environment before installing (Linux: source .venv/bin/activate; Windows PowerShell: .venv\Scripts\Activate.ps1). Open the local URL displayed by Streamlit. The default binds to loopback and disables usage statistics. Do not expose this unauthenticated tool publicly or upload real inventories.

The demo is loaded automatically. Change available quotas and wave limits in the sidebar; upload synthetic inventory CSV files using the exact example headers. Dependencies are optional, expressed as vm_id,depends_on. Dependencies must appear in earlier waves; cycles, oversized machines and blocked prerequisites remain unscheduled. The greedy scheduler is deterministic, not optimal. Wave constraints represent per-wave planning limits, not resource reclamation: cumulative quotas remain separate. Global capacity warnings do not authorize execution.

Exports: assessment JSON, spreadsheet-safe CSV and wave JSON. No automatic cloud operations, live adapters, authentication, database or persistent upload store. The CLI remains dependency-free. Future adapters can supply the same assessment input contract. Dependency version is a direct pin, not a fully locked or security-audited environment.

## Verification

Run python -m unittest discover -s tests -v with studio dependencies installed. CI also runs the original CLI demonstration. The browser test uses Streamlit AppTest, not a full external browser.
