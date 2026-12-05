from pathlib import Path
import re
root = Path(__file__).resolve().parents[1]
domains = [p for p in root.iterdir() if p.is_dir() and re.match(r"^\d{2}-", p.name)]
assert len(domains) == 10, "Expected ten domains"
assert sum((p / "README.md").read_text(encoding="utf-8").count("- [ ] ") + (p / "README.md").read_text(encoding="utf-8").count("- [x] ") for p in domains) == 40
for p in root.rglob("*.md"):
    for target in re.findall(r"\]\(([^)]+)\)", p.read_text(encoding="utf-8")):
        if not target.startswith(("https://", "http://", "#")):
            assert (p.parent / target.split("#")[0]).exists(), f"Broken link: {p}: {target}"
print("PASS: ten domains, forty catalogued projects, local links")
