"""Verify the frozen subset of git archive HEAD, including relative paths."""
import hashlib
import json
from pathlib import Path

root = Path(__file__).resolve().parents[1] / "steer"
upstream = json.loads((root / "UPSTREAM.json").read_text())
names = sorted(p.relative_to(root).as_posix() for p in root.rglob("*")
               if p.is_file() and p != root / "UPSTREAM.json")
digest = hashlib.sha256()
for name in names:
    digest.update(name.encode() + b"\0")
    digest.update(hashlib.sha256((root / name).read_bytes()).digest())
if digest.hexdigest() != upstream["subsetSha256"]:
    raise SystemExit("Steer source inventory mismatch")
print(f'Steer {upstream["revision"][:8]} · {len(names)} files OK')
