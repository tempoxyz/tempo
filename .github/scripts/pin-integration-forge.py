"""Resolve Forge against the selected Tempo revision and its Reth and Alloy pins."""

import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

lock, sha = sys.argv[1:]
packages = tomllib.loads(Path(lock).read_text())["package"]
(reth,) = [p["source"].split("#")[-1] for p in packages if p["name"] == "reth-evm"]
(alloy,) = [p["version"] for p in packages if p["name"] == "alloy-consensus"]
if not all(re.fullmatch("[0-9a-f]{40}", rev) for rev in (sha, reth)):
    raise ValueError("expected full Tempo and Reth revisions")
if not re.fullmatch(r"2\.\d+\.\d+", alloy):
    raise ValueError("unexpected Alloy version")

path = Path("Cargo.toml")
manifest = path.read_text()
pins = {"tempoxyz/tempo": sha, "paradigmxyz/reth": reth}
for repo, rev in pins.items():
    source = f'git = "https://github.com/{repo}", rev = "'
    manifest, count = re.subn(re.escape(source) + r'[0-9a-f]+"', source + rev + '"', manifest)
    if not count:
        raise ValueError(f"missing Foundry pin for {repo}")

# Foundry still patches crates now released by reth-core.
manifest = re.sub(r'^reth-.*"https://github\.com/paradigmxyz/reth-core".*\n', "", manifest, flags=re.M)
manifest, count = re.subn(r'^(alloy-.*?version = ")2\.\d+\.\d+"', rf'\g<1>={alloy}"', manifest, flags=re.M)
if not count:
    raise ValueError("missing Foundry pins for Alloy")
path.write_text(manifest)

resolved = json.loads(subprocess.check_output(["cargo", "metadata", "--format-version", "1"]))["packages"]
for repo, rev in pins.items():
    prefix = f"git+https://github.com/{repo}"
    sources = {p["source"] for p in resolved if (p["source"] or "").startswith((prefix + "?", prefix + "#"))}
    if sources != {f"{prefix}?rev={rev}#{rev}"}:
        raise ValueError(f"expected {repo} at {rev}, got {sources}")
if {p["version"] for p in resolved if p["name"] == "alloy-consensus"} != {alloy}:
    raise ValueError(f"expected alloy-consensus {alloy}")
