"""Align Foundry's direct Tempo and shared Reth dependencies with one node build."""

import re
import sys
import tomllib
from pathlib import Path


def pin(manifest, lock, sha):
    packages = tomllib.loads(lock)["package"]
    (reth,) = [p["source"].split("#")[-1] for p in packages if p["name"] == "reth-evm"]
    (alloy,) = [p["version"] for p in packages if p["name"] == "alloy-consensus"]
    if not all(re.fullmatch("[0-9a-f]{40}", rev) for rev in (sha, reth)):
        raise ValueError("expected full Tempo and Reth revisions")
    if not re.fullmatch(r"2\.\d+\.\d+", alloy):
        raise ValueError("unexpected Alloy version")

    for repo, rev in [("tempoxyz/tempo", sha), ("paradigmxyz/reth", reth)]:
        source = f'git = "https://github.com/{repo}", rev = "'
        manifest, count = re.subn(re.escape(source) + r'[0-9a-f]+"', source + rev + '"', manifest)
        if not count:
            raise ValueError(f"missing Foundry pin for {repo}")

    # The upstream Foundry revision still patches crates now released by reth-core.
    manifest = re.sub(r'^reth-.*github.com/paradigmxyz/reth-core.*\n', "", manifest, flags=re.M)
    return re.sub(r'^(alloy-.*?version = ")2\.8\.0"', rf'\g<1>{alloy}"', manifest, flags=re.M)


if __name__ == "__main__":
    path = Path("Cargo.toml")
    path.write_text(pin(path.read_text(), Path(sys.argv[1]).read_text(), sys.argv[2]))
