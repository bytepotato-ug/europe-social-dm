#!/usr/bin/env python3
"""Check resolved third-party Rust licenses for the private client build."""
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
TARGETS = ("wasm32-wasip1", "aarch64-apple-ios", "aarch64-apple-ios-sim",
           "aarch64-apple-darwin", "x86_64-apple-darwin",
           "aarch64-linux-android", "x86_64-linux-android")
ALLOWED = {
    "MIT", "Apache-2.0", "MIT OR Apache-2.0", "Apache-2.0 OR MIT",
    "MIT/Apache-2.0", "BSD-3-Clause", "BSD-2-Clause OR Apache-2.0 OR MIT",
    "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT", "Unlicense OR MIT",
    "(MIT OR Apache-2.0) AND Unicode-3.0",
}

def check(manifest, targets):
    for target in targets:
        tree = subprocess.check_output(
            ["cargo", "tree", "--manifest-path", str(manifest), "--locked",
             "--offline", "--target", target, "--edges", "normal,build",
             "--prefix", "none", "--format", "{p}|{l}"], text=True, timeout=45)
        rows = tree.splitlines()
        if len(rows) < 2 or not rows[0].startswith("es-dm-"):
            raise SystemExit("Unexpected Rust build graph")
        for row in rows[1:]:
            package, license_id = row.removesuffix(" (*)").rsplit("|", 1)
            if license_id not in ALLOWED:
                raise SystemExit(f"License review required for {package.split()[0]} ({license_id})")
    print(f"DM dependency license check passed for {len(targets)} targets")

if __name__ == "__main__":
    check(HERE / "Cargo.toml", sys.argv[1:] or TARGETS)
