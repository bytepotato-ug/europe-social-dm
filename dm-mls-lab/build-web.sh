#!/bin/bash
# Build the isolated chat worker with reproducible source paths.
set -euo pipefail
cd "$(dirname "$0")"
compiler=$(rustup which --toolchain 1.95.0 rustc)
export PATH="${compiler%/*}:$PATH"
export CARGO_TARGET_DIR="$PWD/target"
export RUSTFLAGS="--remap-path-prefix=${PWD%/*}=/europe-social --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=${compiler%/bin/*}=/rust"
cargo build --locked --offline --release --target wasm32-wasip1
python3 - "${1:-}" <<'PY'
from hashlib import sha256
from pathlib import Path
import re, shutil, sys
wasm = Path('target/wasm32-wasip1/release/es_dm_core.wasm')
digest = sha256(wasm.read_bytes()).hexdigest()
worker = Path('../public/javascripts/dm-worker.js')
source = worker.read_text()
updated, count = re.subn(r"(const integrity = chat \? ')[a-f0-9]{64}(' : expected;)",
                         lambda m: m[1]+digest+m[2], source)
if count != 1:
    raise SystemExit('Missing chat worker integrity pin')
package = Path('../public/javascripts/dm-chat.wasm')
if sys.argv[1] == '--write':
    shutil.copyfile(wasm, package)
    worker.write_text(updated)
elif sys.argv[1] or updated != source or not package.is_file() or wasm.read_bytes() != package.read_bytes():
    raise SystemExit('Unexpected chat worker digest or build option')
print('Verified chat worker SHA-256', digest)
PY
