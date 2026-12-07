#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
compiler="$(rustup which --toolchain 1.95.0 rustc)"
export PATH="${compiler%/*}:$PATH"
export CARGO_TARGET_DIR="$PWD/target"
export RUSTFLAGS="--remap-path-prefix=$PWD=/dm-core --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=${compiler%/bin/*}=/rust"
python3 check-licenses.py wasm32-wasip1
cargo build --locked --offline --release --target wasm32-wasip1
wasm=target/wasm32-wasip1/release/es_dm_core.wasm
out=../public/javascripts
hash=$(shasum -a 256 "$wasm" | cut -d' ' -f1)
if [[ ${1:-} == --write ]]; then
  cp "$wasm" "$out/dm-core.wasm"
  python3 - "$out/dm-worker.js" "$hash" <<'PY'
from pathlib import Path
import re, sys
p=Path(sys.argv[1])
text,n=re.subn(r"const expected = '[a-f0-9]{64}';", f"const expected = '{sys.argv[2]}';",p.read_text())
assert n==1
p.write_text(text)
PY
fi
cmp "$wasm" "$out/dm-core.wasm"
grep -q "$hash" "$out/dm-worker.js"
