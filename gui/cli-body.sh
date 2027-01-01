#!/bin/bash
# This helper only builds and tests. The Python parent signs and publishes.
set -euo pipefail
export CARGO_TARGET_DIR="$PWD/target"
cargo build --locked --offline --release
cargo test --locked --offline -- --test-threads=1
bash native-check.sh
