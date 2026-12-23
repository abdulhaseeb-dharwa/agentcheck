#!/usr/bin/env bash
# Builds the browser demo into web/pkg: the agentvetted-wasm crate for
# wasm32 plus wasm-bindgen's JS glue. Needs the wasm32-unknown-unknown
# target and wasm-bindgen-cli at the version in Cargo.lock.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build -p agentvetted-wasm --target wasm32-unknown-unknown --profile web --locked
wasm-bindgen --target web --no-typescript --out-dir web/pkg \
  target/wasm32-unknown-unknown/web/agentvetted_wasm.wasm
echo "Built web/pkg. Serve web/ with any static server, for example:"
echo "  python3 -m http.server -d web 8000"
